"""
The hardware inflate engine, register group 112: unpacks the "SP" containers in the flash
(the second eCos loader).  Container: "SP", the number of 1 KB units it unpacks to (16 bits,
big endian), its size (32 bits, big endian), then one DEFLATE block with dynamic tables.

The driver reads the block's header itself and builds the Huffman tables; the engine decodes
what follows it, from the next multiple of 32 bits on:

  +1/+2    where the container is (high, low half of the address), +3/+4 its end
  +6       bits from there to the first symbol
  +7/+8    where the engine stopped: +7 blocks of 128 bytes, +8 bits 3.. the bytes, 0..2 the bits
  +9       bit 0 starts it, bit 1 the table RAM is busy
  +10/+11  a unit's size, how many units
  +17/+18  the table RAM, address and data (the address counts up): 0xC000 the literal / length
           symbols in the order of their codes, 0xC180 the first code of each length from 1 to 15
           and 0xC190 its place in that list; 0xC1C0, 0xC1A0 and 0xC1B0 the same of the distances
  +19      what happened, bit n put out by writing bit n + 8: 5 that many units are ready
  +20..+24 a 32 KB window for the history, all zeros at the start
  +27/+28  where the output goes
  +29      units per message, less 1

The symbols are not stored as DEFLATE has them: each half word is XORed with the stored one
before it, rotated by one bit, to the left where that one's bit 8 is set, else to the right.
The rule has no key and is the same in every maker's boxes (Echolink, StarTrack, Senator).
"""
import struct
import zlib

from sunplus import grp, read32, takes_effect

GROUP = grp(112)
SOURCE, OFFSET, STOPPED, START = GROUP + 4, GROUP + 0x18, GROUP + 0x1C, GROUP + 0x24
UNIT_SIZE, UNITS, SIZE = GROUP + 0x28, GROUP + 0x2C, GROUP + 0x34
TABLE_ADDRESS, TABLE_DATA, STATUS = GROUP + 0x44, GROUP + 0x48, GROUP + 0x4C
DESTINATION, UNITS_PER_MESSAGE = GROUP + 0x6C, GROUP + 0x74
UNITS_READY, FAILED = 0x20, 0x40
LITERALS, DISTANCES = (0xC000, 0xC180, 0xC190), (0xC1C0, 0xC1A0, 0xC1B0)     # symbols, first codes, places


def symbols(stored):
    """The bytes of the DEFLATE stream that a container stores as `stored`."""
    words = struct.unpack(f"<{len(stored) // 2}H", stored[:len(stored) & ~1])
    out, before = [], 0
    for word in words:
        key = before << 1 | before >> 15 if before & 0x100 else before >> 1 | before << 15
        out.append((word ^ key) & 0xFFFF)
        before = word
    return struct.pack(f"<{len(out)}H", *out)


def code_lengths(table, first, places, count):
    """Code length of each of `count` symbols, from their order, the first code of each length and
    its place in that order.  (The drivers write one entry too many, so the codes that are left
    say how many symbols have the longest ones.)"""
    lengths = [0] * count
    ends = [*places[1:], places[-1] + 0x8000 - first[-1]]
    for bits, (at, end) in enumerate(zip(places, ends), 1):
        for symbol in table[at:end]:
            if symbol < count:
                lengths[symbol] = bits
    return lengths


def block_header(literals, distances):
    """(bits, how many) of the header of a final DEFLATE block with those code lengths, each
    written as a code of 4 bits."""
    bits, n = 1 | 2 << 1 | (len(literals) - 257) << 3 | (len(distances) - 1) << 8 | 15 << 13, 17
    for symbol in (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15):
        bits |= (4 if symbol < 16 else 0) << n
        n += 3
    for length in (*literals, *distances):
        bits |= int(f"{length:04b}"[::-1], 2) << n
        n += 4
    return bits, n


class Inflate:
    def __init__(self, sim):
        self.sim = sim
        sim._mmio_on('w', self._w_address, TABLE_ADDRESS, TABLE_ADDRESS + 3)
        sim._mmio_on('w', self._w_data, TABLE_DATA, TABLE_DATA + 3)
        sim._mmio_on('w', self._w_start, START, START + 3)
        sim._mmio_on('r', self._r_start, START, START + 3)
        sim._mmio_on('r', self._r_status, STATUS, STATUS + 3)
        sim._mmio_on('w', self._w_status, STATUS, STATUS + 3)
        self.reset()

    def reset(self):
        self.tables = {}                    # table RAM address -> value
        self.at = 0
        self.status = 0
        self.left = 0                       # units nothing has been said about

    def _w_address(self, uc, access, address, size, value, user_data):
        if takes_effect(self.sim, uc, 'w', address, value):
            self.at = value & 0xFFFF

    def _w_data(self, uc, access, address, size, value, user_data):
        if takes_effect(self.sim, uc, 'w', address, value):
            self.tables[self.at] = value & 0xFFFF
            self.at += 1

    def _r_start(self, uc, access, address, size, value, user_data):
        self.sim._mmio_view[START] &= 0xFC

    def _r_status(self, uc, access, address, size, value, user_data):
        self.sim._mmio_view[STATUS:STATUS + 4] = self.status.to_bytes(4, "little")

    def _w_status(self, uc, access, address, size, value, user_data):
        if takes_effect(self.sim, uc, 'w', address, value):
            self.status &= ~(value >> 8 & 0xFF)
            if self.left > 0:
                self._message()

    def _message(self):
        self.left -= (read32(self.sim, UNITS_PER_MESSAGE) & 0xFFFF) + 1
        self.status |= UNITS_READY

    def _half_words(self, register):
        return (read32(self.sim, register) & 0xFFFF) << 16 | read32(self.sim, register + 4) & 0xFFFF

    def _table(self, addresses, count):
        listed, first, places = addresses
        table = [self.tables[a] for a in range(listed, listed + count) if a in self.tables]
        return code_lengths(table, *([self.tables.get(at + i, 0) for i in range(15)] for at in (first, places)), count)

    def _w_start(self, uc, access, address, size, value, user_data):
        if not value & 1 or not takes_effect(self.sim, uc, 'w', address, value):
            return
        sim = self.sim
        source, target = self._half_words(SOURCE) & 0x0FFFFFFF, self._half_words(DESTINATION) & 0x0FFFFFFF
        first = source + (read32(sim, OFFSET) & 0x7FFF) // 8
        units, room = read32(sim, UNITS) & 0xFFFF, (read32(sim, UNITS) & 0xFFFF) * (read32(sim, UNIT_SIZE) & 0xFFFF)
        head, bits = block_header(self._table(LITERALS, 286), self._table(DISTANCES, 30))
        stream = int.from_bytes(symbols(bytes(sim._ram_view[first:source + self._half_words(SIZE)])), "little") << bits | head
        unpacker = zlib.decompressobj(-15, zdict=bytes(0x8000))
        try:
            out = unpacker.decompress(stream.to_bytes((stream.bit_length() + 7) // 8 + 8, "little"), room)
        except zlib.error as why:
            sim.log(f"[INFLATE] 0x{source:08X}: {why}")
            self.status |= FAILED
            return
        self.tables = {}
        sim._ram_view[target:target + len(out)] = out
        sim._tb_flush_needed = True
        end = self._half_words(SIZE)
        sim._mmio_view[STOPPED:STOPPED + 8] = struct.pack("<II", end >> 7, (end & 0x7F) << 3)
        sim.log(f"[INFLATE] 0x{source:08X} -> 0x{target:08X}, {len(out)} bytes")
        self.left = units
        self._message()
