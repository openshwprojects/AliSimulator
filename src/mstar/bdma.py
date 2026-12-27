"""
The Kriti's BDMA (bank 0x1009, registers 0x00..0x1F): the byte DMA its U-Boot
copies the application's compressed image out of the serial flash with -- the
Kronus's reads the flash through the XIU window instead, and starts none in
four boxes watched.  The registers, from the U-Boot's driver:

  00       bit 0: start (reads back 0: a transfer takes no time here)
  01       status, written ones clear: bit 3 done (bits 2 and 4 are cleared with it)
  02       the source (low byte) and the destination (high byte): bits 3..0 the
           device -- 0 / 1 DRAM (MIU0 / MIU1), 4 a fill with the pattern of
           0A / 0B, 5 the serial flash --, bits 6..4 the width of its accesses
  04 / 05  source address, 06 / 07 destination address, 08 / 09 size in bytes

The SG-3050T2's: flash 0x7001C -> DRAM 0xB00000 (written as 0x80B00000, its
kseg0 address), 0x2E08E6 bytes.  Another device (a CRC, a search, a DSP's
memory) is logged and copies nothing.
"""
from mstar import reg

BANK = 0x1009
CTRL, STATUS, SELECT = reg(BANK, 0), reg(BANK, 1), reg(BANK, 2)
START, DONE = 0x01, 0x08
DRAM, FILL, FLASH = (0, 1), 4, 5


class Bdma:
    def __init__(self, sim):
        self.sim = sim
        self.transfers = 0
        sim._mmio_on('w', self._w_ctrl, CTRL, CTRL)
        sim._mmio_on('w', self._w_status, STATUS, STATUS)

    def _r32(self, n):
        v = self.sim._mmio_view
        return sum(int(v[reg(BANK, n + k // 2) + k % 2]) << 8 * k for k in range(4))

    def _w_status(self, uc, access, address, size, value, user_data):
        return int(self.sim._mmio_view[STATUS]) & ~value & 0xFF

    def _w_ctrl(self, uc, access, address, size, value, user_data):
        if not value & START:
            return None
        sim, v = self.sim, self.sim._mmio_view
        src, dst, n = self._r32(4), self._r32(6), self._r32(8)
        source, target = v[SELECT] & 0x0F, v[SELECT + 1] & 0x0F
        data = None
        if n <= sim.ram_size:
            if source == FLASH:
                data = bytes(sim.rom_image[src:src + n])
            elif source in DRAM:
                data = bytes(sim.peek(0xA0000000 | src & (sim.ram_size - 1), n))
            elif source == FILL:
                data = (self._r32(0x0A).to_bytes(4, "little") * (n // 4 + 1))[:n]
        if data and target in DRAM:
            sim.poke(0xA0000000 | dst & (sim.ram_size - 1), data)
            self.transfers += 1
        else:
            sim.log(f"[BDMA] device {source} 0x{src:08X} -> device {target} 0x{dst:08X}, 0x{n:X} bytes: not modelled")
        v[STATUS] = DONE
        return value & ~START
