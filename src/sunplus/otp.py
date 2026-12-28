"""
The one-time memory, group 124: +1 command (0x20 read, 0x40 write), +2 status (bit 10: read, bit 11:
written; cleared by a store), +3 address, +5 the word read.  Its contents are the chip's own (DDR size,
trimming, a maker's keys) and not in the flash images: a word that a board's part is known to need is
in WORDS, everything else reads 0.
"""
from sunplus import grp, read32, write32

COMMAND, STATUS, ADDRESS, DATA = grp(124, 1), grp(124, 2), grp(124, 3), grp(124, 5)
READ, WRITE = 0x20, 0x40
READ_DONE, WRITTEN = 0x400, 0x800
WORDS = {}


class Otp:
    def __init__(self, sim):
        self.sim = sim
        self.words = {}
        self.reads = []                 # the addresses read, in order (tests, debugging)
        sim._mmio_on('w', self._w_command, COMMAND, COMMAND)

    def reset(self):
        self.words, self.reads = dict(WORDS), []

    def _w_command(self, uc, access, address, size, value, user_data):
        sim, at = self.sim, read32(self.sim, ADDRESS) & 0xFFFF
        if value & READ:
            self.reads.append(at)
            write32(sim, DATA, self.words.get(at, 0))
            write32(sim, STATUS, read32(sim, STATUS) | READ_DONE)
        if value & WRITE:               # (burning a fuse is left out: nothing changes)
            write32(sim, STATUS, read32(sim, STATUS) | WRITTEN)
