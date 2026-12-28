"""
Status bits that a driver waits for after starting something the simulator does at once: always set.
And registers that no firmware writes but some read.
"""
from sunplus import grp, read32, write32

BITS = {
    (2, 5): 0x0F000002,         # the DDR controller: calibrated, started
    (43, 2): 0x01,              # the 1506F's own DDR interface: its compensation (aphy_ctcal)
    (43, 9): 0x02,              # ... done, bit 2 would be "fail"
    (44, 10): 0x00040000,
    (40, 18): 0x2000,           # a clock change asked for with bit 12
    (44, 0): 0x01,              # trained (bits 13..8 would say what failed)
    (441, 1): 0x01,             # the video decoder has nothing to do
}

# their values from power-on
DEFAULTS = {
    (1, 26): 0x1F,              # the memory's clock, 33 x 18 MHz (the chip's own value is not known)
    (33, 1): 0x00100000,        # the 1506F's divides its memory clock by 2 x bits 21..20
}


class ReadyBits:
    def __init__(self, sim):
        self.sim = sim
        self.bits = {grp(*at): bits for at, bits in BITS.items()}
        for off in self.bits:
            sim._mmio_on('r', self._read, off, off + 3)

    def reset(self):
        for at, value in DEFAULTS.items():
            write32(self.sim, grp(*at), value)

    def _read(self, uc, access, address, size, value, user_data):
        off = address & 0x1FFFC
        write32(self.sim, off, read32(self.sim, off) | self.bits[off])
