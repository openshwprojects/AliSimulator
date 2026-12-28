"""The part number (0xBFF70030), which the drivers read with bits 30..29 of 0xBFEDC040 set to 10."""
from montage import reg, write32

PART, SELECT = reg(0xBFF70030), reg(0xBFEDC040)


class ChipId:
    def __init__(self, sim):
        self.sim = sim
        self.part = 0x6001
        sim._mmio_on('r', self._r_part, PART, PART + 3)

    def reset(self):
        self.part = getattr(self.sim.chip, "part_number", 0x6001)

    def _r_part(self, uc, access, address, size, value, user_data):
        if self.sim._mmio_view[SELECT + 3] >> 5 & 3 == 2:
            write32(self.sim, PART, self.part)
