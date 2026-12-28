"""
The chip's own DVB-S2 demodulator (the firmware's nim_s2sa and mt_fe_dmd_s2sa):
256 byte registers, one per word from 0xBFEB0000.  Register 0 is the chip ID
the driver looks for (0xE0; registers 1 and 2 read 0), the others read back
what was written: it never locks.
"""
from montage import reg, write32

BASE = reg(0xBFEB0000)
ID = 0xE0


class Demod:
    def __init__(self, sim):
        self.sim = sim
        sim._mmio_on('w', lambda uc, access, address, size, value, user_data: ID, BASE, BASE + 3)

    def reset(self):
        write32(self.sim, BASE, ID)
