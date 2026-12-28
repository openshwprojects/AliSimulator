"""The system time clock, group 12: +0 counts at 90 kHz from what is stored there."""
from sunplus import grp, write32

HZ = 90_000
COUNT = grp(12, 0)


class Stc:
    def __init__(self, sim):
        self.sim = sim
        self.zero = 0.0
        sim._mmio_on('w', self._w_count, COUNT, COUNT + 3)
        sim._mmio_on('r', self._r_count, COUNT, COUNT + 3)

    def reset(self):
        self.zero = self.sim._vtime()

    def count(self):
        return int((self.sim._vtime() - self.zero) * HZ)

    def _w_count(self, uc, access, address, size, value, user_data):
        self.zero = self.sim._vtime() - (value & 0xFFFFFFFF) / HZ

    def _r_count(self, uc, access, address, size, value, user_data):
        write32(self.sim, COUNT, self.count())
