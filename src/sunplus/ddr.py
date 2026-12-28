"""
The DDR controller's calibration, which the loaders run and check (the memory itself is just there).

  group 33 +1  the index of the interface's register file, shown in group 35; bit 4: idle
  group 35     the 32 registers of that index.  Index 7 and 8 are the two byte lanes, their +28 the
               read latency found (bits 2..0, bits 21..20: both lanes the same, not 0), index 0x20
               the whole, its +20 the result: 0x8000 in the upper half is "trained"
  group 42     a memory test: +1 bit 1 starts it, bit 2 says it ended, +9 the errors
"""
from chips.base import word_after_store
from sunplus import grp, read32, write32

INDEX, WINDOW = grp(33, 1), grp(35, 0)
IDLE = 0x10
FOUND = {(7, 28): 0x00200002, (8, 28): 0x00200002, (0x20, 20): 0x80000000}
MASK = {(7, 28): 0x00300007, (8, 28): 0x00300007, (0x20, 20): 0xFFFF0000}
TEST, ERRORS = grp(42, 1), grp(42, 9)
TEST_ENDED = 0x04


class DdrController:
    def __init__(self, sim):
        self.sim = sim
        self.registers = {}             # (index, register) -> value
        sim._mmio_on('r', self._r_index, INDEX, INDEX + 3)
        sim._mmio_on('r', self._r_window, WINDOW, WINDOW + 0x7F)
        sim._mmio_on('w', self._w_window, WINDOW, WINDOW + 0x7F)
        sim._mmio_on('r', self._r_test, TEST, TEST + 3)

    def reset(self):
        self.registers = {}

    def _key(self, address):
        return read32(self.sim, INDEX) & 0x2F, ((address & 0x1FFFF) - WINDOW) >> 2

    def _r_index(self, uc, access, address, size, value, user_data):
        self.sim._mmio_view[INDEX] |= IDLE

    def _r_window(self, uc, access, address, size, value, user_data):
        key = self._key(address)
        value = self.registers.get(key, 0)
        if key in FOUND:
            value = value & ~MASK[key] | FOUND[key]
        write32(self.sim, WINDOW + 4 * key[1], value)

    def _w_window(self, uc, access, address, size, value, user_data):
        key = self._key(address)
        self.registers[key] = word_after_store(self.registers.get(key, 0), address & 0x1FFFF, WINDOW + 4 * key[1], size, value)

    def _r_test(self, uc, access, address, size, value, user_data):
        if self.sim._mmio_view[TEST] & 0x02:
            self.sim._mmio_view[TEST] |= TEST_ENDED
            write32(self.sim, ERRORS, 0)
