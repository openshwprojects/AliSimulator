"""
Montage "Warriors", the generation before the Sonata (sonata.py): two MIPS cores as well,
64 MB of memory, and mostly the same devices (montage/).  What differs:

- there is no copy of a boot block: the program starts in the flash, at offset 0x400.  It sets
  the memory up: it waits for the delay lines (0xBFD70044 and 0xBFD7004C), and tries them
  with a copy engine (0xBFD00054) on a page far above the memory's end, where the memory
  shows again;
- the clocks and the timers' interrupt lines;
- another 2D engine (montage/gpe_warriors.py);
- no DVB-S2 demodulator: the board carries one, a Montage DS3000 or DS3103, at I2C 0x68;
- the driver of the infrared receiver keeps eight user codes, not sixteen;
- the standby CPU has a switch of its own (montage/standby.py).
"""
import ctypes

from montage import read32, reg, write32
from uc_const import UC_MIPS_REG_PC, UC_PROT_ALL
from .sonata import Sonata

ENTRY = 0x90000400
MEMORY = 0x04000000                 # what the boards have; it repeats up to the flash
FLASH = 0x10000000
DELAY_LINES = (reg(0xBFD70044), reg(0xBFD7004C))
LOCKED = 0x00100011                 # bits 0 and 4: what the start-up waits for
COPY_FROM, COPY_TO, COPY_LENGTH, COPY_GO = (reg(0xBFD00000 + at) for at in (0x54, 0x58, 0x5C, 0x64))


class Warriors(Sonata):
    name = "Warriors"
    COUNT_HZ = 162_000_000          # half the CPU's 324 MHz
    TIMER_HZ, TIMER_LINES = 270_000_000, (3, 4, 5, 6)
    USER_CODES = 8

    @classmethod
    def matches(cls, image):
        return len(image) >= 0x10000 and bytes(image[:4]) == b"\x02\x01\x00\x10" and bytes(image[0x40:0x48]) == b"bootload"

    def install(self):
        super().install()
        from demods import DS3103
        from montage.gpe_warriors import WarriorsGpe
        from montage.standby import WARRIORS_POWER
        sim = self.sim
        self._own = sim.montage_gpe, sim.montage_devices, sim.montage_timers.hz, sim.montage_timers.lines
        sim.montage_gpe.unwire()
        engine, sim.montage_gpe = sim.montage_gpe, WarriorsGpe(sim)
        sim.montage_devices = tuple(sim.montage_gpe if device is engine else device for device in sim.montage_devices)
        sim.montage_timers.hz, sim.montage_timers.lines = self.TIMER_HZ, self.TIMER_LINES
        sim.standby.switch = WARRIORS_POWER
        self.nim = DS3103()             # (never locks, so not the family's `demod`, which set_signal would lock)
        sim.i2c_devices[DS3103.ADDRESS] = self.nim
        sim._mmio_on('w', self._w_copy, COPY_GO, COPY_GO + 3)
        for address, size in self._memory_mirrors():
            sim.mu.mem_map_ptr(address, size, UC_PROT_ALL, ctypes.addressof(sim.ram_buffer))

    def uninstall(self):
        super().uninstall()
        sim = self.sim
        sim.montage_gpe, sim.montage_devices, sim.montage_timers.hz, sim.montage_timers.lines = self._own
        del sim.standby.switch          # (the class's again)
        if sim.i2c_devices.get(self.nim.ADDRESS) is self.nim:
            del sim.i2c_devices[self.nim.ADDRESS]
        for address, size in self._memory_mirrors():
            sim.mu.mem_unmap(address, size)

    def _memory_mirrors(self):
        """(address, size) of the memory's repetitions above the simulator's RAM, in every segment."""
        return [(segment + at, MEMORY) for at in range(self.sim.ram_size, FLASH, MEMORY)
                for segment in (0x00000000, 0x80000000, 0xA0000000)]

    def label(self):
        return "Montage Warriors"

    def start(self):
        sim = self.sim
        self.key_table, self.user_code = None, 0
        for lines in DELAY_LINES:
            write32(sim, lines, LOCKED)
        sim.cp0_ebase = 0x80000000 | self.MAIN_CPU
        sim.mu.reg_write(UC_MIPS_REG_PC, ENTRY)

    def _w_copy(self, uc, access, address, size, value, user_data):
        """Bit 1 starts a copy; bit 31 would stay on until it is through."""
        sim = self.sim
        if value & 2:
            source, to, length = (read32(sim, at) for at in (COPY_FROM, COPY_TO, COPY_LENGTH))
            sim.mu.mem_write(0x80000000 + to % MEMORY, bytes(sim.ram_buffer[source % MEMORY:source % MEMORY + (length & 0xFFFF)]))
        return 0
