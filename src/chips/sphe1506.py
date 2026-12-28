"""
Sunplus SPHE1506: the satellite-receiver chips of about 2012 to 2018 (parts 1506C, 1506F, 1506G,
1506T), MIPS cores.  The devices are in sunplus/.
"""
import ctypes
import struct

import platforms
from sunplus import LOADER_RAM, ONCHIP_PHYS, ONCHIP_SIZE
from uc_const import UC_MIPS_REG_PC, UC_PROT_ALL
from .base import ChipFamily

# The loader starts with instructions that change nothing, whose immediates are its signature:
# 0x6FB5 and 0x0819 / 0x2011 (a date), then "SUNPLUS ForrDivx"
SIGNATURE = struct.pack("<9I", 0x24006FB5, 0x3C1A0819, 0x375A2011, 0x3C1A5553, 0x375A504E, 0x3C1B554C, 0x377B2053,
                        0x3C1A6F46, 0x375A2072)
# lui, or, sw: the loader sets GRP(2, 0) bit 23, there is a second DDR interface with as much again
SECOND_DDR = struct.pack("<3I", 0x3C0A0080, 0x018A6025, 0xAECC0100)

SEGMENTS = 0x00000000, 0x80000000, 0xA0000000

# The applications' own numbers for the remote's keys
REMOTE_KEYS = {str(n): n for n in range(10)} | {"POWER": 0x0D, "UP": 0x0E, "DOWN": 0x0F, "LEFT": 0x10, "RIGHT": 0x11,
                                                "OK": 0x12, "ENTER": 0x12, "MENU": 0x17, "MUTE": 0x14, "VOL+": 0x15, "VOL-": 0x16, "TIMER": 0x25,
                                                "FAV": 0x92, "AUDIO": 0x93, "TVRADIO": 0x94, "RECALL": 0x97, "INFO": 0x98,
                                                "EXIT": 0x99}
# The Senator's key task, from its first instruction (lw $a0, the customer of the application's table) to where it
# takes one of two tables: (instruction, what it is but for the low half)
KEY_TASK = {0: 0x8F840000, 7: 0x3C120000, 11: 0x26520000, 24: 0x8F840000, 29: 0x97840000, 30: 0x10820000, 31: 0x8F820000,
            32: 0x00430000}
LOADERS = 0x10000                   # of the flash: the three loaders run from there
SECOND_TABLE = 0x5C                 # how long the driver's own is


def mirrored(byte):
    return int(f"{byte & 0xFF:08b}"[::-1], 2)


class SPHE1506(ChipFamily):
    name = "SPHE1506"
    platform = platforms.SUNPLUS

    @classmethod
    def matches(cls, image):
        return bytes(image[:4]) == SIGNATURE[:4] and bytes(image[12:len(SIGNATURE)]) == SIGNATURE[12:]

    def write_chip_id(self):
        pass

    def label(self):
        return "Sunplus SPHE1506"

    def install(self):
        super().install()
        sim = self.sim
        self.onchip = (ctypes.c_ubyte * ONCHIP_SIZE)()
        for segment in SEGMENTS:
            sim.mu.mem_map_ptr(segment + ONCHIP_PHYS, ONCHIP_SIZE, UC_PROT_ALL, ctypes.addressof(self.onchip))
        big = SECOND_DDR in bytes(sim.rom_image[:0x10000])
        sim.set_ram_size(0x10000000 if big else 0x08000000)
        sim.set_upper_ram_mapped(big)

    def uninstall(self):
        for segment in SEGMENTS:
            self.sim.mu.mem_unmap(segment + ONCHIP_PHYS, ONCHIP_SIZE)
        self.sim.set_upper_ram_mapped(False)
        self.sim.set_ram_size(0x08000000)
        self._one_vector()
        super().uninstall()

    def _one_vector(self):
        """IntCtl.VS = 0, as after a reset: all interrupts have the same entry."""
        self.sim._cp0_write(self.sim.mu, 12, 1, 0)

    def code_ranges(self):
        # the last loader starts what it unpacks at 32 MB, from where the simulator does not look by itself; the
        # application lies below, but the Senator's, which is twice as long
        return [(0x80000000 | ONCHIP_PHYS, LOADER_RAM), (0x98000000, LOADERS),
                (0x82000000, 0x01A00000 if self.sim.rom_size > 0x400000 else 0x00100000)]

    def remotes(self):
        """The remotes the application knows, {customer: {the application's key number: command}}, the customer being the
        mirrored second byte of the address.  They have a table each with the number for every command.  Empty until the
        application is there."""
        import numpy as np
        if not self._remotes:
            words = np.frombuffer(self.sim._ram_view, "<u4", self.sim.ram_size // 4)
            for customer, table, count in [*self._listed(np, words), *self._in_the_task(np, words)]:
                keys = bytes(self.sim._ram_view[table:table + count])
                none = max(set(keys), key=keys.count)               # (what the commands without a button have)
                self._remotes.setdefault(customer, {k: c for c, k in reversed(list(enumerate(keys))) if k != none})
        return self._remotes

    def _listed(self, np, words):
        """The usual list: (customer, table, how many keys, POWER's command mirrored, POWER's number)."""
        customer, table, count, power, number = (words[n:len(words) - 4 + n] for n in range(5))
        found = np.flatnonzero(number == REMOTE_KEYS["POWER"])
        found = found[(customer[found] < 0x10000) & (table[found] >> 28 == 8) & (count[found] > 0x20) & (count[found] <= 0x100)]
        for i in found.tolist():
            start, n, command = int(table[i]) & 0x0FFFFFFF, int(count[i]), mirrored(int(power[i]))
            if start + n <= self.sim.ram_size and command < n and self.sim._ram_view[start + command] == number[i]:
                yield int(customer[i]) & 0xFF, start, n

    def _in_the_task(self, np, words):
        """The Senator's: the application's table, and for a second customer one that the driver has."""
        last = max(KEY_TASK)
        found = np.flatnonzero(words[last:] & 0xFFFF0000 == KEY_TASK[last])
        for i, like in KEY_TASK.items():
            found = found[words[found + i] & 0xFFFF0000 == like]
        base = np.flatnonzero((words[:-1] & 0xFFFF0000 == 0x3C1C0000) & (words[1:] & 0xFFFF0000 == 0x279C0000))     # lui, addiu $gp
        if not len(found) or not len(base):
            return

        def low(i):
            return (int(words[i]) & 0xFFFF ^ 0x8000) - 0x8000

        def variable(i):
            return int(words[(gp + low(i) & 0x0FFFFFFF) >> 2])

        task, gp = int(found[0]), (int(words[base[0]]) << 16) + low(base[0] + 1)
        table, count = variable(task + 31), variable(task + 24)
        if table >> 28 == 8 and 0x20 < count <= 0x100:
            yield variable(task) & 0xFF, table & 0x0FFFFFFF, count
            yield variable(task + 29) & 0xFF, (int(words[task + 7]) << 16) + low(task + 11) & 0x0FFFFFFF, SECOND_TABLE

    def remote_frame(self, key):
        """(address, command, address_hi) of a key's NEC frame: a name of REMOTE_KEYS or the application's number."""
        number = REMOTE_KEYS.get(key.upper()) if isinstance(key, str) else int(key)
        for customer, keys in self.remotes().items():
            if number in keys:
                hi = mirrored(customer)
                return ~hi & 0xFF, keys[number], hi
        if not self._remotes:
            raise RuntimeError("no remote key table in RAM (has the application started?)")
        raise KeyError(f"this firmware's remote has no key {key!r}")

    def start(self):
        self._remotes = {}
        # The on-chip RAM comes up with anything but zeros: the zeroBoot loaders end their wait for a
        # serial download only when a word that nothing has set (0xBFFC0008) is not 0
        ctypes.memset(self.onchip, 0, ONCHIP_SIZE)
        ctypes.memset(self.onchip, 0xA5, LOADER_RAM)
        self.sim.cp0_ebase = 0x80000000
        self._one_vector()
        self.sim.mu.reg_write(UC_MIPS_REG_PC, self.platform.reset_pc)
