"""
Montage "Sonata": the satellite-receiver chips M88CS6001 to 6006 (what the boards
and the firmwares call 6001 and so on), two MIPS cores; the boards have 64 MB of
DDR2.  The devices are in montage/.

The boot block at the start of the flash (thirteen words: its header's length 0x80,
its own length ... the address it is loaded to, 0x80008000, and U-Boot's) is copied to
the memory by the chip's boot ROM.  It unpacks U-Boot, which starts a program for the
logo and then the application, both LZMA streams.
"""
import struct

import platforms
from uc_const import UC_HOOK_CODE, UC_MIPS_REG_PC
from .base import ChipFamily

BL_RAM = 0x80008000
PROGRAM = 0x80008000                # where U-Boot unpacks each program to, over the one before, and starts it

# The numbers the applications give the keys, the same in all of them.  Their tables have a {u16 command,
# u16 key} for each, KEYS_START first: one table per remote they know, then the front panel's.  Every
# name was pressed on the Oksony (what opened, or changed)
KEY_CODES = {
    'POWER': 0x01, 'MUTE': 0x02, 'RECALL': 0x03, 'TVRADIO': 0x04, **{str(d): 0x05 + d for d in range(10)},
    'EXIT': 0x0F, 'OK': 0x10, 'UP': 0x11, 'DOWN': 0x12, 'LEFT': 0x13, 'RIGHT': 0x14, 'MENU': 0x15,
    'AUDIO': 0x17, 'PAGE+': 0x18, 'PAGE-': 0x19, 'INFO': 0x1A, 'EPG': 0x1F,
    'RED': 0x22, 'GREEN': 0x23, 'YELLOW': 0x24, 'BLUE': 0x25, 'SAT': 0x34,
}
KEYS_START = (0x01, 0x5D, 0x02, 0x6D, 0x68, 0x67, 0x17, 0x06, 0x07, 0x08, 0x09)
NO_KEY = 0xFF                       # the command of a key the remote lacks


def boot_header(image):
    """The boot block's thirteen words, or None."""
    if len(image) < 0x10000:
        return None
    h = struct.unpack_from("<13I", image, 0)
    return h if h[0] == 0x80 and h[11] == BL_RAM and h[12] == 0x80100000 else None


class Sonata(ChipFamily):
    name = "Sonata"
    platform = platforms.MONTAGE

    MAIN_CPU = 1                    # EBase's CPU number: the AV CPU is 0 (montage/avcpu.py)
    COUNT_HZ = 174_500_000          # half the firmware's clock constant, 349 MHz

    USER_CODES = 16                 # the places the infrared driver has for them
    key_table = None                # {key number: command} of the application's first remote
    user_code = 0

    @classmethod
    def matches(cls, image):
        return boot_header(image) is not None

    def install(self):
        self._count_hz = self.sim.count_hz
        self.sim.count_hz = self.COUNT_HZ
        self._scanned, self._entry = False, None
        if self.sim.engine != "cpp":
            self._entry = self.sim.mu.hook_add(UC_HOOK_CODE, self._program_starts, begin=PROGRAM, end=PROGRAM)

    def uninstall(self):
        super().uninstall()
        if self._entry is not None:
            self.sim.mu.hook_del(self._entry)
        self.sim.count_hz = self._count_hz
        self.sim.cp0_ebase = 0x80000000

    def _program_starts(self, uc, address, size, user_data):
        """On Unicorn: a program's CP0 instructions are looked for before it runs.  At the next
        rescan the OS would have set its tick with instructions that nothing had hooked yet
        (the Samtel 1024's first tick then came after 27 s)."""
        sim = self.sim
        self._scanned = not self._scanned
        if self._scanned:                       # the slice ends here, and the next one starts with this hook
            sim._rescan_due = True
            if sim._stop_reason is None:
                sim._stop_reason = 'rescan'
            sim._orig_emu_stop()

    def code_ranges(self):
        return [(0x83F00000, 0x100000)]         # U-Boot runs from the top of the memory, and so does the AV CPU's start-up

    @property
    def part_number(self):
        # The drivers of the older programs (their boot block is longer) know the parts 0x6001 to 0x6005, the later
        # ones 0x6006 as well: two of those stop at an assertion about their memory on any other
        return 0x6006 if struct.unpack_from("<I", self.sim.rom_image, 4)[0] < 0x1000 else 0x6001

    def write_chip_id(self):
        pass                                    # (montage/ids.py)

    def label(self):
        return "Montage Sonata"

    def start(self):
        sim = self.sim
        self.key_table, self.user_code = None, 0
        h = boot_header(sim.rom_image)
        sim.mu.mem_write(BL_RAM, bytes(sim.rom_image[:h[0] + h[1]]))
        sim.cp0_ebase = 0x80000000 | self.MAIN_CPU
        sim.mu.reg_write(UC_MIPS_REG_PC, BL_RAM + h[0])

    # ---- the remote ---------------------------------------------------------
    def remote_frame(self, key):
        """(address, command, address_hi) of the NEC frame for a key name of KEY_CODES on the
        box's own remote, both parts from the application's memory (the first time, so only
        once it runs), or for a raw command byte (an int)."""
        from ali.ir_remote import INSTEAD
        if not self.key_table:
            import numpy as np
            words = np.frombuffer(self.sim.ram_buffer, "<u4", self.sim.ram_size // 4)
            table, code = self.find_key_table(words), self.find_user_code(words, self.USER_CODES)
            if not table or not code:
                raise RuntimeError("no remote key table in RAM (has the application started?)")
            self.key_table, self.user_code = table, code
        if isinstance(key, int):
            command = key & 0xFF
        else:
            name = key.upper()
            number = KEY_CODES.get(name if name in KEY_CODES else INSTEAD.get(name))
            if number not in self.key_table:
                raise KeyError(f"this box's remote has no key {key!r} (known: {sorted(KEY_CODES)})")
            command = self.key_table[number]
        return self.user_code & 0xFF, command, self.user_code >> 8

    @staticmethod
    def find_key_table(words):
        """{key number: command} of the first of the application's tables, {} if there is none."""
        import numpy as np
        keys = words >> 16
        at = np.flatnonzero(keys[:-len(KEYS_START)] == KEYS_START[0])
        for i, key in enumerate(KEYS_START[1:], 1):
            at = at[keys[at + i] == key]
        table = {}
        if len(at):
            for word in words[at[0]:at[0] + 0x80].tolist():
                command, key = word & 0xFFFF, word >> 16
                if key in table or command > 0xFF:
                    break
                table[key] = command
        return {key: command for key, command in table.items() if command != NO_KEY}

    @staticmethod
    def find_user_code(words, places=16):
        """The first remote's user code, from what the application gave its infrared driver: {on = 1, 0, up
        to `places` codes of 16 bits, no callback, a time in ms, 0}; 0 if that is not there."""
        import numpy as np
        end = 2 + places // 2
        n = len(words) - end - 3
        ms = words[end + 1:end + 1 + n]
        at = np.flatnonzero((words[:n] == 1) & (words[1:1 + n] == 0) & (words[2:2 + n] >= 0x01000000) &
                            (words[end:end + n] == 0) & (words[end + 2:end + 2 + n] == 0) & (ms >= 50) & (ms <= 2000))
        for i in at.tolist():
            codes = words[i + 2:i + end].astype("<u4").view("<u2").tolist()
            used = codes.index(0) if 0 in codes else len(codes)
            if used >= 2 and min(codes[:used]) >= 0xFF and not any(codes[used:]):
                return codes[0]
        return 0
