"""
MStar MSD7818 "Kronus" (the K1 of MStar's Utopia sources): a MIPS 34Kf at
552 MHz with one DDR2 memory interface (MIU0), in DVB-T set-top boxes such as
the Comsat TE 2040 (its board "MSD7818_T02_V1.0"), the Wiwa / Korr ones
("MSD7818_CL491511") and the Ferguson Ariva T55 / T65.  Not an ALi chip: it
runs on the MStar platform (platforms.MSTAR -- the RIU register bus at
0x1F000000, the serial flash at 0x1FC00000), and its firmware is MStar's own:
a boot block in the flash's first 64 KB (RIU register tables, the MIU / DDR
start-up, a memory test), U-Boot 1.1.6 ("MBoot", unpacked to 0x87600000), and
the eCos application, an LZMA image at flash offset 0x80000 (0x90000 on the
Korr HD128 and the Maximum T-105; header 0xDEADBEEF; loaded at 0x80000180,
entered at 0x80000224).  The manufacturers' USB upgrade files are loaded as
the flash they write (mstar/upgrade.py).

The MSD7816 of DVB-S2 receivers (the Samtel ST999's board
"MSD7816-M1310-AV2012-S13026") is the same Kronus to its firmware: the same boot
block and U-Boot ("Board: MSTAR KRNOUS"), the same registers, an application built
from the satellite side of MStar's sources ("DVBS/app/...").  Its front end is on
the I2C master's first port (mstar/iic.py): an MSB1310 demodulator (demods.MSB131x)
and an AV2012 tuner.

What the boot code waits for, all modelled as ready at once (ReadyBits):
  MIU0 (bank 0x1012) register 0x00 bit 15: the DDR initialisation done
  MIU0 register 0x70 bit 15: the memory self-test (BIST) done, bits 13-14 (fail) clear
  bank 0x1018 register 0x41 bit 8 (ready) and bit 10: the L2 cache's state and a
    flush done (U-Boot writes 4, then 0x14, and waits for bit 10 before it
    reads the flash into RAM)
  UTMI (bank 0x103A) register 0x1E bit 1: the USB PHY's calibration done (the
    application's USB start sets bit 0 and waits for it)
  JPD (bank 0x1017) register 0x18 bit 1: the JPEG decoder's error event, so
    U-Boot gives its boot logo up at once instead of after its 3 s timeout
    (the logo is not decoded)
Not modelled: the USB host, on which the Manta DVBT02's U-Boot looks for an
upgrade at boot.  The audio DSPs' command / acknowledge handshake is
mstar/audio.py, the start of the TSP and its CPU, which the applications of 2011
and the MSD7816's do not go on without, mstar/tsp.py.
"""
import struct

import platforms
from mstar import gpio, reg
from uc_const import UC_MIPS_REG_PC
from .base import ChipFamily, ReadyBits, count_lui

READY = {
    reg(0x1012, 0x00) + 1: 0x80,        # MIU0 init done (bit 15)
    reg(0x1012, 0x70) + 1: 0x80,        # MIU0 BIST done (bit 15)
    reg(0x1018, 0x41) + 1: 0x05,        # the L2 cache's ready (bit 8) and flush-done (bit 10)
    reg(0x103A, 0x1E): 0x02,            # USB PHY (UTMI) calibration done (bit 1, after bit 0 starts it)
    reg(0x1017, 0x18): 0x02,            # JPEG decoder: error event (no boot logo, no 3 s wait)
}


def is_mstar_image(image):
    """An MStar MIPS boot image: its first code programs the RIU (lui $r,
    0xBF00 / 0xBF20 all over the boot block) and the PM code's MDrv_ strings
    are in the clear -- or, in the boot blocks that start with a jump over their
    date (the Newmax NM-771's, 2013), MStar's version mark "MSVC00"."""
    head = bytes(image[:0x10000])
    if len(head) < 0x1000:
        return False
    riu = count_lui(head, 0xBF20) + count_lui(head, 0xBF00)
    return riu >= 32 and (b"MDrv_PM" in bytes(image[:0x80000]) or b"MIU_U4" in head or b"MSVC00" in head)


# The applications' key codes (MStar's KEY_* numbers; the same in every
# Kronus build in dumps/, 22 boxes).  Each build maps its own remote's NEC
# commands to them in a table of {u16 command, u16 key code}
# (find_key_table) -- six remotes among those boxes: the TE 2040's sends DOWN
# as 0x0A, the WIWA one as 0x1A, the LV6T's as 0x11.  Named keys were checked
# on the installation wizards and the main menus; the digits are the ten
# consecutive codes 0x14..0x1D.
KEY_CODES = {
    'UP': 0x0B, 'POWER': 0x0C, 'MENU': 0x0D, 'EXIT': 0x0F, 'DOWN': 0x10, 'RIGHT': 0x11, 'OK': 0x12, 'LEFT': 0x13,
    **{str(d): 0x14 + d for d in range(10)},
}
# The satellite applications have two of them the other way round: 0x0F opens the
# main menu and 0x0D leaves it (each pressed on the Samtel ST999)
SATELLITE_KEY_CODES = {**KEY_CODES, 'MENU': 0x0F, 'EXIT': 0x0D}
SATELLITE_SOURCES = b"/DVBS/app/"           # a path in their assertions' texts


# Past the 128 MB of DRAM: the jTab FS-815T's application leaves a mark at 0x88000FFC
# (MApp_DataBase_RestoreDefaultSystem, 0x8015D824) and never reads it.  What the chip has
# there is not known -- not the DRAM again, whose 0xFFC is code --, so: memory of its own.
# The Newmax NM-771's boot block has its variables and its stack there (from 0x88001C40 down)
# until the DRAM is started: it sets the data cache's tags for 0x88000000 with CACHE 9 and uses
# the cache as RAM, 8 KB
BEYOND_DRAM, BEYOND_DRAM_SIZE = 0x08000000, 0x2000


class MSD7818(ChipFamily):
    name = "MSD7818"
    codename = "Kronus"
    platform = platforms.MSTAR
    # what the MSD7T01 (msd7t01.py) has otherwise
    ready_bits = READY
    pads = gpio.KRONUS
    gop_unit = 8                    # bytes per unit of the GOP's addresses and widths

    def remote_frame(self, key):
        """(address, command, address_hi) of the NEC frame for a key name of
        KEY_CODES on the box's own remote -- the command from the application's
        key table (read from RAM the first time, so only once the application
        runs), the address bytes the customer code it gave the IR receiver
        -- or for a raw command byte (an int)."""
        from mstar import ir
        v = self.sim._mmio_view
        address, address_hi = v[ir.CCODE], v[ir.CCODE + 1]
        if address_hi == 0 and address == 0:
            address_hi = None                   # (no code set yet: a standard frame, ~address)
        if isinstance(key, int):
            return address, key & 0xFF, address_hi
        name = key.upper()
        if name not in KEY_CODES:
            raise KeyError(f"key {key!r} has no MStar key code (known: {sorted(KEY_CODES)})")
        if not self.key_table:
            import numpy as np
            ram = np.frombuffer(self.sim.ram_buffer, dtype=np.uint8, count=self.sim.ram_size)
            self.key_table = self.find_key_table(ram)
            if not self.key_table:
                raise RuntimeError("no remote key table in RAM (has the application started?)")
            self.key_codes = self.application_key_codes(ram)
        code = self.key_codes[name]
        if code not in self.key_table:
            raise KeyError(f"key {key!r} is not in the application's key table")
        return address, self.key_table[code], address_hi

    def application_key_codes(self, ram):
        """What the application in RAM calls the keys (KEY_CODES or another naming)."""
        return SATELLITE_KEY_CODES if SATELLITE_SOURCES in ram[:0x01000000].tobytes() else KEY_CODES

    _KEY_SPAN = (KEY_CODES['UP'], KEY_CODES['9'])

    @classmethod
    def find_key_table(cls, ram, base=0x80000000, limit=0x00800000):
        """The application's remote key table in RAM (a numpy uint8 view from
        physical 0): {key code: NEC command}, from its run of {u16 command,
        u16 key code} entries -- key codes counting up by 1 or 2, a command of
        0xFF for a key the remote lacks -- that spans UP .. 9; {} if none."""
        import numpy as np
        words = ram[:limit & ~3].view('<u4').astype(np.int64)
        key, cmd = words >> 16, words & 0xFFFF
        step = key[1:] - key[:-1]
        chained = (step >= 1) & (step <= 2) & (cmd[1:] <= 0xFF) & (cmd[:-1] <= 0xFF)
        edges = np.flatnonzero(np.diff(np.concatenate(([0], chained.astype(np.int8), [0]))))
        lo, hi = cls._KEY_SPAN
        for first, last in zip(edges[::2], edges[1::2]):        # entries first..last
            if key[first] <= lo and key[last] >= hi:
                table = {int(k): int(c) for k, c in zip(key[first:last + 1], cmd[first:last + 1]) if c != 0xFF}
                if KEY_CODES['DOWN'] in table and KEY_CODES['OK'] in table:     # (not a table of the numbers 0, 1, 2 ...)
                    return table
        return cls._find_unordered_key_table(key, cmd)

    @staticmethod
    def _find_unordered_key_table(key, cmd):
        """The same table in no order, as the builds that know several remotes have
        them (the Newmax NM-771's eight, one after the other): the first with every
        key of KEY_CODES, each key and command once.  The first is the remote whose
        customer code the application gives the IR receiver."""
        import numpy as np
        wanted = set(KEY_CODES.values())
        entry = ((key > 0) & (key < 0x80) & (cmd < 0xFF)).astype(np.int8)
        edges = np.flatnonzero(np.diff(np.concatenate(([0], entry, [0]))))
        for first, last in zip(edges[::2], edges[1::2]):
            if last - first < len(wanted):
                continue
            table = {}
            for k, c in zip(key[first:last].tolist(), cmd[first:last].tolist()):
                if k in table:                                  # the next remote's, or no table
                    if wanted <= table.keys() and len(set(table.values())) == len(table):
                        return table
                    table = {}
                table[k] = c
            if wanted <= table.keys() and len(set(table.values())) == len(table):
                return table
        return {}

    @classmethod
    def matches(cls, image):
        return is_mstar_image(image)

    def install(self):
        from mstar.audio import AudioDsps
        self.ready = ReadyBits(self.sim, self.ready_bits)
        self.sim.mstar_pads.attach(self.pads)
        self.sim.mstar_gop.unit = self.gop_unit
        self.audio = AudioDsps(self.sim)
        self._idle_hook = None
        self._forget_application()
        self.sim.slice_services.append(self._idle_service)
        self._beyond = [seg + BEYOND_DRAM for seg in (0x00000000, 0x80000000, 0xA0000000)] if self.sim.ram_size == BEYOND_DRAM else []
        for address in self._beyond:
            self.sim.mu.mem_map(address, BEYOND_DRAM_SIZE)

    def uninstall(self):
        super().uninstall()
        for address in self._beyond:
            self.sim.mu.mem_unmap(address, BEYOND_DRAM_SIZE)
        self._forget_application()

    def _forget_application(self):
        """What was found in the running application (a new image has its own)."""
        if self._idle_hook is not None:
            self.sim.mu.hook_del(self._idle_hook)
            self._idle_hook = None
        self.idle_head = None           # the eCos idle thread's loop, once found (find_idle_loop)
        self.key_table = {}             # the remote's key table, once read (find_key_table)
        self.key_codes = KEY_CODES      # ... and what its application calls the keys

    # The eCos idle thread runs whenever every task waits -- most of the time
    # once the menus are up -- and counts its passes:
    #     for (;;) { idle_thread_loops++; HAL_IDLE_THREAD_ACTION(loops); if (check()) ... }
    # which neither the core's `b .` / WAIT idle skip nor its spin-loop skip can
    # take (it stores).  Once the application runs, its loop head is marked as
    # an idle loop for the C++ core (CppUc.add_idle_head): the time moves on to
    # the next event there, one pass per event.  (The Unicorn engine has no such
    # hook; there the loop just runs.)  The builds compile it differently -- the
    # TE 2040's in 12 instructions, the WIWA / KORR builds' in 6 with the
    # counter's reload in the branch's delay slot -- so the loop is found by
    # its shape: a backward `beqz $v0` over at most 16 straight-line
    # instructions (calls only) that load a word, add 1 and store it back.
    _IDLE_MAX = 16
    _BRANCH_OPS = frozenset((1, 2, 4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17))    # REGIMM, j, beq ... bgtzl

    @classmethod
    def find_idle_loop(cls, ram, base=0x80000000, limit=0x01000000):
        """The eCos idle loop's head in RAM (a numpy uint8 view from physical 0),
        as a kseg0 address, or None."""
        import numpy as np
        words = ram[:limit & ~3].view('<u4')
        for i in np.flatnonzero((words >> 16) == 0x1040):           # beqz $v0, ...
            i = int(i)
            back = int(words[i]) & 0xFFFF
            head = i + 1 + back - 0x10000                           # (its target, when it points back)
            if not (back & 0x8000 and 4 <= i - head <= cls._IDLE_MAX and head > 0):
                continue
            body = [int(w) for w in words[head:i + 2]]              # (the delay slot too)
            if not any(w >> 26 == 3 for w in body) or any(w >> 26 in cls._BRANCH_OPS for w in body[:-2]):
                continue                                            # (a call, and no way out but the beqz)
            for w in body:
                r = (w >> 16) & 31
                if w & 0xFC00FFFF == 0x24000001 and (w >> 21) & 31 == r:           # addiu r, r, 1
                    stores = {x & 0xFFFF for x in body if x >> 26 == 0x2B and (x >> 16) & 31 == r}
                    loads = {x & 0xFFFF for x in body + [int(words[head - 1])]
                             if x >> 26 == 0x23 and (x >> 16) & 31 == r}
                    if stores & loads:                              # the same word: the pass counter
                        return base + 4 * head
        return None

    def _idle_service(self):
        sim = self.sim
        if self.idle_head is not None or getattr(sim, "engine", None) != "cpp":
            return
        if not 0x80000180 <= sim.mu.reg_read(UC_MIPS_REG_PC) < 0x81000000:
            return                      # (not the application yet: U-Boot runs at 0x876xxxxx)
        import numpy as np
        ram = np.frombuffer(sim.ram_buffer, dtype=np.uint8, count=sim.ram_size)
        self.idle_head = self.find_idle_loop(ram) or 0
        if self.idle_head:
            self._idle_hook = sim.mu.add_idle_head(self.idle_head)
            sim.log(f"[MSD7818] eCos idle loop at 0x{self.idle_head:08X}: idle time is skipped")

    def write_chip_id(self):
        pass                            # (the chip names itself in its own registers: none modelled yet)

    def label(self):
        return f"{self.name} (MStar {self.codename})"

    def code_ranges(self):
        # U-Boot runs from the top of the 128 MB (its exception vectors at
        # 0x875F0000, its code from 0x87600000), beyond the first 32 MB the
        # simulator watches for new code by itself (the Unicorn engine's CP0
        # sites: its timer start, Compare = Count = 0, is one)
        return [(0x875F0000, 0x00200000)]

    def start(self):
        self._forget_application()      # (loadFile of another MSD7818 image keeps this chip object)
        self.sim.mu.reg_write(UC_MIPS_REG_PC, self.platform.reset_pc)

    @staticmethod
    def app_header(image):
        """The eCos application's header (DEADBEEF), on a 64 KB boundary from
        flash offset 0x70000 (the SG-3050T2's; 0x80000 on the TE 2040 and the WIWA
        boxes, 0x90000 on the KORR HD128): (load address, entry, compressed offset, compressed size)
        or None."""
        for at in range(0x70000, min(len(image), 0x200000), 0x10000):
            if bytes(image[at:at + 4]) == b"\xDE\xAD\xBE\xEF":
                size, load, entry, offset = struct.unpack_from(">IIII", image, at + 4)
                return load, entry, offset, size
        return None
