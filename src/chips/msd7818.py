"""
MStar MSD7818 "Kronus" (the K1 of MStar's Utopia sources): a MIPS 34Kf at
552 MHz with one DDR2 memory interface (MIU0), DVB-T2 set-top boxes such as
the Comsat TE 2040 (its board "MSD7818_T02_V1.0").  Not an ALi chip: it runs
on the MStar platform (platforms.MSTAR -- the RIU register bus at 0x1F000000,
the serial flash at 0x1FC00000), and its firmware is MStar's own: a boot
block in the flash's first 64 KB (RIU register tables, the MIU / DDR start-up,
a memory test), U-Boot 1.1.6 ("MBoot", unpacked to 0x87600000), and the eCos
application, an LZMA image at flash offset 0x80000 (header 0xDEADBEEF; loaded
at 0x80000180, entered at 0x80000224).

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
The audio DSPs' command / acknowledge handshake is mstar/audio.py.
"""
import struct

import platforms
from mstar import reg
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
    are in the clear."""
    head = bytes(image[:0x10000])
    if len(head) < 0x1000:
        return False
    riu = count_lui(head, 0xBF20) + count_lui(head, 0xBF00)
    return riu >= 32 and (b"MDrv_PM" in bytes(image[:0x80000]) or b"MIU_U4" in head)


# The Comsat's remote: NEC address 0x00 (the IR receiver's customer code 0xFF00),
# the command byte as the application's key table (0x803B5B28: command -> its
# key code) has it.  Named keys were each checked on the installation wizard
# and the main menu; the digits are the ten consecutive key codes 0x14..0x1D.
REMOTE_ADDRESS = 0x00
REMOTE = {
    'POWER': 0x18, 'UP': 0x02, 'DOWN': 0x0A, 'LEFT': 0x05, 'RIGHT': 0x07, 'OK': 0x06,
    'MENU': 0x04, 'EXIT': 0x1D,
    '0': 0x0E, '1': 0x17, '2': 0x16, '3': 0x15, '4': 0x14, '5': 0x13, '6': 0x12, '7': 0x11, '8': 0x10, '9': 0x0F,
}


class MSD7818(ChipFamily):
    name = "MSD7818"
    platform = platforms.MSTAR

    def remote_frame(self, key):
        """(address, command, address_hi) of the NEC frame for a key name of
        REMOTE, or for a raw command byte (an int)."""
        if isinstance(key, int):
            return REMOTE_ADDRESS, key & 0xFF, None
        name = key.upper()
        if name not in REMOTE:
            raise KeyError(f"key {key!r} is not on the TE 2040's remote map (known: {sorted(REMOTE)})")
        return REMOTE_ADDRESS, REMOTE[name], None

    @classmethod
    def matches(cls, image):
        return is_mstar_image(image)

    def install(self):
        from mstar.audio import AudioDsps
        self.ready = ReadyBits(self.sim, READY)
        self.audio = AudioDsps(self.sim)
        self.idle_head = None           # the eCos idle thread's loop, once found (find_idle_loop)
        self._idle_hook = None
        self.sim.slice_services.append(self._idle_service)

    def uninstall(self):
        super().uninstall()
        if self._idle_hook is not None:
            self.sim.mu.hook_del(self._idle_hook)
            self._idle_hook = None

    # The eCos idle thread runs whenever every task waits -- most of the time
    # once the menus are up -- and counts its passes:
    #     for (;;) { idle_thread_loops++; HAL_IDLE_THREAD_ACTION(loops); if (check()) ... }
    # which neither the core's `b .` / WAIT idle skip nor its spin-loop skip can
    # take (it stores).  Once the application runs, its loop head is marked as
    # an idle loop for the C++ core (CppUc.add_idle_head): the time moves on to
    # the next event there, one pass per event.  (The Unicorn engine has no such
    # hook; there the loop just runs.)
    IDLE_BACK = 0x1040FFF4              # beqz $v0, <12 instructions back>

    @classmethod
    def find_idle_loop(cls, ram, base=0x80000000, limit=0x01000000):
        """The eCos idle loop's head in RAM (a numpy uint8 view from physical 0),
        as a kseg0 address, or None."""
        import numpy as np
        words = ram[:limit & ~3].view('<u4')
        for i in np.flatnonzero(words == cls.IDLE_BACK):
            h = int(i) - 11                         # the head: 12 instructions before the delay slot
            if h < 0:
                continue
            lui, inc = int(words[h]), int(words[h + 3])
            r = (inc >> 16) & 31
            if (lui >> 26) == 0x0F and inc == (0x24000001 | (r << 21) | (r << 16)) and \
                    (int(words[h + 2]) >> 26) == 0x23 and (int(words[h + 4]) >> 26) == 0x2B:
                return base + 4 * h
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
        return f"{self.name} (MStar Kronus)"

    def code_ranges(self):
        # U-Boot runs from the top of the 128 MB (its exception vectors at
        # 0x875F0000, its code from 0x87600000), beyond the first 32 MB the
        # simulator watches for new code by itself (the Unicorn engine's CP0
        # sites: its timer start, Compare = Count = 0, is one)
        return [(0x875F0000, 0x00200000)]

    def start(self):
        self.sim.mu.reg_write(UC_MIPS_REG_PC, self.platform.reset_pc)

    @staticmethod
    def app_header(image):
        """The eCos application's header at flash offset 0x80000: (load address,
        entry, compressed offset, compressed size) or None."""
        if len(image) < 0x80020 or bytes(image[0x80000:0x80004]) != b"\xDE\xAD\xBE\xEF":
            return None
        size, load, entry, offset = struct.unpack_from(">IIII", image, 0x80004)
        return load, entry, offset, size
