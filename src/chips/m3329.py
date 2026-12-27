"""
ALi M3329 (dumps/other/sat_main_ali3329-s15125_dump_eeprom_by_h2h_ok.bin: a
2005 satellite receiver board "s15125"), a chip of the M3327 platform: its
drivers are the SDK's NIM_M3327, DMX_M3327, DECV_M3327, VPO_M3327, SND_M3327
and OSD_M3327C, and its main code is stored unpacked in the flash: the
application runs in place, cached (0x8FC0B080..), its flash driver and other
code copied to RAM.

Its bootloader reads the chip's revision from the chip ID word: with a chip
ID in the upper half, the low byte -- 0x60 / 0x63, 0x70 / 0x30, 0xF0, 0xF1,
0xF2, 0xF3, others -- is revision 0x20001 .. 0x20007 (0xAFC00B68), and from
revision 0x20004 on it first calls a routine of the chip's boot ROM
(0xBFC0003D), which the simulator does not have: with the M3801's chip word
it jumped there and ended at PC 0.  The family's chip word reads revision
0xF0 (0x20003), the newest that boots from the flash alone.

The bootloader then sets up the SDRAM controller (0xB8000080): timings in
+0x82..+0x87, and commands in bits 0..1 of +0x80 -- 2 precharge, 3 refresh
(eight times), 1 the mode register --, each polled until those bits read 0
(0xAFC007F4).  The model completes a command at once.

Its UART is a 16550 at 0xB8001300: the console, but on the StarSat SR-X4000D the
line to the front panel's microcontroller, which receives the remote there
(panel_serial.py).  Its flash is parallel NOR on an 8-bit
bus (parallel_flash.py): the application's flash driver probes it with the
AMD autoselect command and matches the IDs against its table of 41 parts
(0x8FC4ADAC, their sector maps at 0x8FC4AD58..); unidentified it set up no
database region and later read a null pointer's -4.  The model is an MXIC
MX29LV400B -- the bottom-boot 4 Mbit part the image's layout fits: a 16 KB
bootloader, the "userdb(64+64)" chunk in the last two 64 KB sectors.

Its interrupt controller has its status word at 0xB8000038 and its enables
at 0xB800003C (lines 0..16, on IP3: simulator.set_ic_layout).  The video
decoder (0xB8004200) and the video output's interrupt (0xB8004004: enables
bits 0..4, status bits 8..12) are the M36xx's (ali/video_m36.py), both on line 9;
the IR receiver is the later chips' controller at 0xB8001100 on line 7.  Its
remote (the table at 0x8003E0CC: command byte and complement per key, the
customer code 0x205D from 0x8003B644) is NEC address 0x04 / 0xBA, received
most significant bit first.

The kernel ticks every 108000 Count cycles (0x8002F710), once a millisecond:
Count runs at 108 MHz, and so it does here.  (It ran at 10 MHz while each of
the tick's CP0 instructions took the Unicorn engine so long that the tick left
the application little of its millisecond: every wait of the firmware, a
pop-up's or a key's, took ten times as long as on the box.)

The M3328 boxes (Startrack SR-140 plus, Startrack M3328F, Skystar 1500 super
plus, Neosat NEO 2015 FTA: boards 3328B1, 3328F A1 / C1 and 3328G with 512 KB
or 1 MB of parallel flash) have the 2005 board's bootloader and builds of its
application from 2008 to 2010.  What they need beyond it: the Neosat's
bootloader goes on with one chip word only, ID 0x3327 with 0x08 above the
revision byte (_required_chip_word); the bootloader's second stage takes the
flash's size from two strap bits (_read_straps); and every build has its
panel / remote configuration at another address (_find_key_config).  The
application names the chip by its revision -- "M3328F" from 0x20005 on,
"M3328C" below -- so all four print "M3328C" here: with an F's revision byte
(0xF2) each of the four bootloaders first calls the boot ROM (0xBFC00200).
At POWER their application shows "OFF" and waits for the key itself; the next
POWER has it write all ones and then zero to the chip's reset register
(0xB8000060) and jump to the start of the flash, 0xAFC00000 (the routine with
the delay loop at 0x80000614): the box starts anew, in the same simulator.

The M3105 (Echolink EL-9119 and EL-9119 HDMI, Samtel 7000 Galaxy, Startrack
SR-150: MPEG-4 boxes of 2012 and 2013 with 2 MB of SPI flash) is an M3101 to
its firmware, from revision 6 on (M3105_REVISION), with DDR memory and an
application on the later chips' SDK 4.0.  Beyond the family's devices it has two
hardware I2C masters and two of the M36xx's demultiplexers (_m3105_devices), a
second video decoder at 0xB8013200 and an OSD with 64-byte region headers
(ali/gma_capture.m3327_wide_headers); its remote's table is the later chips' too
(ali/ir_remote.py).  The kernel's millisecond is 153500 Count cycles: half the
307 MHz that strap bits 0..1 of 0xB8000070, which read 0 here, stand for.  The
front panel's FD650K hangs on two GPIO pins for the bootloader and on the second
I2C master for the application (tm1650_decoder.TM1650Slave).  At POWER the
application enters a loop of the bootloader in the flash: it puts the CPU on a slow
clock (_clock_control), shows the time on the panel and waits for the panel's
key or for one of the remote's codes in the flash header (ir_remote.wake_codes).
The Startrack's application stops where it starts: it asks a chip on the board, on
GPIO 12, 13 and 15, for an answer and waits for the right one for ever.  That is
its maker's copy protection; the chip is not in the dump and not modelled.

Recognised by the first chunk's ID, 0xE3000010 (every later image here has
0x23010010): the M3327 platform's chunk header, which is also the
bootloader's first instruction (a branch over the header).
"""
from collections import deque
import os
import struct

from .base import ChipFamily, ReadyBits, chunk_chain

BOOTLOADER_CHUNK_ID = 0xE3000010
SDRAM_CONTROL = 0x80                    # in the device window
STRAPS = 0x70                           # the configuration word: the board's strap pins
UART, UART_LINE = 0x1300, 8
UART2, UART2_LINE = 0x1400, 6           # SCI_16550_1 (external front-panel / security MCU link)
IC_STATUS, IC_ENABLE = 0x38, 0x3C       # the interrupt controller: lines 0..16, on IP3
VIDEO_LINE = 9                          # the video decoder's and the video output's line
VPO_INT = 0xB8004004
IRC, IRC_LINE = 0x1100, 7               # the IR receiver
I2C_BASES = (0x1200, 0x1700)            # the hardware I2C masters; the second is the M3105's
DMX_BASES = (0x5000, 0x6000)            # the M3105's demultiplexers
COUNT_HZ = 108_000_000                  # the chip's own rate: the kernel's 108000 cycles are 1 ms
M3105_COUNT_HZ = 153_500_000            # ... the M3105's: half the 307 MHz its strap bits 0..1, read as 0, stand for
CLOCK_CONTROL = 0x68                    # bit 0: the slow clock of standby (_clock_control)
OSD_PALETTE_PORTS = (0x41AC, 0x41C8)    # OSD layer 0's / 1's palette port
# The M3105's revision byte.  Its bootloader and application take the chip for an
# M3101 and choose its own paths from revision 6 on (the application reads the byte
# as a signed number, so the family's 0xF0 is an old M3101 to it); two places tell 6
# from 7 and later (the audio clock's set-up, 0xB80000E0).  No dump has the real
# chip's byte: 6 is the first revision the firmware takes for this chip.
M3105_REVISION = 0x06
# The remotes: the applications number their keys in three ways.  What each key
# does was seen on the screen or, for those that need a broadcast (TEXT, SUBTITLE),
# read in the application's code; a name missing here is a key the remote lacks.
# The 2005 board "s15125" and the M3328 boxes of 2008 to 2010, which are builds
# of the same application.  Their table is where the panel / remote configuration
# says -- the table's address, the customer code in the upper half of +4, the
# number of entries at +0xE (the panel's first, {code, 0, key, 1}, then the
# remote's, {command, ~command, key, 0}).  The s15125 has the configuration at
# 0x8003B640, every other build somewhere else (M3329._find_key_config)
KEY_CONFIG = 0x8003B640
REMOTE_KEYS = {'LEFT': 0x0A, 'RIGHT': 0x0B, 'UP': 0x0C, 'DOWN': 0x0D, 'MENU': 0x0E,
               'OK': 0x0F, 'ENTER': 0x0F, 'EXIT': 0x10, 'BACK': 0x10, 'MUTE': 0x11,
               'POWER': 0x12, 'INFO': 0x13, 'PAUSE': 0x14, 'AUDIO': 0x15, 'SAT': 0x19,
               'TVRADIO': 0x1A, 'RECALL': 0x1B, 'VOL-': 0x1F, 'VOL+': 0x20,
               'CH-': 0x21, 'CH+': 0x22, 'FAV': 0x23,
               **{str(d): 0x30 + d for d in range(10)}}
# The 2006 to 2008 builds have the remotes they know, one after the other, as
# {uint32 nec32, uint32 key}.  Globo / Opticum / BigSat: BLUE is TEXT there, WHITE
# SUBTITLE and RED AUDIO, and the arrows are CH and VOL while a programme is on
GLOBO_KEYS = {**{str(d): d for d in range(10)},
              'LEFT': 0x0A, 'RIGHT': 0x0B, 'UP': 0x0C, 'DOWN': 0x0D, 'MENU': 0x0E,
              'VOL-': 0x0A, 'VOL+': 0x0B, 'CH+': 0x0C, 'CH-': 0x0D,
              'OK': 0x0F, 'ENTER': 0x0F, 'EXIT': 0x10, 'BACK': 0x10, 'MUTE': 0x15,
              'TVRADIO': 0x17, 'POWER': 0x18, 'PAGE+': 0x1D, 'PAGE-': 0x1E, 'INFO': 0x26,
              'BLUE': 0x28, 'TEXT': 0x28, 'SAT': 0x29, 'FIND': 0x2A, 'FAV': 0x2B,
              'RECALL': 0x2C, 'RED': 0x33, 'AUDIO': 0x33, 'EPG': 0x34,
              'PAUSE': 0x35, 'VFORMAT': 0x39, 'GREEN': 0x3D, 'YELLOW': 0x44, 'SLEEP': 0x44,
              'WHITE': 0x47, 'SUBTITLE': 0x47}
# ... the StarSat SR-X4000D: the arrows to EXIT two higher, and 0 follows 9
STARSAT_KEYS = {**GLOBO_KEYS, **{str(d): d or 0x0A for d in range(10)},
                'LEFT': 0x0C, 'RIGHT': 0x0D, 'UP': 0x0E, 'DOWN': 0x0F, 'MENU': 0x10,
                'VOL-': 0x0C, 'VOL+': 0x0D, 'CH+': 0x0E, 'CH-': 0x0F,
                'OK': 0x11, 'ENTER': 0x11, 'EXIT': 0x12, 'BACK': 0x12}


from ali.ir_remote import bitrev8 as _rev8


class Uart16550:
    """A 16550 UART with a microcontroller at the other end of its line: the
    M3329's second one (`SCI_16550_1` at 0xB8001400, IC line 6), used on
    boards such as Moresat / Echolink `SMT01` to talk to an external
    front-panel / security microcontroller (`PAN_SMTM51_0`) without mixing
    binary frames into the primary console UART (`SCI_16550_0` at 0xB8001300,
    IC line 8) -- or that one, on a board without a console (panel_serial.py)."""

    def __init__(self, sim, base=UART2, line=UART2_LINE):
        self.sim = sim
        self.base = base
        self.line = line
        self.tx_handler = None
        self.rx_queue = deque()
        self.tx_bytes = bytearray()
        self.reset()
        sim._mmio_on('w', self._write, base, base + 7)
        sim._mmio_on('r', self._read, base, base + 9)

    def remove(self):
        self.reset()
        self.sim._mmio_off('w', self._write, self.base, self.base + 7)
        self.sim._mmio_off('r', self._read, self.base, self.base + 9)

    def reset(self):
        self.rx_queue.clear()
        self.tx_bytes.clear()
        self.lcr = 0
        self.ier = 0
        self.dll = 0
        self.dlm = 0
        self.sim._ic_set_line(self.line, False)

    def _sync_irq(self):
        self.sim._mmio_view[(self.base & 0xFFFFFF) + 5] = 0x60 | (0x01 if self.rx_queue else 0x00)
        self.sim._ic_set_line(self.line, bool((self.ier & 0x01) and self.rx_queue))

    def receive(self, data):
        if isinstance(data, int):
            self.rx_queue.append(data & 0xFF)
        else:
            self.rx_queue.extend(b & 0xFF for b in data)
        self._sync_irq()

    def _write(self, uc, access, address, size, value, user_data):
        sim = self.sim
        sim._device_access(uc)
        reg = (address - self.base) & 0xF
        val = value & 0xFF
        if reg == 0:
            if self.lcr & 0x80:
                self.dll = val
            else:
                if sim._dev_replay_of(uc, 'u2thr', address, val) is None:
                    self.tx_bytes.append(val)
                    sim._dev_note(uc, 'u2thr', address, val)
                    if self.tx_handler is not None:
                        self.tx_handler(val)
                sim._mmio_view[(self.base & 0xFFFFFF) + 5] = 0x60 | (0x01 if self.rx_queue else 0x00)
        elif reg == 1:
            if self.lcr & 0x80:
                self.dlm = val
            else:
                self.ier = val
                self._sync_irq()
        elif reg == 2:
            if val & 0x02:
                self.rx_queue.clear()
                self._sync_irq()
        elif reg == 3:
            self.lcr = val
        elif reg == 5:
            return 0x60 | (0x01 if self.rx_queue else 0x00)

    def _read(self, uc, access, address, size, value, user_data):
        sim = self.sim
        sim._device_access(uc)
        off = address & 0xFFFFFF
        reg = (address - self.base) & 0xF
        if reg <= 5 < reg + size:
            sim._mmio_view[(self.base & 0xFFFFFF) + 5] = 0x60 | (0x01 if self.rx_queue else 0x00)
        if reg == 0:
            if self.lcr & 0x80:
                sim._mmio_view[off] = self.dll
            else:
                rp = sim._dev_replay_of(uc, 'u2rbr', address)
                if rp is not None:
                    sim._mmio_view[off] = rp[2]
                elif self.rx_queue:
                    b = self.rx_queue.popleft()
                    sim._mmio_view[off] = b
                    sim._dev_note(uc, 'u2rbr', address, b)
                    self._sync_irq()
        elif reg == 1:
            sim._mmio_view[off] = self.dlm if (self.lcr & 0x80) else self.ier
        elif reg == 2:
            n = len(self.rx_queue)
            if not (self.ier & 0x01) or n == 0:
                sim._mmio_view[off] = 0x01
            elif n >= 4:
                sim._mmio_view[off] = 0x04
            else:
                sim._mmio_view[off] = 0x0C
        elif reg == 3:
            sim._mmio_view[off] = self.lcr


class Osd:
    """OSD_M3327C's display layers, as far as a capture needs more than the
    registers and the RAM (gma_capture.m3327_regions): their palettes, which
    the driver writes through one port per layer (0xB80041AC, 0xB80041C8),
    an entry per store -- the index in bits 24..31, then Y, Cb and Cr, the
    entry's 4-bit alpha in the low two bits of Cb and Cr."""

    def __init__(self, sim):
        self.sim = sim
        self._palettes = ({}, {})
        core = getattr(sim, "_core", None)
        if core is not None:
            import cpp_core
            cpp_core.lib().ali_osd_pal(core.handle, None)
        sim._mmio_on('w', self._write0, OSD_PALETTE_PORTS[0], OSD_PALETTE_PORTS[0])
        sim._mmio_on('w', self._write1, OSD_PALETTE_PORTS[1], OSD_PALETTE_PORTS[1])

    def _write0(self, uc, access, address, size, value, user_data):
        if size == 4:
            self._palettes[0][value >> 24] = value & 0xFFFFFF

    def _write1(self, uc, access, address, size, value, user_data):
        if size == 4:
            self._palettes[1][value >> 24] = value & 0xFFFFFF

    @property
    def palettes(self):
        core = getattr(self.sim, "_core", None)
        if core is not None:
            import ctypes
            import cpp_core
            buf = (ctypes.c_uint32 * 512)()
            cpp_core.lib().ali_osd_pal(core.handle, buf)
            for layer in (0, 1):
                d = self._palettes[layer]
                base = layer * 256
                for i in range(256):
                    w = buf[base + i]
                    if w & 0x80000000:
                        d[i] = w & 0xFFFFFF
        return self._palettes


class M3329(ChipFamily):
    name = "M3329"
    chip_id = 0x3329
    chip_variant = 0x00F0               # the revision byte: 0x20003 to the bootloader (no boot-ROM call)
    flash = None
    _flash_strap = 0                    # the board's flash size strap (_read_straps)
    _key_config = None                  # where the application's panel / remote configuration is (_find_key_config)
    panel_link = None                   # the front panel's microcontroller (panel_serial.py), on some boards
    i2c = demultiplexers = ()           # the hardware I2C masters and demultiplexers of an M3105 (_m3105_devices)
    _slow_clock = False                 # the CPU is on the clock of standby (_clock_control)

    @classmethod
    def matches(cls, image):
        chain = chunk_chain(image, limit=2)
        return bool(chain) and struct.unpack_from(">I", image, chain[0][0])[0] == BOOTLOADER_CHUNK_ID

    @staticmethod
    def _uses_spi_flash(image):
        """Later M3329C / M3101C / M3329E boards wire an SPI flash to SF_INS /
        SF_FMT (0xB8000098 / 0x99, driver `STO_SFLASH_0`); older M3327 / M3329 /
        M3329C boards wire an 8-bit parallel NOR flash directly to 0xAFC00000
        (`STO_FLASH_0`).  A bootloader with both names, or without any, tells by
        its code: only a serial flash's driver stores commands in SF_INS (the
        StarSat SR-X4000D's has it, the 2005 board's does not)."""
        chain = chunk_chain(image, limit=2)
        bl_end = chain[1][0] if len(chain) > 1 and 0 < chain[1][0] <= len(image) else min(len(image), 0x10000)
        bl = bytes(memoryview(image)[:bl_end])
        serial, parallel = b"STO_SFLASH_0" in bl, b"STO_FLASH_0" in bl
        if serial != parallel:
            return serial
        for off in range(0, len(bl) - 16, 4):
            w = struct.unpack_from("<I", bl, off)[0]
            if (w & 0xFFE0FFFF) == 0x3C00B800:      # lui $r, 0xb800
                reg = (w >> 16) & 0x1F
                for k in range(4, 20, 4):
                    w2 = struct.unpack_from("<I", bl, off + k)[0]
                    if (w2 >> 26) in (0x28, 0x29) and ((w2 >> 21) & 0x1F) == reg and (w2 & 0xFFFF) in (0x0098, 0x0099):
                        return True
        return False

    @staticmethod
    def _required_chip_word(image):
        """(chip ID, bits 8..15 of the chip word) of the one chip a bootloader
        goes on with: it compares the chip word without its revision byte --
        `lui $at, 0xffff / ori $at, $at, 0xff00 / and / lui $at, <ID> / ori
        $at, $at, <bits> / beq` -- and with any other calls a routine in RAM
        that nothing has loaded yet.  The Neosat NEO 2015's does (0xAFC00430):
        0x3327 with 0x08, its M3328G.  None: the bootloader has no such check."""
        words = struct.unpack_from(f"<{min(len(image), 0x2000) // 4}I", image)
        for i in range(len(words) - 7):
            if words[i] == 0x3C01FFFF and words[i + 1] == 0x3421FF00:
                for j in range(i + 2, i + 5):
                    if words[j] >> 16 == 0x3C01 and words[j + 1] >> 16 == 0x3421 and words[j + 2] >> 26 in (4, 5):
                        return words[j] & 0xFFFF, words[j + 1] & 0xFF00
        return None

    @staticmethod
    def _is_m3105(image):
        """Whether the board's chip is an M3105: its bootloader has the
        start-up path of an M3101 from revision 6 on, and the flash header's
        byte 0x86 picks there the set-up of the DDR memory controller
        (0xB8000870..) -- `lui $a1, 0x3101 / ori $a1, $a1, 0xf001` on the way
        to it -- which the older M3101 does not have.  (The Opticum X80
        Premium's bootloader has the path, and 0 in that byte.)"""
        if len(image) <= 0x86 or not image[0x86]:
            return False
        words = struct.unpack_from(f"<{min(len(image), 0x2000) // 4}I", image)
        return any(a == 0x3C053101 and b == 0x34A5F001 for a, b in zip(words, words[1:]))

    def default_chip_id(self):
        """M3329E / multi-chip bootloaders check 0x3329 in their early startup
        (`addiu $at, $zero, 0x3329` in the first 8 KB); M3329C / M3101C
        bootloaders only accept 0x0000, 0x3327 or 0x3101 there (hitting sdbbp
        or returning chip ID 0 on 0x3329).  A bootloader that goes on with one
        chip only gets that one (_required_chip_word), an M3105 board's the
        M3101's ID (_is_m3105; its bootloader names the 0x3329 too)."""
        required = self._required_chip_word(self.sim.rom_image)
        if required:
            return required[0]
        if self._is_m3105(self.sim.rom_image):
            return 0x3101
        if b"\x29\x33\x01\x24" in bytes(memoryview(self.sim.rom_image)[:0x2000]):
            return 0x3329
        return 0x3101

    def variant(self):
        """M3329C (0x3327) checks the package bond-option bits in bits 8..15
        against flash[0x9F] & 0x18 (0x0100 DDR vs 0x0400 SDRAM) above the 0xF0
        revision byte; 0x3101 / 0x3329 / 0x0000 take 0x00F0.  A bootloader that
        names the bits itself gets those (the M3328G's 0x0800).  An M3105 is
        the M3101 with its own revision (M3105_REVISION)."""
        required = self._required_chip_word(self.sim.rom_image)
        if required and required[0] == self.chip_id:
            return required[1] | self.chip_variant
        if self.chip_id == 0x3101 and self._is_m3105(self.sim.rom_image):
            return M3105_REVISION
        if self.chip_id == 0x3327 and len(self.sim.rom_image) > 0x9F:
            bond = 0x0100 if (self.sim.rom_image[0x9F] & 0x18) else 0x0400
            return bond | self.chip_variant
        return self.chip_variant

    def _configure_flash(self):
        sim = self.sim
        if self.flash is not None:
            self.flash.disconnect()
        self._flash_strap = 0
        if self._uses_spi_flash(sim.rom_image):
            self.flash = None
            return
        from parallel_flash import ParallelNorFlash, part_for_size
        path = getattr(sim, "dump_path", None)
        size = os.path.getsize(path) if path and os.path.isfile(path) else len(sim.rom_image)
        part = part_for_size(size)
        self.flash = ParallelNorFlash(sim, **part)
        self.flash.connect()
        self._flash_strap = (sum(part["sectors"]) // 0x80000).bit_length() - 1      # 512 KB << n

    def _read_straps(self, uc, access, address, size, value, user_data):
        """The configuration word at 0xB8000070 has the board's strap pins;
        its bits 12..13 say how large the parallel flash is, 512 KB << n.  The
        2005 bootloader (1.1.0) takes the flash's size from them (0x8017053C
        on the Neosat NEO 2015) and with too small a one finds a chunk that
        ends beyond the flash: it then waits at its serial prompt, ">:",
        instead of starting the application -- the Neosat's 1 MB read as 512 KB."""
        view = self.sim._mmio_view
        view[STRAPS + 1] = (view[STRAPS + 1] & ~0x30) | (self._flash_strap << 4)

    def install(self):
        super().install()
        sim = self.sim
        sim._mmio_on('w', self._sdram_command, SDRAM_CONTROL, SDRAM_CONTROL)
        sim._mmio_on('r', self._read_straps, STRAPS, STRAPS + 1)
        sim._mmio_on('w', self._clock_control, CLOCK_CONTROL, CLOCK_CONTROL)
        # the UART, a 16550 like the later chips' at 0xB8018300, sits at 0xB8001300;
        # SCI_16550_1 sits at 0xB8001400 on IC line 6
        self._console(True)
        self.uart2 = Uart16550(sim)
        self.uarts = (self.uart2,)
        self._configure_flash()
        sim.set_ic_layout(IC_STATUS, IC_ENABLE)
        from ali.video_m36 import VideoEngine, VideoOutput
        self._ve = VideoEngine(sim, line=VIDEO_LINE, reset=(0x60, 0x04))
        self._ve_e = VideoEngine(sim, line=12, reset=(0x60, 0x04), base=0xB8013200)
        self.video_output = VideoOutput(sim, register=VPO_INT, line=VIDEO_LINE, field_bit=0, reset=(0x60, 0x08))
        self._count_hz = sim.count_hz
        self._clock(slow=False)
        sim._mmio_on('r', sim._hook_irc_read, IRC + 1, IRC + 1)
        sim._mmio_on('r', sim._hook_irc_read, IRC + 7, IRC + 8)
        sim._mmio_on('w', sim._hook_irc_write, IRC + 7, IRC + 7)
        sim.irc_base, sim.irc_line = IRC, IRC_LINE
        self.osd = Osd(sim)
        # M3329E (Opticum 7300 PVR) integrates GE_M36 at 0xB800E000 and polls
        # SND_M3327 reset-completion bits at 0xB80020E3 / 0xB80020E4 bit 0.
        from ali.ge_m3602 import GeM3602
        self.ge = GeM3602(sim, base=0xE000)
        self.snd_ready = ReadyBits(sim, {0x20E3: 0x01, 0x20E4: 0x01})
        self._ir_usr_code = None
        self._nec32_key_table = None

    def _m3105_devices(self, on):
        """What an M3105's firmware finds beyond the older chips' devices, or
        away with it.  Its two hardware I2C masters are the later chips'
        (ali/i2c_scb.py): the demodulator and the tuner (the board's sidecar
        names them) are on the first, the front panel's chip on the second.
        The older chips have the first of them too; its registers are plain
        memory here, which their drivers take for a slave that answers
        everything.  And its two demultiplexers are the M36xx's
        (ali/dmx_m36.py), the ring and the PID filters at other registers."""
        sim = self.sim
        if on == bool(self.i2c):
            return
        from tm1650_decoder import TM1650Slave
        if on:
            from ali.dmx_m36 import Demux
            from ali.i2c_scb import I2cMaster
            self.i2c = tuple(I2cMaster(sim, base, f"I2C{i}") for i, base in enumerate(I2C_BASES))
            sim.i2c_masters.extend(self.i2c)
            TM1650Slave.attach(sim)
            self.demultiplexers = tuple(Demux(sim, base=base, line=None, enables=0x60, port=0x70, index_bits=5, pmt_first=True)
                                        for base in DMX_BASES)
            self.dmx = self.demultiplexers[0]
        else:
            for master in self.i2c:
                master.remove()
                if master in sim.i2c_masters:
                    sim.i2c_masters.remove(master)
            for dmx in self.demultiplexers:
                dmx.remove()
            TM1650Slave.detach(sim)
            self.i2c, self.demultiplexers, self.dmx = (), (), None

    def _clock_control(self, uc, access, address, size, value, user_data):
        """In standby the bootloader's loop has the CPU on a slow clock (bit 0),
        and counts its seconds, for the clock on the front panel and for how
        often it reads the panel's keys, in cycles of that: with Count at its
        full speed the time ran more than a hundred times too fast."""
        if bool(value & 1) != self._slow_clock:
            self.sim._rebase_count()
            self._clock(slow=not self._slow_clock)

    def _clock(self, slow):
        """Count's rate.  The slow one is the crystal's 27 MHz by 32, on the
        M3329E by 4 (843750 and 6750000 cycles a second in the loops); the
        M3105 boards have a 28.8 MHz one, which 2 in the header's byte 0x9E
        tells the loop (900000)."""
        image = self.sim.rom_image
        self._slow_clock = slow
        if slow:
            crystal = 28_800_000 if len(image) > 0x9E and image[0x9E] == 2 else 27_000_000
            self.sim.count_hz = crystal // (4 if self.chip_id == 0x3329 else 32)
        else:
            self.sim.count_hz = M3105_COUNT_HZ if self._is_m3105(image) else COUNT_HZ

    def _console(self, on):
        """The first UART is the console's, as on the later chips, or not."""
        sim = self.sim
        attach = sim._mmio_on if on else sim._mmio_off
        attach('w', sim._hook_uart_write, UART, UART + 5)
        attach('r', sim._hook_uart_read, UART, UART + 9)

    def _connect_panel(self):
        """The first UART's other end on this board: the front panel's
        microcontroller where front_panel.py says so, else the console."""
        from front_panel import panel_spec
        path = getattr(self.sim, "dump_path", None)
        if self.panel_link is not None:
            self.panel_link.disconnect()
            self.panel_link.uart.remove()
            self.panel_link, self.uarts = None, (self.uart2,)
            self._console(True)
        if path and panel_spec(path).get("chip") == "smtm51":
            from panel_serial import PanelLink
            self._console(False)
            self.panel_link = PanelLink(self.sim, Uart16550(self.sim, UART, UART_LINE))
            self.uarts = (self.uart2, self.panel_link.uart)

    @property
    def video_engine(self):
        return self._ve_e if self._ve_e.pictures else self._ve

    def _find_ir_usr_code(self):
        """Scan loaded MIPS32 code (RAM, then flash) for `key_get_key()`'s
        customer-code check off `$gp`:
            lw  $r1, o1($gp)    # IR_USR_MASK == 0xFFFF0000
            and ...
            lw  $r2, o2($gp)    # IR_USR_CODE == 0xHHLL0000
        Returns the 32-bit `IR_USR_CODE` word (e.g. `0x02370000`), or 0."""
        if self._ir_usr_code is not None:
            return self._ir_usr_code
        import numpy as np
        from uc_const import UC_MIPS_REG_GP
        sim = self.sim
        gp = sim.mu.reg_read(UC_MIPS_REG_GP) & 0xFFFFFFFF
        ram_words = np.frombuffer(sim.ram_buffer, dtype='<u4', count=sim.ram_size // 4)
        ram_limit = sim.ram_size

        def sdata_word(imm16):
            off = imm16 - 0x10000 if imm16 & 0x8000 else imm16
            addr = (gp + off) & 0xFFFFFFFF
            if not (0x80000000 <= (addr & 0xDFFFFFFF) < 0x80000000 + ram_limit) or (addr & 3):
                return None
            return int(ram_words[(addr & 0x1FFFFFFF) >> 2])

        regions = [ram_words[:min(len(ram_words), 0x800000 // 4)]]
        if len(sim.rom_image) >= 32:
            regions.append(np.frombuffer(sim.rom_image, dtype='<u4', count=len(sim.rom_image) // 4))
        for words in regions:
            hits = np.nonzero((words & 0xFFE00000) == 0x8F800000)[0]
            for idx in hits:
                i = int(idx)
                if sdata_word(int(words[i]) & 0xFFFF) != 0xFFFF0000:
                    continue
                window = words[i + 1:min(i + 8, len(words))]
                if not np.any((window & 0xFC0007FF) == 0x00000024):
                    continue
                for w2 in window:
                    ins = int(w2)
                    if (ins & 0xFFE00000) == 0x8F800000:
                        usr = sdata_word(ins & 0xFFFF)
                        if usr is not None and (usr & 0xFFFF) == 0 and 0 < (usr >> 16) < 0xFFFF:
                            self._ir_usr_code = usr
                            return usr
        # In standby the bootloader runs, with a $gp of its own (a dump taken in standby gets there
        # before any key: the TSA HM09C).  It knows the remote by its POWER key, whole: the one of its
        # wake codes that is POWER in the application's key table has the customer code
        from ali import ir_remote
        table = sim._ir_key_table or {}
        power = table.get(ir_remote.vkey_in(table, 'POWER')) if table else None
        if power is not None and power <= 0xFF:
            for code in ir_remote.wake_codes(sim.rom_image):
                if code & 0xFF == power:
                    return code & 0xFFFF0000        # (not kept: the application's own word is looked for again)
        return 0

    def _find_nec32_key_table(self):
        """Scan loaded RAM (then flash) for 2006-2008 M3329 8-byte
        `{uint32 nec32, uint32 vkey}` remote tables where every `nec32` has a
        valid NEC command / complement pair (`((nec32 >> 8) ^ nec32) & 0xFF == 0xFF`)
        and `vkey < 0x80`.  Returns `{vkey: nec32}` of the first remote there,
        the one the box expects until another is chosen in its menu: the next
        one (the StarSat has nine) starts where a key comes again."""
        if self._nec32_key_table:
            return self._nec32_key_table
        import numpy as np
        sim = self.sim
        ram_words = np.frombuffer(sim.ram_buffer, dtype='<u4', count=min(sim.ram_size, 0x800000) // 4)
        regions = [ram_words]
        if len(sim.rom_image) >= 128:
            regions.append(np.frombuffer(sim.rom_image, dtype='<u4', count=len(sim.rom_image) // 4))
        best_len = 0
        best_pairs = None
        for words in regions:
            for phase in (0, 1):
                w = words[phase:]
                n = len(w) // 2
                if n < 16:
                    continue
                nec = w[:2 * n:2]
                vk = w[1:2 * n:2]
                ok = (((nec >> 8) ^ nec) & 0xFF == 0xFF) & ((nec >> 16) != 0) & ((nec >> 16) != 0xFFFF) & (vk < 0x80)
                if not np.any(ok):
                    continue
                padded = np.empty(n + 2, dtype=np.int8)
                padded[0] = 0
                padded[1:-1] = ok
                padded[-1] = 0
                diff = np.diff(padded)
                starts = np.nonzero(diff == 1)[0]
                ends = np.nonzero(diff == -1)[0]
                lengths = ends - starts
                idx = int(np.argmax(lengths))
                run_len = int(lengths[idx])
                if run_len >= 16 and run_len > best_len:
                    s, e = int(starts[idx]), int(ends[idx])
                    best_len = run_len
                    best_pairs = (nec[s:e], vk[s:e])
            if best_pairs is not None:
                break
        if best_pairs is None:
            return {}
        table = {}
        nec_arr, vk_arr = best_pairs
        for nec32, vkey in zip(nec_arr.tolist(), vk_arr.tolist()):
            if vkey in table:
                break
            table[int(vkey)] = int(nec32)
        self._nec32_key_table = table
        return table

    def _key_table(self, config):
        """({key: the complement of its command}, customer code) of the panel /
        remote configuration at `config` (see KEY_CONFIG), None if there is no
        such thing there."""
        sim = self.sim
        word = lambda a: int.from_bytes(sim.peek(a, 4), 'little')   # noqa: E731
        table, customer = word(config), word(config + 4) >> 16
        count = int.from_bytes(sim.peek(config + 0xE, 2), 'little')
        if not (0x80000000 <= table <= 0x80000000 + sim.ram_size - 4 * count and 0 < count <= 0x100):
            return None
        entries = [sim.peek(a, 4) for a in range(table, table + 4 * count, 4)]
        keys = {k: b1 for b0, b1, k, _ in reversed(entries) if b0 ^ b1 == 0xFF}
        return (keys, customer) if keys else None

    def _find_key_config(self):
        """Address of the application's panel / remote configuration, None if
        it has none (or has not started yet).  The s15125's is at KEY_CONFIG;
        another build's is looked for: its remote's keys are the longest run
        of {command, ~command, key, 0} in RAM, the panel's come right before
        them, and the configuration is what points at the first of them all
        and has their number."""
        for config in (self._key_config, KEY_CONFIG):                   # (where it was is looked at again: a box restarts)
            if config is not None and self._key_table(config):
                self._key_config = config
                return config
        self._key_config = None
        sim = self.sim
        import numpy as np
        size = min(sim.ram_size, 0x800000)
        ram = np.frombuffer(sim.ram_buffer, dtype=np.uint8, count=size).reshape(-1, 4)
        words = np.frombuffer(sim.ram_buffer, dtype='<u4', count=size // 4)
        ok = ((ram[:, 0] ^ ram[:, 1]) == 0xFF) & (ram[:, 3] == 0)
        edges = np.diff(np.concatenate(([0], ok.view(np.int8), [0])))
        starts, ends = np.nonzero(edges == 1)[0], np.nonzero(edges == -1)[0]
        for i in np.argsort(starts - ends, kind='stable'):              # the longest first
            start, end = int(starts[i]), int(ends[i])
            if end - start < 12:
                break
            if len(set(ram[start:end, 0].tolist())) < 12:               # (the same word over and over is no key table)
                continue
            last = 0x80000000 + 4 * end
            tables = [last - 4 * count for count in range(end - start, end - start + 17)]
            for at in np.nonzero(np.isin(words[:-4], tables))[0].tolist():
                if int(words[at + 3]) >> 16 == (last - int(words[at])) // 4 and self._key_table(0x80000000 + 4 * at):
                    self._key_config = 0x80000000 + 4 * at
                    return self._key_config
        return None

    def remote_frame(self, key):
        """(address, command, address_hi) of the NEC frame of a remote key
        (a name of ir_remote.VKEYS or the application's key code), from the
        application's key table (simulator.press_key); None if it uses the
        standard ir_remote path, KeyError for a key the remote lacks.  Older
        2005 builds (s15125) and their M3328 descendants keep a 4-byte {cmd,
        ~cmd, key, 0} table their configuration points at (_find_key_config);
        2006-2008 Globo / Opticum / BigSat / StarSat builds keep
        a flat 8-byte {uint32 nec32, uint32 vkey} table; later M3329C / M3329E
        Libcore builds keep an 8-byte 0x0101 ir_key_map_t table with 8-bit key
        codes (0x00xx) gated by `IR_USR_CODE` off `$gp`.  The M3105's SDK 4.0
        applications have the later chips' table: the standard path."""
        sim = self.sim
        if self._is_m3105(sim.rom_image):
            return None

        def number(names):
            return names.get(key.upper()) if isinstance(key, str) else int(key)

        config = self._find_key_config()
        if config is not None:
            keys, customer = self._key_table(config)
            if number(REMOTE_KEYS) not in keys:
                raise KeyError(f"this firmware's remote has no key {key!r}")
            return _rev8(customer >> 8), _rev8(keys[number(REMOTE_KEYS)]), _rev8(customer & 0xFF)
        from ali import ir_remote
        import numpy as np
        if not sim._ir_key_table:
            ram = np.frombuffer(sim.ram_buffer, dtype=np.uint8, count=min(sim.ram_size, 0x2000000))
            sim._ir_key_table = ir_remote.find_key_table(ram)
        if sim._ir_key_table:
            named = isinstance(key, str) and key.upper() in ir_remote.VKEYS
            ir16 = sim._ir_key_table.get(ir_remote.vkey_in(sim._ir_key_table, key.upper()) if named else key)
            if ir16 is not None and (ir16 >> 8) == 0:
                usr = self._find_ir_usr_code()
                if usr:
                    return _rev8((usr >> 24) & 0xFF), (~_rev8(ir16 & 0xFF)) & 0xFF, _rev8((usr >> 16) & 0xFF)
        nec_table = self._find_nec32_key_table()
        if not nec_table:
            return None
        nec32 = nec_table.get(number(GLOBO_KEYS if 0 in nec_table else STARSAT_KEYS))
        if nec32 is None:
            raise KeyError(f"this firmware's remote has no key {key!r}")
        return _rev8(nec32 >> 24), _rev8((nec32 >> 8) & 0xFF), _rev8((nec32 >> 16) & 0xFF)

    def uninstall(self):
        sim = self.sim
        if self.flash is not None:
            self.flash.disconnect()
            self.flash = None
        for uart in self.uarts:
            uart.reset()
        self._m3105_devices(False)
        sim.set_ic_layout(sim.ic_base, sim.ic_base + 8)
        sim._mmio_view[STRAPS + 1] &= ~0x30
        sim.count_hz = self._count_hz
        sim.irc_base, sim.irc_line = 0x18100, sim._IC_IRC
        super().uninstall()

    def start(self):
        self._ir_usr_code = None
        self._nec32_key_table = None
        self._key_config = None
        self.uart2.reset()
        self._connect_panel()
        self._configure_flash()
        self._m3105_devices(self._is_m3105(self.sim.rom_image))
        self._clock(slow=False)
        super().start()

    @staticmethod
    def _sdram_command(uc, access, address, size, value, user_data):
        """A command to the SDRAM controller is done at once: its bits 0..1 land clear."""
        return value & ~3
