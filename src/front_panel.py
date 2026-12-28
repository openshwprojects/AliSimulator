"""
Front panels of the firmware dumps: which LED-driver chip sits on which
bit-banged GPIO pins, and what its key-matrix positions do (found by pressing
them in the simulator).  tv_gui.py and the run scripts get a dump's panel
decoder from make_panel(); the decoders (tm1650_decoder.py, tm1628_decoder.py,
hc164_decoder.py, shift_panel.py) follow the firmware's GPIO writes and answer its key reads.

  * TM1650 (I2C: SCL, SDA): Opticum STB HD N2 (dump_maciej.bin) and Globo STB
    HD N3 -- SCL = GPIO 31, SDA = GPIO 9; the panel driver reacts to the key
    matrix positions KI1/DIG4 (up) and KI2/DIG4 (down).  The Ferguson Ariva
    T650i's FD650K is TM1650-compatible on the same pins, with its own digit
    order and segment wiring and eight keys on DIG1 / DIG2 of KI4..KI7 (the
    T750i's and T760i's the same, on other pins).  The Opticum Blue R265 Lite
    (M3822P, the M3821 family) has an HD2015 -- TM1650-compatible too -- on
    SCL = GPIO 57, SDA = GPIO 58 (bank 0xB80000D4 bits 25 / 26); its firmware
    writes " ON " at boot.
    The 2005 M3329 board's chip sits on SCL = GPIO 15, SDA = GPIO 16; its
    driver acts on a key held for several polls.  The M3105 boxes' FD650K is
    on GPIO pins for the bootloader only: the application reaches it through
    the chip's second I2C master (tm1650_decoder.TM1650Slave).
  * TM1628-class (3-wire: CLK, DIO, STB): Cabletech URZ0083Q (PCB
    6390-M3801) and the Strong SRT 8115 (MC6422-M3801) -- CLK = GPIO 31, DIO =
    GPIO 9, STB = GPIO 11; their digits in RAM 0, 2, 4, 6 with their own
    segment wiring (" ON " at boot, "noCH" without channels); the
    Cabletech's panel driver reacts to KS9/K1 (down), KS9/K2 (up) and
    KS10/K1 (power -> standby, "oFF "), the Strong's to the same three with
    up and down swapped.  The Cabletech URZ0195 has a
    uPD16312-class chip on the same bus with STB = GPIO 14, its digits in
    grids 4, 2, 3, 1 with their own segment wiring (" ON ", "----", then the
    channel number "0004"); its firmwares' key maps have no panel keys.  The
    GTMedia V8 UHD's TM1629 (CLK = GPIO 181, DIO = GPIO 180, STB = GPIO 186)
    has 16-segment digits and three keys, bits 0 to 2 of the first key byte:
    down, up and power.  The Ferguson Ariva 52E's PT6964 sits on CLK = GPIO 65,
    DIO = GPIO 66, STB = GPIO 64 (its segment wiring is not known).
  * 74HC164 shift register with four digit strobes (hc164_decoder.py): the
    M3329 boxes' PAN_COMMON panels.  The Startrack SR-140 plus and M3328F
    have eight keys on it as well, between the digits' strobes and two scan
    pins.
  * Two shift registers and one key line (shift_panel.py): the Newmax NM-771,
    an MStar box -- its GPIO numbers are the chip's pad numbers (mstar/gpio.py).
  * The panel controller of the Montage chips (montage/panel.py): it scans the
    display and eight keys itself (Icone i1515HD, OK Sony) or has an FD650 on its
    serial side (Tiger O5 HD, Galaxy HS1071, Samtel 7100 HD), 100 key reads a second
    (50 on the Samtel HS1024-3001 and the Startrack 7700 HD).
  * The I/O processor of the Sunplus SPHE1506 (sunplus/iop.py): an FD650 on its pins, whose key must
    be the same in 16 looks at it, about an eighth of a second (Startrack 6200, Telezone TZ662; the
    Senator 9900's key table is empty), or a display and one button that its program scans itself
    (Echolink Zipper 2000).
  * Buttons straight on GPIO inputs, no chip and no display (gpio_keys.py):
    the Strong Prima VIII -- GPIO 31 (channel up) and 9 (channel down),
    pulled up, low while pressed.

A dump that matches no entry gets the TM1650 on GPIO 31 / 9 (a board without
one shows a blank display and ignores the keys).
"""
import os

from gpio_keys import GpioKeys
from hc164_decoder import HC164Decoder
from lemontree_decoder import LemontreeDecoder
from montage.panel import SonataPanel
from panel_serial import SerialPanel
from shift_panel import ShiftPanel
from sunplus.iop import ScannedPanel
from tm1628_decoder import TM1628Decoder
from tm1650_decoder import TM1650Decoder

# Opticum Blue R265 Lite (M3822P): an HD2015 -- TM1650-compatible -- on GPIO bank 1 (0xB80000D4),
# SCL = GPIO 57, SDA = GPIO 58; no display is soldered on this box, the chip only scans its three
# buttons, but the firmware still writes " ON " at boot and its application "noCH" (digits in the
# standard layout).  The application drives the bus open-drain (tm1650_decoder.py) and polls the
# keys: KI1/DIG4 is up and KI7/DIG4 down (told apart in its settings list -- in the home menu's
# two rows both wrap round to the same tile), KI2/DIG4 is power (standby, "oFF "); the other 25
# positions do nothing there.  Both the flash dump (M3822P.bin) and the update images
# (T2GEN265_*.abs) are this board.
_R265_LITE = dict(chip="tm1650", scl=57, sda=58, labels={(1, 4): "▲", (7, 4): "▼", (2, 4): "PWR"})

# The Ferguson Ariva T650i / T750i / T760i panel (an FD650K): eight keys on DIG1 / DIG2 of rows
# KI4..KI7, which their PAN_FD650K driver turns into the panel codes 0xFFFF0001..80 their UIs map
# -- KI4/DIG1 0x02 down, KI4/DIG2 0x40 exit, KI5/DIG1 0x10 left, KI5/DIG2 0x80 menu, KI6/DIG1 0x08
# right, KI6/DIG2 0x04 power, KI7/DIG1 0x01 up, KI7/DIG2 0x20 OK (read off the driver's switch on
# the key byte; on the T750i's wizard right steps the Region value, exit leaves the wizard for its
# channel-editing menu, down moves that menu's highlight)
_FERGUSON_KEYS = {(4, 1): "▼", (4, 2): "EXIT", (5, 1): "◀", (5, 2): "MENU", (6, 1): "▶", (6, 2): "PWR",
                  (7, 1): "▲", (7, 2): "OK"}

# The GTMedia V8 UHD's 16-segment digits: bits 0, 1 = a, 2 = b, 3 = c, 4, 5 = d, 6 = e, 7 = f, 11, 12 = g, 9 and
# 14 the middle upright, 8, 10, 13 and 15 the diagonals.  Its font (the pairs of a character and its word at
# 0x81E559C4 in the bootloader and 0x80FB529C in the main code) draws many letters in the digit's left half or
# with the middle and the diagonals, which the segments a..g alone show as something else or not at all: these
# words, and the 7-segment look of the letters they are (q like g, K like H, V like U, Z like 2)
_V8_UHD_GLYPHS = {
    0x4870: 0x5F, 0x0860: 0x58, 0x4A60: 0x5E, 0x48E1: 0x7B,     # a c d e
    0x4AA1: 0x6F, 0x48C0: 0x74, 0x4000: 0x10, 0x4233: 0x30,     # g h i I
    0x4821: 0x1E, 0x4223: 0x1E, 0xC600: 0x76, 0x0060: 0x38,     # j J K l
    0x81CC: 0x37, 0x0AC1: 0x73, 0x4A81: 0x6F, 0xD206: 0x50,     # N p q R
    0x48A1: 0x6D, 0x5A10: 0x78, 0x4203: 0x78, 0x4060: 0x1C,     # s t T u
    0x2040: 0x1C, 0x24C0: 0x3E, 0x4AA0: 0x6E, 0x4300: 0x6E,     # v V y Y
    0x4500: 0x6E, 0x2820: 0x5B, 0x2433: 0x5B,                   # Y (the main code's) z Z
}


# The Startrack SR-140 plus's and M3328F's eight keys, (digit, scan pin): the panel codes 0xFFFF0001..80 as their
# key table maps them (bit 2 * (digit - 1) + pin - 1)
_STARTRACK_KEYS = {(1, 1): "PWR", (1, 2): "AUDIO", (2, 1): "MENU", (2, 2): "▲", (3, 1): "OK", (3, 2): "◀",
                   (4, 1): "▼", (4, 2): "▶"}


def _m3105(scl, sda):
    """The M3105 boxes' FD650K (PAN_FD650K, chips/m3329.py): the digits from the left and their segments standard,
    seven keys on DIG4 -- the application's driver turns the key byte into a panel code (the EL-9119's switch is at
    0x80128184: 0x47 down .. 0x77 power), its key table has what that is, and pressing each showed it."""
    return dict(chip="tm1650", scl=scl, sda=sda,
                labels={(1, 4): "▼", (2, 4): "▲", (3, 4): "OK", (4, 4): "MENU", (5, 4): "◀", (6, 4): "▶", (7, 4): "PWR"})


def _fd650k(scl, sda, hold_reads=1):
    return dict(chip="tm1650", scl=scl, sda=sda, digit_order=(2, 3, 1, 0),
                seg_map=(1, 5, 6, 0, 7, 2, 4, 3), labels=_FERGUSON_KEYS, hold_reads=hold_reads)


def _sonata():
    """The panel that a Montage Sonata scans itself: a bit per key."""
    return dict(chip="sonata", labels={0x01: "PWR", 0x04: "MENU", 0x08: "OK", 0x10: "▼", 0x20: "▲", 0x40: "◀", 0x80: "▶"})


def _sonata_fd650():
    """An FD650 behind that controller (no GPIO pins).  The seven keys are its KI2 to KI8 by the firmware's key
    table; only OK could be pressed for something to happen: these boxes stop at a dialog (chips/sonata.py)."""
    return dict(chip="tm1650", bus="the chip's panel controller", hold_reads=15, rows=8,
                labels={(2, 4): "▲", (3, 4): "▶", (4, 4): "PWR", (5, 4): "▼", (6, 4): "◀", (7, 4): "OK", (8, 4): "MENU"})


def _warriors_fd650():
    """The same on the older chip (chips/warriors.py).  Its driver looks at the key's KI row alone, wants
    it in three reads, and repeats it from the sixteenth on; the names are the key table's."""
    return dict(chip="tm1650", bus="the chip's panel controller", hold_reads=8, rows=8,
                labels={(1, 4): "▲", (2, 4): "▶", (3, 4): "PWR", (4, 4): "▼", (5, 4): "◀", (6, 4): "OK", (7, 4): "MENU"})


def _sunplus_fd650(*column4, corner=None):
    """An FD650 behind the SPHE1506's I/O processor (no GPIO pins): KI1 to KI7 on DIG4 and one key on KI7 / DIG3, as
    the firmware's key table has them."""
    labels = {(ki, 4): name for ki, name in enumerate(column4, 1)} | ({(7, 3): corner} if corner else {})
    return dict(chip="tm1650", bus="the chip's I/O processor", hold_reads=20, labels=labels)


def _v9_super():
    return dict(chip="tm1650", scl=107, sda=110, digit_order=(3, 2, 1, 0), seg_map=(0, 6, 4, 2, 1, 7, 5, 3),
                labels={(1, 1): "PWR", (2, 1): "MENU", (3, 1): "▲", (4, 1): "▼", (5, 1): "◀", (6, 1): "▶", (7, 1): "OK"})


def _openbox_s9():
    """Openbox S9 and S10, Skybox S12 (M3602): a TM1628-class 3-wire LED controller (PAN_PT_0) on CLK = GPIO 171
    (0x0E8 bit 11), DIO = GPIO 62 (0x0D4 bit 30), STB = GPIO 170 (0x0E8 bit 10); behind it on the same wires the
    microcontroller with the box's power switch (panel_mcu.py).  The keys are the driver's seven (S9: 0x805B52BC)
    as the UI's key map has them (0x80394A18)."""
    return dict(chip="tm1628", clk=171, dio=62, stb=170, digit_addrs=(4, 6, 2, 8), seg_map=(0, 4, 7, 5, 6, 1, 3, 2),
                labels={(1, 1): "▲", (5, 1): "▼", (4, 1): "◀", (2, 1): "▶", (7, 1): "OK", (6, 1): "MENU", (3, 1): "PWR"})


def _x110(hold_reads=1):
    return dict(chip="tm1650", scl=9, sda=8, labels={(1, 4): "▼", (2, 4): "PWR", (3, 4): "▲"}, hold_reads=hold_reads)


# (substring of the dump's path, case-insensitive) -> panel spec.  hold_reads: how many of the firmware's key reads
# see a pressed key (press_key()'s default, a click in tv_gui.py), where one is too short: such a driver takes a key
# only once it has read it twice, or more often; measured on the board's images: none loses a click, none steps twice
PANELS = [
    ("dump_maciej", dict(chip="tm1650", scl=31, sda=9, labels={(1, 4): "▲", (2, 4): "▼"})),
    # the Globo STB HD N3 dump ("Ali_3801_Globo_DVBT_dump SPI 4mb.bin"; the Globo HD-XS2 is another board)
    ("Ali_3801_Globo", dict(chip="tm1650", scl=31, sda=9, labels={(1, 4): "▲", (2, 4): "▼"})),
    # the official Opticum / Globo update for the HD T90, STB HD N2 and N3: the same boards
    ("T90", dict(chip="tm1650", scl=31, sda=9, labels={(1, 4): "▲", (2, 4): "▼"})),
    # keys found on its first-install wizard: KS9/K1 = down, KS9/K2 = up, KS10/K1 = power
    # (standby: the panel shows "oFF "); the other 17 positions do nothing there.  A key counts from its second read
    ("URZ0083Q", dict(chip="tm1628", clk=31, dio=9, stb=11, digit_addrs=(0, 2, 4, 6), hold_reads=3,
                      seg_map=(4, 2, 0, 6, 7, 3, 1, 5),
                      labels={(9, 1): "▼", (9, 2): "▲", (10, 1): "PWR"})),
    # its bootloader prints "stb: 14 clock: 31 data: 9 / nec 16312 attach ok / digit: 4 seg: 16":
    # a uPD16312 / PT6312-class driver with the same 3-wire command set.  Its 4 digits are the
    # low bytes of grids 4, 2, 3, 1 (RAM 6, 2, 4, 0) with their own segment wiring -- read off the
    # 2012 firmware's font table ('0' = 0xEE, '4' = 0x87, '-' = 0x01) and its texts: " ON " at
    # boot, "----" while it tunes, then the channel number ("0004"), "oFF " in standby; the 2013
    # firmware has the same font and digits ("0005").  No panel key can do anything on either: their
    # UIs' key maps (58 entries each) hold remote keys only, not one panel code (and all 40 key
    # bits pressed on the 2012 firmware's live-TV screen changed nothing).
    ("URZ0195", dict(chip="tm1628", clk=31, dio=9, stb=14, digit_addrs=(6, 2, 4, 0),
                     seg_map=(3, 7, 1, 5, 6, 2, 0, 4), labels={})),
    # Cabletech URZ0194S: the URZ0083Q's bootloader build, remote (same wake code) and panel bus,
    # but its digits use the standard segment layout (" ON ", "----", "noCH" come out as is) and
    # its keys differ (found on its wizard, each compared with that key of the remote): KS7/K1 =
    # right and KS9/K1 = left step the highlighted value, KS8/K1 = menu (its main menu opens),
    # KS8/K2 = down, KS9/K2 = power (standby "oFF "); a key counts from its second read
    ("urz0194", dict(chip="tm1628", clk=31, dio=9, stb=11, digit_addrs=(0, 2, 4, 6), hold_reads=3,
                     labels={(7, 1): "▶", (9, 1): "◀", (8, 1): "MENU", (8, 2): "▼", (9, 2): "PWR"})),
    # Strong SRT 8115 (MC6422-M3801): the Cabletech URZ0083Q's panel -- the same 3-wire bus and
    # pins (GPIO 31 clocks, 9 carries the data, 11 strobes), digits in RAM 0, 2, 4, 6 with the same
    # segment wiring (its font table is the URZ0083Q's byte for byte: '0' = 0xDD, '1' = 0x05,
    # '-' = 0x02), RAM 1 and 11 indicator LEDs: " ON " from the bootloader, "----" from the
    # application.  Its panel code reads 5 key bytes, takes the first that is neither 0 nor 0x3F
    # and looks it up in a table of {value, code, byte index} (0x8052EB78): byte 4 = 1 (KS9/K1)
    # up, 2 (KS9/K2) down, 8 (KS10/K1) power -- the URZ0083Q's table has up and down the other
    # way round, as its keys were found by pressing them.  A key counts from its second read
    ("srt8115", dict(chip="tm1628", clk=31, dio=9, stb=11, digit_addrs=(0, 2, 4, 6), hold_reads=3,
                     seg_map=(4, 2, 0, 6, 7, 3, 1, 5),
                     labels={(9, 1): "▲", (9, 2): "▼", (10, 1): "PWR"})),
    # Ferguson Ariva 52E (M3606-class, bootloader "HSJ2"): its drivers are named PAN_PT6964_0, a
    # TM1628-class 3-wire chip, which its bootloader drives on GPIO bank 2 (0xB80000F4) bits 0..2:
    # STB = GPIO 64, CLK = GPIO 65, DIO = GPIO 66 (found from its pin toggles, 2026-10-31).  The
    # bootloader writes RAM 2-3 (0x13 0x03) and 6-7 (0x33 0x03); which segments those are is not
    # known (the application, which has the font, never runs: its main code is decrypted by the
    # board's security IC, see the sidecar), so the digits come out as "?" in the standard layout.
    ("A52E_", dict(chip="tm1628", clk=65, dio=66, stb=64, digit_addrs=(0, 2, 4, 6), labels={})),
    ("A102E_", dict(chip="tm1628", clk=38, dio=40, stb=39, digit_addrs=(0, 2, 4, 6), labels={})),
    # Openbox V8S / V8Se (M3511 / M3503 rev B, bootloader "DVBS2---0.1.0"): TM1628-class 3-wire LED
    # controller on CLK = GPIO 135, DIO = GPIO 134, STB = GPIO 19 ("LoAd" -> "L000".."L099").
    ("OPENBOX_V8S", dict(chip="tm1628", clk=135, dio=134, stb=19, digit_addrs=(4, 6, 2, 8),
                         seg_map=(0, 4, 7, 5, 6, 1, 3, 2), labels={})),
    # Openbox S9 HD PVR (bootloader "HACK S9"): "    " -> "AHAH" -> "1N1t" -> "OOO2"
    ("HDS2_S9", _openbox_s9()),
    # Openbox S10 and Skybox S12 (bootloader "SMT---1.0.0"): "boot" -> "Strt" -> "NoCH" or "OOO7"
    ("C2HS2", _openbox_s9()),
    ("skybox s12", _openbox_s9()),
    # Ferguson Ariva T50 (M3602): the same three wires, CLK and DIO the other way round, and digits of two bytes
    # (its font: 0x804465C0): " ON " -> "Strt" while its first-install menu is up.  The driver's eight keys are at
    # 0x804466A4.  (Not "T50" alone: the Thomson THT501 has that in its name too.)
    ("ArivaT50", dict(chip="tm1628", clk=62, dio=171, stb=170, digit_addrs=(4, 6, 2, 8), seg_map=(0, 4, 9, 5, 8, 1, 3, 2),
                      labels={(1, 1): "▲", (2, 1): "▼", (5, 1): "◀", (4, 1): "▶", (6, 1): "OK", (10, 1): "MENU",
                              (9, 1): "EXIT", (3, 1): "PWR"})),
    # Skybox F4 GPRS / Openbox X3 (M3601E / M3602, bootloader "DVBS2---0.1.0"): PAN_PT_0 TM1628-class
    # 3-wire LED controller driven open-drain on CLK = GPIO 62, DIO = GPIO 63, STB = GPIO 64 ("LoAd" -> "LOO1".."LO93").
    ("SKYBOX F4", dict(chip="tm1628", clk=62, dio=63, stb=64, digit_addrs=(4, 6, 2, 8),
                       seg_map=(0, 4, 7, 5, 6, 1, 3, 2), labels={})),
    ("X3_OPENBOX", dict(chip="tm1628", clk=62, dio=63, stb=64, digit_addrs=(4, 6, 2, 8),
                        seg_map=(0, 4, 7, 5, 6, 1, 3, 2), labels={})),
    # Skybox A3 / A4 / M5 (M3606 / M3602, bootloader "DVBS2---0.1.0"): PT6315 / uPD16315 24-byte VFD
    # controller (display mode 0x04: 8 grids x 20 segments, 3 RAM bytes per grid, grids 2..5 at RAM 6, 9, 12, 15)
    # on CLK = GPIO 62, DIO = GPIO 63, STB = GPIO 64 ("LOAD" -> "LOO1".."LO93").
    ("SKYBOX_A3", dict(chip="tm1628", clk=62, dio=63, stb=64, digit_addrs=(6, 9, 12, 15),
                       seg_map=(19, 14, 6, 5, 10, 18, 12, 7), labels={})),
    # Ferguson Ariva T650i: an FD650K ("PAN_FD650K"), TM1650-compatible, on the usual pins; its
    # digits are registers 0x6C, 0x6E, 0x6A, 0x68 from the left and its segments a..g, DP sit on
    # bits 1, 5, 6, 0, 7, 2, 4, 3 (read off the font table its application builds in RAM:
    # '0' = 0xEF, '1' = 0x60, '8' = 0xF7, '-' = 0x10): " On " from the bootloader, "Strt"
    # when the application starts
    ("T650i", _fd650k(31, 9)),
    # Ferguson Ariva T750i / T760i (the M3821 generation): the T650i's FD650K and digit layout on
    # other pins -- the T750i's on GPIO bank 4 (0xB8000454), SCL = GPIO 128 (bit 0, always an
    # output), SDA = GPIO 129 (bit 1, switched to an input for the chip's answers); the T760i's on
    # bank 3 (0xB8000354), SCL = GPIO 107, SDA = GPIO 110.  Both write " On " from the
    # bootloader, the T750i " on ", "Strt" and "Find" from its application.  All three Fergusons'
    # PAN_FD650K drivers switch on the key byte (key - 0x5C, a jump table: _FERGUSON_KEYS)
    ("T750i", _fd650k(128, 129)),
    ("T760i", _fd650k(107, 110)),
    ("A103_", _fd650k(135, 134)),
    ("A153Combo_", _fd650k(135, 134)),
    ("A104_", _fd650k(107, 110)),
    ("A204_", _fd650k(107, 108)),
    ("A154", _fd650k(107, 108)),
    ("A254", _fd650k(107, 108)),
    ("254Combo", _fd650k(107, 108)),
    ("A255", _fd650k(107, 108)),
    ("255combo", _fd650k(107, 108)),
    # GTMedia V9 Super (128 MB M3505 / C3505): FD650_0 ("PAN_FD650_0") on GPIO bank 3, SCL = GPIO 107,
    # SDA = GPIO 110, digits 0x6E, 0x6C, 0x6A, 0x68 from the left and segments a..g, DP on bits
    # 0, 6, 4, 2, 1, 7, 5, 3 (read off its font table at mc+0x7F5A06: '0'=0xD7, '1'=0x50, 'b'=0xB6,
    # 'o'=0x36, 't'=0xA6 -> "boot").  Its driver sends the raw key bytes on as panel codes, and its UI's key map
    # (0x804B36D0 in V400, the same in all three images) has DIG1 of KI1..KI7 -- power, menu, up, down, left,
    # right, OK -- and KI3/DIG2, power too; the Factory Test Page it opens without a serial shows no panel key
    ("V9Super", _v9_super()),
    ("V9_Super", _v9_super()),
    # Ferguson Ariva 54 (the C3503D, chips/c3503.py): the same FD650K and layout on GPIO bank 0
    # (0xB8000054), SCL = GPIO 24, SDA = GPIO 23 (" On ", " on ", "nenu" on its external IR/LED
    # eye; the Ariva 53's is on other pins, below).  Unlike its
    # sisters' (Ariva 104, 255), its keys count from their second read
    ("A54_", _fd650k(24, 23, hold_reads=3)),
    ("PICCO_S2", dict(chip="tm1650", scl=24, sda=23, labels={})),
    ("AMIKO_Mira2_wifi", dict(chip="tm1650", scl=24, sda=23, labels={})),
    ("MIRA WIFI 2", dict(chip="tm1650", scl=24, sda=23, labels={})),
    ("MIRA2 WIFI", dict(chip="tm1650", scl=24, sda=23, labels={})),
    ("underline.3in1", dict(chip="tm1650", scl=31, sda=9, labels={})),
    ("underline_3in1", dict(chip="tm1650", scl=31, sda=9, labels={})),
    ("AMIKO_HD8140_", dict(chip="tm1650", scl=31, sda=9, labels={})),
    # Amiko HD8155 (128 MB C3505) and HD8265+ (256 MB C3505): a CH455 ("---led 455 attach OK--"),
    # TM1650-compatible in the standard digit and segment layout (" ON " from the bootloader,
    # " on " from the application), on GPIO bank 3 (0xB8000354) -- SCL = GPIO 107, SDA = GPIO 110
    # on the HD8155; SCL = GPIO 107, SDA = GPIO 108 on the HD8265+
    ("8155", dict(chip="tm1650", scl=107, sda=110, labels={})),
    ("Amiko_Mini_HD265", dict(chip="tm1650", scl=107, sda=110, labels={})),
    ("MINI HD265", dict(chip="tm1650", scl=107, sda=110, labels={})),
    ("mini265", dict(chip="tm1650", scl=107, sda=110, labels={})),
    ("piccollino_S2+T2C", dict(chip="tm1650", scl=107, sda=110, labels={})),
    ("Impluse_H265", dict(chip="tm1650", scl=107, sda=110, labels={})),
    ("Mini_Combo_Extra", dict(chip="tm1650", scl=107, sda=110, labels={})),
    ("MINI COMBO EXTRA", dict(chip="tm1650", scl=107, sda=110, labels={})),
    ("_combo_EXTRA", dict(chip="tm1650", scl=107, sda=110, labels={})),
    ("Piccollino_S2_v.", dict(chip="tm1650", scl=107, sda=110, labels={})),
    ("AMIKO 8265", dict(chip="tm1650", scl=107, sda=108, labels={})),
    ("8265", dict(chip="tm1650", scl=107, sda=108, labels={})),
    ("HD8275_", dict(chip="tm1650", scl=107, sda=108, labels={})),
    ("Amiko_HD8255", dict(chip="tm1650", scl=107, sda=108, labels={})),
    ("HD8140C_SE", dict(chip="tm1650", scl=107, sda=108, labels={})),
    ("HD8142_Twin-C", dict(chip="tm1650", scl=107, sda=108, labels={})),
    ("piccollo_S2+T2C", dict(chip="tm1650", scl=107, sda=108, labels={})),
    # Amiko X-Finder 3 (256 MB M3529F / C3505 handheld meter with built-in TFT LCD): no 4-digit LED
    # display is fitted (the generic M3529F bootloader probes 107/110), while maincode's
    # panel_ch455_task enables CH455 (0x48 = 0x01) and scans the meter's keypad on GPIO 107 / 108
    ("AMIKO_XFinder_III", dict(chip="tm1650", scl=107, sda=108, labels={})),
    # Amiko HD9265+ and Mini 4K (S3922, chips/s3922.py): a CH455 (PAN_CH455_0) on SCL = GPIO 180,
    # SDA = GPIO 181 (" ON " -> " on ")
    ("HD9265+", dict(chip="tm1650", scl=180, sda=181, labels={})),
    ("AMIKO_Mini_4K", dict(chip="tm1650", scl=180, sda=181, labels={})),
    # GTMedia V8 UHD (S3922): a TM1629 (PAN_TM1629_0) on CLK = GPIO 181, DIO = GPIO 180, STB = GPIO 186 with
    # 16-segment digits, a RAM word each from RAM 2 (_V8_UHD_GLYPHS); "boot" -> " on " -> "Strt".  Its three
    # keys, from the driver's table of key words (0x80FB53F0) and the names its Factory Test Page has for their
    # panel codes (0x801A2DF0): word 1 = 0xFFFF005C down, 2 = 0xFFFF0054 up, 4 = 0xFFFF0044 power.  The driver
    # takes a key at its second equal read
    ("GTMedia_V8UHD", dict(chip="tm1628", clk=181, dio=180, stb=186, digit_addrs=(2, 4, 6, 8),
                           seg_map=(0, 2, 3, 4, 6, 7, 11), glyphs=_V8_UHD_GLYPHS, hold_reads=3,
                           labels={(1, 1): "▼", (1, 2): "▲", (1, 3): "PWR"})),
    # Amiko T58 (4 MB SPI, single-CPU M3821) and Amiko Eco TC-200 (8 MB SPI, dual-CPU M3821A): CH455
    # (PAN_CH455_0) on GPIO bank 4, SCL = GPIO 128, SDA = GPIO 129 (" ON " -> " on ")
    ("AMIKO_T58", dict(chip="tm1650", scl=128, sda=129, labels={})),
    ("AMIKO_ECO_TC-200", dict(chip="tm1650", scl=128, sda=129, labels={})),
    ("AMIKO_Impulse_T2C", dict(chip="tm1650", scl=128, sda=129, labels={})),
    ("AMIKO_Impluse_T2C", dict(chip="tm1650", scl=128, sda=129, labels={})),
    # Amiko HD8260+ (16 MB SPI, 256 MB M3516A / M3503) and Amiko Impulse SAT (8 MB SPI, 128 MB
    # M3510B / M3503): a CH455 ("CH455 panel init OK!") on GPIO bank 4 (0xB8000454), SCL = GPIO 135,
    # SDA = GPIO 134 (" ON " -> " on ")
    ("8260_Edision", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("AMIKO_HD8260", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("8260", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("piccollo_3in1_PLUS_CI", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("14000A00", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("Impulse_SAT", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("AMIKO_HD8150", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("MicroHD SE", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("MicroHD_SE", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("MICRO HD SE", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("STC3220", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("Piccollino_v.", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("AMIKO_MiniComboHD_SE", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("AMIKO_HD8270", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("AMIKO_CHD8270", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("AMIKO_MiniHD_RE", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("AMIKO_MiniHD_SE", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("AMIKO_XFinder_Plus", dict(chip="tm1650", scl=135, sda=134, labels={})),
    # AB CryptoBox 600HD Mini and Opticum AX 300, the same pins ("boot" -> " on ")
    ("600HD_Mini", dict(chip="tm1650", scl=135, sda=134, labels={})),
    ("AX_300_", dict(chip="tm1650", scl=135, sda=134, labels={})),
    # Opticum HD X4 220 (M3602B "Lemontree"): external front-panel and EuP standby MCU at I2C 0x28
    # on SCL = GPIO 62 (0x0D4 bit 30), SDA = GPIO 171 (legacy third bank 0x0E8 bit 11), speaking
    # 8-byte CRC-16/XMODEM frames (" ON " -> "    " -> " on " -> "tUnE")
    ("OPTICUM_HD_X4", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("Opticum HD X402p-403p", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("Opticum_HD-X402p-403p", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("opticum_x4", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("ALI3602_060", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("ALI3602_globo", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("amstar_yumatu", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("globo_x4", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("globo_x7", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("synaps_galaxy_1.5", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("xwindow_gm", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("synaps_dynavision", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("lemontree_proton", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("iltv_1.5.", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("ILTV_SD_1.5.", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("AMIKO_STHD-8800", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("AMIKO_SHD-7900-8000", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("amiko_220_", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("amiko_300_", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("Opticum_HD_x7", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("Optixum_HD_X7", dict(chip="lemontree", scl=62, sda=171, labels={})),
    ("Edision.vip3", dict(chip="lemontree", scl=103, sda=102, labels={})),
    ("Edision.miniplus.highspeed", dict(chip="lemontree", scl=103, sda=102, labels={})),
    ("AMIKO_SHD-8360", dict(chip="lemontree", scl=103, sda=102, labels={})),
    ("AMIKO_HD8840", dict(chip="lemontree", scl=103, sda=102, labels={})),
    ("AMIKO_HD8300", dict(chip="lemontree", scl=103, sda=102, labels={})),
    ("AMIKO_STHD-8820", dict(chip="lemontree", scl=103, sda=102, labels={})),
    ("amiko_0A010A00", dict(chip="lemontree", scl=103, sda=102, labels={})),
    ("amiko_0A050A00", dict(chip="lemontree", scl=103, sda=102, labels={})),
    ("amiko_0A040A00", dict(chip="lemontree", scl=44, sda=43, labels={})),
    ("AMIKO_HD8200", dict(chip="lemontree", scl=44, sda=43, labels={})),
    # Amiko X-Finder 2 (M3516A / M3503 handheld meter): bootloader drives CH455 (" ON ") on GPIO 135/134,
    # application drives the handheld meter's Lemontree-protocol MCU at I2C 0x28 on the same bus
    ("AMIKO_XFinder2", dict(chip="lemontree", scl=135, sda=134, labels={})),
    ("M3822P", _R265_LITE),
    ("T2GEN265", _R265_LITE),
    # Opticum X110TS and X110p (the C3603): a TM1650-compatible chip on SCL = GPIO 9, SDA = GPIO 8 -- " ON "
    # from the bootloader, "Strt" and the channel number ("OOO1") from the application (with its
    # LNB fault line not pulled up -- the sidecar's gpioPullUps -- it showed "LnbP" instead).  Its
    # panel code maps three DIG4 positions (a {code, key byte} table in its main code): KI1/DIG4
    # down, KI2/DIG4 power, KI3/DIG4 up
    ("X110TS", _x110()),
    # the X110p's builds up to 1.23C (July 2012) now and then miss a key they read only once; from 1.24C
    # (September 2012) on one read is enough, and at two the 1.2.5B steps twice
    ("X110p_M3606_MCAS", _x110(2)), ("x110p_1.2.0", _x110(2)), ("x110p_1.23", _x110(2)), ("X110p", _x110()),
    # Globo HD-XS2 (both builds): on GPIO bank 4, SCL = GPIO 135, SDA = GPIO 134 -- " ON " from the
    # bootloader, " on " from the application; its UI's key map has three panel keys (codes 0xFF04,
    # 0xFF02, 0xFF01): KI1/DIG4 power (standby, "oFF "), KI2/DIG4 up and KI3/DIG4 down -- they move
    # the Reta image's language list; the SmartHD main menu's row of tiles takes neither
    ("HD-XS2", dict(chip="tm1650", scl=135, sda=134, labels={(1, 4): "PWR", (2, 4): "▲", (3, 4): "▼"})),
    # Opticum XS65 Combo and Twin: the same pins and codes, but their UI's key map has 0xFF02 (KI2/DIG4) as down
    # and 0xFF01 (KI3/DIG4) as up
    ("M3515-COMBO", dict(chip="tm1650", scl=135, sda=134, labels={(1, 4): "PWR", (2, 4): "▼", (3, 4): "▲"})),
    ("140_TWIN", dict(chip="tm1650", scl=135, sda=134, labels={(1, 4): "PWR", (2, 4): "▼", (3, 4): "▲"})),
    # Echosonic Mini ESR-250 (M3510A, the M3503 family): the HD-XS2's pins, SCL = GPIO 135, SDA =
    # GPIO 134 (bank 4 bits 7 / 6 toggle) -- "__-_", "___-", "-ON-" while it starts, then "Strt"
    # from the application.  Its UI's key map holds the raw key bytes as panel
    # codes (0xFF44 ...), two sets of seven: DIG1 of KI1..KI7 -- up, down, OK, menu, right, left,
    # power -- and the same keys on DIG2 / DIG3 positions
    ("ESR-250", dict(chip="tm1650", scl=135, sda=134,
                     labels={(1, 1): "▲", (2, 1): "▼", (3, 1): "OK", (4, 1): "MENU", (5, 1): "▶", (6, 1): "◀",
                             (7, 1): "PWR"})),
    # UNI S60: SCL = GPIO 62, SDA = GPIO 63; the bootloader blanks the digits, the application
    # writes " ON ".  Its panel code (0x801639F4) reads the key byte every 100 ms and looks it up in
    # a table of seven DIG4 positions (0x8044375C), of which its UI's key map takes three: KI1/DIG4
    # up, KI2/DIG4 power, KI3/DIG4 down (their codes 0xFFFF0010 / 40 / 02)
    ("_S60_", dict(chip="tm1650", scl=62, sda=63, labels={(1, 4): "▲", (2, 4): "PWR", (3, 4): "▼"})),
    # Openbox S16 (all its images): the S60's pins, but all seven DIG4 positions are keys, and other ones: each was
    # pressed on three of the images and gave the screen of that key of the remote
    *[(name, dict(chip="tm1650", scl=62, sda=63,
                  labels={(1, 4): "MENU", (2, 4): "▼", (3, 4): "▲", (4, 4): "◀", (5, 4): "▶", (6, 4): "OK",
                          (7, 4): "PWR"})) for name in ("S16_", "S16-PATCH")],
    # Strong Prima VIII (MC6501-M3801, the GD25Q32B flash dump): two buttons straight on GPIO 31
    # and 9, polled by its application, which sends them on as the panel keys 0xFFFF0001 / 0002
    # (its CH455 driver, "PAN_CH455_0", sits on a software I2C bus with no pins: GPIO 127)
    ("PRIMA VIII", dict(chip="gpio_keys", keys=(31, 9), labels={31: "CH+", 9: "CH-"})),
    # Comsat TE 1050 HD (dump.bin): the same SDK key task on the same pins -- GPIO 31 sends its
    # virtual key 12 (UP), GPIO 9 its 13 (DOWN)
    ("dump.bin", dict(chip="gpio_keys", keys=(31, 9), labels={31: "UP", 9: "DOWN"})),
    # the M3329 board s15125 (chips/m3329.py): a TM1650-compatible chip on SCL = GPIO 15, SDA =
    # GPIO 16, driven by its "pan bin" chunk's code (unpacked to 0xA01FA000) -- "  --" from the
    # bootloader, then the channel number ("0037"); its panel key map (0x8003E0AC) has the seven
    # DIG4 positions: KI1 down, KI2 up, KI3 OK, KI4 menu, KI5 left, KI6 right, KI7 power.  A key
    # counts from its third read, however long it is held
    ("ali3329-s15125", dict(chip="tm1650", scl=15, sda=16, hold_reads=4,
                            labels={(1, 4): "▼", (2, 4): "▲", (3, 4): "OK", (4, 4): "MENU", (5, 4): "◀",
                                    (6, 4): "▶", (7, 4): "PWR"})),
    # Opticum X80 Premium (M3329C / M3101C, 2 MB SPI): CH455 / TM1650 on SCL = GPIO 30, SDA = GPIO 31
    # (" on " -> "----" -> "OOO1")
    ("x80 premium", dict(chip="tm1650", scl=30, sda=31, labels={})),
    # Opticum 7300 PVR CI2CX (M3329E, 4 MB SPI): PT6312 / uPD16312 8-grid 14-segment VFD
    # (PAN_pt6312_0) on CLK = GPIO 3, DIO = GPIO 2, STB = GPIO 4 ("  BOOT  " -> "   ON   " -> "1PLUS1  ")
    ("7300PVR", dict(chip="tm1628", clk=3, dio=2, stb=4, vfd_14seg=True, labels={})),
    # BigSat DSR 6500 Lux (M3329, 2 MB MX29LV160B parallel NOR): PAN_COMMON_0 74HC164 shift register
    # on CLK = GPIO 16, DATA = GPIO 17 with 4 active-low digit strobes on GPIO 18..21 (" ON " -> "----")
    ("bigsat 6500", dict(chip="hc164", clk=16, data=17, digits=(18, 19, 20, 21), labels={})),
    # Opticum 4000A / Globo 7010A (M3329, 2 MB MX29LV160B parallel NOR): the same PAN_COMMON_0 74HC164
    # shift register on CLK = GPIO 16, DATA = GPIO 17, digits GPIO 18..21 (" ON " -> "1737" / "OOO1")
    ("Opticum4000a", dict(chip="hc164", clk=16, data=17, digits=(18, 19, 20, 21), labels={})),
    # BigSat DSR 7035 Plus (M3329, 2 MB M29W160ET parallel NOR): PAN_COMMON_0 74HC164 shift register
    # on CLK = GPIO 0, DATA = GPIO 1 with 4 active-low digit strobes on GPIO 2, 3, 5, 6 and custom
    # segment wiring (" ON " -> "Strt" -> "noCH")
    ("bigsat 7035", dict(chip="hc164", clk=0, data=1, digits=(2, 3, 5, 6),
                         seg_map=(4, 6, 1, 2, 3, 5, 0, 7), labels={})),
    # Startrack SR-140 plus (M3328, board 3328B1) and Startrack M3328F (board A1-5812): PAN_COMMON_0 again, the pins
    # from its hardware description in RAM (0x8003DCDC / 0x8003B164) -- DATA = GPIO 5, CLK = GPIO 15 on the one board
    # and 4 on the other, the digits' strobes GPIO 11, 12, 18, 14 from the left, the power LED GPIO 0 --
    # "  ON" from the bootloader, then the channel number.  And eight keys, each between a digit's strobe and one of
    # two scan pins, GPIO 3 and 2 (hc164_decoder.py), which make bit 2 * digit + pin of the panel code their key
    # table has (the first eight entries of the table the remote's keys are in, chips/m3329.py).  A key counts from
    # the tenth scan of its digit that finds it and repeats from the 85th; the driver reads the input register twice
    # a scan, once for each pin, so a press acts from 20 reads on and repeats from 170: 30 here
    ("SR-140 plus", dict(chip="hc164", clk=15, data=5, digits=(11, 12, 18, 14), scan=(3, 2), hold_reads=30,
                         labels=_STARTRACK_KEYS)),
    ("startrackm3328f", dict(chip="hc164", clk=4, data=5, digits=(11, 12, 18, 14), scan=(3, 2), hold_reads=30,
                             labels=_STARTRACK_KEYS)),
    # Skystar 1500 super plus (M3328F, board C1-5812): a TM1628-class chip on CLK = GPIO 15, DIO = GPIO 16, STB =
    # GPIO 7, its digits RAM 0, 2, 4, 6 in the standard layout: "----" from the bootloader, then the channel number.
    # Its driver reads the first four key bytes as one word and looks that up in a table of {word, panel code}
    # (0x80037C50): seven keys, K1 of KS1..KS7, named by the key table (as above).  A key counts from its third
    # read and repeats from about the 39th (the Neosat's, below, from about the 37th)
    ("skystar 1500super", dict(chip="tm1628", clk=15, dio=16, stb=7, digit_addrs=(0, 2, 4, 6), hold_reads=10,
                               labels={(1, 1): "MENU", (2, 1): "▼", (3, 1): "▲", (4, 1): "◀", (5, 1): "▶",
                                       (6, 1): "OK", (7, 1): "PWR"})),
    # Neosat NEO 2015 FTA (M3328G, board 3328G-2028 B3 V1.0): the same chip on CLK = GPIO 5, DIO = GPIO 17, STB =
    # GPIO 16, driven by its "pan bin" chunk's code (unpacked to 0xA01FA000): " ON " from the bootloader, then the
    # channel number.  The same seven key words (0x801FAA94), but its key table has two of the codes the other way
    # round: KS2 is left and KS4 down
    ("Neosat Neo 2015", dict(chip="tm1628", clk=5, dio=17, stb=16, digit_addrs=(0, 2, 4, 6), hold_reads=10,
                             labels={(1, 1): "MENU", (2, 1): "◀", (3, 1): "▲", (4, 1): "▼", (5, 1): "▶",
                                     (6, 1): "OK", (7, 1): "PWR"})),
    # StarSat SR-X4000D (M3329C, "SMT03"): a microcontroller on the first serial port, which has the
    # remote's receiver and the box's power switch as well (panel_serial.py): " on " -> "run " -> "----"
    ("ali_dvbs_v4_rock_3329c", dict(chip="smtm51")),
    # The M3105 boxes: Echolink EL-9119 (board M3105D_REV2.0B; its front has these seven buttons), Echolink EL-9119
    # HDMI and Samtel 7000 Galaxy on SCL = GPIO 8, SDA = GPIO 7 (" ON " -> " on " -> "----" or "Strt" -> the channel
    # number), Startrack SR-150 on SCL = GPIO 9, SDA = GPIO 10 ("  ON"; its application does not get to the panel)
    ("M3105D_REV2.0B", _m3105(8, 7)),
    ("EL 9119 HDMI", _m3105(8, 7)),
    ("SAMTEL7000mpg4", _m3105(8, 7)),
    ("EL 999 MPEG4", _m3105(9, 10)),
    # Startrack 140 HD (M3618, chips/m3801.py): a CH455 (uPAN_CH455_0) on the pins of the M3801 boxes, " ON " -> " on " ->
    # "Strt" -> "noCH".  Its driver knows the M3105 boxes' seven keys and one more, EXIT on DIG3 (the panel codes it
    # reports for them, 0xFF20 .. 0xFF08, are in its key table)
    ("StarTrack 140 HD", dict(chip="tm1650", scl=31, sda=9,
                              labels={(1, 4): "▼", (2, 4): "▲", (3, 4): "OK", (4, 4): "MENU", (5, 3): "EXIT", (5, 4): "◀",
                                      (6, 4): "▶", (7, 4): "PWR"})),
    # Echolink EL-5013 (M3510D, chips/c3503.py): a CH455 (PAN_CH455_0) on the C3503D boards' pins (the Ariva 54's, the
    # Picco S2's), " ON " -> " on " -> "Strt" -> "boot".  Its application takes no key here, so none has a name
    ("Echolink EL-5013", dict(chip="tm1650", scl=24, sda=23, labels={})),
    # Startrack 5900HD (M3510A, chips/m3503.py): an FD650K on SCL = GPIO 88, SDA = GPIO 114, " ON " -> "Strt" -> the
    # channel number, with the M3105 boxes' seven keys: each gave the remote's screen from the main menu, POWER "OFF "
    ("Startrack 5900HD", _m3105(88, 114)),
    ("M3510-ME140702-S14010", _m3105(88, 114)),        # a box of unknown make: " ON " -> "Strt" -> "noCH"; its keys and the remote's gave the same screens
    # StarSat SR-2070HD (M3503 class): " ON " -> "Strt" -> "boot"; OK opened its channel list, POWER showed "OFF ", DIG4's
    # others the channel's banner and the volume, as on the M3105 boxes (MENU did nothing where it was pressed)
    ("STARSAT SR-2070HD", _m3105(135, 134)),
    # Samtel ST-2900 (M3329, board ZB-ALI3329-5815S): " ON " -> the channel number; its keys are not worked out
    ("SAMTEL ST-2900", dict(chip="tm1650", scl=2, sda=3, labels={})),
    ("NATE 666HD", _fd650k(135, 134, hold_reads=3)),
    ("FORTECSTAR 555HD", _m3105(135, 134)),
    ("FORTEC STAR 2200HD", _m3105(135, 134)),
    ("S-HN4801", _m3105(88, 114)),
    ("GSR-GN410", _m3105(62, 63)),
    ("NEWMAX NM-771", dict(chip="shift_panel", clk=20, data=19, key=18,
                           labels={5: "MENU", 4: "OK", 2: "▲", 3: "▼", 1: "▶", 0: "◀", 7: "PWR"})),
    # its three buttons, each code of the chip pressed; the standby loop wakes on the PWR one (0x805AA91C)
    ("STARGOLD SG-3050T2", dict(chip="tm1650", scl=41, sda=40, labels={(1, 4): "PWR", (2, 4): "▲", (7, 4): "▼"})),
    ("STARGOLD 1050HD", _m3105(31, 9)),
    ("STARGOLD SG-1700HD", _m3105(88, 114)),
    ("TIGER 7110 PLUS", _m3105(88, 114)),
    ("STARMAX 3000 SPARK", _m3105(88, 114)),
    ("NEOSAT NS-8100", _m3105(88, 114)),
    ("VIZIO 999HD", _m3105(135, 134)),
    ("EL-999 Ultra Plus S-GN421", _m3105(8, 7)),
    # C3503 boxes whose panel hangs on the chip's port pins (ali/gpio_c3503.py), not on a GPIO bank: the
    # S-HN49xx boards, the Neosat SX8888 HD, the Ferguson Ariva 53 (the Fergusons' digits and keys) and the
    # Amiko Mira WiFi, whose bootloader writes " ON " there and whose application leaves the chip alone
    ("S-HN4905", _m3105(192, 202)),
    ("S-HN4907", _m3105(192, 202)),
    ("NEOSAT SX8888 HD", _m3105(192, 202)),
    ("A53_", _fd650k(192, 202, hold_reads=3)),
    ("AMIKO_Mira_", dict(chip="tm1650", scl=192, sda=202, labels={})),
    ("SR 2013 HD", dict(chip="tm1628", clk=64, dio=63, stb=62, digit_addrs=(0, 2, 4, 6),
                        labels={(1, 1): "MENU", (2, 1): "◀", (3, 1): "▲", (4, 1): "▼", (5, 1): "▶", (6, 1): "OK", (7, 1): "PWR"})),
    # Montage Sonata boxes: " ON ", then "----" or the channel number; POWER shows " OFF"
    ("ICONE_i1515HD", _sonata()),
    ("OK SONY", _sonata()),
    ("TIGER O5 HD", _sonata_fd650()),
    ("HS1071-H66", _sonata_fd650()),
    ("SAMTEL 7100 HD", _sonata_fd650()),
    ("SAMTEL HS1024", _warriors_fd650()),
    ("STARTRACK 7700 HD", _warriors_fd650()),
    # Eleven boxes of 2026-12-28.  Each key was compared with the remote's from the same menu; the
    # two Startracks on the port pins (192 / 202) drop every key (their maker's check), so none has a name there
    ("HMS050S0-B", _sonata()),
    ("HMS050S2-C demo", _sonata_fd650()),
    ("HMS051S", _sonata()),
    ("Startrack 5500 HD", dict(chip="tm1650", scl=192, sda=202, labels={})),
    ("Startrack ST-6100", dict(chip="tm1650", scl=192, sda=202, labels={})),
    ("EL-7110 HD", _m3105(62, 63)),
    ("Neosat 555HD", _m3105(62, 63)),
    ("Startrack 2300 HD", _m3105(62, 63)),
    ("EL-9111 Gold", _m3105(10, 9)),
    ("Echostar ES-9090", _m3105(8, 7)),
    ("Galaxy 1000HD", _m3105(8, 7)),
    # Sunplus SPHE1506.  All but the two corner keys were pressed and seen to do what the table says
    ("Startrack 6200", _sunplus_fd650("PWR", "MENU", "OK", "▼", "▲", "◀", "▶", corner="RECALL")),
    ("Telezone TZ662", _sunplus_fd650("▼", "▲", "OK", "MENU", "◀", "▶", "PWR", corner="EXIT")),
    ("Senator 9900", _sunplus_fd650()),
    ("Echolink Zipper 2000", dict(chip="sunplus", labels={1: "PWR"})),
]
DEFAULT = dict(chip="tm1650", scl=31, sda=9, labels={})

# 7-segment geometry of one digit for drawing a display (tv_gui.py's canvas,
# report.py's SVG): bit 0..6 = a (top), b, c, d (bottom), e, f, g (middle) as
# polygons in a 26 x 48 box; bit 7 = DP, a dot at (27, 43).
SEG_POLYS = {
    0: [(3, 0), (19, 0), (17, 3), (5, 3)],
    1: [(20, 1), (23, 4), (23, 18), (20, 21), (18, 18), (18, 4)],
    2: [(20, 23), (23, 26), (23, 40), (20, 43), (18, 40), (18, 26)],
    3: [(3, 44), (19, 44), (17, 41), (5, 41)],
    4: [(0, 23), (3, 26), (3, 40), (0, 43), (-2, 40), (-2, 26)],
    5: [(0, 1), (3, 4), (3, 18), (0, 21), (-2, 18), (-2, 4)],
    6: [(3, 22), (19, 22), (17, 24), (5, 24), (3, 22), (5, 20), (17, 20), (19, 22)],
}


def panel_spec(dump):
    """The panel spec of a dump (file name or path)."""
    try:
        import dump_catalog
        if dump_catalog.has_override(dump):
            sc = dump_catalog.load(dump)
            if sc and sc.get("file"):
                fname = sc["file"].lower()
                for pattern, spec in PANELS:
                    if pattern.lower() in fname:
                        return spec
    except Exception:
        pass
    name = os.path.normpath(dump).lower()
    for pattern, spec in PANELS:
        if pattern.lower() in name:
            return spec
    return DEFAULT


def make_panel(dump, log_handler=None):
    """(decoder, keys, description) for a dump's front panel: the decoder to
    attach with sim.setGpioHandler(decoder.on_gpio_write), its key matrix as
    [(label, code)] for decoder.press_key(code), and a one-line description."""
    spec = panel_spec(dump)
    labels = spec.get("labels", {})
    if spec["chip"] == "gpio_keys":
        dec = GpioKeys(spec["keys"], log_handler=log_handler)
        keys = [(labels.get(pin, f"GPIO {pin}"), GpioKeys.key_code(pin)) for pin in spec["keys"]]
        desc = "buttons on GPIO " + " / ".join(str(pin) for pin in spec["keys"]) + ", no display"
    elif spec["chip"] == "hc164":
        digits = tuple(spec.get("digits", (18, 19, 20, 21)))
        scan = tuple(spec.get("scan", ()))
        dec = HC164Decoder(clk_gpio=spec["clk"], data_gpio=spec["data"], digit_gpios=digits,
                           seg_map=spec.get("seg_map", HC164Decoder.STANDARD_SEG_MAP),
                           active_low_segments=spec.get("active_low_segments", True),
                           active_low_digits=spec.get("active_low_digits", True),
                           scan_gpios=scan, hold_reads=spec.get("hold_reads", 30), log_handler=log_handler)
        keys = [(labels.get((digit, pin), f"{digit}-{pin}"), HC164Decoder.key_code(digit, pin))
                for digit in range(1, len(digits) + 1) for pin in range(1, len(scan) + 1)]
        desc = (f"74HC164 shift register on CLK {spec['clk']} / DATA {spec['data']}, "
                f"digits GPIO {'/'.join(str(d) for d in digits)}"
                + (f", keys digit 1-{len(digits)} × scan GPIO {'/'.join(str(p) for p in scan)}" if scan else ""))
    elif spec["chip"] == "lemontree":
        dec = LemontreeDecoder(scl_gpio=spec["scl"], sda_gpio=spec["sda"], log_handler=log_handler,
                               digit_order=spec.get("digit_order", (0, 1, 2, 3)),
                               seg_map=spec.get("seg_map", LemontreeDecoder.LEMONTREE_SEG_MAP))
        keys = [(label, LemontreeDecoder.key_code(code)) for code, label in sorted(labels.items())]
        desc = f"Lemontree EuP MCU (I2C 0x28) on SCL {spec['scl']} / SDA {spec['sda']}"
    elif spec["chip"] == "shift_panel":
        dec = ShiftPanel(clk_gpio=spec["clk"], data_gpio=spec["data"], key_gpio=spec["key"],
                         hold_reads=spec.get("hold_reads", 2), log_handler=log_handler)
        keys = [(labels.get(output, f"output {output}"), ShiftPanel.key_code(output)) for output in range(8)]
        desc = f"two shift registers on CLK {spec['clk']} / DATA {spec['data']}, keys on line {spec['key']}"
    elif spec["chip"] == "sonata":
        dec = SonataPanel(log_handler=log_handler)
        keys = [(labels.get(1 << bit, f"key {bit}"), 1 << bit) for bit in range(8)]
        desc = "display and keys on the Montage chip's own panel controller"
    elif spec["chip"] == "sunplus":
        dec = ScannedPanel((0, 1, 2, 3), log_handler=log_handler)
        keys = [(label, code) for code, label in labels.items()]
        desc = "display and button that the Sunplus chip's I/O processor scans"
    elif spec["chip"] == "smtm51":
        dec = SerialPanel(log_handler=log_handler)
        keys = [(label, i) for i, label in enumerate(SerialPanel.BUTTONS)]
        desc = "SMTM51 microcontroller on the first serial port, with the remote's receiver and the power switch"
    elif spec["chip"] == "tm1628":
        dec = TM1628Decoder(clk_gpio=spec["clk"], dio_gpio=spec["dio"], stb_gpio=spec["stb"],
                            digit_addrs=spec.get("digit_addrs", (0, 2, 4, 6)),
                            seg_map=spec.get("seg_map", TM1628Decoder.STANDARD_SEG_MAP),
                            vfd_14seg=spec.get("vfd_14seg", False), glyphs=spec.get("glyphs"),
                            hold_reads=spec.get("hold_reads", 1), log_handler=log_handler)
        matrix = sorted({(ks, k) for ks in range(1, 11) for k in (1, 2)} | set(labels))     # (a TM1629 has more K lines)
        keys = [(labels.get((ks, k), f"{ks}-{k}"), TM1628Decoder.key_code(ks, k)) for ks, k in matrix]
        desc = (f"TM1628 on CLK {spec['clk']} / DIO {spec['dio']} / STB {spec['stb']}, "
                f"keys KS1-10 × K1-{max(k for _ks, k in matrix)}")
    else:
        dec = TM1650Decoder(scl_gpio=spec.get("scl", 0), sda_gpio=spec.get("sda", 0), log_handler=log_handler,
                            digit_order=spec.get("digit_order", (0, 1, 2, 3)),
                            seg_map=spec.get("seg_map", TM1650Decoder.STANDARD_SEG_MAP),
                            hold_reads=spec.get("hold_reads", 1))
        keys = [(labels.get((ki, dig), f"{ki}-{dig}"), TM1650Decoder.key_code(ki, dig, pressed=False))
                for ki in range(1, spec.get("rows", 7) + 1) for dig in range(1, 5)]
        desc = ("TM1650 on " + (spec.get("bus") or f"SCL {spec['scl']} / SDA {spec['sda']}")
                + f", keys KI1-{spec.get('rows', 7)} × DIG1-4")
    return dec, keys, desc
