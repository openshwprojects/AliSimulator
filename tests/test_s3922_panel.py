"""
The GTMedia V8 UHD's front panel (front_panel.py, tm1628_decoder.py), without a
firmware boot: a TM1629 with four 16-segment digits and three keys.

  font - every character of the firmware's two fonts, read from the image (the
         bootloader's and the main code's), shows as itself, or as the one that
         7 segments cannot tell from it ("5" as "S", "K" as "H", "V" as "U")
  keys - the panel's named keys give the words of the firmware's own key table,
         with the panel codes that its Factory Test Page calls DOWN, UP and POWER
  bus  - a guest program on an S3922 image drives the chip's CLK / DIO / STB on
         GPIO 181 / 180 / 186: the digits it sends show, and the 32 key bits it
         clocks in are the pressed key's word while the key is held, then 0
"""
import os
import struct
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import report_artifacts
from mips_asm import MAIN, NOP, S0, S1, T1, b, li, load, lw, sw
from uc_const import UC_MIPS_REG_PC

from chips.base import maincode
from chips.s3922 import head_record
from front_panel import make_panel
from simulator import AliMipsSimulator, default_engine, flash_size_for, resolve_dump

DUMP = "GTMEDIA V8 UHD/GTMedia_V8UHD_V248_20231110.bin"
MAIN_CODE = 0x80000200                                  # where the bootloader unpacks maincode
BOOT_FONT, MAIN_FONT, KEY_TABLE = 0x81E559C4, 0x80FB529C, 0x80FB53F0
LOOKS = dict(zip("05BDGgKkMmQqVvWwZz", "OS8O69HHNn99UuUu22"))   # what 7 segments make of these; the rest show as themselves
SIGNS = {".": 0x20, ":": 0x20, "*": 0x7F}               # drawn as the upper left segment alone, and as all of them
NO_LOOK = "&"
ok = True


def check(cond, msg):
    global ok
    print(("  [PASS] " if cond else "  [FAIL] ") + msg)
    ok &= bool(cond)


def font(code, address):
    """The (character, digit word) pairs of a font: halfwords, up to one that is no character."""
    pairs = []
    while True:
        ch, digit = struct.unpack_from("<2H", code, address + 4 * len(pairs))
        if not 0x20 <= ch < 0x7F:
            return pairs
        pairs.append((chr(ch), digit))


print("=== Test: the GTMedia V8 UHD's front panel ===")
with open(resolve_dump(DUMP), "rb") as f:
    image = f.read()
boot_at, boot_ram, _size = head_record(image)
main_code = maincode(image)
panel, keys, desc = make_panel(DUMP, log_handler=lambda m: None)
panel.dump_enabled = False
print(f"front panel: {desc}")

# -- font
fonts = {}
for name, code, address, count in (("bootloader", image, BOOT_FONT - boot_ram + boot_at, 57),
                                   ("main code", main_code, MAIN_FONT - MAIN_CODE, 67)):
    pairs = fonts[name] = font(code, address)
    shown, wrong = [], []
    for ch, digit in pairs:
        panel.ram[2:4] = digit & 0xFF, digit >> 8       # the first digit's word
        text = panel.get_display_text()[0]
        shown.append(text)
        if ch in SIGNS:
            good = panel.digits[0] == SIGNS[ch]
        else:
            good = ch in NO_LOOK or text.lower() == LOOKS.get(ch, ch).lower()
        if not good:
            wrong.append(f"{ch!r} (0x{digit:04X}) as {text!r}")
    check(len(pairs) == count and not wrong, f"the {name}'s {len(pairs)} characters show as themselves"
          + (f", but {', '.join(wrong)}" if wrong else f": {''.join(shown)}"))
panel.ram[2:4] = 0, 0

# -- keys
table = dict(struct.unpack_from("<2I", main_code, KEY_TABLE - MAIN_CODE + 8 * i) for i in range(4))
named = {label: code for label, code in keys if not label[0].isdigit()}
check({label: table.get(1 << code) for label, code in named.items()}
      == {"▼": 0xFFFF005C, "▲": 0xFFFF0054, "PWR": 0xFFFF0044} and table.get(0) == 0xFFFFFFFF and len(table) == 4,
      f"the {len(named)} named keys ({', '.join(named)}) are the ones of the firmware's key table")
check(len({code for _label, code in keys}) == len(keys) == 21, f"beside the chip's other positions, each once ({len(keys)})")
check(panel.hold_reads >= 2, f"a press lasts {panel.hold_reads} reads: the firmware takes a key at its second equal one")

# -- bus: bank 5 of the GPIOs, bits 21 / 20 / 26
BANK, DIR, DO, DI = 0xB808D220, 0x10, 0x14, 0x18
CLK, DIO, STB = 1 << 21, 1 << 20, 1 << 26
LOG, KEY_PROGRAM = 0x80480000, MAIN + 0x10000


def pins(clk, dio, stb=0):
    return li(T1, CLK * clk | DIO * dio | STB * stb) + [sw(T1, DO, S0)]


def send(*frame):
    """STB low, then the bytes, LSB first, each bit on DIO before CLK rises."""
    code = pins(1, 1)
    for byte in frame:
        for i in range(8):
            code += pins(0, byte >> i & 1) + pins(1, byte >> i & 1)
    return code


def run_program(at):
    """Run a loaded program to the `b .` that ends it."""
    end = at + 4 * (lengths[at] - 2)
    sim.mu.reg_write(UC_MIPS_REG_PC, at)
    for _ in range(200):
        sim.run(max_instructions=sim.instruction_count + 1000)
        if sim.mu.reg_read(UC_MIPS_REG_PC) & 0xFFFFFFFE in (end, end + 4):
            return
    raise RuntimeError("the guest program did not come to its end")


def read_keys():
    """What the guest reads from the chip: the 32 key bits as the firmware's driver puts them together."""
    run_program(KEY_PROGRAM)
    bits = struct.unpack("<32I", bytes(sim.mu.mem_read(LOG, 128)))
    return sum((v & DIO and 1) << i for i, v in enumerate(bits))


words = dict(fonts["main code"])
ram = [byte for ch in " Strt" for byte in (words[ch] & 0xFF, words[ch] >> 8)]          # a word per digit, from RAM 2
begin = li(S0, BANK) + li(S1, LOG) + li(T1, CLK | DIO | STB) + [sw(T1, DIR, S0)] + pins(1, 1, 1)
show = begin
for frame in ((0x40,), (0xC0, *ram), (0x8F,)):          # write with auto-increment; the display RAM; on, brightness 7
    show = show + send(*frame) + pins(1, 1, 1)
read = begin + send(0x42) + li(T1, CLK | STB) + [sw(T1, DIR, S0)]                       # DIO becomes an input
for i in range(32):
    read += pins(0, 0) + [lw(T1, DI, S0), sw(T1, 4 * i, S1)] + pins(1, 0)
read += li(T1, CLK | DIO | STB) + [sw(T1, DIR, S0)] + pins(1, 1, 1)

sim = AliMipsSimulator(rom_size=flash_size_for(DUMP), log_handler=lambda m: None)
sim.setSPIDump(False)
sim.setI2CDump(False)
sim.setGpioHandler(panel.on_gpio_write)
sim.loadFile(DUMP)
lengths = {}
for at, program in ((MAIN, show), (KEY_PROGRAM, read)):
    load(sim, program + [b(-1), NOP], at=at)
    lengths[at] = len(program) + 2
run_program(MAIN)
check(panel.get_display_text() == "Strt" and panel.display_on and panel.brightness == 7,
      f"the guest's frames show [{panel.get_display_text()}]")
report_artifacts.panel(panel.digits, "the digits the guest program sends", panel.get_display_text())
check((panel.native is not None) == (default_engine() == "cpp"),
      f"the {'core' if panel.native is not None else 'Python decoder'} follows the bus")
check(read_keys() == 0, "no key: the guest reads 0")
answered = 1
for hold in (None, 1):                                  # as the panel's own press, and as the caller says
    held = panel.hold_reads if hold is None else hold
    for label, code in named.items():
        panel.press_key(code) if hold is None else panel.press_key(code, hold_reads=hold)
        got = [read_keys() for _ in range(held + 2)]
        answered += held + 2
        check(got == [1 << code] * held + [0, 0], f"{label} for {held} reads: {', '.join(f'0x{v:X}' for v in got)}")
check(panel.get_display_text() == "Strt" and panel.key_reads_answered == answered,
      f"{panel.key_reads_answered} key reads answered, the digits still show [{panel.get_display_text()}]")

print(f"\n[{'PASS' if ok else 'FAIL'}] the GTMedia V8 UHD's front panel")
sys.exit(0 if ok else 1)