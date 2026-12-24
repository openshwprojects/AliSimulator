#!/usr/bin/env python3
"""
The Startrack SR-150's 2 MB serial-flash dump (ALi M3105D, chips/m3329.py) runs its
bootloader, starts its application and stops at the application's first step: a
check of the maker's own.

The bootloader "DMB01---1.0.0" shows "  ON" on the front panel's FD650K over GPIO 9
/ 10 -- other pins than the other M3105 boxes' -- and unpacks the main code to
0x80000200.  The application prints its versions, sends a random number to a chip on
the board over GPIO 12, 13 and 15, and compares what it reads back until it is right,
printing "Readdata = " each time.  That chip is the maker's copy protection: it is not
in the dump and the simulator does not make up an answer, so the pin the chip would
drive stays as it is, the firmware reads 0 for ever and there is no picture.  The test
holds the simulator to that, and to everything before it.
"""
import os
import re
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

from front_panel import make_panel
from screen_regression import count_colours
from simulator import AliMipsSimulator, flash_size_for

DUMP = "STARTRACK SR-150/EL 999 MPEG4 ALi m3105D.bin"
CHIP_WORD = 0x31010006
GPIO_OUT, GPIO_DIR = 0xB8000054, 0xB8000058         # bank 0: the levels of the output pins, and which pins are outputs
CLOCK, ANSWER = 12, 13
LIMIT, SLICE = 40_000_000, 500_000                  # instructions; the check starts at about 6 M
ASKED = 60                                          # so many answers to see

failures = []


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


print("=== Regression Test: the Startrack SR-150 starts its application and stops at its maker's check ===")
uart, texts, clocks = [], [], []
sim = AliMipsSimulator(rom_size=flash_size_for(DUMP), log_handler=lambda m: None)
sim.setSPIDump(False)
sim.setI2CDump(False)
sim.setUartHandler(lambda c: uart.append(c if isinstance(c, str) else chr(c)))
panel, _buttons, panel_desc = make_panel(DUMP, log_handler=lambda m: None)
panel.dump_enabled = False
level = [1]


def on_gpio(address, size, value):
    """The panel's bus, and the edges of the check's clock."""
    if address == GPIO_OUT and size == 4 and (value >> CLOCK & 1) != level[0]:
        level[0] ^= 1
        clocks.append(sim.instruction_count)
    return panel.on_gpio_write(address, size, value)


sim.setGpioHandler(on_gpio)
sim.loadFile(DUMP)
sim.attach_tuner()
word = lambda a: int.from_bytes(sim.peek(a, 4), "little")   # noqa: E731
got_word = word(0xB8000000)
reads = []                          # how often it has asked, at the end of each slice
while sim.instruction_count < LIMIT and (not reads or reads[-1] < ASKED):
    before = sim.instruction_count
    sim.run(max_instructions=before + SLICE)
    text = panel.get_display_text()
    if text.strip() and texts[-1:] != [text]:
        texts.append(text)
    reads.append("".join(uart).count("Readdata = "))
    if sim.instruction_count <= before:
        break
console = "".join(uart)
print(f"stopped after {sim.instruction_count / 1e6:.1f} M instructions ({sim._vtime():.1f} s of the firmware's time)")
for line in [x for x in console.splitlines() if x.strip()][:7]:
    print(f"  console: {line[:150]}")

check(type(sim.chip).__name__ == "M3329" and got_word == CHIP_WORD,
      f"an M3329-family image whose chip word reads 0x{CHIP_WORD:08X} (got {type(sim.chip).__name__}, 0x{got_word:08X})")
check(sim.chip.flash is None, "its flash is a serial one")
targets = [target for _pc, _source, target, _size in sim.lzma_decodes]
check(0x80000200 in targets, f"the bootloader unpacks the main code to 0x80000200 ({', '.join(f'0x{t:08X}' for t in targets)})")
check(texts == ["  ON"], f"the front panel ({panel_desc}) shows '  ON' (got {texts})")
for want in ("MC: APP  init ok", "Libcore version 6.10.0@SDK4.0ab.6.10_20120723", "Application version 1.0.0@SDK4.0ab.6.0_GLS_T_20111008",
             "Random = "):
    check(want in console, f"the console says {want!r}")

answers = re.findall(r"Readdata = ([0-9a-fA-F]+)", console)     # (one after the other, with nothing between them)
check(len(answers) >= ASKED - 1 and set(answers) == {"0"},
      f"the application has read the chip's answer {len(answers)} times: always {sorted(set(answers))}")
check(all(b >= a for a, b in zip(reads, reads[1:])) and reads[-1] > reads[-4], f"and goes on asking ({reads[-6:]} times, "
                                                                               f"every {SLICE // 1000}k instructions)")
direction = word(GPIO_DIR)
check(direction >> CLOCK & 1 and not direction >> ANSWER & 1 and len(clocks) > 1000,
      f"it drives GPIO {CLOCK} ({len(clocks)} edges) and leaves GPIO {ANSWER}, the answer's pin, an input: nothing on this board drives that")
colours = count_colours(sim.capture_screen())
check(colours == 1, f"there is no picture ({colours} colour(s))")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] the Startrack SR-150 starts its application and stops at its maker's check")
sys.exit(0)
