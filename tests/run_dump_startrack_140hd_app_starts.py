#!/usr/bin/env python3
"""
The Startrack 140 HD (ALi M3618, a DVB-S2 HD receiver with 4 MB SPI flash; the
M3801 family, chips/m3801.py, as it is) boots into its application: the
bootloader writes " ON " to the front panel's CH455 (SCL = GPIO 31, SDA = GPIO 9)
and unpacks the main code ("M3618 DVB-S", 2014-4-14) to 0x80000200; the
application, ALi's SDK 4.0 of February 2014, shows " on ", finds its ALi S3501
demodulator on SCB0 at I2C 0x33 and sets it up, shows "Strt" and then "noCH", for
there is no channel in this dump, and draws its HD main menu
(run_dump_startrack_140hd_capture_screen.py looks at that).
"""
import os
import sys
import time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

from front_panel import make_panel
from screen_regression import count_colours
from simulator import AliMipsSimulator, flash_size_for

DUMP = "STARTRACK 140 HD/StarTrack 140 HD M3618 V2018.abs"
LIMIT = 100_000_000             # (the menu is there after some 45 M instructions, a minute of the firmware's time)
SLICE = 1_000_000
MENU_COLOURS = 1000             # (the finished main menu has 1,333)

failures = []


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


print("=== Regression Test: Startrack 140 HD (ALi M3618) boots into its application ===")
uart, panel_texts = [], []
sim = AliMipsSimulator(rom_size=flash_size_for(DUMP), log_handler=lambda m: None)
sim.setSPIDump(False)
sim.setI2CDump(False)
panel, _, description = make_panel(DUMP, log_handler=lambda m: None)
panel.dump_enabled = False
sim.setGpioHandler(panel.on_gpio_write)
sim.setUartHandler(lambda c: uart.append(c if isinstance(c, str) else chr(c)))
sim.loadFile(DUMP)
sim.attach_tuner()

start, colours = time.time(), 0
while sim.instruction_count < LIMIT:
    before = sim.instruction_count
    sim.run(max_instructions=before + SLICE)
    text = panel.get_display_text()
    if text.strip() and panel_texts[-1:] != [text]:
        panel_texts.append(text)
    colours = count_colours(sim.capture_screen())
    if (panel_texts[-1:] == ["noCH"] and colours >= MENU_COLOURS) or sim.instruction_count <= before:
        break
console = "".join(uart)
print(f"Stopped after {sim.instruction_count / 1e6:.0f} M instructions, {sim._vtime():.1f} s of the firmware's time "
      f"({time.time() - start:.0f} s)")

check(type(sim.chip).__name__ == "M3801" and sim.chip.chip_id == 0x3811,
      f"detected as the M3801 family, chip ID 0x3811 (got {type(sim.chip).__name__}, 0x{sim.chip.chip_id:04X})")
check(any(target == 0x80000200 for _props, _source, target, _size in sim.lzma_decodes),
      "the bootloader unpacked the main code to 0x80000200")
for expected in ("MC: APP  init ok", "Libcore version 8.21.0@SDK4.0bd.8.21_20140212",
                 "Application version 1.0.0@SDK4.0bd.8.21_20140212"):
    check(expected in console, f"the console says {expected!r}")
check("reset nim failed" not in console, "the front end answers: no \"reset nim failed\" on the console")
check(panel_texts == [" ON ", " on ", "Strt", "noCH"], f"the front panel, {description}, showed {panel_texts}")
demod = sim.i2c_devices.get(0x33)
check(demod is not None and (demod.regs[0x29], demod.regs[0x2C]) == (0x84, 0x6C),
      "the driver set the S3501 up over SCB0 (its registers 0x29 and 0x2C)")
check(colours >= MENU_COLOURS and sim.ge_ops >= 20, f"the main menu is drawn ({colours} colours, {sim.ge_ops} GE commands)")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] Startrack 140 HD (ALi M3618) boots into its application")
