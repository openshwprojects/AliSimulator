#!/usr/bin/env python3
"""
The boxes with a Montage "Sonata" chip (chips/sonata.py, montage/), added on 2026-12-28.
The Icone i1515HD and the OK Sony draw their first screen and take keys of the remote and
of the front panel; the OK Sony is switched off with POWER, stays off at any other key and
starts again.  The Tiger O5 HD, the Galaxy HS1071 and the Samtel 7100 HD draw the dialog
"Error 001" of their maker's check of the original chip and stay there: that check is
left alone.  Their front panel says " ON ".
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import numpy as np

from box_regression import check_boxes, run_until
from front_panel import make_panel
from screen_regression import count_colours
from simulator import AliMipsSimulator, flash_size_for

OKSONY = "OK SONY HMS050S2-C/OK SONY make.believe HMS050S2-C.bin"
BOXES = [("ICONE I1515HD/ICONE_i1515HD CHIP HMS050S2-C.bin", "Sonata", 100, 40, "RIGHT, panel OK, EXIT"),
         (OKSONY, "Sonata", 40, 40, "MENU, DOWN, panel OK")]
CHECKED = ["TIGER O5 HD/TIGER O5 HD HS1032-6001-01(B).bin",
           "GALAXY HS1071/GALAXY AC DC 3G WIFI HS1071-H66-01(B).bin",
           "SAMTEL 7100 HD/SAMTEL 7100 HD HS1032 6001-01B.bin"]

print("=== Regression Test: the Montage Sonata boxes draw, take keys and switch off and on ===")
failures = check_boxes(BOXES)


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


def start(dump):
    sim = AliMipsSimulator(rom_size=flash_size_for(dump), log_handler=lambda m: None)
    sim.setSPIDump(False)
    sim.setUartHandler(lambda c: None)
    panel, buttons, _description = make_panel(dump, log_handler=lambda m: None)
    panel.dump_enabled = False
    sim.setGpioHandler(panel.on_gpio_write)
    sim.loadFile(dump)
    return sim, panel, dict(buttons)


for dump in CHECKED:
    name = dump.split("/")[0]
    sim, panel, _buttons = start(dump)
    drawn = run_until(sim, 40, lambda: count_colours(sim.capture_screen()) >= 10)
    run_until(sim, 2)
    first = sim.capture_screen().copy()
    run_until(sim, 4)
    check(type(sim.chip).__name__ == "Sonata" and drawn and (sim.capture_screen() == first).all() and panel.get_display_text() == " ON ",
          f"{name}: its dialog is drawn after {sim._vtime() - 6:.0f} s and stays, the panel says {panel.get_display_text()!r}")

sim, panel, buttons = start(OKSONY)
run_until(sim, 16)
channel = panel.get_display_text()
sim.press_key("POWER")
off = run_until(sim, 10, lambda: sim.platform.in_standby(sim))
run_until(sim, 0.5)
check(off and not sim.capture_screen().any(), f"OK SONY: POWER switches it off from channel {channel!r}, the picture is black, the panel says {panel.get_display_text()!r}")
sim.press_key("MENU")
run_until(sim, 1)
asleep = not sim.standby.wake
sim.press_key("POWER")
run_until(sim, 1)
check(asleep and sim.standby.wake, "OK SONY: MENU leaves it off, POWER wakes it")
sim.loadFile(OKSONY, kept=sim.standby.kept())
check(run_until(sim, 40, lambda: count_colours(sim.capture_screen()) >= 40) and not sim.platform.in_standby(sim), "OK SONY: it draws again")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] the Montage Sonata boxes")
