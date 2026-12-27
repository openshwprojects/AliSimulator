#!/usr/bin/env python3
"""
The Ferguson Ariva 53's front panel, an FD650K on two of the C3503's port pins
(ali/gpio_c3503.py): the digits go " On ", " on ", "Strt", "nenu" as on the Ariva 54 and
never "LnbP" (GPIO 30, the fault line of the LNB's supply, is pulled up), and the panel's
down key goes to the same line of the menu as the remote's.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import numpy as np

from box_regression import run_until
from front_panel import make_panel
from simulator import AliMipsSimulator, flash_size_for

DUMP = "A53_20190813_V1.33B7.abs"
failures = []


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


print("=== Regression Test: the Ariva 53's front panel ===")
sim = AliMipsSimulator(rom_size=flash_size_for(DUMP), log_handler=lambda m: None)
sim.setSPIDump(False)
sim.setUartHandler(lambda c: None)
panel, buttons, _description = make_panel(DUMP, log_handler=lambda m: None)
panel.dump_enabled = False
sim.setGpioHandler(panel.on_gpio_write)
sim.loadFile(DUMP)
sim.attach_tuner()
texts = []


def note():
    text = panel.get_display_text()
    if text.strip() and text not in texts:
        texts.append(text)
    return False


run_until(sim, 95, note)
check(texts[-1:] == ["nenu"] and " On " in texts and "LnbP" not in texts, f"the digits: {texts}")
screens = [sim.capture_screen().copy()]
for press in (lambda: panel.press_key(dict(buttons)["\u25bc"]), lambda: sim.press_key("UP"), lambda: sim.press_key("DOWN")):
    press()
    run_until(sim, 4)
    screens.append(sim.capture_screen().copy())
start, by_panel, up, by_remote = screens
moved = np.count_nonzero((start != by_panel).any(-1))
check(moved > 1000, f"the panel's down key moves the menu ({moved} pixels)")
check(not np.array_equal(by_panel, up) and np.array_equal(by_panel, by_remote),
      "after the remote's UP (round to the last line) its DOWN gives the same screen as the panel's key")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] Ariva 53 front panel")
