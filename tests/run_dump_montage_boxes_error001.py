#!/usr/bin/env python3
"""
The Montage boxes that draw the dialog "Error 001" of their maker's check of the original chip and
stay there: the Tiger O5 HD, the Galaxy HS1071, the Samtel 7100 HD and the board HMS050S2-C with the
software M2.89 (Sonata, chips/sonata.py).  That check is left alone.  Their front panel says " ON ";
OK ends the dialog in an assertion of the program (a `break`), which its own exception handler
reports on the console (Platform.guest_breaks).  The other Montage boxes are in
run_dump_montage_boxes.py.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

from box_regression import run_until
from front_panel import make_panel
from screen_regression import count_colours
from simulator import AliMipsSimulator, flash_size_for

CHECKED = ["TIGER O5 HD/TIGER O5 HD HS1032-6001-01(B).bin",
           "GALAXY HS1071/GALAXY AC DC 3G WIFI HS1071-H66-01(B).bin",
           "SAMTEL 7100 HD/SAMTEL 7100 HD HS1032 6001-01B.bin",
           "HMS050S2-C/HMS050S2-C demo_M2.89.bin"]

print("=== Regression Test: the Montage boxes bound to their chip draw \"Error 001\" ===")
failures = []


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


def start(dump):
    sim = AliMipsSimulator(rom_size=flash_size_for(dump), log_handler=lambda m: None)
    sim.setSPIDump(False)
    sim.setUartHandler(lambda c: None)
    panel, _buttons, _description = make_panel(dump, log_handler=lambda m: None)
    panel.dump_enabled = False
    sim.setGpioHandler(panel.on_gpio_write)
    sim.loadFile(dump)
    return sim, panel


for dump in CHECKED:
    name = dump.split("/")[0]
    sim, panel = start(dump)
    drawn = run_until(sim, 40, lambda: count_colours(sim.capture_screen()) >= 10)
    run_until(sim, 2)
    first = sim.capture_screen().copy()
    run_until(sim, 4)
    check(type(sim.chip).__name__ == "Sonata" and drawn and (sim.capture_screen() == first).all() and panel.get_display_text() == " ON ",
          f"{name}: its dialog is drawn after {sim._vtime() - 6:.0f} s and stays, the panel says {panel.get_display_text()!r}")
    console = []
    sim.setUartHandler(console.append)
    sim.press_key("OK")
    run_until(sim, 4)
    text = "".join(c if isinstance(c, str) else chr(c) for c in console)
    check("Breakpoint exception" in text, f"{name}: OK runs into the program's own assertion, and its exception handler reports it")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] the Montage boxes with their maker's check")
