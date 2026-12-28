#!/usr/bin/env python3
"""
The boxes with a Montage "Sonata" chip (chips/sonata.py, montage/) or the "Warriors" before
it (chips/warriors.py), added on 2026-12-28.  The Icone i1515HD, the OK Sony, the Samtel
HS1024-3001 and the Startrack 7700 HD (these two the Warriors) draw their first screen and take
keys of the remote and of the front panel; the last three are switched off with POWER, stay off at
any other key and start again, the Samtel with its front panel's POWER, the Startrack on the
channel it was left on.  The Tiger O5 HD, the Galaxy HS1071 and the Samtel 7100 HD draw the dialog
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
SAMTEL = "SAMTEL HS1024-3001/SAMTEL HS1024-3001.bin"
STARTRACK = "STARTRACK 7700 HD HS1024-3001/StarTrack_7700_HD_HS1024_30001.bin"
BOXES = [("ICONE I1515HD/ICONE_i1515HD CHIP HMS050S2-C.bin", "Sonata", 100, 40, "RIGHT, panel OK, EXIT"),
         (OKSONY, "Sonata", 40, 40, "MENU, DOWN, panel OK"),
         (SAMTEL, "Warriors", 100, 40, "DOWN, OK, panel MENU, LEFT, panel OK"),
         (STARTRACK, "Warriors", 100, 40, "OK, EXIT, MENU, panel ▼, panel OK")]
CHECKED = ["TIGER O5 HD/TIGER O5 HD HS1032-6001-01(B).bin",
           "GALAXY HS1071/GALAXY AC DC 3G WIFI HS1071-H66-01(B).bin",
           "SAMTEL 7100 HD/SAMTEL 7100 HD HS1032 6001-01B.bin"]

print("=== Regression Test: the Montage boxes draw, take keys and switch off and on ===")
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

for name, dump, colours, ready, wakes in (("OK SONY", OKSONY, 40, 16, "POWER"), ("SAMTEL HS1024", SAMTEL, 100, 26, "the panel's PWR"),
                                         ("STARTRACK 7700 HD", STARTRACK, 100, 26, "POWER")):
    sim, panel, buttons = start(dump)
    run_until(sim, ready)
    if dump == STARTRACK:
        panel.press_key(buttons["▼"])         # from channel 0003, which the dump starts on
        run_until(sim, 3)
    shown = panel.get_display_text()
    sim.press_key("POWER")
    off = run_until(sim, 10, lambda: sim.platform.in_standby(sim))
    run_until(sim, 0.5)
    check(off and not sim.capture_screen().any(), f"{name}: POWER switches it off from {shown!r}, the picture is black, the panel says {panel.get_display_text()!r}")
    sim.press_key("MENU")
    run_until(sim, 1)
    asleep = not sim.standby.wake
    if wakes == "POWER":
        sim.press_key("POWER")
    else:
        panel.press_key(buttons["PWR"])
    run_until(sim, 1)
    check(asleep and sim.standby.wake, f"{name}: MENU leaves it off, {wakes} wakes it")
    sim.loadFile(dump, kept=sim.standby.kept())
    check(run_until(sim, 40, lambda: count_colours(sim.capture_screen()) >= colours) and not run_until(sim, 3, lambda: sim.platform.in_standby(sim)),
          f"{name}: it draws again and stays on")
    if dump == STARTRACK:
        check(shown == panel.get_display_text() == "OOO2", f"{name}: on the channel it was left on ({panel.get_display_text()!r})")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] the Montage boxes")
