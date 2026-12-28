#!/usr/bin/env python3
"""
The boxes with a Sunplus SPHE1506 chip (chips/sphe1506.py, sunplus/), added on 2026-12-28:
all four show their maker's picture (a JPEG file, on the video plane), then their first window over
it, and take the remote's keys, the Startrack and the Telezone
those of their front panel's FD650 as well.  These two and the Zipper, whose one button is
POWER, are switched off, stay off at another key and start again.  The Senator stops at its
maker's "Your Device is invalid!" (an identity check, left alone): MENU opens its main menu all
the same, POWER does nothing there.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

from box_regression import check_boxes, run_until
from front_panel import make_panel
from screen_regression import count_colours
from simulator import AliMipsSimulator, flash_size_for
from sunplus.display import PLANES

ZIPPER = "ECHOLINK ZIPPER 2000/Echolink Zipper 2000 HSP06C0S4-B.bin"
TELEZONE = "TELEZONE TZ662/Telezone TZ662 AO-S06F ML501 V1.1.bin"
STARTRACK = "STARTRACK 6200/Startrack 6200 KDP1100HD A15056.bin"


def window(sim):
    """Whether a window lies over the picture."""
    regions = [r for plane in PLANES for r in sim.sunplus_display.regions(plane)]
    return sim.sunplus_display.video() is not None and sum(r['w'] * r['h'] for r in regions) > 100_000


BOXES = [(ZIPPER, "SPHE1506", window, 60, "MENU, DOWN"),
         (TELEZONE, "SPHE1506", window, 80, "MENU, panel ▼, panel OK"),
         (STARTRACK, "SPHE1506", window, 80, "DOWN, panel ▼, panel OK"),
         ("SENATOR 9900/Senator 9900 Super Gold.bin", "SPHE1506", window, 140, "MENU")]

print("=== Regression Test: the Sunplus boxes draw, take keys and switch off and on ===")
failures = check_boxes(BOXES)


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


for name, dump, by, wakes in (("ZIPPER 2000", ZIPPER, "the panel's PWR", "POWER"),
                              ("TELEZONE TZ662", TELEZONE, "POWER", "the panel's PWR"),
                              ("STARTRACK 6200", STARTRACK, "the panel's PWR", "POWER")):
    sim = AliMipsSimulator(rom_size=flash_size_for(dump), log_handler=lambda m: None)
    sim.setSPIDump(False)
    sim.setUartHandler(lambda c: None)
    panel, buttons, _description = make_panel(dump, log_handler=lambda m: None)
    panel.dump_enabled = False
    sim.setGpioHandler(panel.on_gpio_write)
    sim.loadFile(dump)

    def power(how):
        if how == "POWER":
            sim.press_key("POWER")
        else:
            panel.press_key(dict(buttons)["PWR"])

    pictures = set()
    drawn = run_until(sim, 80, lambda: window(sim) or pictures.add(count_colours(sim.capture_screen())))
    check(max(pictures) > 10_000, f"{name}: its maker's picture, of {max(pictures)} colours")
    run_until(sim, 5)
    shown = panel.get_display_text()
    power(by)
    off = run_until(sim, 10, lambda: sim.platform.in_standby(sim))
    run_until(sim, 1)
    check(drawn and off and not sim.capture_screen().any(),
          f"{name}: {by} switches it off from {shown!r}, the picture is black, the panel says {panel.get_display_text()!r}")
    sim.press_key("MENU")
    run_until(sim, 1)
    asleep = not sim.standby.wake
    power(wakes)
    run_until(sim, 1)
    check(asleep and sim.standby.wake, f"{name}: MENU leaves it off, {wakes} wakes it")
    sim.loadFile(dump, kept=sim.standby.kept())
    check(run_until(sim, 80, lambda: window(sim)) and not run_until(sim, 3, lambda: sim.platform.in_standby(sim)),
          f"{name}: it draws again and stays on")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] the Sunplus boxes")
