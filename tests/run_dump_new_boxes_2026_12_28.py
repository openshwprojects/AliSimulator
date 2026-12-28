#!/usr/bin/env python3
"""
Eight ALi boxes added on 2026-12-28, each booted until its first full screen.  Six take a key of
the front panel and one of the remote: the Echolink EL-7110 HD, Neosat 555HD (the same program) and
Startrack 2300 HD (M3601S class: they need the chip ID 0x3603 and the MAX9670, as the GSR-GN410
does) and the Echolink EL-9111 Gold, Echostar ES-9090 and Galaxy 1000HD (M3105D).  The Startrack
5500 HD and ST-6100 (C3503C) draw, but compare the chip's encrypted ID with the original box's in
the OTP memory: their panel says "boot" and they drop every key.  That is their maker's protection,
and it is left alone.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

from box_regression import check_boxes, run_until
from front_panel import make_panel
from screen_regression import count_colours
from simulator import AliMipsSimulator, flash_size_for

BOXES = [("ECHOLINK EL-7110 HD/Echolink EL-7110 HD M3510 V1.0.abs", "M3602", 60, 55, "panel MENU, DOWN"),
         ("NEOSAT 555HD/Neosat 555HD ALI3601S-AV012.abs", "M3602", 60, 55, "panel ▼, OK"),
         ("STARTRACK 2300 HD/Startrack 2300 HD 3601S AV012-S 1239.bin", "M3602", 60, 55, "panel MENU, DOWN"),
         ("ECHOLINK EL-9111 GOLD/Echolink EL-9111 Gold M3105D-AV2012 MPEG4.abs", "M3329", 60, 30, "panel MENU, DOWN"),
         ("ECHOSTAR ES-9090/Echostar ES-9090 and SR-888 mpeg4.abs", "M3329", 60, 30, "panel MENU, DOWN"),
         ("GALAXY 1000HD/Galaxy 1000HD GSR-GN427-v2.0.bin", "M3329", 60, 30, "panel MENU, DOWN")]
LOCKED = [("STARTRACK 5500 HD/Startrack 5500 HD ALI3510.abs", 1000, 95),
          ("STARTRACK ST-6100/Startrack ST-6100 ALI3510C HW102.02.013.abs", 1000, 110)]

print("=== Regression Test: eight ALi boxes added on 2026-12-28 draw, six take keys ===")
failures = check_boxes(BOXES)
for dump, colours, limit in LOCKED:
    name = dump.split("/")[0]
    sim = AliMipsSimulator(rom_size=flash_size_for(dump), log_handler=lambda m: None)
    sim.setSPIDump(False)
    sim.setUartHandler(lambda c: None)
    panel, _buttons, _description = make_panel(dump, log_handler=lambda m: None)
    panel.dump_enabled = False
    sim.setGpioHandler(panel.on_gpio_write)
    sim.loadFile(dump)
    sim.attach_tuner()
    drawn = run_until(sim, limit, lambda: count_colours(sim.capture_screen()) >= colours)
    ok = type(sim.chip).__name__ == "C3503" and drawn and panel.get_display_text() == "boot"
    text = f"{name}: drawn after {sim._vtime():.0f} s of the firmware's time, the panel says {panel.get_display_text()!r}: its maker's check"
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)
if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] eight boxes of 2026-12-28")
