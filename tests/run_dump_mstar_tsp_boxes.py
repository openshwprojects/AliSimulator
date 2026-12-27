#!/usr/bin/env python3
"""
The four MStar MSD7818 boxes of 2011 whose applications waited in TSP_Init for ever --
Overmax OV-TN06, Maximum T-105 FTA, jTab FS-815T and Elpio tc'eq HD2618N -- start the
transport-stream processor (mstar/tsp.py: its program loaded, its CPU answering), draw
their installation wizard and move in it with DOWN on their own remote.  The jTab also
writes a word just past the DRAM (msd7818.BEYOND_DRAM), which stopped the simulator.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import numpy as np

from screen_regression import count_colours
from simulator import AliMipsSimulator, flash_size_for

BOXES = {"Overmax OV-TN06": "OVERMAX OV-TN06/usb_upgrade_app.bin",
         "Maximum T-105 FTA": "MAXIMUM T-105 FTA/usb_upgrade_all_flash.bin",
         "jTab FS-815T": "JTAB FS-815T/usb_JTAB-2_upgrade_all_flash.bin",
         "Elpio tc'eq HD2618N": "ELPIO TCEQ HD2618N/usb_upgrade_all_flash.bin"}
WIZARD_COLOURS, LIMIT_S = 100, 90       # (the wizards have 122 to 129; they are there after 22 to 42 s)
failures = []


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


def run_until(sim, seconds, condition=lambda: False):
    until = sim._vtime() + seconds
    while sim._vtime() < until:
        sim.run(max_instructions=sim.instruction_count + 1_000_000)
        if condition():
            return True
    return False


print("=== Regression Test: the MStar boxes of 2011 start their transport-stream processor and draw ===")
for name, dump in BOXES.items():
    sim = AliMipsSimulator(rom_size=flash_size_for(dump), log_handler=lambda m: None)
    sim.setSPIDump(False)
    sim.setUartHandler(lambda c: None)
    sim.loadFile(dump)
    drawn = run_until(sim, LIMIT_S, lambda: count_colours(sim.capture_screen()) >= WIZARD_COLOURS)
    check(drawn, f"{name}: the wizard is drawn after {sim._vtime():.0f} s of the firmware's time")
    check(sim.mstar_tsp.program and sim.mstar_tsp.commands > 0 and len(sim.mstar_tsp.filters) >= 700,
          f"{name}: the TSP has its program, {sim.mstar_tsp.commands} commands and {len(sim.mstar_tsp.filters)} filter words")
    if not drawn:
        continue
    run_until(sim, 5)
    before = sim.capture_screen().copy()
    sim.press_key("DOWN")
    moved = run_until(sim, 5, lambda: np.count_nonzero((sim.capture_screen() != before).any(-1)) > 2000)
    check(moved, f"{name}: DOWN moves the highlight")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] MStar boxes of 2011")
