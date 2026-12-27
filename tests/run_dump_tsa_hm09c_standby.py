#!/usr/bin/env python3
"""
The TSA HM09C (ALi M3329C, a DVB-S receiver of 2010 with 2 MB SPI flash,
chips/m3329.py): its dump was taken in standby.  The application starts, finds that
and jumps into the bootloader's standby loop with a dark screen.  POWER on the remote
has to start it again: the application's key table holds only the keys' commands, and
its customer code cannot be read off the application's $gp while the bootloader runs,
so it comes from the bootloader's own wake codes (M3329._find_ir_usr_code).  Then the
box is on its first channel, MENU opens the main menu, and POWER switches it off.
"""
import os
import sys
import time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

from screen_regression import count_colours
from simulator import AliMipsSimulator, flash_size_for

DUMP = "TSA HM09C/TSA M3329C HM09C V1.3 100109 2MB Flash.BIN"
SLICE = 500_000
BANNER_COLOURS, MENU_COLOURS = 100, 150     # (the banner has 135, the main menu 183)

failures = []


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


print("=== Regression Test: TSA HM09C (ALi M3329C) wakes from standby with POWER ===")
start = time.time()
sim = AliMipsSimulator(rom_size=flash_size_for(DUMP), log_handler=lambda m: None)
sim.setSPIDump(False)
sim.setUartHandler(lambda c: None)
sim.loadFile(DUMP)


def run_until(condition, seconds):
    """Run for `seconds` of the firmware's time at most; whether the condition came true."""
    until = sim._vtime() + seconds
    while sim._vtime() < until:
        sim.run(max_instructions=sim.instruction_count + SLICE)
        if condition():
            return True
    return False


def colours():
    return count_colours(sim.capture_screen())


check(type(sim.chip).__name__ == "M3329" and sim.chip.chip_id == 0x3101,
      f"detected as the M3329 family, chip ID 0x3101 (got {type(sim.chip).__name__}, 0x{sim.chip.chip_id:04X})")
check(run_until(lambda: sim.platform.in_standby(sim), 60), f"the bootloader waits in standby ({sim._vtime():.0f} s)")
check(colours() == 1, "the screen is dark")
frame = sim.key_frame("POWER")
check(frame == (0x01, 0x00, 0xFE), f"POWER is the frame of the wake code 0x807F00FF (got {frame})")
sim.press_key("POWER")
check(run_until(lambda: colours() >= BANNER_COLOURS, 60), f"POWER starts the box: the banner is drawn ({sim._vtime():.0f} s)")
run_until(lambda: False, 8)
sim.press_key("MENU")
check(run_until(lambda: colours() >= MENU_COLOURS, 10), f"MENU opens the main menu ({colours()} colours)")
sim.press_key("POWER")
check(run_until(lambda: sim.platform.in_standby(sim), 40) and colours() == 1, "POWER switches it off again")
print(f"{sim._vtime():.0f} s of the firmware's time in {time.time() - start:.0f} s")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] TSA HM09C (ALi M3329C) wakes from standby with POWER")
