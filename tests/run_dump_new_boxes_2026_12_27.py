#!/usr/bin/env python3
"""
Five boxes added on 2026-12-27, each booted until its first full screen, then one key:
the Getmecom HD-5 (the second MSD7816), the Samtel ST-2900 (M3329), a box with the
board M3510-ME140702-S14010 and the StarSat SR-2070HD (both M3510 / M3503 class,
revision B by their main code's "M3503 DVB-S") and the Neosat SX8888 HD (M3510C).
The StarSat's and the Neosat's firmwares block the remote outside their own boxes (checks
bound to the chip): the StarSat's key is the front panel's OK, the Neosat only has to draw
and stay on.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

from box_regression import check_boxes

# image, family, colours of its first full screen, limit (s of the firmware's time), key ("panel ...": a panel button)
BOXES = [("GETMECOM HD-5/GETMECOM HD-5 MSD7816-E2022-S1228.bin", "MSD7818", 25, 60, "MENU"),
         ("SAMTEL ST-2900/SAMTEL ST-2900 ZB-ALI3329-5815S-V1.1 5wire GD25Q80.bin", "M3329", 6, 60, "MENU"),
         ("ALI M3510-S14010/M3510-ME140702-S14010.abs", "M3503", 1000, 120, "DOWN"),
         ("STARSAT SR-2070HD/STARSAT SR-2070HD.abs", "M3503", 300, 120, "panel OK"),
         ("NEOSAT SX8888 HD/NEOSAT SX8888 HD ALI 3510C S15073.abs", "C3503", 500, 140, None)]

print("=== Regression Test: the boxes added on 2026-12-27 draw and take a key ===")
failures = check_boxes(BOXES)
if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] the boxes added on 2026-12-27")
