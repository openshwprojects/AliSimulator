#!/usr/bin/env python3
"""
Seven more boxes added on 2026-12-27, each booted until its first full screen, then a key
of the front panel and one of the remote: the Newmax NM-771 (MStar Kronus, a panel of two shift
registers: shift_panel.py), the Nate 666HD (M3503, its tuner on a bit-banged bus), the Fortec
Star 555HD Plus and 2200HD and the board S-HN4801 (M3503, revision B), the board S-HN4907
(C3503, whose "cboot" loader keeps the main code's CRC; without its M3031 tuner neither
S-HN box draws) and the board GSR-GN410 (M3602 family with the chip ID 0x3603, which asks
its SCART switch, a MAX9670: board_chips.py).
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

from box_regression import check_boxes

BOXES = [("NATE 666HD/NATE 666HD DZ03-2AHS63.abs", "M3503", 100, 90, "panel MENU, DOWN"),
         ("FORTECSTAR 555HD PLUS/FORTECSTAR 555HD Plus ALI3510-S13148.abs", "M3503", 100, 90, "panel OK, DOWN"),
         ("FORTEC STAR 2200HD/FORTEC STAR 2200HD GSR-GN462-V2.0.abs", "M3503", 100, 100, "MENU"),
         ("S-HN4801/S-HN4801-V2.0.abs", "M3503", 100, 80, "panel MENU, DOWN"),
         ("S-HN4907/S-HN4907-V1.0.abs", "C3503", 60, 120, "MENU"),
         ("GSR-GN410/GSR-GN410-V1.4.bin", "M3602", 60, 70, "panel MENU, DOWN"),
         ("NEWMAX NM-771/NEWMAX NM-771 HD USB PVR HMS160S7.bin", "MSD7818", 15, 60, "panel MENU, DOWN")]

print("=== Regression Test: seven boxes added on 2026-12-27 draw and take a key ===")
failures = check_boxes(BOXES)
if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] seven boxes added on 2026-12-27")
