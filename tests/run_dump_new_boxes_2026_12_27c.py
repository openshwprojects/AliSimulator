#!/usr/bin/env python3
"""
Nine more boxes added on 2026-12-27, each booted until its first full screen, then a key
of the front panel and one of the remote: the Stargold 1050HD (M3618), the Stargold SG-1700HD, Tiger 7110 Plus and
Starmax 3000 Spark (M3503, one application with three settings), the Neosat NS-8100 and
Vizio 999HD (M3503), the Rosvania S-HN4905 (C3503, its panel on the port pins of
ali/gpio_c3503.py; the S-HN4907's, found with it, is pressed here too), the Echolink EL-999
Ultra Plus (M3105) and the SR 2013 HD (M3601S with the chip ID 0x3603).
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

from box_regression import check_boxes

BOXES = [("STARGOLD 1050HD/STARGOLD 1050HD S_GN426-V3.0.bin", "M3801", 60, 75, "panel MENU, DOWN"),
         ("STARGOLD SG-1700HD/STARGOLD SG-1700HD ALI3510A.bin", "M3503", 60, 95, "panel MENU, DOWN"),
         ("TIGER 7110 PLUS/TIGER 7110 PLUS PM25LQ032.bin", "M3503", 60, 95, "panel MENU, DOWN"),
         ("STARMAX 3000 SPARK/STARMAX 3000 SPARK ALI3510A-S14064.bin", "M3503", 60, 95, "panel ▼, DOWN"),
         ("ROSVANIA S-HN4905/ROSVANIA S-HN4905-V3.0.bin", "C3503", 60, 100, "panel OK, DOWN"),
         ("S-HN4907/S-HN4907-V1.0.abs", "C3503", 60, 120, "panel MENU, DOWN"),
         ("NEOSAT NS-8100/NEOSAT NS-8100 S-HN4805-V1.2.bin", "M3503", 60, 80, "panel ▼, DOWN"),
         ("VIZIO 999HD/VIZIO 999HD ALI3510-S13136.bin", "M3503", 60, 90, "panel MENU, DOWN"),
         ("ECHOLINK EL-999 ULTRA PLUS/EL-999 Ultra Plus S-GN421.abs", "M3329", 30, 40, "panel ▼, DOWN"),
         ("SR 2013 HD/SR 2013 HD 3601_REV4.3_2.bin", "M3602", 30, 75, "panel MENU, DOWN")]

print("=== Regression Test: nine more boxes added on 2026-12-27 draw and take a panel key ===")
failures = check_boxes(BOXES)
if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] nine more boxes added on 2026-12-27")
