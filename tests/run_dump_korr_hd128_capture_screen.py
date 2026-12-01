"""
Screen regression for the Korr HD128 (slow, about a minute): the MSD7818 build
whose eCos application sits at flash 0x90000 instead of 0x80000 (its header
found by MSD7818.app_header, its U-Boot's default bootcmd reading it there).
Its installation wizard is compared with korr_hd128_screen.png; DOWN and MENU
on the WIWA remote, compared with korr_hd128_nav.png.

Usage: python run_dump_korr_hd128_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

screen_regression.run(
    dump="KORR HD128/usb_upgrade_all_flash.bin",
    expected="korr_hd128_screen.png",
    boot_limit_s=10 * 60,
    settle_s=10,
    min_ge_ops=100,
    title="Korr HD128 (MStar MSD7818)",
    tuner=False,
    navigation=[("DOWN", 2000), ("MENU", 50000)],
)
