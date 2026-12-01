"""
Screen regression for the Wiwa HD100 NEW! (slow, about a minute): an MSD7818
build with WIWA's own light skin.  Its installation wizard is compared with
wiwa_hd100_screen.png; DOWN and RIGHT move in it and MENU opens WIWA's
full-screen home menu ("FULL HD TV": HD TV, Filmy, Muzyka, Zdjęcia, PVR,
Setup), compared with wiwa_hd100_nav.png.

Usage: python run_dump_wiwa_hd100_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

screen_regression.run(
    dump="WIWA HD100 NEW/usb_upgrade_all_flash.bin",
    expected="wiwa_hd100_screen.png",
    boot_limit_s=10 * 60,
    settle_s=10,
    min_ge_ops=100,           # the wizard is complete at about 150 commands
    title="Wiwa HD100 NEW! (MStar MSD7818)",
    tuner=False,
    navigation=[("DOWN", 2000), ("RIGHT", 2000), ("MENU", 50000)],
)
