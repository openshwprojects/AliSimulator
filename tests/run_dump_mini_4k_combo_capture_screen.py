"""
Screen regression for the Amiko Mini 4K UHD Combo (firmware v1.0.38) (slow): its hardware check's message, "SW is not designed for this HW, please change back to offical SW!", captured and compared with
mini_4k_combo_screen.png.  The firmware compares the first three bytes of its box's serial number with
the System ID in the maincode chunk's version (7C 00 0A); the image holds no serial,
so it shows this message and stays there, as a real board without one would.

Usage: python run_dump_mini_4k_combo_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import screen_regression

FEATURED = {
    "device": "Amiko Mini 4K UHD Combo (firmware v1.0.38)",
    "chips": ["ALi M2662A / S3922 (512 MB)", "CH455"],
    "shows": ["boots to screen", "front panel"],
}

screen_regression.run(
    dump="AMIKO MINI 4K COMBO/AMIKO_Mini_4K_Combo_1.0.38_emu.abs",
    expected="mini_4k_combo_screen.png",
    boot_limit_s=15 * 60,
    settle_s=5,
    min_ge_ops=7,
    min_colours=10,
    panel_text=" on ",
    title="Amiko Mini 4K UHD Combo (firmware v1.0.38)",
    retries=2,
)
