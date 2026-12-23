"""
Screen regression for the Amiko HD9265+ (firmware v1.0.10) (slow): its hardware check's message, "SW is not designed for this HW, please change back to offical SW!", captured and compared with
hd9265_screen.png.  The firmware compares the first three bytes of its box's serial number with
the System ID in the maincode chunk's version (8E 00 0A; at 0x802892C0); the image holds no serial,
so it shows this message and stays there, as a real board without one would.

Usage: python run_dump_hd9265_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import screen_regression

FEATURED = {
    "device": "Amiko HD9265+ (firmware v1.0.10)",
    "chips": ["ALi M3759A / S3922 (512 MB)", "CH455"],
    "shows": ["boots to screen", "front panel"],
}

screen_regression.run(
    dump="AMIKO HD9265+/Amiko_HD9265+_1.0.10_emu.abs",
    expected="hd9265_screen.png",
    boot_limit_s=15 * 60,
    settle_s=5,
    min_ge_ops=7,
    min_colours=10,
    panel_text=" on ",
    title="Amiko HD9265+ (firmware v1.0.10)",
    retries=2,
)
