"""
Screen regression for the GTMedia V8 UHD firmware V248 (2023-11-10, slow): a 4K H.265 DVB-S2X + DVB-T2/C
receiver on the ALi M3922 / S3922 (chips/s3922.py).  Its application draws the Factory Test Page (1280 x 720
ARGB8888 at 70 % opacity) through the display engine's register lists, captured and compared with
v8_uhd_screen.png; then the remote -- the firmware's 24-bit key table, ali/ir_remote.py -- moves the
highlight and turns DiSEqC from None to PORT1.

Usage: python run_dump_v8_uhd_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import screen_regression

FEATURED = {
    "device": "GTMedia V8 UHD (V248)",
    "chips": ["ALi M3922 / S3922 (512 MB)", "TM1628-class"],
    "shows": ["boots to screen", "front panel", "remote navigation"],
}

screen_regression.run(
    dump="GTMEDIA V8 UHD/GTMedia_V8UHD_V248_20231110.bin",
    expected="v8_uhd_screen.png",
    boot_limit_s=15 * 60,
    settle_s=8,
    min_ge_ops=1300,
    min_colours=20,
    max_diff_pct=1.0,
    title="GTMedia V8 UHD (firmware V248)",
    navigation=[("DOWN", 2000), ("DOWN", 2000), ("RIGHT", 2000), ("OK", 50)],
    nav_redraw_s=20,      # the page refreshes its status fields all the time
    retries=2,
)
