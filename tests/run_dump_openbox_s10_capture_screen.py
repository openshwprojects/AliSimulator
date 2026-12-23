"""
Screen regression for the Openbox S10 HD PVR firmware
(C2HS2-12-06-18_05E3CMT.ABS), a DVB-S2 receiver on the single-CPU ALi M3602
(chips/m3602.py).  Its channel list is empty, so the application opens its main
menu by itself, on the page "Edit Channel", compared with
openbox_s10_screen.png, with "NoCH" on its TM1628 front panel.  The remote's
RIGHT moves on to the page "Installation", LEFT goes back and RIGHT there again
(openbox_s10_nav.png), in the "necfirst" IR coding: under "nec", which the image
had by default, no key did anything.  The front panel's own buttons do the same.

Usage: python run_dump_openbox_s10_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

FEATURED = {"device": "Openbox S10 HD PVR", "chips": ["ALi M3602", "S3501", "TM1628"],
            "shows": ["boots to screen", "front panel", "remote navigation"]}

screen_regression.run(
    dump="OPENBOX S10/C2HS2-12-06-18_05E3CMT.ABS",
    expected="openbox_s10_screen.png",
    boot_limit_s=5 * 60,
    settle_s=8,
    min_ge_ops=100,
    min_colours=60,
    panel_text="NoCH",
    max_diff_pct=1.0,
    title="Openbox S10 HD PVR",
    retries=1,
    navigation=[("RIGHT", 20000), (("buttons", "LEFT", "RIGHT"), 20000)],
)
