"""
Screen regression for the Openbox S9 HD PVR firmware "HACK S9"
(HDS2_S9_by_anonymouSX.abs), a DVB-S2 receiver on the single-CPU ALi M3602
(chips/m3602.py).  With no signal the application shows its channel banner,
compared with openbox_s9_screen.png, and "OOO2" on its TM1628 front panel.
The remote's MENU opens the main menu and DOWN moves on to its "Installation"
page (openbox_s9_nav.png), in the "necfirst" IR coding: under "nec", which the
image had by default, no key did anything.  The front panel's own buttons do the
same.

Usage: python run_dump_openbox_s9_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

FEATURED = {"device": "Openbox S9 HD PVR", "chips": ["ALi M3602", "S3501", "TM1628"],
            "shows": ["boots to screen", "front panel", "remote navigation"]}

screen_regression.run(
    dump="OPENBOX S9/HDS2_S9_by_anonymouSX.abs",
    expected="openbox_s9_screen.png",
    boot_limit_s=5 * 60,
    settle_s=0,                 # the banner is up for about 10 s: the screen of the slice that shows it
    probe_s=0,
    slice_instructions=500_000,
    min_ge_ops=20,
    min_colours=60,
    panel_text="OOO2",
    max_diff_pct=1.0,
    title="Openbox S9 HD PVR",
    retries=1,
    navigation=[("MENU", 100000), (("buttons", "DOWN", "UP"), 10000), ("DOWN", 10000)],
)
