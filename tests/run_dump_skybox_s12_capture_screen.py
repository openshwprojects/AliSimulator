"""
Screen regression for the Skybox S12 HD PVR firmware (skybox s12.abs), a
DVB-S2 receiver on the single-CPU ALi M3602 (chips/m3602.py).  With no signal
the application shows its channel banner, compared with skybox_s12_screen.png,
and "OOO7" on its PT6964 front panel.  The remote's MENU opens the main menu, in
Thai, and RIGHT moves on to its second page, the installation menu
(skybox_s12_nav.png), in the "necfirst" IR coding: under "nec", which the image
had by default, no key did anything.  The front panel's own buttons do the same.

Usage: python run_dump_skybox_s12_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

FEATURED = {"device": "Skybox S12 HD PVR", "chips": ["ALi M3602", "S3501", "PT6964"],
            "shows": ["boots to screen", "front panel", "remote navigation"]}

screen_regression.run(
    dump="SKYBOX S12/skybox s12.abs",
    expected="skybox_s12_screen.png",
    boot_limit_s=5 * 60,
    settle_s=0,                 # the banner is up for about 10 s: the screen of the slice that shows it
    probe_s=0,
    slice_instructions=500_000,
    min_ge_ops=20,
    min_colours=60,
    panel_text="OOO7",
    max_diff_pct=1.0,
    title="Skybox S12 HD PVR",
    retries=1,
    navigation=[("MENU", 100000), (("buttons", "RIGHT", "LEFT"), 10000), ("RIGHT", 10000)],
)
