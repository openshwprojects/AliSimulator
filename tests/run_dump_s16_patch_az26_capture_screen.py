"""
Screen regression for the Openbox S16 firmware "PATCH AZ 2.6"
(OPENBOX-S16-PATCH_AZ_2.6.abs, an ALi S3606H / M3606C dual-CPU DVB-S2 HD
satellite receiver, chips/m3602.py with device.chipId 0x3603).  With no signal
the application shows its channel banner, compared with
s16_patch_az26_screen.png, and "OOO1" on its TM1650 front panel.  The remote's
MENU opens the main menu and DOWN moves on to its next page
(s16_patch_az26_nav.png), in the "necfirst" IR coding.  Under "nec" and with its
panel looked for on the default pins, which the image had because its name fits
no "S16_" row, no key did anything and the panel stayed dark.

Usage: python run_dump_s16_patch_az26_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

FEATURED = {"device": "Openbox S16 PATCH AZ 2.6 (ALi S3606H / M3606C)",
            "chips": ["ALi S3606H (C3603)", "S3501", "AV2011", "TM1650"],
            "shows": ["boots to screen", "SEE second core", "front panel", "remote navigation"]}

screen_regression.run(
    dump="OPENBOX S16/OPENBOX-S16-PATCH_AZ_2.6.abs",
    expected="s16_patch_az26_screen.png",
    boot_limit_s=5 * 60,
    settle_s=0,
    probe_s=0,
    slice_instructions=500_000,
    min_ge_ops=4,
    min_colours=100,
    panel_text="OOO1",
    max_diff_pct=1.0,
    title="Openbox S16 PATCH AZ 2.6",
    retries=1,
    navigation=[("MENU", 100000), ("DOWN", 15000)],
    nav_redraw_s=5,         # short steps: 36 s after its first screen the box restarts by itself
)
