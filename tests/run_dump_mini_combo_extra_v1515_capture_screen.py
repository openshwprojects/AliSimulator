"""
Screen regression for the Amiko Mini Combo Extra (Edision firmware v.1515, System ID
6A000A00): a Full HD H.265/HEVC DVB-S2 + DVB-T2/C combo receiver on the ALi
M3526C / C3505 SoC with 256 MB DDR3 (chips/c3505.py).  Its boot-ROM bootloader
sets 0xB8000220 bit 24 to remap physical 0x0F000000..0x0FFFFFFF to the top 16
MB of DDR, writes " ON " to the CH455 front panel on GPIO 107 / 110, and starts
seecode ("M3606 SEE") at 0xAE000200 alongside maincode(AV) at 0x80000200.  The
application updates the CH455 panel to " on " and renders its 1280 x 720
ARGB8888 OSD dialog through the display engine at 0xB8006900, captured and
compared with mini_combo_extra_v1515_screen.png: its hardware check's message.

Unlike the older builds this one goes on by itself half a minute later, to the
first-install language list, as the Mini HD265's v.1515 does
(run_dump_mini_hd265_v1515_capture_screen.py).  The remote's DOWN and UP choose
there, OK takes German, MENU opens the main menu, and RIGHT and DOWN go to
"Application" in it (mini_combo_extra_v1515_nav.png).

Usage: python run_dump_mini_combo_extra_v1515_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import screen_regression

screen_regression.run(
    dump="AMIKO MINI COMBO EXTRA/AMIKO MINI COMBO EXTRA Edision_v.1515.abs",
    expected="mini_combo_extra_v1515_screen.png",
    boot_limit_s=240,
    settle_s=5,
    min_ge_ops=5,
    min_colours=10,
    panel_text=" on ",
    max_diff_pct=1.0,
    title="Amiko Mini Combo Extra (Edision firmware v.1515)",
    retries=2,
    navigation=[(("wait", 30), 100000), ("DOWN", 10000), ("UP", 10000), ("OK", 100000), ("MENU", 100000),
                ("RIGHT", 3000), ("DOWN", 3000)],
)
