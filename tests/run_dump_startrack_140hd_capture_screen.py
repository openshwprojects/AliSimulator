"""
Screen regression for the Startrack 140 HD (ALi M3618, a DVB-S2 HD receiver with
4 MB SPI flash, chips/m3801.py, slow): there is no channel in this dump, so the
application opens its main menu by itself (startrack_140hd_screen.png), with
"noCH" on the front panel's CH455.

Every key is pressed on the remote and then on the front panel, whose button has to
give the same screen: DOWN and UP between the main menu's pages, RIGHT / LEFT,
OK / MENU and RIGHT / EXIT into the page's list and back out.  Then OK on the list's
first line opens the satellite list (startrack_140hd_nav.png): 17 satellites, of which
Thaicom 5 in the C band is the one switched on.

Usage: python run_dump_startrack_140hd_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

# this box's card at the top of the report (run_all_tests.py reads it from the source)
FEATURED = {"device": "Startrack 140 HD", "chips": ["ALi M3618", "S3501", "AV2012", "CH455"],
            "shows": ["boots to screen", "front panel", "panel keys", "remote navigation"]}

screen_regression.run(
    dump="STARTRACK 140 HD/StarTrack 140 HD M3618 V2018.abs",
    expected="startrack_140hd_screen.png",
    boot_limit_s=5 * 60,
    settle_s=5,
    min_ge_ops=5,
    min_colours=20,
    panel_text="noCH",
    title="Startrack 140 HD (M3618)",
    retries=1,
    nav_redraw_s=10,          # (its pages are drawn at once and stand still)
    navigation=[(("buttons", "DOWN", "UP"), 10000), (("buttons", "RIGHT", "LEFT"), 10000),
                (("buttons", "OK", "MENU"), 10000), (("buttons", "RIGHT", "EXIT"), 10000),
                ("RIGHT", 10000), (("panel", "OK"), 10000)],
)
