"""
Screen regression for the Samtel 7000 Galaxy (ALi M3105D, a 2 MB serial-flash dump,
chips/m3329.py, slow).  Its application, on the same SDK as the Echolink EL-9119's
(run_dump_el9119_capture_screen.py), shows the banner of its last channel, "0072
Ahlebait(Arabsat 5A-C)", and then "No Signal!" (samtel7000_screen.png), with the
channel number on the front panel's FD650K.

Its menu has six pages.  The panel's MENU opens the first, "Edit Channel"; the
remote's RIGHT and LEFT and then the panel's two buttons go into the page's list and
back out, DOWN and UP and then the panel's two go to "Installation" and back, and the
panel's OK and the remote's open the TV channel list (samtel7000_nav.png).

Usage: python run_dump_samtel7000_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

FEATURED = {"device": "Samtel 7000 Galaxy", "chips": ["ALi M3105D", "S3501", "AV2012", "FD650K"],
            "shows": ["boots to screen", "front panel", "panel keys", "remote navigation"]}

screen_regression.run(
    dump="SAMTEL 7000 GALAXY/SAMTEL7000mpg4M3105D AV2012.abs",
    expected="samtel7000_screen.png",
    boot_limit_s=5 * 60,
    settle_s=10,              # (the channel banner goes after a few seconds)
    min_ge_ops=0,
    min_colours=20,
    ge=False,                 # (its CPU draws the OSD: no graphics engine)
    panel_text="OO72",        # (channel 72; the decoder reads the 7-segment 0 as O)
    title="Samtel 7000 Galaxy (M3105D)",
    retries=1,
    navigation=[(("panel", "MENU"), 300000), (("buttons", "RIGHT", "LEFT"), 10000), (("buttons", "DOWN", "UP"), 10000),
                (("panel", "OK"), 10000), ("OK", 300000)],
)
