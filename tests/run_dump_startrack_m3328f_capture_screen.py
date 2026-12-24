"""
Screen regression for the Startrack M3328F (ALi M3328F, board A1-5812; a 512 KB
parallel-flash dump, chips/m3329.py, slow).  Its application -- a 2008 build of the
2005 M3329 board's -- shows the banner of its last channel, "26. NoName", for a few
seconds and then "No Signal", drawn by the CPU into OSD_M3327C
(startrack_m3328f_screen.png), with the channel number on the front panel: a
74HC164 shift register and four digit strobes (GPIO 4 / 5; 11, 12, 18, 14).

The panel has eight keys as well, between the digits' strobes and two scan pins
(GPIO 3 and 2, hc164_decoder.py).  The panel's MENU opens the "Channel" menu, the
remote's DOWN and UP and then the panel's two buttons move its highlight there and
back, RIGHT and LEFT and then the panel's two go to the next menu and back, and
the panel's OK opens the TV channel list (startrack_m3328f_nav.png).  The remote
(NEC address 0x01 / 0xFE) is the one in the application's own key table
(chips/m3329.M3329._find_key_config).

Usage: python run_dump_startrack_m3328f_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

FEATURED = {"device": "Startrack M3328F (board A1-5812)", "chips": ["ALi M3328F", "74HC164 panel with keys"],
            "shows": ["boots to screen", "front panel", "panel keys", "remote navigation"]}

screen_regression.run(
    dump="STARTRACK M3328F/startrackm3328f A1-5812.bin",
    expected="startrack_m3328f_screen.png",
    boot_limit_s=5 * 60,
    settle_s=10,              # (the channel banner goes after a few seconds)
    min_ge_ops=0,
    min_colours=6,            # ("No Signal": a box and an icon in seven colours)
    ge=False,                 # (its CPU draws the OSD: no graphics engine)
    panel_text="OO26",        # (channel 26; the decoder reads the 7-segment 0 as O)
    title="Startrack M3328F (board A1-5812)",
    retries=1,
    navigation=[(("panel", "MENU"), 300000), (("buttons", "DOWN", "UP"), 2000), (("buttons", "RIGHT", "LEFT"), 2000),
                (("panel", "OK"), 200000)],
)
