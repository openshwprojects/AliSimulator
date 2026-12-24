"""
Screen regression for the Skystar 1500 super plus (ALi M3328F, board C1-5812; a
512 KB parallel-flash dump, chips/m3329.py, slow).  Its application -- a 2009
build of the 2005 M3329 board's -- shows the banner of its last channel,
"3. DATA", for a few seconds and then "No Signal", drawn by the CPU into
OSD_M3327C (skystar_1500_screen.png), with the channel number on the front panel:
a TM1628-class chip on CLK = GPIO 15, DIO = GPIO 16, STB = GPIO 7.

Its driver takes a panel key at the third read that sees it.  The panel's MENU
opens the "Channel" menu, the remote's DOWN and UP and then the panel's two
buttons move its highlight there and back, RIGHT and LEFT and then the panel's
two go to the next menu and back, and the panel's OK opens the TV channel list
(skystar_1500_nav.png).  The remote is the 2005 board's (NEC address 0x04 /
0xBA), from the application's own key table (chips/m3329.M3329._find_key_config).

Usage: python run_dump_skystar_1500_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

FEATURED = {"device": "Skystar 1500 super plus", "chips": ["ALi M3328F", "TM1628-class panel"],
            "shows": ["boots to screen", "front panel", "panel keys", "remote navigation"]}

screen_regression.run(
    dump="SKYSTAR 1500 SUPER PLUS/skystar 1500super plus 3328f C1-5812.bin",
    expected="skystar_1500_screen.png",
    boot_limit_s=5 * 60,
    settle_s=10,              # (the channel banner goes after a few seconds)
    min_ge_ops=0,
    min_colours=6,            # ("No Signal": a box and an icon in seven colours)
    ge=False,                 # (its CPU draws the OSD: no graphics engine)
    panel_text="OOO3",        # (channel 3; the decoder reads the 7-segment 0 as O)
    title="Skystar 1500 super plus (M3328F, board C1-5812)",
    retries=1,
    navigation=[(("panel", "MENU"), 300000), (("buttons", "DOWN", "UP"), 2000), (("buttons", "RIGHT", "LEFT"), 2000),
                (("panel", "OK"), 200000)],
)
