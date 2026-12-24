"""
Screen regression for the Startrack SR-140 plus (ALi M3328, board 3328B1; a 512 KB
parallel-flash dump, chips/m3329.py, slow).  Its application -- a 2010 build of the
2005 M3329 board's, in a dark red skin -- shows the banner of its last channel,
"8. ARYQTV", for a few seconds and then "No Signal", drawn by the CPU into
OSD_M3327C (sr140_plus_screen.png), with the channel number on the front panel: a
74HC164 shift register and four digit strobes (GPIO 15 / 5; 11, 12, 18, 14).

The panel has eight keys as well, between the digits' strobes and two scan pins
(GPIO 3 and 2, hc164_decoder.py); the driver takes one the tenth time its digit's
scan finds it.  The panel's MENU opens the "Channel" menu, the remote's DOWN and UP and then
the panel's two buttons move its highlight there and back, RIGHT and LEFT and then
the panel's two go to the next menu and back, and the panel's OK opens the TV
channel list (sr140_plus_nav.png).  The remote's codes come from the application's
own key table, which every build has elsewhere (chips/m3329.M3329._find_key_config).

Usage: python run_dump_sr140_plus_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

FEATURED = {"device": "Startrack SR-140 plus", "chips": ["ALi M3328", "74HC164 panel with keys"],
            "shows": ["boots to screen", "front panel", "panel keys", "remote navigation"]}

screen_regression.run(
    dump="STARTRACK SR-140 PLUS/SR-140 plus 3328B1 AV2020.BIN",
    expected="sr140_plus_screen.png",
    boot_limit_s=5 * 60,
    settle_s=10,              # (the channel banner goes after a few seconds)
    min_ge_ops=0,
    min_colours=6,            # ("No Signal": a box and an icon in seven colours)
    ge=False,                 # (its CPU draws the OSD: no graphics engine)
    panel_text="OOO8",        # (channel 8; the decoder reads the 7-segment 0 as O)
    title="Startrack SR-140 plus (M3328, board 3328B1)",
    retries=1,
    navigation=[(("panel", "MENU"), 300000), (("buttons", "DOWN", "UP"), 2000), (("buttons", "RIGHT", "LEFT"), 2000),
                (("panel", "OK"), 200000)],
)
