"""
Screen regression for the Neosat NEO 2015 FTA (ALi M3328G, board 3328G-2028 B3
V1.0; a 1 MB parallel-flash dump, chips/m3329.py, slow).  Its bootloader goes on
with the M3328G's chip word only and takes the flash's size from two strap pins
(run_dump_neosat_neo2015_app_starts.py).  Its application -- a 2010 build of the
2005 M3329 board's -- shows the banner of its last channel, "5. DTV2", for a few
seconds and then "No Signal", drawn by the CPU into OSD_M3327C
(neosat_neo2015_screen.png), with the channel number on the front panel: a
TM1628-class chip on CLK = GPIO 5, DIO = GPIO 17, STB = GPIO 16, driven by the
"pan bin" chunk's code.

The panel's MENU opens the "Channel" menu, the remote's DOWN and UP and then the
panel's two buttons move its highlight there and back, RIGHT and LEFT and then
the panel's two go to the next menu and back, and the panel's OK opens the TV
channel list (neosat_neo2015_nav.png).  The remote is the 2005 board's (NEC
address 0x04 / 0xBA), from the application's own key table
(chips/m3329.M3329._find_key_config).

Usage: python run_dump_neosat_neo2015_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

FEATURED = {"device": "Neosat NEO 2015 FTA", "chips": ["ALi M3328G", "TM1628-class panel"],
            "shows": ["boots to screen", "front panel", "panel keys", "remote navigation"]}

screen_regression.run(
    dump="NEOSAT NEO 2015 FTA/Neosat Neo 2015 FTA.BIN",
    expected="neosat_neo2015_screen.png",
    boot_limit_s=5 * 60,
    settle_s=10,              # (the channel banner goes after a few seconds)
    min_ge_ops=0,
    min_colours=6,            # ("No Signal": the words and an icon in six colours)
    ge=False,                 # (its CPU draws the OSD: no graphics engine)
    panel_text="OOOS",        # (channel 5; the decoder reads the 7-segment 0 as O and 5 as S)
    title="Neosat NEO 2015 FTA (M3328G, board 3328G-2028 B3 V1.0)",
    retries=1,
    navigation=[(("panel", "MENU"), 300000), (("buttons", "DOWN", "UP"), 2000), (("buttons", "RIGHT", "LEFT"), 2000),
                (("panel", "OK"), 200000)],
)
