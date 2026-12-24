"""
Screen regression for the Echolink EL-9119 (ALi M3105D, board M3105D_REV2.0B; a 2 MB
serial-flash dump, chips/m3329.py, slow).  Its application, ALi's SDK 4.0 of
2012 / 2013, shows the banner of its last channel, "0017 AVT Khyber(Paksat 1R_C)",
for a few seconds and then "No Signal!", drawn by the CPU into OSD_M3327C regions
with this chip's 64-byte headers (el9119_screen.png), with the channel number on
the front panel: an FD650K, which the application reaches through the second I2C
master (0xB8001700).

The panel has the seven buttons on the box's front.  Its MENU opens the "Installation"
menu; the remote's RIGHT and LEFT and then the panel's two buttons go into the list
and back out, DOWN and UP and then the panel's two go to the "Program" menu and
back, and there the panel's OK and the remote's open the TV channel list
(el9119_nav.png).  The remote's codes come from the key table in RAM
(0x80317480).

Usage: python run_dump_el9119_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

FEATURED = {"device": "Echolink EL-9119", "chips": ["ALi M3105D", "S3501", "AV2012", "FD650K"],
            "shows": ["boots to screen", "front panel", "panel keys", "remote navigation"]}

screen_regression.run(
    dump="ECHOLINK EL-9119/M3105D_REV2.0B (2013-03-30).bin",
    expected="el9119_screen.png",
    boot_limit_s=5 * 60,
    settle_s=10,              # (the channel banner goes after a few seconds)
    min_ge_ops=0,
    min_colours=20,
    ge=False,                 # (its CPU draws the OSD: no graphics engine)
    panel_text="OO17",        # (channel 17; the decoder reads the 7-segment 0 as O)
    title="Echolink EL-9119 (M3105D)",
    retries=1,
    navigation=[(("panel", "MENU"), 300000), (("buttons", "RIGHT", "LEFT"), 10000), (("buttons", "DOWN", "UP"), 10000),
                ("DOWN", 10000), (("panel", "OK"), 10000), ("OK", 300000)],
)
