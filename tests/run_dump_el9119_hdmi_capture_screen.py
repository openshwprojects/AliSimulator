"""
Screen regression for the Echolink EL-9119 HDMI (ALi M3105, a 2 MB serial-flash dump,
chips/m3329.py, slow): the EL-9119's application of two months later
(run_dump_el9119_capture_screen.py), set to 625 lines.  It shows the banner of its
last channel, "0060 $PTV SP0RTS(Paksat 1R_C)", and then "No Signal!"
(el9119_hdmi_screen.png), with the channel number on the front panel's FD650K.

The panel's MENU opens the "Installation" menu; the remote's RIGHT and LEFT and
then the panel's two buttons go into the list and back out, DOWN and UP and then the
panel's two go to the "Program" menu and back, and there the panel's OK and the
remote's open the TV channel list (el9119_hdmi_nav.png).

Usage: python run_dump_el9119_hdmi_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

FEATURED = {"device": "Echolink EL-9119 HDMI", "chips": ["ALi M3105", "S3501", "AV2012", "FD650K"],
            "shows": ["boots to screen", "front panel", "panel keys", "remote navigation"]}

screen_regression.run(
    dump="ECHOLINK EL-9119 HDMI/EL 9119 HDMI M3501D AV2012.abs",
    expected="el9119_hdmi_screen.png",
    boot_limit_s=5 * 60,
    settle_s=10,              # (the channel banner goes after a few seconds)
    min_ge_ops=0,
    min_colours=20,
    ge=False,                 # (its CPU draws the OSD: no graphics engine)
    panel_text="OO6O",        # (channel 60; the decoder reads the 7-segment 0 as O)
    title="Echolink EL-9119 HDMI (M3105)",
    retries=1,
    navigation=[(("panel", "MENU"), 300000), (("buttons", "RIGHT", "LEFT"), 10000), (("buttons", "DOWN", "UP"), 10000),
                ("DOWN", 10000), (("panel", "OK"), 10000), ("OK", 300000)],
)
