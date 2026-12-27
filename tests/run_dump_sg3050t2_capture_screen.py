"""
Screen regression for the Stargold SG-3050T2 (MStar MSD7T01 "Kriti", a DVB-T2 HD receiver
of 2014 with 4 MB SPI flash, chips/msd7t01.py, slow): the first image of this chip.  U-Boot
copies the application out of the flash with the BDMA (mstar/bdma.py), the GOP counts in
16-byte units and the front panel, a TM1650, is on two of the chip's plain pads
(mstar/gpio.py KRITI).

The screen stays black over its first channel, C001 on the panel, until a key is pressed:
MENU opens the main menu (sg3050t2_screen.png).  RIGHT goes to the picture settings, DOWN
to the first of them and LEFT changes it; EXIT twice leaves the menu, the front panel's key
shows channel 2's banner and OK the channel list (sg3050t2_nav.png).

Usage: python run_dump_sg3050t2_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

# this box's card at the top of the report (run_all_tests.py reads it from the source)
FEATURED = {"device": "Stargold SG-3050T2", "chips": ["MStar MSD7T01", "TM1650"],
            "shows": ["boots to screen", "remote navigation", "front panel"]}

screen_regression.run(
    dump="STARGOLD SG-3050T2/STARGOLD SG-3050T2 MS8373-V2.0 20141218.bin",
    expected="sg3050t2_screen.png",
    boot_limit_s=5 * 60,
    settle_s=5,
    min_ge_ops=50,
    min_colours=1000,
    wake_on=("COO1", "MENU"),
    title="Stargold SG-3050T2 (MStar MSD7T01)",
    nav_redraw_s=8,           # (the main menu's page redraws for ever)
    navigation=[("RIGHT", 50000), ("DOWN", 5000), ("LEFT", 1000), ("EXIT", 5000), ("EXIT", 50000), (("panel", "UP"), 50000), ("OK", 50000)],
)
