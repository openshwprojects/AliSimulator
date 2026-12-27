"""
Screen regression for the Samtel ST999 (MStar MSD7816, a DVB-S2 HD receiver of 2013
with 4 MB SPI flash, chips/msd7818.py, slow): the first image of this chip.  Its
application needs three things the MSD7818's DVB-T boxes do without or got by without:
the hardware I2C master (mstar/iic.py), on which it loads the MSB1310 demodulator's own
program (demods.MSB131x) and finds its AV2012 tuner; the transport-stream processor's
start and filter memory (mstar/tsp.py), without which it asserts and spins; and the
satellite applications' key numbers (SATELLITE_KEY_CODES).

It starts on channel 16, ARYDigitalAsia, "Searching..." (samtel_st999_screen.png).
MENU opens the main menu, RIGHT and DOWN move in it, EXIT leaves it, and OK opens the
channel list (samtel_st999_nav.png).

Usage: python run_dump_samtel_st999_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

# this box's card at the top of the report (run_all_tests.py reads it from the source)
FEATURED = {"device": "Samtel ST999", "chips": ["MStar MSD7816", "MSB1310", "AV2012"],
            "shows": ["boots to screen", "remote navigation"]}

screen_regression.run(
    dump="SAMTEL ST999/MSD7816 M1310 AV2012 S13026 SAMTEL.BIN",
    expected="samtel_st999_screen.png",
    boot_limit_s=5 * 60,
    settle_s=5,
    min_ge_ops=50,
    min_colours=20,
    title="Samtel ST999 (MStar MSD7816)",
    nav_redraw_s=12,          # (the main menu comes some 5 s after the banner has gone)
    navigation=[("MENU", 50000), ("RIGHT", 10000), ("DOWN", 5000), ("EXIT", 5000), ("EXIT", 50000), ("OK", 50000)],
)
