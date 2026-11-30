"""
Screen regression for the Comsat TE 2040 (slow, about a minute): the first
non-ALi box -- an MStar MSD7818 "Kronus" (chips/msd7818.py) on the MStar
platform (platforms.MSTAR, mstar/).  Its boot block, U-Boot 1.1.6 and eCos
application run; the application finds no channel database and draws its
installation wizard "Przewodnik instalacji" with the MStar GE (mstar/ge.py)
into the 960x1080 RGB565 window GOP0 stretches to the 1920x1080 HD output
(mstar/gop.py), compared with te2040_screen.png.  The remote's NEC frames go
through the IR receiver's hardware decoder and FIQ 27 (mstar/ir.py,
mstar/intc.py): DOWN moves the highlight from "Język OSD" to "Kraj", RIGHT
changes the country from Polska to Szwecja, MENU opens the main menu
("Program", seven icons), compared with te2040_nav.png.

Usage: python run_dump_te2040_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

FEATURED = {"device": "Comsat TE 2040 (MStar MSD7818)", "chips": ["MStar MSD7818"],
            "shows": ["boots to screen", "remote navigation", "non-ALi platform"]}

screen_regression.run(
    dump="COMSAT TE 2040/comsat_te2040.bin",
    expected="te2040_screen.png",
    boot_limit_s=10 * 60,
    settle_s=10,
    min_ge_ops=100,           # the wizard is complete at about 120 commands
    title="Comsat TE 2040 (MStar MSD7818)",
    tuner=False,              # (the tuner is not modelled: its I2C port fails, the scan finds nothing)
    navigation=[("DOWN", 2000), ("RIGHT", 2000), ("MENU", 50000)],
)
