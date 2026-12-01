"""
Screen regression for the Wiwa HD80 NEW! (slow, about a minute): one of the
older MSD7818 builds (U-Boot of April 2012, the TE 2040's kind of eCos idle
loop; the later WIWA builds compile it shorter) from its USB upgrade file.
Its application polls a front-panel button on the SAR pins
used as GPIO; before those pads read high when released (mstar/gpio.py) it
took the button for POWER and the screen went dark.  Its installation wizard
(the short form: Język OSD, Kraj, Szukanie kanałów) is compared with
wiwa_hd80_screen.png after 15 s more, well past the button's debounce; DOWN,
RIGHT and MENU on the WIWA remote, compared with wiwa_hd80_nav.png.

Usage: python run_dump_wiwa_hd80_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

screen_regression.run(
    dump="WIWA HD80/HP_7818_HD80.bin",
    expected="wiwa_hd80_screen.png",
    boot_limit_s=10 * 60,
    settle_s=15,
    min_ge_ops=100,           # the wizard is complete at about 117 commands
    title="Wiwa HD80 NEW! (MStar MSD7818)",
    tuner=False,
    navigation=[("DOWN", 2000), ("RIGHT", 2000), ("MENU", 50000)],
)
