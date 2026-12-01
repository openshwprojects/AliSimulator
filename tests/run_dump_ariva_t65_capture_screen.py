"""
Screen regression for the Ferguson Ariva T65 (slow, about a minute): an
MSD7818 build at 1280x720 whose first-installation wizard ("przewodnik
instalacji": język OSD, kraj, wyszukaj kanały, Start OK(4 sec.)) starts the
channel search by itself when its countdown runs out.  The search ("wyszukaj
kanały", 474.0MHz/8MHz, DTV 000 / Radio 000, some 1400 GE commands by a
minute) is the screen it stays on -- on its first frequency, the chip's
demodulator not being modelled -- compared with ariva_t65_screen.png.  It
does not act on the remote (the keys are decoded and taken from the FIFO),
so there are no navigation steps.

Usage: python run_dump_ariva_t65_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

screen_regression.run(
    dump="FERGUSON ARIVA T65/T65_20120727_V1.048.bin",
    expected="ariva_t65_screen.png",
    boot_limit_s=10 * 60,
    settle_s=5,
    min_ge_ops=1400,          # the search is up (the wizard before it: some 700 commands)
    max_diff_pct=0.5,         # (the search screen keeps redrawing; the C++ core gives the same one each run)
    title="Ferguson Ariva T65 (MStar MSD7818)",
    tuner=False,
)
