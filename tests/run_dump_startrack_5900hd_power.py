"""
The Startrack 5900HD (ALi M3510A, chips/m3503.py, slow) goes off and on again with
POWER on its remote (the body is power_regression.py).  Its application waits for the
key itself, with a dark screen and "OFF " on the front panel, and restarts the box at
the second POWER.

Usage: python run_dump_startrack_5900hd_power.py
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import power_regression

power_regression.run(
    dump="STARTRACK 5900HD/Startrack 5900HD ALI3510A-S14064.abs",
    title="Startrack 5900HD (M3510A)",
    way="application",
    settle_s=25,
    min_colours=20,
    down_s=10,
)
