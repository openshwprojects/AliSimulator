"""
The Startrack 140 HD (ALi M3618, chips/m3801.py, slow) goes off and on again with
POWER on its remote (the body is power_regression.py).  Its application waits for the
key itself, with a dark screen: "oFF " on the front panel for three seconds, then the
time.  It reads the remote all along, but takes no key in the first seven seconds.  At
the second POWER it restarts the box by the chip's watchdog (ali/standby.py).

Usage: python run_dump_startrack_140hd_power.py
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import power_regression

power_regression.run(
    dump="STARTRACK 140 HD/StarTrack 140 HD M3618 V2018.abs",
    title="Startrack 140 HD (M3618)",
    way="application",
    settle_s=5,
    min_colours=20,
    down_s=10,
)
