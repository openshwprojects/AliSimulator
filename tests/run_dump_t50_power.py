"""
The Ferguson Ariva T50 (firmware V1.02B214, ALi M3602) goes off and on again with
POWER on its remote.  As on the Openbox S10 a microcontroller on the front panel has
the switch (panel_mcu.py), but this firmware asks it in other words, on the wires
the other way round, and gives up after 100 tries.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import power_regression
power_regression.run(dump="FERGUSON ARIVA T50/ArivaT50_20111118_V102B214.abs", title="Ferguson Ariva T50", way="controller")