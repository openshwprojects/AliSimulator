"""
The StarSat SR-X4000D (firmware 1.1.7, ALi M3329C) goes off and on again with POWER on
its remote.  Its application asks the front panel's microcontroller to take its power
(message 06 00, panel_serial.py), which hears the remote and gives it back.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import power_regression
power_regression.run(dump="STARSAT SR-X4000D/ali_dvbs_v4_rock_3329c_v1.1.7_starsat_20080222.bin", title="StarSat SR-X4000D",
                     way="controller", settle_s=3)
