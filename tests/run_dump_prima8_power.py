"""
The Strong Prima VIII (GD25Q32B dump of 2019-01-28, ALi M3801) goes off and on
again with POWER on its remote.  Its firmware leaves the key to the chip's
standby controller, the PMU at 0xB8018D00 (ali/standby.py), as a frame of 32 bits
(0x00FD9A65) and has it take the main processor's power; the same key, and no
other, gives it back, and the box starts up to the same screen.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import power_regression
power_regression.run(dump="STRONG PRIMA VIII/GD25Q32B_20190128_141501.BIN", title="Strong Prima VIII", way="controller")
