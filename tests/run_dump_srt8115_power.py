"""
The Strong SRT 8115 (srt8115.BIN, ALi M3801) goes off and on again with POWER on its
remote.  Its application waits for the key itself, with a dark screen; at the second
POWER it sets the chip's watchdog to go off at once and waits for that in an endless
loop, a restart of the whole box (ali/standby.py).
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import power_regression
power_regression.run(dump="srt8115.BIN", title="Strong SRT 8115", way="application", settle_s=45)