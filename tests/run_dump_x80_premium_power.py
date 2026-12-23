"""
The Opticum X80 Premium (firmware V1.2.62C, ALi M3329C) goes off and on again
with POWER on its remote.  Its application shows "oFF" and restarts the box, and
the bootloader waits in a loop for a key whose code is in the flash's header
(0x023750AF at 0x140), the receiver on this chip's slow clock (IRCCFG 0x80).
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import power_regression
power_regression.run(dump="OPTICUM X80 PREMIUM/dump opticum x80 premium.bin", title="Opticum X80 Premium", way="bootloader",
                     settle_s=45, min_colours=3)
