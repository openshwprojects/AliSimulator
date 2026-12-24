"""
The Neosat NEO 2015 FTA (ALi M3328G, chips/m3329.py) goes off and on again with
POWER on its remote, as the other M3328 boxes do.  Its application shows "OFF"
on the front panel, switches the screen off and waits for the key itself; OK does
nothing there.  At POWER it restarts the box: all ones and then zero to the
chip's reset register (0xB8000060), and a jump to the start of the flash
(0x80000600 on).  No watchdog, no standby controller: the bootloader runs again
in the same simulator, checks the chip word and the flash's size once more and
unpacks the main code, and the "No Signal" screen is back.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import power_regression
power_regression.run(dump="NEOSAT NEO 2015 FTA/Neosat Neo 2015 FTA.BIN", title="Neosat NEO 2015 FTA", way="application",
                     in_place=True, settle_s=10, min_colours=6)
