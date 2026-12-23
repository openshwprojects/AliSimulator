"""
The Openbox S10 HD PVR (C2HS2-12-06-18_05E3CMT.ABS, ALi M3602) goes off and on
again with POWER on its remote.  The switch is in a microcontroller on its front
panel (panel_mcu.py): the application blanks the display and asks it every 100 ms
to take the power away, on the wires of the panel's LED driver.  Without an answer
it waited for ever and took no key any more.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import power_regression
power_regression.run(dump="OPENBOX S10/C2HS2-12-06-18_05E3CMT.ABS", title="Openbox S10 HD PVR", way="controller")