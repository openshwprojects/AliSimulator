#!/usr/bin/env python3
"""
The Echolink EL-9119 HDMI's 2 MB serial-flash dump (ALi M3105, chips/m3329.py; the
"M3501D" of the file's name is the demodulator's number) boots into its
application, the EL-9119's of two months later: " ON " from the bootloader over
GPIO 8 / 7, then " on ", "----" and the number of the last channel, "0060 $PTV
SP0RTS" on Paksat 1R, through the second I2C master.  Its key table has two
remotes, and either one's POWER wakes the box.  The body is m3105_regression.py.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import m3105_regression

m3105_regression.run(
    dump="ECHOLINK EL-9119 HDMI/EL 9119 HDMI M3501D AV2012.abs",
    title="Echolink EL-9119 HDMI",
    panel_texts=[" ON ", " on ", "----", "OO6O"],       # (the decoder reads the 7-segment 0 as O)
    key_table=0x80317270,
    remotes=[0x11, 0x02],
    wake_codes=[0x11BF50AF, 0x020250AF],
    tick_at=0x80439188,
    channel="pmt:32, sid:1",
    tuned="1149.000 MHz",
)
