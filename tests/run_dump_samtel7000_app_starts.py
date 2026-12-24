#!/usr/bin/env python3
"""
The Samtel 7000 Galaxy's 2 MB serial-flash dump (ALi M3105D, chips/m3329.py) boots
into its application: " ON " from the bootloader over GPIO 8 / 7, then " on ",
"Strt" and the number of the last channel, "0072 Ahlebait" on Arabsat 5A, through
the second I2C master.  Its key table has two remotes, and either one's POWER wakes
the box.  The body is m3105_regression.py.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import m3105_regression

m3105_regression.run(
    dump="SAMTEL 7000 GALAXY/SAMTEL7000mpg4M3105D AV2012.abs",
    title="Samtel 7000 Galaxy",
    panel_texts=[" ON ", " on ", "Strt", "OO72"],       # (the decoder reads the 7-segment 0 as O)
    key_table=0x80319CE0,
    remotes=[0x11, 0x02],
    wake_codes=[0x11BF50AF, 0x020250AF],
    tick_at=0x8043C898,
    channel="pmt:32, sid:701",
    tuned="1435.000 MHz",
)
