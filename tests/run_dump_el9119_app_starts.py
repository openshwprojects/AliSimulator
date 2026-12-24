#!/usr/bin/env python3
"""
The Echolink EL-9119's 2 MB serial-flash dump (ALi M3105D, board M3105D_REV2.0B of
2013-03-30, chips/m3329.py) boots into its application: the bootloader
"DMB01---1.0.0" shows " ON " on the front panel's FD650K over GPIO 8 / 7 and unpacks
the main code to 0x80000200; the application (ALi's SDK 4.0, Libcore 6.10.0)
shows " on ", "----" and the channel number through the second I2C master, tunes to
its last channel, "0017 AVT Khyber" on Paksat 1R, and draws that channel's banner.
The body is m3105_regression.py.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import m3105_regression

m3105_regression.run(
    dump="ECHOLINK EL-9119/M3105D_REV2.0B (2013-03-30).bin",
    title="Echolink EL-9119 (board M3105D_REV2.0B)",
    panel_texts=[" ON ", " on ", "----", "OO17"],       # (the decoder reads the 7-segment 0 as O)
    key_table=0x80317480,
    remotes=[0x11],
    wake_codes=[0x11BF50AF],
    tick_at=0x80438F60,
    channel="pmt:303, sid:1",
    tuned="1076.000 MHz",
)
