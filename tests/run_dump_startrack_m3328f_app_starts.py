#!/usr/bin/env python3
"""
The Startrack M3328F's 512 KB parallel-flash dump (ALi M3328F, board A1-5812;
application GSP8F_S_080529, chips/m3329.py) boots into its application: the 2005
bootloader unpacks the main code to 0x80000200, the console names it, the front
panel -- a 74HC164 shift register on GPIO 4 / 5 with the digits on GPIO 11, 12,
18, 14 -- shows "  ON" and then the channel number, and the application's panel /
remote configuration (0x80038C78: remote 0x807F, eight panel keys) is found.
The body is m3328_regression.py.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import m3328_regression

m3328_regression.run(
    dump="STARTRACK M3328F/startrackm3328f A1-5812.bin",
    title="Startrack M3328F (board A1-5812)",
    chip_word=0x310100F0,
    flash_id=0xBA,
    build="GSP8F_S_080529_Z39MECS7",
    tuner_index=9,
    panel_texts=["  ON", "OO26"],   # (channel 26; the decoder reads the 7-segment 0 as O)
    key_config=0x80038C78,
    customer=0x807F,
    frames={"MENU": (0x01, 0x40, 0xFE), "OK": (0x01, 0x1F, 0xFE), "POWER": (0x01, 0x0A, 0xFE)},
)
