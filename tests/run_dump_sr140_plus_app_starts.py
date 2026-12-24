#!/usr/bin/env python3
"""
The Startrack SR-140 plus's 512 KB parallel-flash dump (ALi M3328, board 3328B1;
application GSP8F_S_100827, chips/m3329.py) boots into its application: the 2005
bootloader unpacks the main code to 0x80000200, the console names it, the front
panel -- a 74HC164 shift register on GPIO 15 / 5 with the digits on GPIO 11, 12,
18, 14 -- shows "  ON" and then the channel number, and the application's panel /
remote configuration (0x8003B5F0: remote 0xA1DE, eight panel keys) is found.
The body is m3328_regression.py.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import m3328_regression

m3328_regression.run(
    dump="STARTRACK SR-140 PLUS/SR-140 plus 3328B1 AV2020.BIN",
    title="Startrack SR-140 plus (M3328, board 3328B1)",
    chip_word=0x332900F0,           # (its bootloader compares the ID with 0x3329)
    flash_id=0xBA,
    build="GSP8F_S_100827_Z39MECS7_test",
    tuner_index=7,
    panel_texts=["  ON", "OOO8"],   # (channel 8; the decoder reads the 7-segment 0 as O)
    key_config=0x8003B5F0,
    customer=0xA1DE,
    frames={"MENU": (0x85, 0x93, 0x7B), "OK": (0x85, 0x99, 0x7B), "POWER": (0x85, 0x84, 0x7B)},
)
