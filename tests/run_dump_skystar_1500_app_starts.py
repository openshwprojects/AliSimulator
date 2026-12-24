#!/usr/bin/env python3
"""
The Skystar 1500 super plus's 512 KB parallel-flash dump (ALi M3328F, board
C1-5812; application TDX8F_S_090313, chips/m3329.py) boots into its application:
the 2005 bootloader unpacks the main code to 0x80000200, the console names it,
the front panel -- a TM1628-class chip on CLK = GPIO 15, DIO = GPIO 16, STB =
GPIO 7 -- shows "----" and then the channel number, and the application's panel /
remote configuration (0x8003A048: remote 0x205D, the 2005 board's) is found; the
panel driver's seven keys (0x80037C50) are what front_panel.py calls them.
The body is m3328_regression.py.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import m3328_regression

m3328_regression.run(
    dump="SKYSTAR 1500 SUPER PLUS/skystar 1500super plus 3328f C1-5812.bin",
    title="Skystar 1500 super plus (M3328F, board C1-5812)",
    chip_word=0x310100F0,
    flash_id=0xBA,
    build="TDX8F_S_090313_Z39FRECS",
    tuner_index=9,
    panel_texts=["----", "OOO3"],   # (channel 3; the decoder reads the 7-segment 0 as O)
    key_config=0x8003A048,
    customer=0x205D,
    frames={"MENU": (0x04, 0x53, 0xBA), "OK": (0x04, 0x07, 0xBA), "POWER": (0x04, 0x1C, 0xBA)},
    key_words=0x80037C50,
)
