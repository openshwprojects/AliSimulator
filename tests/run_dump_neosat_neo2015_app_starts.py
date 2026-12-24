#!/usr/bin/env python3
"""
The Neosat NEO 2015 FTA's 1 MB parallel-flash dump (ALi M3328G, board 3328G-2028
B3 V1.0; application OSE8F_S_100705, chips/m3329.py) boots into its application.
Its bootloader goes on with one chip word only -- ID 0x3327 with 0x08 above the
revision byte, which the family's code reads from the bootloader's own comparison
(M3329._required_chip_word); with any other it called a routine in RAM that
nothing had loaded -- and takes the flash's size from two strap pins: read as
512 KB, the main code's chunk ended beyond the flash and the bootloader waited
at its serial prompt.  The panel's driver is a chunk of its own, unpacked to
0xA01FA000: a TM1628-class chip on CLK = GPIO 5, DIO = GPIO 17, STB = GPIO 16,
" ON " and then the channel number, its seven keys (0x801FAA94) what
front_panel.py calls them.  The body is m3328_regression.py.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import m3328_regression

m3328_regression.run(
    dump="NEOSAT NEO 2015 FTA/Neosat Neo 2015 FTA.BIN",
    title="Neosat NEO 2015 FTA (M3328G, board 3328G-2028 B3 V1.0)",
    chip_word=0x332708F0,
    flash_id=0x5B,
    build="OSE8F_S_100705_Z39MECS",
    tuner_index=7,
    panel_texts=[" ON ", "OOOS"],   # (channel 5; the decoder reads the 7-segment 0 as O and 5 as S)
    key_config=0x8003889C,
    customer=0x205D,
    frames={"MENU": (0x04, 0x53, 0xBA), "OK": (0x04, 0x07, 0xBA), "POWER": (0x04, 0x1C, 0xBA)},
    key_words=0x801FAA94,
    pan_bin=True,
)
