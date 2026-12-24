"""
POWER regression for the Echolink EL-9119 (ALi M3105D, chips/m3329.py, slow; the body
is power_regression.py): POWER on the remote switches the box off, OK does not wake
it, POWER does, and the same "No Signal!" screen comes back.

The application writes "oFF " to the front panel and enters a loop of the bootloader in
the flash (0x8FC02014..).  That puts the chip on its slow clock (0xB8000068 bit 0),
on which Count runs at 900 000 Hz, a 32nd of the crystal's 28.8 MHz, and the receiver at
72 us a tick; it shows the time on the panel and compares all 32 bits of a received
code with the ones in the flash's header (0x160: 0x11BF50AF, the POWER of the box's
own remote).

Usage: python run_dump_el9119_power.py
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import power_regression

power_regression.run(
    dump="ECHOLINK EL-9119/M3105D_REV2.0B (2013-03-30).bin",
    title="Echolink EL-9119 (M3105D)",
    way="bootloader",
    settle_s=10,              # (the channel banner goes after a few seconds)
    min_colours=20,
)
