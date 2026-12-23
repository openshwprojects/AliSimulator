"""
The Amiko T58 (firmware 1.0.60 FTA, ALi M3821) goes off and on again with POWER
on its remote.  Its firmware loads a program into the chip's standby controller,
an 8051 core at 0xB8050000 (ali/standby.py), tells it the key and has it take the
main processor's power; the same key, and no other, gives it back, and the box
starts up to the same screen.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import power_regression
power_regression.run(dump="AMIKO T58/AMIKO_T58_1.0.60_fta.abs", title="Amiko T58 1.0.60 FTA", way="controller")
