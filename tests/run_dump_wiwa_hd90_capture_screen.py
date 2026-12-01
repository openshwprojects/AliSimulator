"""
Screen regression for the Wiwa HD90 (slow, about a minute): an MStar MSD7818
"Kronus" DVB-T receiver (chips/msd7818.py, board MSD7818_CL491511) from the
manufacturer's USB upgrade file, which the simulator takes as the flash its
spi_wrc writes (mstar/upgrade.py).  U-Boot 1.1.6 (May 24 2012) unpacks the eCos
application, which finds no channel database and draws its installation
wizard "Przewodnik instalacji", compared with wiwa_hd90_screen.png.  The WIWA
remote (its commands read from the application's key table,
MSD7818.find_key_table: DOWN 0x1A, RIGHT 0x51, MENU 0x54): DOWN moves the
highlight to "Kraj", RIGHT changes the country, MENU opens the main menu
("Program", seven icons), compared with wiwa_hd90_nav.png.

Usage: python run_dump_wiwa_hd90_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

screen_regression.run(
    dump="WIWA HD90/usb_upgrade_all_flash.bin",
    expected="wiwa_hd90_screen.png",
    boot_limit_s=10 * 60,
    settle_s=10,
    min_ge_ops=100,           # the wizard is complete at about 140 commands
    title="Wiwa HD90 (MStar MSD7818)",
    tuner=False,              # (the chip's demodulator is not modelled)
    navigation=[("DOWN", 2000), ("RIGHT", 2000), ("MENU", 50000)],
)
