"""
Screen regression for the Not Only TV LV6T BOXHD V2 (slow, about a minute):
an MSD7818 build with its own remote (DOWN 0x11, RIGHT 0x10, MENU 0x0D, from
the application's key table) and an English wizard ("Installation Guide":
OSD Language English, Country Italy).  Its application polls a front-panel
button on PM GPIO pad 16 / 17; read as pressed before the pads were modelled
(mstar/gpio.py) it took POWER at 26 s and stopped in its standby path.  The
wizard is compared with lv6t_screen.png 15 s after it is drawn; DOWN, RIGHT
and MENU, compared with lv6t_nav.png.

Usage: python run_dump_lv6t_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

screen_regression.run(
    dump="NOT ONLY TV LV6T BOXHD V2/usb_upgrade_all_flash.bin",
    expected="lv6t_screen.png",
    boot_limit_s=10 * 60,
    settle_s=15,
    min_ge_ops=100,           # the wizard is complete at about 113 commands
    title="Not Only TV LV6T BOXHD V2 (MStar MSD7818)",
    tuner=False,
    navigation=[("DOWN", 2000), ("RIGHT", 1000), ("MENU", 50000)],
)
