"""
Screen regression for the Cabletech URZ0083Q dump of October 2013 (slow,
under a minute on the C++ core): boots
"CABLETECH URZ0083Q/jarekgol_20261203.bin" -- the URZ0083Q's bootloader
with a newer application ("DVB-T HD V1.1.2", Oct 08 2013, Libcore 8.1j; the
EN25Q32B.bin dump has V1.0.9 of Apr 02 2013) read from a box that was in
use: its userdb holds 24 channels from a scan in the Warsaw area, so the
application skips the first-install wizard and tunes channel 1 (TVP1 HD,
522 MHz) at once.  Without a signal it shows "Brak sygnału!" (no signal);
that screen is compared with urz0083q_2013_10_screen.png (with a small
tolerance) and the TM1628-class front panel must show the channel number
(0001, which the decoder writes "OOO1").  Then the IR remote (the
URZ0083Q's "necfirst" coding, see ir_remote.IR_CODINGS) opens the channel
list with OK and moves its highlight with DOWN, leaves it with EXIT, opens
the main menu and steps down to Narzędzia (tools), where OK enters the list
and OK again opens Informacja: HW_Module M3801, HW_Version MC6390-VER1.0,
SW_Module URZ0083Q, SW_Version DVB-T HD V1.1.2, Date Oct 08 2013.  That
last screen is compared with urz0083q_2013_10_nav.png.

Usage: python run_dump_urz0083q_2013_10_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

screen_regression.run(
    dump="CABLETECH URZ0083Q/jarekgol_20261203.bin",
    expected="urz0083q_2013_10_screen.png",
    boot_limit_s=20 * 60,
    settle_s=90,
    min_ge_ops=60,
    max_diff_pct=1.0,
    panel_text="OOO1",
    title="Cabletech URZ0083Q (V1.1.2, 2013-10-8)",
    retries=2,            # Unicorn's sporadic async-stop race (the C++ core does not retry)
    navigation=[("OK", 20000), ("DOWN", 1000), ("EXIT", 20000), ("MENU", 20000),
                ("DOWN", 5000), ("DOWN", 5000), ("DOWN", 5000), ("OK", 1000), ("OK", 5000)],
)
