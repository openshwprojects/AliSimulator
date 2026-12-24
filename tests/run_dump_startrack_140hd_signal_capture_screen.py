"""
Signal screen regression for the Startrack 140 HD (ALi M3618, chips/m3801.py, slow):
the box has no channel, so it searches one.  It boots with a signal on one frequency
(sim.set_signal: the AV2012 tuner and a locked S3501 demodulator) and a transport
stream behind it (sim.attach_mux), and opens its main menu as without a signal
(startrack_140hd_signal_screen.png).

There the TP List shows Thaicom 5's 54 transponders, the first one, 3408 V 5000, with
90 % and 76 % on the signal bars: the driver tunes it at 1745 MHz, 3 MHz above its
intermediate frequency (5150 - 3408).  The blue key and OK search it, "TP Scan" ends on
"Search End" with the stream's service, "AliSimulator TV", in its list, and leaving
the menu opens the new channel: number 0001 on the front panel and the banner, with
the TDT's time in the box's region (Argentina, 12:00 UTC is 09:00) and the EIT's two
programmes (startrack_140hd_signal_nav.png).  The banner is complete after 3 seconds;
after 12 the application says "Scrambled" -- the stream carries tables, no pictures --
so each step is looked at 5 seconds after its first change (nav_redraw_s, nav_slice), and
the scan, which takes 8, gets a wait of its own.

Usage: python run_dump_startrack_140hd_signal_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

FEATURED = {"device": "Startrack 140 HD", "chips": ["ALi M3618", "S3501", "AV2012", "CH455"],
            "shows": ["boots to screen", "shows the programme guide", "finds a channel in its scan"]}

screen_regression.run(
    dump="STARTRACK 140 HD/StarTrack 140 HD M3618 V2018.abs",
    expected="startrack_140hd_signal_screen.png",
    boot_limit_s=5 * 60,
    settle_s=5,
    min_ge_ops=5,
    min_colours=20,
    panel_text="noCH",
    title="Startrack 140 HD (M3618) with a signal",
    retries=1,
    signal=True,
    mux=True,
    signal_frequencies=[1_745_000_000],
    nav_redraw_s=5,
    nav_slice=500_000,
    navigation=[("RIGHT", 10000), ("UP", 10000), ("OK", 50000),                    # "TP List"
                ("BLUE", 50000), ("OK", 100000), (("wait", 8), 50000),             # the scan, "Search End"
                ("OK", 100000), ("EXIT", 50000), ("EXIT", 10000), ("EXIT", 300000)],
)
