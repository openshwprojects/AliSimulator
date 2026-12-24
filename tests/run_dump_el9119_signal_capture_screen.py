"""
Signal screen regression for the Echolink EL-9119 (ALi M3105D, chips/m3329.py, slow):
boots with sim.set_signal(True) -- the AV2012 tuner and a locked S3501 demodulator on
the first I2C master -- and a transport stream behind them (sim.attach_mux) on the
chip's two demultiplexers at 0xB8005000 and 0xB8006000: the M36xx chips' block
(ali/dmx_m36.py) with 32 filters of its own numbering and no interrupt.

The application finds its channel's PAT, PMT and EIT in the stream, whose one
service takes the channel's numbers out of the box's own database, and the banner
shows the programme guide and the TDT's date and time: "Now: AVT Khyber now", "Next:
AVT Khyber next" (el9119_signal_screen.png).  UP goes to the next channel, "Khyber
News", and the stream with it: which of the database's channels it is, the PIDs
tell that the driver filters.  Then the menu's TP List, where the signal bars read
90 % and 76 % (45 % and 3 % without a signal), and there the blue key and OK search the
transponder: "TP Scan" ends on "Search End" with "Khyber News" in its list of
channels (el9119_signal_nav.png).

Usage: python run_dump_el9119_signal_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

FEATURED = {"device": "Echolink EL-9119", "chips": ["ALi M3105D", "S3501", "AV2012", "FD650K"],
            "shows": ["boots to screen", "shows the programme guide", "finds a channel in its scan"]}

screen_regression.run(
    dump="ECHOLINK EL-9119/M3105D_REV2.0B (2013-03-30).bin",
    expected="el9119_signal_screen.png",
    boot_limit_s=5 * 60,
    slice_instructions=500_000,
    probe_s=0,
    settle_s=4,               # (the guide comes a second or two after the banner)
    min_ge_ops=0,
    min_colours=20,
    ge=False,                 # (its CPU draws the OSD: no graphics engine)
    panel_text="OO17",        # (channel 17; the decoder reads the 7-segment 0 as O)
    title="Echolink EL-9119 (M3105D) with a signal",
    retries=1,
    signal=True,
    mux=True,
    nav_redraw_s=10,
    navigation=[("UP", 5000), ("MENU", 300000), ("OK", 10000)] + [("DOWN", 10000)] * 5      # ... "TP List"
               + [("OK", 50000), ("BLUE", 50000), ("OK", 100000)],
    nav_settle_s=40,
)
