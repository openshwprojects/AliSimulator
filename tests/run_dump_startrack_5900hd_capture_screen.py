"""
Screen regression for the Startrack 5900HD (ALi M3510A, a DVB-S2 HD receiver with
4 MB SPI flash, chips/m3503.py, slow).  Its bootloader names no chip; the main code's
"M3503 DVB-S" tells the family and that the chip is a revision B.  As a revision A the
SDK's capability task switched the OSD layer off for good after the first banner, so
the main menu, which opens long after that, is what shows the revision is right.

The box starts on channel 17 ("OO17" on the front panel's FD650K).  MENU opens the
main menu; there every key is pressed on the remote and then on the front panel, whose
button has to give the same screen: DOWN and UP in the list, LEFT and RIGHT between the
pages (startrack_5900hd_nav.png: "Antenna Setup" highlighted on the page Installation).

Usage: python run_dump_startrack_5900hd_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import screen_regression

# this box's card at the top of the report (run_all_tests.py reads it from the source)
FEATURED = {"device": "Startrack 5900HD", "chips": ["ALi M3510A", "RDA5815", "FD650K"],
            "shows": ["boots to screen", "front panel", "panel keys", "remote navigation"]}

screen_regression.run(
    dump="STARTRACK 5900HD/Startrack 5900HD ALI3510A-S14064.abs",
    expected="startrack_5900hd_screen.png",
    boot_limit_s=5 * 60,
    settle_s=25,              # (past the banner and the capability task's first look, at 88 s)
    min_ge_ops=20,
    min_colours=20,
    panel_text="OO17",
    title="Startrack 5900HD (M3510A)",
    retries=1,
    nav_redraw_s=10,
    navigation=[("MENU", 50000), (("buttons", "DOWN", "UP"), 5000), (("buttons", "LEFT", "RIGHT"), 50000),
                (("panel", "DOWN"), 5000)],
)
