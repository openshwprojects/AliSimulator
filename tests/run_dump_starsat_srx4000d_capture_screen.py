"""
Screen regression for the StarSat SR-X4000D 2 MB SPI flash dump (firmware 1.1.7, ALi
M3329C, chips/m3329.py, slow).  Its application opens on the Spanish start page
"Página de Inicio" -- the languages, the LNB's supply, the searches --, which the
CPU draws into OSD_M3327C (starsat_srx4000d_screen.png), with "----" on the front panel.

The keys all come from the panel's microcontroller over the first serial port
(panel_serial.py), which has the remote's receiver and the box's buttons: the
remote's DOWN and UP and then the panel's two buttons move the highlight there and
back, and the panel's MENU opens the main menu (starsat_srx4000d_nav.png).

Usage: python run_dump_starsat_srx4000d_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import screen_regression

FEATURED = {
    "device": "StarSat SR-X4000D (firmware 1.1.7)",
    "chips": ["ALi M3329C", "SMTM51 panel microcontroller"],
    "shows": ["boots to screen", "front panel", "panel keys", "remote navigation"],
}

screen_regression.run(
    dump="STARSAT SR-X4000D/ali_dvbs_v4_rock_3329c_v1.1.7_starsat_20080222.bin",
    expected="starsat_srx4000d_screen.png",
    boot_limit_s=5 * 60,
    settle_s=3,
    min_ge_ops=0,
    min_colours=50,
    ge=False,                 # (its CPU draws the OSD: no graphics engine)
    panel_text="----",
    title="StarSat SR-X4000D (firmware 1.1.7)",
    retries=1,
    navigation=[(("buttons", "DOWN", "UP"), 20000), (("panel", "MENU"), 200000)],
)
