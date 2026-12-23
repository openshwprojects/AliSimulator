"""
Screen regression for the Skybox / Freesat V6 HD firmware (4 MB SPI, ALi M3503,
chips/m3503.py).  The M3503---0.1.0 bootloader unpacks maincode to 0x80000200
and seecode to 0xA6000200, executes 187 GE commands on GMA layer 0 and renders
a 1280x720 OSD, the main menu's page "Media Player" (skybox_v6_screen.png).  A
second later a timer of its USB driver used to call address 0: the driver had
found no host controller (chips/m3503.py).  Now the application goes on, and the
remote's DOWN moves on to the page "Edit Channel", UP back and DOWN there again
(skybox_v6_nav.png).

Usage: python run_dump_skybox_v6_capture_screen.py [--make-expected]
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import screen_regression

FEATURED = {
    "device": "Skybox / Freesat V6 HD (product_sabbat_dual)",
    "chips": ["ALi M3503 rev B", "internal S3501 DVB-S2", "GeM36F"],
    "shows": ["boots to screen", "dual-core SEE", "remote navigation"],
}

screen_regression.run(
    dump="SKYBOX V6/product_sabbat_dual.abs",
    expected="skybox_v6_screen.png",
    boot_limit_s=60,
    settle_s=-1,
    probe_s=0,
    min_ge_ops=50,
    min_colours=100,
    slice_instructions=500_000,
    title="Skybox / Freesat V6 HD",
    retries=1,
    navigation=[("DOWN", 10000), ("UP", 10000), ("DOWN", 10000)],
)
