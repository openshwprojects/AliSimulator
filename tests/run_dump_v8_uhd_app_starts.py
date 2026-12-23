#!/usr/bin/env python3
"""The GTMedia V8 UHD firmware V248 (2023-11-10; ALi M3922 / S3922, chips/s3922.py) boots: the ARM core's part
of the start is done by the simulator, the MIPS bootloader ("M3922---0.1.0") runs at 0x81E00200 and unpacks
maincode, the application drives its 16-segment front panel ("boot" -> " on " -> "Strt") and draws its
Factory Test Page (run_dump_v8_uhd_capture_screen.py) -- there is no user database in an update image.
The box's three panel keys, pressed on that page, reach it as the codes it calls DOWN, UP and POWER.
"""
import s3922_regression

s3922_regression.run(
    "GTMEDIA V8 UHD/GTMedia_V8UHD_V248_20231110.bin",
    "the GTMedia V8 UHD V248 (ALi M3922 / S3922) runs its application",
    bootloader="M3922---0.1.0",
    load_address=0x81E00200,
    main_chunk=(0x1D0000, "maincode", "M3922"),
    names=["ALI_S3922", "get_clock_3922"],
    panel=["boot", " on ", "Strt"],
    min_ge_ops=1000,
    panel_keys=(0x80FEE5B4, {"▼": 0xFFFF005C, "▲": 0xFFFF0054, "PWR": 0xFFFF0044}),
)
