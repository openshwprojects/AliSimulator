#!/usr/bin/env python3
"""The Amiko Mini 4K UHD Combo firmware v1.0.21 EMU (System ID 7C000A00; ALi M2662A, an S3922, chips/s3922.py) boots: the ARM
core's part of the start is done by the simulator, the MIPS bootloader ("M2662A 1.0.1") runs at 0x81000200 and
unpacks maincode(AV), the application drives its CH455 front panel (" ON " -> " on ") and draws.  What it
draws is its hardware check's message -- the image holds no box's serial number (run_dump_mini_4k_combo_capture_screen.py).
"""
import s3922_regression

s3922_regression.run(
    "AMIKO MINI 4K UHD COMBO/AMIKO_Mini_4K_Combo_1.0.21_emu.abs",
    "the Amiko Mini 4K UHD Combo v1.0.21 EMU (ALi M2662A / S3922) runs its application",
    bootloader="M2662A 1.0.1",
    load_address=0x81000200,
    main_chunk=(0x078000, "maincode(AV)", "7C000A001021"),
    names=["M2662A", "ALI_S3922"],
    panel=[" ON ", " on "],
    min_ge_ops=7,
    uart=["Boot Mode : Nor", "Load Maincode Success", "Run Maincode, main_entry = 0x80000200!"],
)
