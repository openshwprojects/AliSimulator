#!/usr/bin/env python3
"""The Amiko HD9265+ firmware v1.0.15 MCAS (System ID 8E000A00; ALi M3759A, an S3922, chips/s3922.py) boots: the ARM
core's part of the start is done by the simulator, the MIPS bootloader ("M3759A 1.0.1") runs at 0x81000200 and
unpacks maincode(AV), the application drives its CH455 front panel (" ON " -> " on ") and draws.  What it
draws is its hardware check's message -- the image holds no box's serial number (run_dump_hd9265_capture_screen.py).
"""
import s3922_regression

s3922_regression.run(
    "AMIKO HD9265+/Amiko_HD9265+_1.0.15_mcas.abs",
    "the Amiko HD9265+ v1.0.15 MCAS (ALi M3759A / S3922) runs its application",
    bootloader="M3759A 1.0.1",
    load_address=0x81000200,
    main_chunk=(0x078000, "maincode(AV)", "8E000A001015"),
    names=["M3759", "C3702"],
    panel=[" ON ", " on "],
    min_ge_ops=7,
    uart=["Boot Mode : Nor", "Load Maincode Success", "Run Maincode, main_entry = 0x80000200!"],
)
