#!/usr/bin/env python3
"""
Regression test: with the S3811's display interrupt (chips/m3801.display_interrupt)
dump.bin's application drives its SD output -- the SCART's picture next to the
720p HDMI one: VCAP (0xB8007000) captures the HD picture scaled to 720 x 576 into
four frames it gets in turn, the SD display (0xB8007800) is on.

The drivers set VCAP and the SD display up by themselves (AliApp's
gen_video_init.py records that, without this model: the same stores), but only
the line-meet interrupt handler switches the capture on, and only in a field
whose status has bit 19 of 0xB8006004 set -- what AliApp's vcap_start does
instead.  Run on a revision-1 chip with a TV on the HDMI port, as AliApp's
recording.  Checks: the capture on (+0x04 bit 0), the sizes
(1280 x 720 in, 720 x 288 a field out), the SD display on (+0x00 = 3), the frame
address moving through four frames 0xCF000 bytes apart, and VCAP's filter table
in RAM (+0x10 points at it): 0x400 bytes of 8-tap rows, then 0x200 of 4-tap
ones, each summing to 256.  About 20 s of emulated time, a few minutes.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from simulator import AliMipsSimulator, flash_size_for   # noqa: E402
from chips.base import ReadyBits                          # noqa: E402
from chips.m3801 import display_interrupt                 # noqa: E402

FIRMWARE = os.path.join(HERE, "..", "dumps", "dump.bin")
VCAP, SD_DISPLAY = 0x7000, 0x7800
FRAME_SIZE = 0xCF000
LIMIT_S = 60
failures = []


def check(ok, text):
    print(("  [PASS] " if ok else "  [FAIL] ") + text)
    if not ok:
        failures.append(text)


def main():
    print("=== Regression Test: dump.bin's SD output (VCAP + SD display) with the display interrupt ===")
    if not os.path.exists(FIRMWARE):
        print("dump.bin not found")
        sys.exit(1)
    sim = AliMipsSimulator(rom_size=flash_size_for(FIRMWARE), log_handler=lambda m: None, engine="cpp")
    sim.setSPIDump(False)
    sim.setI2CDump(False)
    sim.loadFile(FIRMWARE)
    sim.poke(0xB8000000, 0x38110001.to_bytes(4, "little"))     # an S3811 revision 1, as the user's box
    ReadyBits(sim, {0x2A008: 0x03})                               # a TV on the HDMI port
    display_interrupt(sim)
    frames = set()

    def observe(uc, access, address, size, value, user_data=None):
        if size == 4 and (address & 0xFFFFFF) == VCAP + 0x20:
            frames.add(value)

    sim.add_mmio_hook("write", observe, 0xB8000000 | (VCAP + 0x20), 0xB8000000 | (VCAP + 0x20))

    def word(off):
        return struct.unpack_from("<I", sim._mmio_view, off)[0]

    # (the capture starts about 0.5 s into the application, first set up for 720 x 240 fields; the
    # drivers settle on PAL's 720 x 288 just before the HDMI transmitter's start, about 19 s in)
    started = None
    while sim._vtime() < LIMIT_S and (started is None or sim._vtime() < started + 1.0):
        sim.run(max_instructions=sim.instruction_count + 10 ** 11, max_vtime=sim._vtime() + 0.5)
        if started is None and sim._mmio_view[0x2A007] == 0x7C:
            started = sim._vtime()
    print(f"  (HDMI transmitter started at {started or 0:.1f} s; stopped at {sim._vtime():.1f} s of emulated time)")
    check(word(VCAP + 0x04) & 1 == 1, f"VCAP's capture is on (0xB8007004 = 0x{word(VCAP + 0x04):x})")
    check(word(VCAP + 0x30) == 0x02D00500 and word(VCAP + 0x38) == 0x012002D0,
          f"VCAP scales 1280 x 720 to 720 x 288 a field (0xB8007030 = 0x{word(VCAP + 0x30):08x}, "
          f"0xB8007038 = 0x{word(VCAP + 0x38):08x})")
    check(word(SD_DISPLAY) == 3, f"the SD display is on (0xB8007800 = 0x{word(SD_DISPLAY):x})")
    ordered = sorted(frames)
    check(len(ordered) == 4 and all(b - a == FRAME_SIZE for a, b in zip(ordered, ordered[1:])),
          f"VCAP gets four frames in turn, 0x{FRAME_SIZE:x} bytes apart ({', '.join(f'0x{f:08x}' for f in ordered)})")
    table = bytes(sim.peek(0xA0000000 | word(VCAP + 0x10), 0x600))
    taps = struct.unpack("<768h", table)
    sums = [sum(taps[i:i + 8]) for i in range(0, 0x200, 8)] + [sum(taps[i:i + 4]) for i in range(0x200, 768, 4)]
    check(set(sums) == {256}, f"VCAP's filter table at 0x{word(VCAP + 0x10):08x}: every row sums to 256 "
                              f"({len(sums)} rows)")
    print("All checks passed" if not failures else f"{len(failures)} check(s) failed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
