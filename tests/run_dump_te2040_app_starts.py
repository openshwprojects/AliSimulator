#!/usr/bin/env python3
"""
The Comsat TE 2040 (MStar MSD7818 "Kronus", chips/msd7818.py) boots into its
eCos application on the MStar platform (platforms.MSTAR): the image is
recognised as MStar and the simulator moves to that memory map; the boot
block brings up the DDR (MIU ready, memory self-test passed) and starts
U-Boot 1.1.6, which finds the flash through the PM ISP controller (JEDEC EF
40 16), saves its environment (both copies, checked in the flash image),
unpacks the 7.6 MB application with its LZMA
SDK 9 decoder -- in Python (the simulator's LZMA fast path), checked by
U-Boot's own CRC of the output -- and jumps to it at 0x80000224.  The
application's eCos idle loop is then found and handed to the C++ core, and
the application programs the GE (its first OSD commands).
"""
import os
import sys
import time
import zlib
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from simulator import AliMipsSimulator

DUMP = "COMSAT TE 2040/comsat_te2040.bin"
APP_SIZE = 0x744C74             # the application's unpacked size (its LZMA header)
ENV_SECTORS = (0x3E0000, 0x3F0000)  # U-Boot's environment and its copy: the flash's last two 64 KB sectors
failures = []


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


print("=== Regression Test: Comsat TE 2040 (MStar MSD7818) boots into its eCos application ===")
uart = []
sim = AliMipsSimulator(log_handler=lambda m: None)
sim.setSPIDump(False)
sim.setUartHandler(lambda c: uart.append(c))
sim.loadFile(DUMP)
sim.max_instructions = 0
check(sim.chip.name == "MSD7818" and sim.platform.name == "MStar",
      f"recognised as {sim.chip.name} on the {sim.platform.name} platform")
check(bytes(sim.peek(0xBFC00000, 4)) == bytes.fromhex("020b0000") and
      bytes(sim.peek(0xB4080000, 4)) == bytes.fromhex("deadbeef"),
      "the flash shows at the reset vector (0xBFC00000) and through the XIU (0xB4000000)")
env_before = [bytes(sim.rom_image[s:s + 0x10000]) for s in ENV_SECTORS]
start = time.time()
text = ""
while sim._vtime() < 30 and "## Starting application" not in text:
    sim.run(max_vtime=sim._vtime() + 0.5)
    text = "".join(uart)
print(text[:1200])
for line in ("BIST0-OK", "U-Boot 1.1.6 (Apr  8 2012 - 21:15:04)", "Board: MSTAR KRNOUS (CPU Speed 552 MHz)",
             "Flash is detected (0x0703, 0xEF, 0x40, 0x16)", "Saving Environment to spiflash...",
             "CRC check success !!", "## Starting application at 0x80000224 ..."):
    check(line in text, f"UART: {line!r}")
for sector, before in zip(ENV_SECTORS, env_before):
    # (the save's 64 KB go through the ISP's WDATA one byte at a time: the C++ core logs them)
    env = bytes(sim.rom_image[sector:sector + 0x10000])
    check(env != before and zlib.crc32(env[4:]) == int.from_bytes(env[:4], "little") and
          env[4:16] == b"bootdelay=0\0" and bytes(sim.peek(0xB4000000 + sector, 0x10000)) == env,
          f"the environment saved at flash 0x{sector:06X} (CRC good, the XIU window shows it)")
decodes = [d for d in sim.lzma_decodes if d[3] == APP_SIZE]
check(sim.engine != "cpp" or bool(decodes),
      f"the application was unpacked in Python (LZMA decodes: {[(hex(a), hex(o), n) for a, _i, o, n in sim.lzma_decodes]})")
app_t = sim._vtime()
while sim._vtime() < app_t + 6:
    sim.run(max_vtime=sim._vtime() + 0.5)
if sim.engine == "cpp":
    check(bool(sim.chip.idle_head), f"the eCos idle loop was found (0x{sim.chip.idle_head or 0:08X})")
check(sim.ge_ops > 0, f"the application programs the GE ({sim.ge_ops} commands)")
check(sim.timer_irq_count > 1000, f"the CP0 timer ticks ({sim.timer_irq_count} interrupts)")
print(f"\n{sim._vtime():.1f} s of firmware time in {time.time() - start:.1f} s")
if failures:
    print(f"[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("[PASS] Comsat TE 2040 boots into its application")
