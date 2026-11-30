#!/usr/bin/env python3
"""
The MStar platform (platforms.py, mstar/, chips/msd7818.py) without running a
firmware: the switch between the ALi and the MStar memory maps -- in both
directions, after which an ALi image boots exactly as on a fresh simulator --
and each MStar device model driven through the physical register window, the
way the guest's loads and stores reach it:

  * the PM ISP controller and the serial flash behind it (ID, status, write
    enable, erase in trigger mode, page program with the address registers),
    the flash's change visible through the XIU window;
  * the GE: a rectangle fill, a blit with format conversion, the clip window;
  * the GOP: its sub-bank selector, a window, the capture of the output;
  * the interrupt controller and the IR receiver: a remote frame with the
    customer code decoded into the FIFO, FIQ 27 raising the CPU's IP3 while
    unmasked and pending, the pop; another remote's frame ignored;
  * the audio DSPs' command / acknowledge mailbox and self-clearing IDMA bits;
  * the MStar detection, and (C++ engine) a Count write equal to Compare
    matching at once and the eCos idle loop's head being found and skipped.
"""
import os
import struct
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import numpy as np

import platforms
from chips.msd7818 import MSD7818, is_mstar_image
from mstar import reg, riu_offset
from simulator import AliMipsSimulator, resolve_dump
from uc_const import UC_MIPS_REG_PC

TE2040 = "COMSAT TE 2040/comsat_te2040.bin"
ALI = "dump.bin"
RIU = 0x1F000000                    # the device window, physical: handlers run for host accesses here
failures = []


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


def w16(sim, off, value):
    sim.mu.mem_write(RIU + off, struct.pack("<H", value & 0xFFFF))


def r16(sim, off):
    return struct.unpack("<H", bytes(sim.mu.mem_read(RIU + off, 2)))[0]


def new_sim():
    sim = AliMipsSimulator(log_handler=lambda m: None)
    sim.setSPIDump(False)
    sim.setUartHandler(lambda c: None)
    return sim


def boot_uart(sim, dump, n=3_000_000):
    out = []
    sim.setUartHandler(lambda c: out.append(c))
    sim.loadFile(dump)
    sim.run(n)
    return "".join(out)


print("=== Test: the MStar platform's memory map, devices and switch ===")
sim = new_sim()
print(f"engine: {sim.engine}")

# ---- detection ----
with open(resolve_dump(TE2040), "rb") as f:
    te_image = f.read()
with open(resolve_dump(ALI), "rb") as f:
    ali_image = f.read()
check(is_mstar_image(te_image) and not is_mstar_image(ali_image), "the TE 2040 is MStar, dump.bin is not")
check(MSD7818.app_header(te_image) == (0x80000180, 0x80000224, 0x8001C, 0x27C519),
      "the eCos application's header (load 0x80000180, entry 0x80000224, LZMA at 0x8001C)")

# ---- the switch: ALi -> MStar -> ALi, the ALi boot unchanged ----
fresh = boot_uart(new_sim(), ALI)
sim.loadFile(TE2040)
check(sim.platform is platforms.MSTAR and sim.chip.name == "MSD7818", "loadFile moved to the MStar platform")
check(bytes(sim.peek(0xBFC00000, 4)) == te_image[:4] and bytes(sim.peek(0xB4080000, 4)) == te_image[0x80000:0x80004],
      "MStar: the flash at the reset vector and through the XIU window")
check(sim.mu.reg_read(UC_MIPS_REG_PC) == 0xBFC00000, "MStar: the CPU starts at 0xBFC00000")
try:
    sim.peek(0xB8000000, 4)
    ali_view = True
except Exception:
    ali_view = False
check(not ali_view, "MStar: the ALi register window (0xB8000000) is gone")
again = boot_uart(sim, ALI)
check(sim.platform is platforms.ALI and sim.chip.name == "M3801", "loadFile moved back to the ALi platform")
check(again == fresh and len(fresh) > 20,
      f"dump.bin's boot after ALi -> MStar -> ALi prints what a fresh simulator's does ({len(fresh)} UART bytes)")
sim.loadFile(TE2040)

# ---- ISP and the serial flash ----
from mstar import isp
OFF_FLASH = 0x3F0000


def isp_cmd(cmd, read=0, addr=None):
    if addr is not None:
        w16(sim, isp.ADDR_L, addr & 0xFFFF)
        w16(sim, isp.ADDR_H, addr >> 16)
    w16(sim, isp.COMMAND, cmd)
    out = []
    for _ in range(read):
        w16(sim, isp.RDREQ, 1)
        out.append(r16(sim, isp.RDATA) & 0xFF)
    w16(sim, isp.CECLR, 1)
    return out


check(isp_cmd(0x9F, 3) == [0xEF, 0x40, 0x16], "ISP: JEDEC ID EF 40 16 (a 4 MB W25Q32)")
check(r16(sim, reg(0x0008, 0x15)) & 1 and r16(sim, reg(0x0008, 0x17)) & 1, "ISP: the ready bits read set")
isp_cmd(0x06)
check(isp_cmd(0x05, 1)[0] & 0x02, "ISP: WREN sets the status register's write-enable latch")
w16(sim, isp.TRIGGER, 0x3333)                       # erase 64 KB in trigger mode: command and address as data
for b in (0xD8, OFF_FLASH >> 16, (OFF_FLASH >> 8) & 0xFF, OFF_FLASH & 0xFF):
    w16(sim, isp.WDATA, b)
w16(sim, isp.TRIGGER, 0x5555)
w16(sim, isp.CECLR, 1)
check(bytes(sim.peek(0xB4000000 + OFF_FLASH, 16)) == b"\xff" * 16, "ISP: a block erase shows in the XIU window")
isp_cmd(0x06)
w16(sim, isp.ADDR_L, (OFF_FLASH + 0x10) & 0xFFFF)
w16(sim, isp.ADDR_H, (OFF_FLASH + 0x10) >> 16)
w16(sim, isp.COMMAND, 0x02)                         # page program: the address from ADDR_H:ADDR_L
for b in b"MStar":
    w16(sim, isp.WDATA, b)
w16(sim, isp.CECLR, 1)
check(bytes(sim.peek(0xB4000000 + OFF_FLASH + 0x10, 5)) == b"MStar" and
      bytes(sim.rom_image[OFF_FLASH + 0x10:OFF_FLASH + 0x15]) == b"MStar",
      "ISP: a page program lands in the image and the XIU window")
check(isp_cmd(0x03, 4, addr=OFF_FLASH + 0x10) == list(b"MSta"), "ISP: READ through the controller reads it back")

# ---- GE: fill, blit, clip ----
from mstar import ge as ge_mod
GE = ge_mod.BASE
DST, SRC, PITCH = 0x00100000, 0x00140000, 64      # RGB565 16x8 destination, ARGB8888 source


def ge_regs(**kw):
    for name, value in kw.items():
        w16(sim, GE + 4 * int(name[1:], 16), value)


ram = np.frombuffer(sim.ram_buffer, dtype=np.uint8, count=sim.ram_size)
ram[DST:DST + PITCH * 8] = 0
ge_regs(r00=0x0001, r26=DST & 0xFFFF, r27=DST >> 16, r33=PITCH, r34=0x0800,       # dst RGB565
        r55=0, r56=15, r57=0, r58=7,                                             # clip: the whole 16x8
        r68=2, r69=1, r6A=5, r6B=3, r70=0x00FF, r71=0xFF00)                      # (2,1)-(5,3) blue (B,G | R,A)
ops0 = sim.ge_ops
ge_regs(r60=0x0030)                                                              # rectangle fill
px = ram[DST:DST + PITCH * 8].view("<u2").reshape(8, PITCH // 2)
check(px[1, 2] == 0x001F and px[3, 5] == 0x001F and px[1, 1] == 0 and px[4, 5] == 0 and sim.ge_ops == ops0 + 1,
      "GE: a rectangle fill writes RGB565 blue inside its rectangle only, counted in sim.ge_ops")
src = np.zeros((2, 4), dtype="<u4")
src[:] = 0xFFFF0000                                                              # ARGB8888 opaque red
ram[SRC:SRC + src.nbytes] = src.view(np.uint8).ravel()
ge_regs(r20=SRC & 0xFFFF, r21=SRC >> 16, r30=16, r34=0x080F,                     # src ARGB8888, pitch 16
        r55=0, r56=8, r57=0, r58=7,                                              # clip x <= 8
        r68=6, r69=5, r6A=9, r6B=6, r6C=0, r6D=0, r01=0)                         # (6,5)-(9,6) from (0,0)
ge_regs(r60=0x0040)                                                              # bitblt
check(px[5, 6] == 0xF800 and px[6, 8] == 0xF800 and px[5, 9] == 0,
      "GE: a blit converts ARGB8888 red to RGB565 and stops at the clip window")

# ---- GOP: sub-banks and the capture ----
from mstar import gop as gop_mod
SEL = gop_mod.SELECT
w16(sim, SEL, 0)
w16(sim, reg(gop_mod.BANK, 0x30), 8)                # GOP0: stretch window 16 wide (in pairs), 8 high, 1:1
w16(sim, reg(gop_mod.BANK, 0x31), 8)
w16(sim, reg(gop_mod.BANK, 0x35), 0x1000)
w16(sim, reg(gop_mod.BANK, 0x36), 0x1000)
w16(sim, SEL, 1)                                    # its window bank
check(r16(sim, reg(gop_mod.BANK, 0x30)) == 0, "GOP: selecting sub-bank 1 shows its own registers")
w16(sim, reg(gop_mod.BANK, 0x00), 0x0011)           # window 0 on, RGB565
w16(sim, reg(gop_mod.BANK, 0x01), (DST // 8) & 0xFFFF)
w16(sim, reg(gop_mod.BANK, 0x02), (DST // 8) >> 16)
w16(sim, reg(gop_mod.BANK, 0x05), 16 * 2 // 8)       # H end: 16 pixels
w16(sim, reg(gop_mod.BANK, 0x08), 8)
w16(sim, reg(gop_mod.BANK, 0x09), PITCH // 8)
w16(sim, SEL, 0)
check(r16(sim, reg(gop_mod.BANK, 0x30)) == 8, "GOP: sub-bank 0's registers come back with the selector")
rgb = sim.capture_screen()
check(rgb.shape == (8, 16, 3) and tuple(rgb[1, 2]) == (0, 0, 255) and tuple(rgb[5, 7]) == (255, 0, 0)
      and tuple(rgb[0, 0]) == (0, 0, 0),
      f"GOP: the capture shows the window's RGB565 pixels at the output size ({rgb.shape[1]}x{rgb.shape[0]})")

# ---- the interrupt controller and the IR receiver ----
from mstar import intc as intc_mod, ir as ir_mod
irr = sim.mstar_ir
w16(sim, ir_mod.CTRL, 0x01BF)                       # the receiver on
w16(sim, ir_mod.CCODE, 0xFF00)                      # customer code: address 0x00, its complement 0xFF
FIQ_MASK = reg(intc_mod.BANK, 0x64) + 4 * (intc_mod.FIQ_IR >> 4)
w16(sim, FIQ_MASK, 0xFFFF)                          # FIQ 16..31 masked
sim.ir_send_nec(0x01, 0x22)                         # another remote
sim._advance_time(1.0)
irr.service()
check(irr.ignored == 1 and not irr.fifo, "IR: a frame with another customer code is not decoded")
check(r16(sim, ir_mod.STATUS) & 0x0200, "IR: the FIFO reads empty")
sim._advance_time(1.0)
sim.press_key("DOWN")
irr.service()
check(list(irr.fifo) == [(0x0A, False)] and not (r16(sim, ir_mod.STATUS) & 0x0200)
      and (r16(sim, ir_mod.DATA) >> 8) == 0x0A, "IR: DOWN (NEC 0x00/0x0A) is in the FIFO and its data register")
check(sim._ext_ip == 0, "INTC: FIQ 27 pending but masked: no IP3")
w16(sim, FIQ_MASK, 0xFFFF & ~(1 << (intc_mod.FIQ_IR & 15)))
status = r16(sim, reg(intc_mod.BANK, 0x6C) + 4 * (intc_mod.FIQ_IR >> 4))
check(sim._ext_ip == 0x0800 and status & (1 << (intc_mod.FIQ_IR & 15)),
      "INTC: unmasked, FIQ 27 shows in the FIQ status and raises the CPU's IP3")
w16(sim, ir_mod.POP, 0x21)
w16(sim, reg(intc_mod.BANK, 0x6C) + 4 * (intc_mod.FIQ_IR >> 4), 1 << (intc_mod.FIQ_IR & 15))
check(not irr.fifo and sim._ext_ip == 0, "IR / INTC: the pop empties the FIFO and the acknowledge drops IP3")

# ---- the audio DSPs' mailbox ----
from mstar import audio
for cmd_off, ack_off in audio.DSPS:
    sim.mu.mem_write(RIU + cmd_off - 1, struct.pack("<H", 0xF000))
    first = bytes(sim.mu.mem_read(RIU + ack_off, 1))[0]
    sim.mu.mem_write(RIU + cmd_off, b"\xf1")
    second = bytes(sim.mu.mem_read(RIU + ack_off, 1))[0]
    check((first, second) == (0x33, 0x77), f"audio DSP mailbox 0x{cmd_off:06X}: reload start -> 0x33, end -> 0x77")
sim.mu.mem_write(RIU + audio.IDMA[1], b"\x0b")
check(bytes(sim.mu.mem_read(RIU + audio.IDMA[1], 1))[0] == 0x03, "audio IDMA: the busy bits clear as they are set")

# ---- the core: Count == Compare, the eCos idle loop ----
if sim.engine == "cpp":
    CODE = 0x80010000
    # mtc0 $0, Compare; mtc0 $0, Count; mfc0 $t0, Cause; nop
    prog = struct.pack("<4I", 0x40805800, 0x40804800, 0x40086800, 0)
    sim.poke(CODE, prog)
    sim.mu.emu_start(CODE, CODE + 16, 0, 4)
    check(sim.count_eq_match and sim._ti, "core: on MStar a Count write equal to Compare matches at once (Cause.TI)")
    loop = bytearray(64)
    words = [0x3C038080, 0x3C028080, 0x8C422BFC, 0x24420001, 0xAC622BFC, 0x3C028080, 0x8C442BFC,
             0x0C000000, 0, 0x0C000000, 0, 0x1040FFF4]       # eCos idle_thread_main at -O0 (stub calls)
    ram[0x20000:0x20000 + 4 * len(words)] = np.array(words, dtype="<u4").view(np.uint8)
    head = MSD7818.find_idle_loop(ram, limit=0x00100000)
    check(head == 0x80020000, f"core: the eCos idle loop's head is found (0x{head or 0:08X})")
    ram[0x20000:0x20000 + 4 * len(words)] = 0
else:
    print("  (C++ engine only: the Count == Compare rule and the idle loop hook)")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] MStar platform")
