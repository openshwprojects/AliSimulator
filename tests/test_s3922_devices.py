"""
The S3922's devices that differ from its relatives' (chips/s3922.py), driven by
small guest programs on an S3922 image that is loaded but not booted:

  fields  - the video output (ali/video_m36.VideoOutputS3922) interrupts the
            CPU once per field through interrupt-controller line 68: both
            heads' status words show the vertical blank and the top and the
            bottom field in turns; the handler's write-1-to-clear drops the line
  polled  - with interrupts off: an enable bit set while its status is pending
            raises the line at once, either head drives it, a byte store clears
            only the bits it names, and the enables gone the status stays
  mac     - the Ethernet MAC at 0xB802D000: its software reset completes at
            once, an MDIO read is over at once and gives 0xFFFF (no PHY), an
            MDIO write leaves the data alone
  memory  - the 512 MB of DDR through KSEG0, KSEG1 and the window at
            0x40000000: one memory, its upper half too, which the devices and
            the flash hide in KSEG0 -- the CPU loads, stores and runs code
            there, and the devices see the same bytes at the physical address
"""
import os
import struct
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

from mips_asm import (A0, CAUSE, ERET, K0, K1, NOP, RA, S0, S1, S4, STATUS, T0, T1, T2, T8, T9, V0, VECTOR, ZERO,
                      addiu, b, li, lw, mfc0, mtc0, sw)
from uc_const import UC_MIPS_REG_PC, UC_MIPS_REG_S1, UC_MIPS_REG_S4

from simulator import AliMipsSimulator, flash_size_for

DUMP = "AMIKO HD9265+/Amiko_HD9265+_1.0.10_emu.abs"
CODE, LOG = 0x80400000, 0x80480000                      # the programs, one after the other, and what they record
IC_STATUS2, IC_ENABLE2 = 0xB8081188, 0xB8081148         # the controller's words of the lines 64..95
LINE = 1 << (68 - 64)                                   # the video output's
HEAD0, HEAD1, ENABLE, STATUS_REG = 0xB8006200, 0xB8006300, 0x88, 0x8C
BLANK, TOP, BOTTOM = 0x04, 0x10, 0x20
ok = True


def check(cond, msg):
    global ok
    print(("  [PASS] " if cond else "  [FAIL] ") + msg)
    ok &= bool(cond)


def sb(rt, off, base): return 0xA0000000 | base << 21 | rt << 16 | (off & 0xFFFF)
def lhu(rt, off, base): return 0x94000000 | base << 21 | rt << 16 | (off & 0xFFFF)
def jalr(rs): return 0x0000F809 | rs << 21
def jr(rs): return 0x00000008 | rs << 21


def write_code(sim, address, words):
    sim.mu.mem_write(address, struct.pack(f"<{len(words)}I", *words))


def start(sim, words):
    """Point the CPU at a program, at an address no other one had (Unicorn keeps the blocks it
    translated when the host writes over their code); returns where it ends."""
    global CODE
    address, CODE = CODE, CODE + (4 * len(words) + 0xFFF & ~0xFFF)
    write_code(sim, address, words)
    sim.mu.reg_write(UC_MIPS_REG_PC, address)
    return address + 4 * len(words)


def run_code(sim, ops):
    """Run a program of device accesses to its end; returns what its loads read.  ops: ("w", address, value),
    ("b", address, value) -- a byte store --, ("r", address), ("h", address) -- a halfword load."""
    code, loads = li(S4, LOG), 0
    for op, address, *value in ops:
        code += li(T0, address)
        if op in "wb":
            code += li(T1, value[0]) + [(sw if op == "w" else sb)(T1, 0, T0)]
        else:
            code += [(lw if op == "r" else lhu)(T1, 0, T0), sw(T1, 4 * loads, S4)]
            loads += 1
    end = start(sim, code + [b(-1), NOP]) - 8
    for _ in range(200):
        sim.run(max_instructions=sim.instruction_count + 1000)
        if sim.mu.reg_read(UC_MIPS_REG_PC) & 0xFFFFFFFE in (end, end + 4):
            break
    else:
        raise RuntimeError("the guest program did not come to its end")
    return list(struct.unpack(f"<{loads}I", bytes(sim.mu.mem_read(LOG, 4 * loads))))


def next_field(sim):
    """Idle in the guest until the video output's next field."""
    fields = sim.chip.video_output.fields
    for _ in range(2000):
        if sim.chip.video_output.fields > fields:
            return
        sim.run(max_instructions=sim.instruction_count + 200_000)
    raise RuntimeError("no field came")


print("=== Test: the S3922's own devices ===")
sim = AliMipsSimulator(rom_size=flash_size_for(DUMP), log_handler=lambda m: None)
sim.setSPIDump(False)
sim.setI2CDump(False)
sim.loadFile(DUMP)
video = sim.chip.video_output

# -- fields: each interrupt logs Cause and the controller's word, acknowledges both heads' status, which it
#    logs too, and then logs the controller's word and Cause again
handler = [mfc0(K0, CAUSE), sw(K0, 0, S4), lw(K0, 0, T8), sw(K0, 4, S4),
           lw(K1, STATUS_REG, T9), sw(K1, 8, S4), sw(K1, STATUS_REG, T9),
           lw(K1, 0x100 + STATUS_REG, T9), sw(K1, 12, S4), sw(K1, 0x100 + STATUS_REG, T9),
           lw(K0, 0, T8), sw(K0, 16, S4), mfc0(K0, CAUSE), sw(K0, 20, S4),
           addiu(S4, S4, 24), addiu(S1, S1, 1), ERET, NOP]
main = (li(T8, IC_STATUS2) + li(T9, HEAD0) + li(S4, LOG) + [addiu(S1, ZERO, 0)]
        + li(T1, BLANK | TOP | BOTTOM) + [sw(T1, ENABLE, T9), sw(T1, 0x100 + ENABLE, T9)]
        + li(T0, IC_ENABLE2) + li(T1, LINE) + [sw(T1, 0, T0)]
        + li(T2, 0x10000801) + [mtc0(T2, STATUS)]               # CU0, IM3 (the controller's), IE
        + [addiu(S0, S0, 1), b(-2), NOP])
write_code(sim, VECTOR, handler)
start(sim, main)
before = video.fields
for _ in range(2000):
    sim.run(max_instructions=sim.instruction_count + 200_000)
    if sim.mu.reg_read(UC_MIPS_REG_S1) >= 8:
        break
count = sim.mu.reg_read(UC_MIPS_REG_S1)
raised = video.fields - before
size = sim.mu.reg_read(UC_MIPS_REG_S4) - LOG
records = [struct.unpack("<6I", bytes(sim.mu.mem_read(LOG + i, 24))) for i in range(0, size, 24)]
check(count >= 8 and len(records) == count and raised - 1 <= count <= raised,
      f"one interrupt per field: {count} for {raised} fields")
check(all(r[0] & 0x87C == 0x800 and r[1] & LINE for r in records), "each comes through line 68 and IP3")
check(not any(r[4] & LINE or r[5] & 0x800 for r in records), "and the handler's acknowledge drops both")
shown = [r[2] & 0x1FF for r in records]
check(all(r[2] == r[3] for r in records) and set(shown) == {BLANK | TOP, BLANK | BOTTOM}
      and all(a != c for a, c in zip(shown, shown[1:])),
      f"both heads show the vertical blank and the fields in turns ({', '.join(hex(s) for s in shown[:4])}, ...)")

# -- polled, with interrupts off
start(sim, [mtc0(ZERO, STATUS), b(-1), NOP])
sim.run(max_instructions=sim.instruction_count + 100)
run_code(sim, [("w", HEAD0 + ENABLE, 0), ("w", HEAD1 + ENABLE, 0)])
next_field(sim)
r = run_code(sim, [("r", HEAD0 + STATUS_REG), ("r", IC_STATUS2), ("w", HEAD0 + ENABLE, BLANK), ("r", IC_STATUS2)])
check(r[0] & BLANK and not r[1] & LINE and r[2] & LINE,
      "a pending status raises the line when its enable bit is set, not before")
r = run_code(sim, [("b", HEAD0 + STATUS_REG, BLANK), ("r", HEAD0 + STATUS_REG), ("r", IC_STATUS2), ("r", HEAD1 + STATUS_REG),
                   ("w", HEAD1 + ENABLE, BLANK), ("r", IC_STATUS2)])
check(not r[0] & BLANK and r[0] & (TOP | BOTTOM) and not r[1] & LINE,
      f"a byte store clears the blank alone (status 0x{r[0]:X}) and the line drops")
check(r[2] & BLANK and r[3] & LINE, "the other head still has its blank and drives the line in its turn")
r = run_code(sim, [("w", HEAD0 + ENABLE, 0), ("w", HEAD1 + ENABLE, 0), ("r", IC_STATUS2), ("r", HEAD1 + STATUS_REG)])
check(not r[0] & LINE and r[1] & BLANK, "both enables gone: the line drops, the status stays for polling")
next_field(sim)
r = run_code(sim, [("r", IC_STATUS2), ("w", IC_ENABLE2, 0), ("w", HEAD0 + ENABLE, BLANK), ("r", IC_STATUS2)])
check(not r[0] & LINE and not r[1] & LINE, "nor does the next field raise it, nor a line the controller has not enabled")

# -- the Ethernet MAC
MAC, MDIO = 0xB802D000, 0xB802D07C
r = run_code(sim, [("w", MAC, 0x0000000F), ("r", MAC),
                   ("w", MDIO + 4, 0x12345678), ("w", MDIO, 0x80000000 | 1 << 21 | 2 << 16), ("r", MDIO), ("h", MDIO + 6),
                   ("w", MDIO, 0x88000000 | 1 << 21 | 2 << 16), ("r", MDIO), ("h", MDIO + 6), ("h", MDIO + 4)])
check(r[0] == 0x07, f"the MAC's software reset is over when it is read back (0x{r[0]:X})")
check(not r[1] & 0x80000000 and r[2] == 0x1234, "an MDIO write completes and leaves the data word alone")
check(not r[3] & 0x80000000 and r[4] == 0xFFFF and r[5] == 0x5678, f"an MDIO read completes with 0x{r[4]:04X}: no PHY answers")

# -- the memory
low, high = 0x01500000, 0x1F000000                      # physical; 0x9F000000 is not this DDR but the flash window's mirror
r = run_code(sim, [("w", 0x80000000 | low, 0x11223344), ("r", 0x40000000 | low),
                   ("w", 0x40000004 | low, 0x55667788), ("r", 0xA0000004 | low), ("r", 0x80000004 | low),
                   ("w", 0x40000000 | high, 0xCAFEF00D), ("w", 0x5FFFFFFC, 0x0DDBA115), ("r", 0x40000000 | high),
                   ("r", 0x5FFFFFFC)])
check(r[:3] == [0x11223344, 0x55667788, 0x55667788], "KSEG0, KSEG1 and the window at 0x40000000 show one memory")
check(r[3:] == [0xCAFEF00D, 0x0DDBA115], "the window reaches the DDR's upper half, to its last word")
seen = [struct.unpack_from("<I", sim.ram_buffer, a)[0] for a in (low, low + 4, high, 0x1FFFFFFC)]
check(sim.ram_size == 0x20000000 and seen == [0x11223344, 0x55667788, 0xCAFEF00D, 0x0DDBA115],
      "and the devices see the same bytes at their physical addresses")
write_code(sim, 0x5E000000, [addiu(V0, A0, 0x111), jr(RA), addiu(V0, V0, 0x222)])       # (the second in the delay slot)
sim.mu.mem_write(LOG, bytes(4))
start(sim, li(T0, 0x5E000000) + [addiu(A0, ZERO, 0x1000), jalr(T0), NOP] + li(T1, LOG) + [sw(V0, 0, T1), b(-1), NOP])
sim.run(max_instructions=sim.instruction_count + 200)
got = struct.unpack("<I", bytes(sim.mu.mem_read(LOG, 4)))[0]
check(got == 0x1333, f"a function in the upper half runs and returns (0x{got:X})")

print(f"\n[{'PASS' if ok else 'FAIL'}] the S3922's own devices")
sys.exit(0 if ok else 1)
