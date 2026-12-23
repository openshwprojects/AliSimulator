"""
Fast checks of the S3922 family (chips/s3922.py), no firmware boot:

1. an image whose HEAD record and ARM vectors say so loads as an S3922 -- its
   bootloader in RAM at the record's address, the CPU there --, with the chip
   ID, the interrupt controller and 512 MB of DDR that also show at 0x40000000;
   loading other families' images after it leaves none of that behind, and an
   S3922 image after a 256 MB C3505 one gets it all again.
2. GPIO (ali/gpio_s3922.py; in the C++ core Core::gpio_regs): a guest program
   bit-bangs a CH455 on GPIO 180 / 181 as the Amikos' boards have it, with
   stores to the bank's DO and DIR registers; the panel decoder gets the
   digits, acknowledges on SDA, and the program reads that at the DI register.
3. the GTMedia V8 UHD's key table of 24-bit codes (ali/ir_remote.py): found in
   a synthetic RAM image, its keys' NEC frames decode to the table's codes,
   and an ordinary 16-bit table still comes first.
"""
import os
import struct
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import numpy as np
from uc_const import UC_MIPS_REG_PC

from ali import ir_remote
from chips import detect
from chips.s3922 import head_record
from simulator import AliMipsSimulator, flash_size_for
from tm1650_decoder import TM1650Decoder

AMIKO, V8 = "AMIKO HD9265+/Amiko_HD9265+_1.0.10_emu.abs", "GTMEDIA V8 UHD/GTMedia_V8UHD_V248_20231110.bin"
C3505_256M, M3801 = "FERGUSON ARIVA 255 COMBO/Ferguson_A255_V1.32B4.abs", "dump.bin"
ok = True


def check(cond, msg):
    global ok
    print(("  [PASS] " if cond else "  [FAIL] ") + msg)
    ok &= bool(cond)


def word(sim, address):
    return int.from_bytes(sim.peek(address, 4), "little")


def handlers(sim):
    return {id(getattr(h, "__self__", None)) for table in (sim._mmio_rd, sim._mmio_wr) for hs in table.values() for h in hs}


def mapped(sim, address):
    return any(b <= address <= e for b, e, _p in sim.mu.mem_regions())


def s3922_state(sim, image, entry):
    """What an S3922 image must find after loadFile."""
    sim.mu.mem_write(0x80123450, b"low ")
    sim.mu.mem_write(0x5F123450, b"high")
    return (type(sim.chip).__name__ == "S3922" and word(sim, 0xB8000000) >> 16 == 0x3922
            and sim.ram_size == 0x20000000 and sim._ic_en == 0xB8081140
            and sim.mu.reg_read(UC_MIPS_REG_PC) & 0xFFFFFFFF == entry
            and bytes(sim.mu.mem_read(entry, 64)) == bytes(sim.rom_image[0x5C00:0x5C40])
            and bytes(sim.mu.mem_read(0x40123450, 4)) == b"low " and bytes(sim.mu.mem_read(0x5F123450, 4)) == b"high"
            and id(sim.chip.gpio) in handlers(sim))


print("=== Test: the S3922 family ===")
sim = AliMipsSimulator(rom_size=max(flash_size_for(d) for d in (AMIKO, V8, C3505_256M, M3801)), log_handler=lambda m: None)
sim.setSPIDump(False)
sim.setI2CDump(False)
sim.loadFile(AMIKO)
check(s3922_state(sim, AMIKO, 0x81000200),
      f"the HD9265+: {type(sim.chip).__name__}, chip word 0x{word(sim, 0xB8000000):08X}, {sim.ram_size >> 20} MB of DDR, also at "
      f"0x40000000, the bootloader at 0x{sim.mu.reg_read(UC_MIPS_REG_PC) & 0xFFFFFFFF:08X}")
image = bytearray(sim.rom_image)
check(head_record(image) == (0x5C00, 0x81000200, head_record(image)[2]) and detect(image).__name__ == "S3922",
      "its HEAD record names the bootloader")
image[0x800] ^= 1
check(head_record(image) is None and detect(image).__name__ != "S3922", "without the ARM vectors it is not an S3922")

for name, family, ram in ((M3801, "M3801", 0x08000000), (C3505_256M, "C3505", 0x10000000)):
    if type(sim.chip).__name__ != "S3922":
        sim.loadFile(V8)
    old = sim.chip
    sim.loadFile(name)
    left = [type(d).__name__ for d in vars(old).values() if hasattr(d, "__dict__") and d is not sim and id(d) in handlers(sim)]
    check(type(sim.chip).__name__ == family and sim.ram_size == ram and not left and not mapped(sim, 0x40123450)
          and sim.ram_window is None and sim._ic_en == 0xB8000038 and sim._IC_GE == 4 and sim.irc_line == sim._IC_IRC,
          f"{name} after it: {family}, {sim.ram_size >> 20} MB, no window at 0x40000000, no handler left ({left or 'none'})")
sim.loadFile(V8)
check(s3922_state(sim, V8, 0x81E00200), "the V8 UHD after the 256 MB C3505: all of the S3922 again")

# -- 2: a CH455 on GPIO 180 (SCL) / 181 (SDA): bank 5, bits 20 / 21
BANK, DIR, DO, DI, SCL, SDA = 0x8D220, 0x10, 0x14, 0x18, 1 << 20, 1 << 21
CODE, RECORDS = 0x80400000, 0xA0480000
ops, reads = [], 0


def pins(scl, sda, sda_in=False):
    ops.extend([("w", DIR, SCL | (0 if sda_in else SDA)), ("w", DO, SCL * scl | SDA * sda)])


def send(data):
    """START, the bytes (each followed by the ACK clock with SDA as an input), STOP."""
    global reads
    pins(1, 1); pins(1, 0); pins(0, 0)
    for b in data:
        for i in range(7, -1, -1):
            pins(0, b >> i & 1); pins(1, b >> i & 1); pins(0, b >> i & 1)
        pins(0, 1, True); pins(1, 1, True)
        ops.append(("r", DI, reads)); reads += 1
        pins(0, 1, True)
    pins(0, 0); pins(1, 0); pins(1, 1)


for data in ((0x48, 0x01), (0x68, 0x06), (0x6A, 0x5B), (0x6C, 0x4F), (0x6E, 0x66)):     # on; the digits 1, 2, 3, 4
    send(data)
code = [0x3C10B808, 0x36100000 | 0xD220, 0x3C110000 | RECORDS >> 16]       # s0 = the bank, s1 = the records
for op, reg, v in ops:
    if op == "w":
        code += [0x3C080000 | v >> 16, 0x35080000 | v & 0xFFFF, 0xAE080000 | reg]       # lui / ori t0; sw t0, reg(s0)
    else:
        code += [0x8E090000 | reg, 0xAE290000 | 4 * v]                                  # lw t1, reg(s0); sw t1, 4v(s1)
end = CODE + 4 * len(code)
code += [0x1000FFFF, 0]                                                                 # b . ; nop
panel = TM1650Decoder(scl_gpio=180, sda_gpio=181, log_handler=lambda m: None)
panel.dump_enabled = False
sim.setGpioHandler(panel.on_gpio_write)
sim.mu.mem_write(CODE, struct.pack(f"<{len(code)}I", *code))
sim.mu.reg_write(UC_MIPS_REG_PC, CODE)
for _ in range(100):
    sim.run(max_instructions=sim.instruction_count + 2000)
    if sim.mu.reg_read(UC_MIPS_REG_PC) & 0xFFFFFFFE == end:
        break
acks = [v & SDA for v in struct.unpack(f"<{reads}I", bytes(sim.mu.mem_read(RECORDS, 4 * reads)))]
check(panel.get_display_text() == "1234", f"the CH455 on GPIO 180 / 181 shows [{panel.get_display_text()}]")
check(not any(acks), f"and its {reads} acknowledges read 0 at the bank's DI register")

# -- 3: the 24-bit key table
ram = np.zeros(0x20000, dtype=np.uint8)
keys = {vk: (0x01FC << 8) | ir_remote.bitrev8(~cmd) for vk, cmd in zip(range(20), range(3, 23))}
for i, (vk, c) in enumerate(keys.items()):
    ram[0x4008 + 8 * i:0x4010 + 8 * i] = np.frombuffer(struct.pack("<2I", c << 8 | 0x09, vk), dtype=np.uint8)
check(ir_remote.find_key_table(ram) == keys, "a table of 24-bit codes is found")
good = True
for vk, c in keys.items():
    address, command, high = ir_remote.frame_from_ir16(c)
    received = int.from_bytes(bytes(ir_remote.bitrev8(b) for b in (address, high, command, ~command & 0xFF)), "big")
    good &= (received >> 16) << 8 | received & 0xFF == c and command == vk + 3
check(good, "its keys' NEC frames come back as the table's codes")
plain = {vk: 0x6000 | ir_remote.bitrev8(~cmd) for vk, cmd in zip(range(20), range(3, 23))}
for i, (vk, c) in enumerate(plain.items()):
    ram[0x9000 + 8 * i:0x9008 + 8 * i] = np.frombuffer(struct.pack("<2I", c << 16 | 0x11, vk), dtype=np.uint8)
check(ir_remote.find_key_table(ram) == plain, "a table of 16-bit codes beside it goes first")
print(f"\n[{'PASS' if ok else 'FAIL'}] the S3922 family")
sys.exit(0 if ok else 1)
