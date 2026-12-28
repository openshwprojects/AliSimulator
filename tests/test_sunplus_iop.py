#!/usr/bin/env python3
"""
The I/O processor of the Sunplus chips (sunplus/iop.py, sunplus/standby.py) against the programs
that the four boxes give it.  The simulator does not run them, it does what they do; here they run,
on a small 65C02 (cpu65c02.py), and both are asked the same:

  * the sum of the program at its start, and that it is there;
  * a frame of the remote: the bytes in the mailbox, with the MIPS's flags for one that was not
    taken and for the command's complement; a frame with a wrong complement gives nothing;
  * the program for the box switched off: which remotes, which command wakes it.
"""
import lzma
import os
import struct
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

from cpu65c02 import Cpu65C02
from simulator import AliMipsSimulator, resolve_dump
from sunplus import DEV_PHYS, grp

# where the image has the module (LZMA) with the two programs, and where they are in it
BOXES = [("ECHOLINK ZIPPER 2000/Echolink Zipper 2000 HSP06C0S4-B.bin", 0x01C000, 0x12340, 0x131FC),
         ("STARTRACK 6200/Startrack 6200 KDP1100HD A15056.bin", 0x040000, 0x11D68, 0x12B74),
         ("TELEZONE TZ662/Telezone TZ662 AO-S06F ML501 V1.1.bin", 0x0171D0, 0x117D0, 0x125DC),
         ("SENATOR 9900/Senator 9900 Super Gold.bin", 0x05C000, 0x15018, 0x16158)]
SIZE, WHOLE = 0x1000, 0x1400        # what is added up; the Senator's is longer than that
MAIL = 0x7FC0                       # the mailbox, as the 65C02 has it
TICK = 112e-6                       # from one timer interrupt to the next
STEPS = 60                          # instructions in that time
DELAY, SHORT = bytes((0xA0, 0xC8, 0xA2, 0xC8)), bytes((0xA0, 0x01, 0xA2, 0x01))      # LDY #200, LDX #200: 40000 rounds of nothing
CLOCK = bytes((30, 12, 28, 12, 0xEA, 7, 0, 0, 1, 1, 0xEB, 7, 2, 0))   # 0F47..0F54: 12:30, 28.12.2026; when to start; the second
BASE = 0x00300000                   # where the programs are in the simulator's RAM
failures = []


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


class Program:
    """A box's program on the 65C02."""

    def __init__(self, program):
        self.cpu = Cpu65C02(self._written)
        self.mem = self.cpu.memory
        self.mem[:WHOLE] = program.replace(DELAY, SHORT)
        self.cpu.pc, self.handler = self.cpu.word(0x200), self.cpu.word(0x204)
        # the remote's receiver: bit 0 of port 0, or bit 6 of port 2
        self.port, self.bit = (2, 0x40) if bytes((0xA5, 0x02, 0x29, 0x40, 0xC5)) in program else (0, 0x01)
        self.mem[self.port] |= self.bit

    def _written(self, address, value):
        if address == 0x3C:                 # (bit 1, the clock's setting: done at once)
            self.mem[address] &= ~0x02

    def start(self):
        """Let it add itself up; the mailbox's first six bytes after that."""
        self.mem[MAIL:MAIL + 6] = struct.pack("<HHH", 0x200, 0, SIZE)
        for _ in range(3_000_000):
            self.cpu.step()
            if self.mem[MAIL + 1] & 0x04:
                break
        box = bytes(self.mem[MAIL:MAIL + 6])
        self.mem[MAIL] = self.mem[MAIL + 1] = 0         # the MIPS has seen it
        return box

    def run(self, seconds, level=1):
        self.mem[self.port] = self.mem[self.port] & ~self.bit | (self.bit if level else 0)
        for _ in range(round(seconds / TICK)):
            if not self.cpu.i:
                self.mem[0x39] = 0x01       # the timer
                self.cpu.interrupt(self.handler)
            for _ in range(STEPS):
                self.cpu.step()

    def frame(self, *data):
        """An NEC frame as the receiver gives it out: low while there is light."""
        self.run(9e-3, 0), self.run(4.5e-3)
        for byte in data:
            for bit in range(8):
                self.run(0.56e-3, 0), self.run(1.69e-3 if byte >> bit & 1 else 0.56e-3)
        self.run(0.56e-3, 0), self.run(30e-3)


def programs(name, module, *places):
    with open(resolve_dump(name), "rb") as f:
        f.seek(module)
        out = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(f.read(), max(places) + WHOLE)
    return [out[at:at + WHOLE] for at in places]


def register(n, value=None):
    at = DEV_PHYS + grp(8, n)               # (host accesses run the handlers too)
    if value is None:
        return struct.unpack("<I", sim.mu.mem_read(at, 4))[0]
    sim.mu.mem_write(at, struct.pack("<I", value))


def model_start(program):
    """The same for the model, over its registers."""
    sim._ram_view[BASE:BASE + WHOLE] = program
    register(0, 1)                          # stopped
    register(8, 0x200), register(9, 0), register(10, SIZE)
    register(20, BASE & 0xFFFF), register(21, 0x1000 | BASE >> 16)
    register(0, 0)
    return struct.pack("<HHH", *(register(8 + n) for n in range(3)))


def model_frame(address, hi, command):
    iop.send(address, command, hi)
    iop._last_frame = -1e9
    iop.service()


def power_is_on(program):
    """Whether the program for the box switched off has begun to switch it on (bits 0 and 1 of 0x42 go away)."""
    for _ in range(20):
        if not program.mem[0x42] & 3:
            return True
        program.run(0.02)
    return False


for name, module, on, off in BOXES:
    box = name.split("/")[0]
    print(f"{box}:")
    running, waiting = programs(name, module, on, off)
    rom = resolve_dump(name)
    sim = AliMipsSimulator(rom_size=0x800000 if os.path.getsize(rom) > 0x400000 else 0x400000, log_handler=lambda *_: None)
    sim.setSPIDump(False)
    sim.loadFile(rom)
    iop = sim.sunplus_iop

    program = Program(running)
    real, model = program.start(), model_start(running)
    total = sum(running.replace(DELAY, SHORT)[:SIZE])
    # (its sum covers itself, and the work bytes from 0x50 on that the start has written: only the model's is exact)
    check(real[1] & 0x04 and struct.unpack("<HI", real)[1] >> 16 == total >> 16, f"the program adds itself up: {real.hex()}")
    check(model == struct.pack("<HI", 0x600, sum(running[:SIZE])), f"so does the model: {model.hex()}")
    program.run(0.05)

    for text, flags, frame in (("a frame", 0x00, (0x40, 0xBF, 0x0A)), ("another address, any two bytes", 0x00, (0x12, 0x34, 0x81)),
                               ("the one before not taken", 0x80, (0x00, 0xFF, 0x5A)), ("the command's complement", 0x10, (0x00, 0xFF, 0x1C))):
        for memory, at in ((program.mem, MAIL), (sim._mmio_view, None)):
            if at is None:
                iop.put(11, flags & 0x7F), iop.put(23, 0)
            else:
                memory[at + 11], memory[at + 23] = flags, 0
        program.frame(*frame, ~frame[2] & 0xFF)
        model_frame(*frame)
        if flags & 0x80:                    # (the model waits with the next frame until the MIPS has taken the last)
            iop.put(11, iop.byte(11) | 0x20)
        real, model = (bytes(program.mem[MAIL + n] for n in (10, 11, 12, 13, 23))), bytes(iop.byte(n) for n in (10, 11, 12, 13, 23))
        check(real == model, f"{text}: {real.hex()}, the model {model.hex()}")
    program.mem[MAIL + 11] = 0
    program.frame(0x00, 0xFF, 0x5A, 0xA4)
    check(not program.mem[MAIL + 11] & 0x80, "a frame whose complement is wrong: nothing")

    # switched off: customer 0xFD (the address's second byte, 0xBF, with its first bit on top), POWER 0x0A
    users, commands = (0xFD, 0xFF, 0, 0, 0, 0), (0x50, 0x5A, 0, 0, 0, 0)
    several = bytes((0xDD, 0x59, 0x0F)) in waiting          # a list of remotes, or the one in the mailbox
    for text, frame, wakes in (("POWER", (0x40, 0xBF, 0x0A), True), ("another key", (0x40, 0xBF, 0x0B), False),
                               ("another remote", (0x40, 0xBE, 0x0A), False), ("the second remote's POWER", (0x00, 0xFF, 0x5A), several)):
        program = Program(waiting)
        program.start()
        mem = program.mem
        mem[0xF47:0xF55], mem[0xF59:0xF65], mem[MAIL + 2:MAIL + 4] = CLOCK, bytes(users + commands), bytes((users[0], commands[0]))
        mem[MAIL + 1] |= 0x08               # the power off
        for _ in range(50):
            if mem[0x42] & 3:               # it is ready
                break
            program.run(0.02)
        program.frame(*frame, ~frame[2] & 0xFF)
        real = power_is_on(program)
        model_start(waiting)
        sim._ram_view[BASE + 0xF47:BASE + 0xF55], sim._ram_view[BASE + 0xF59:BASE + 0xF65] = CLOCK, bytes(users + commands)
        register(9, users[0] | commands[0] << 8)
        standby = sim.standby
        standby.reset()
        register(8, register(8) | 0x800)
        gone, standby.start = standby.off, None
        iop.send(frame[0], frame[2], frame[1])
        standby.listen()
        check(gone and real == wakes == standby.wake, f"off, {text}: {'on again' if real else 'stays off'}, the model {'on' if standby.wake else 'off'}")
        standby.reset()

print()
if failures:
    print(f"FAILED ({len(failures)}): " + "; ".join(failures))
    sys.exit(1)
print("All Sunplus I/O processor checks passed!")
