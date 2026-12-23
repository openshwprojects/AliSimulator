"""
Fast checks of the standby controllers (ali/standby.py), no firmware boot:

1. The M3606's PMU: bits 6 and 7 of 0xB8018D00 together switch the box off, once
   it has the frame of a key; keys() reads that key's code from the frame.
   So does the chip's watchdog, for a restart, when it is about to overflow; not a
   watchdog seconds away, nor with watchdog.py's model of it, which only counts.
   Another chip with the switch calls switch_off() with the keys it knows.
2. The 8051 core of the later chips: it answers when its reset ends with a program
   in its memory and its start not held back, and bit 0 of 0xB805D210 switches the
   box off; keys() finds the codes in every form the firmwares have them, and
   takes nothing else for one.
3. A box that is off runs no code: run() passes the time up to its limit, the
   devices lose their registers, the controllers keep theirs, and of the remote's
   keys only POWER sets `wake`.
4. loadFile(..., kept=...) starts the same box again: its flash as the firmware
   left it, its controllers' memory, everything else as after plugging it in.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import numpy as np

from ali import ir_remote
from simulator import AliMipsSimulator, flash_size_for, resolve_dump
from uc_const import UC_MIPS_REG_10, UC_MIPS_REG_PC

DEV = 0xB8000000
POWER = 0x00FD9A65                              # the Strong Prima VIII's
FRAME = bytes.fromhex("23") + bytes(0x10 * int(bit) for bit in f"{POWER:032b}")     # as its firmware writes it


def words(*values):
    return np.array(values, "<u4").tobytes()


def main():
    ok = True

    def check(what, got, want):
        nonlocal ok
        if got != want:
            show = [" ".join(f"{x:08X}" for x in v) if isinstance(v, list) else v for v in (got, want)]
            print(f"[FAIL] {what}: {show[0]}, expected {show[1]}")
            ok = False

    sim = AliMipsSimulator(log_handler=lambda m: None)
    box, view = sim.standby, sim._mmio_view

    def write(address, size, value):
        """A store of the firmware: the device window's handlers, then the register."""
        sim._mmio_write(sim.mu, address & 0xFFFFF, size, value, None)
        view[address & 0xFFFFF:(address & 0xFFFFF) + size] = value.to_bytes(size, "little")

    def again():
        sim._stop_reason = None
        box.reset()
        view[:] = bytes(len(view))

    # 1. the PMU: its bits in one store or, as the SDK does it, one after the other
    check("the keys of a box whose firmware has not been here", box.keys(), [])
    write(0x18D00, 1, 0xCF)
    check("the PMU without a key switches off", box.off, False)
    again()
    sim.poke(DEV + 0x18D34, FRAME)
    check("the PMU's key", box.keys(), [POWER])
    for value, off in ((0x0F, False), (0x4F, False), (0x8F, False), (0xCF, True)):
        write(0x18D00, 1, value)
        check(f"off after 0x{value:02X} in the PMU's register", (box.off, sim._stop_reason), (off, 'off' if off else None))
    again()
    sim.poke(DEV + 0x18D34, FRAME[:9] + b"\x11" + FRAME[10:])
    check("a PMU memory that holds no frame", box.keys(), [])

    # the watchdog: a restart, however the firmware orders its stores (the counter, then the control byte: the SDK)
    for what, stores, restarts in (
            ("4096 ticks away", ((0x18500, 4, 0xFFFFF000), (0x18504, 1, 0x67)), True),
            ("256 away, the control byte first", ((0x18504, 1, 0x64), (0x18500, 4, 0xFFFFFF00)), True),
            ("a second away", ((0x18500, 4, 0xFFF00000), (0x18504, 1, 0x67)), False),
            ("the one around new memory settings", ((0x18500, 4, 0xFFFAD7FF), (0x18504, 1, 0x64)), False),
            ("with an interrupt, no reset", ((0x18500, 4, 0xFFFFF000), (0x18504, 1, 0x17)), False),
            ("not running", ((0x18500, 4, 0xFFFFF000), (0x18504, 1, 0x63)), False)):
        again()
        for at, size, value in stores:
            write(at, size, value)
        check(f"the watchdog, {what}: off, on again, why", (box.off, box.wake, bool(box.why)), (restarts,) * 3)
    again()
    box.switch_off("another chip", [POWER])
    check("switched off by another chip", (box.off, box.wake, box.why, box.keys()), (True, False, "", [POWER]))
    again()
    check("its key once the box was unplugged", box.keys(), [])

    # 2. the core: the answers only with a program and when it starts, and the keys as each box has them
    again()
    for what, program, stop, answers in (("no program", 0, 0, bytes(8)), ("its start held back", 1, 1, bytes(8)),
                                         ("a program", 1, 0, bytes(range(4)) + b"INIT")):
        view[0x53FB0:0x53FC0] = bytes(16)
        view[0x50000:0x50010] = bytes([0x02 * program]) * 16
        write(0x84, 4, 1 << 25)
        write(0x5D100, 1, stop)
        write(0x84, 4, 0)
        check(f"the core's answers, {what}", bytes(view[0x53FB0:0x53FB4]) + bytes(view[0x53FB8:0x53FBC]), answers)
    stored = b"".join(bytes([0x74, b, 0xF0, 0xA3]) for b in POWER.to_bytes(4, "little"))[:-1]       # MOV A,#x; MOVX; INC DPTR
    number = bytes([0x7F, 0x65, 0x7E, 0x9A, 0x7D, 0xFD, 0x7C, 0x00])                                # MOV R7,#0x65 ... R4
    table = bytes.fromhex("F00DBEEF") + words(POWER, 0x60DF708F) + bytes.fromhex("FEEDBAB0")
    several = [0x807F00FF, 0x44BBB24D, POWER, 0x9966DA25, 0xCC3308F7]
    many = b"".join(c.to_bytes(4, "big") for c in several)
    for what, at, data, want in (
            ("the key it was told", 0x5D200, words(POWER), [POWER]), ("the C3503's eight", 0x53FC0, words(POWER, 0, 0xC03F8877), [POWER, 0xC03F8877]),
            ("bytes it stores", 0x51234, stored, [POWER]), ("a number in R7 to R4", 0x52345, number, [POWER]),
            ("a table between marks", 0x50321, table, [POWER, 0x60DF708F]), ("the same one twice", 0x51234, stored + number, [POWER]),
            ("a table without marks", 0x510C1, b"\x37" + many + b"\xFF\x2F", several), ("two numbers like it", 0x510C2, many[:8], []),
            ("a number that is no code", 0x5D200, words(0x00003518), []), ("a code behind its memory", 0x53F00, number, [])):
        view[0x50000:0x60000] = bytes(0x10000)
        view[at:at + len(data)] = data
        check(f"the core's keys, {what}", sorted(box.keys()), sorted(want))

    # 3. off: a store in code that would count on for ever, then time only, and the remote
    again()
    sim.poke(DEV + 0x50000, b"\x02" * 64)
    sim.poke(DEV + 0x5D200, words(POWER))
    sim.poke(DEV + 0x18100, b"\x83")                                        # the receiver's, a device like any other
    sim.poke(0x80010000, words(0x3C08B805, 0x3508D210, 0x34090001, 0xA1090000,       # lui, ori $t0; ori $t1, $zero, 1; sb
                               0x254A0001, 0x1000FFFE, 0x00000000))                  # addiu $t2, $t2, 1; b back to it; nop
    sim.mu.reg_write(UC_MIPS_REG_PC, 0x80010000)
    sim.mu.reg_write(UC_MIPS_REG_10, 0)
    start = sim._vtime()
    sim.run(max_instructions=sim.instruction_count + 100_000, max_vtime=start + 2.0)
    counted = sim.mu.reg_read(UC_MIPS_REG_10)
    check("a box that switched itself off in a program", (box.off, box.wake, counted < 25_000), (True, False, True))
    sim.run(max_instructions=sim.instruction_count + 10**9, max_vtime=start + 5.0)
    check("its time and what its program did in it", (round(sim._vtime() - start, 3), sim.mu.reg_read(UC_MIPS_REG_10) - counted), (5.0, 0))
    check("its receiver's register and its controller's key", (view[0x18100], bytes(view[0x5D200:0x5D204])), (0, words(POWER)))
    check("in_standby and ir_state", (sim.platform.in_standby(sim), sim.platform.ir_state(sim)), (True, "off, wakes for the remote's 00FD9A65"))
    for what, frame, wake in (("another key", (0x00, 0x16, 0xBF), False), ("another remote's POWER", (0x40, 0x59, 0xBF), False),
                              ("POWER", (0x00, 0x59, 0xBF), True)):
        sim.ir_send_nec(frame[0], frame[1], address_hi=frame[2])
        sim.run(max_instructions=sim.instruction_count + 10**9, max_vtime=sim._vtime() + 0.5)
        check(f"wake after {what}", (box.off, box.wake, len(sim._irc_frames)), (True, wake, 0))
    check("its POWER as a frame", ir_remote.frame_code(0x00, 0x59, 0xBF), POWER)

    # 4. the box goes on: a real image, its flash changed at one place, a controller with its program and key
    dump = resolve_dump("dump.bin")
    sim = AliMipsSimulator(rom_size=flash_size_for(dump), log_handler=lambda m: None)
    sim.loadFile(dump)
    fresh, marks = bytes(sim._mmio_view), ((0x18D34, FRAME), (0x50000, b"\x02\x18\x00"), (0x5D200, words(POWER)))
    sim.rom_image[0x3F0000:0x3F0004] = b"SEEN"
    for at, data in marks:
        sim._mmio_view[at:at + len(data)] = data
    sim._mmio_view[0x18100] = 0x83
    kept = sim.standby.kept()
    other = AliMipsSimulator(rom_size=flash_size_for(dump), log_handler=lambda m: None)
    other.loadFile(dump, kept=kept)
    check("the flash it goes on with", bytes(other.rom_image) == bytes(sim.rom_image) and bytes(other.rom_image[0x3F0000:0x3F0004]) == b"SEEN", True)
    want = bytearray(fresh)
    for at, data in marks:
        want[at:at + len(data)] = data
    now = bytes(other._mmio_view)
    check("the registers it goes on with (where they differ)", np.flatnonzero(np.frombuffer(want, np.uint8) != np.frombuffer(now, np.uint8))[:8].tolist(), [])
    check("it is on", (other.standby.off, other.standby.wake, other.standby.keys()), (False, False, [POWER]))
    other.loadFile(dump)
    check("plugged in again, the controllers' memory is empty", other.standby.keys(), [])
    dog = other.attach_watchdog()
    for at, size, value in ((0x18500, 4, 0xFFFFF000), (0x18504, 1, 0x67)):
        other._mmio_write(other.mu, at, size, value, None)
    check("a watchdog that only counts", (other.standby.off, dog.start_value), (False, 0xFFFFF000))

    print("[PASS] standby controllers: off, their keys, on again" if ok else "[FAIL] standby controllers")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
