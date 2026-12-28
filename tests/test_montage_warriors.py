#!/usr/bin/env python3
"""
What the Montage "Warriors" (chips/warriors.py) does otherwise than the Sonata, without
running its firmware (test_montage_platform.py has the devices the two share):

  * the detection and the start in the flash; the memory that repeats up to the flash, the
    copy engine of the memory's training, a store into the flash window that is ignored;
  * the timers' clock and interrupt lines;
  * the 2D engine (montage/gpe_warriors.py): a fill, a copy, a copy with a colour key, a
    copy that is stretched, and an operation without a model, which is noted;
  * a picture with the mode's size, narrower than the TV shows it;
  * the DS3103 demodulator's ID, and no lock that set_signal() could switch on;
  * the remote's user code from a driver that keeps eight of them;
  * standby: its own switch, POWER of any remote, and the front panel's key on an FD650,
    whose press the next start does not see;
  * the way back to a Sonata and to an ALi image.
"""
import os
import struct
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import numpy as np

import platforms
from chips.sonata import KEYS_START, Sonata
from chips.warriors import COPY_FROM, COPY_GO, COPY_LENGTH, COPY_TO, DELAY_LINES, Warriors
from front_panel import make_panel
from montage import display, gpe, gpe_warriors, iic, intc, reg, standby
from simulator import AliMipsSimulator, resolve_dump
from uc_const import UC_MIPS_REG_PC

SAMTEL = "SAMTEL HS1024-3001/SAMTEL HS1024-3001.bin"
OKSONY = "OK SONY HMS050S2-C/OK SONY make.believe HMS050S2-C.bin"
WINDOW = 0x1F000000                 # the device window, physical: handlers run for host accesses here
failures = []


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


def w32(off, value):
    sim.mu.mem_write(WINDOW + off, struct.pack("<I", value & 0xFFFFFFFF))


def w8(off, value):
    sim.mu.mem_write(WINDOW + off, bytes([value]))


def r32(off):
    return struct.unpack("<I", bytes(sim.mu.mem_read(WINDOW + off, 4)))[0]


print("=== Test: the Montage Warriors' own devices ===")
with open(resolve_dump(SAMTEL), "rb") as f:
    image = f.read()
with open(resolve_dump(OKSONY), "rb") as f:
    sonata = f.read()
check(Warriors.matches(image) and not Warriors.matches(sonata) and not Sonata.matches(image) and not Warriors.matches(b""),
      "the Samtel HS1024 is a Warriors image, the OK Sony is not, and the Sonata's check leaves the Samtel alone")

sim = AliMipsSimulator(log_handler=lambda m: None)
sim.setSPIDump(False)
sim.setUartHandler(lambda c: None)
print(f"engine: {sim.engine}")
sim.loadFile(SAMTEL)
check(sim.platform is platforms.MONTAGE and type(sim.chip) is Warriors and sim.mu.reg_read(UC_MIPS_REG_PC) & 0xFFFFFFFF == 0x90000400
      and sim.count_hz == 162_000_000 and all(r32(lines) == 0x00100011 for lines in DELAY_LINES),
      "it starts in the flash, with the memory's delay lines locked")

# ---- the memory ----
ram = np.frombuffer(sim.ram_buffer, dtype=np.uint8, count=sim.ram_size)
sim.mu.mem_write(0xAAAAAAA0, b"training")
check(bytes(ram[0x02AAAAA0:0x02AAAAA8]) == b"training" == bytes(sim.mu.mem_read(0x8EAAAAA0, 8)), "above the simulator's RAM the 64 MB of memory repeat up to the flash")
for register, value in ((COPY_FROM, 0x0AAAAAA0), (COPY_TO, 0x0AAAAAE0), (COPY_LENGTH, 0x40), (COPY_GO, 2)):
    w32(register, value)
check(bytes(ram[0x02AAAAE0:0x02AAAAE8]) == b"training" and r32(COPY_GO) == 0, "the copy engine carries the training's pattern over and is through at once")
CODE = 0x80600000
sim.mu.mem_write(CODE, struct.pack("<6I", 0x3C089000, 0xAD000410, 0x24090001, 0, 0x1000FFFF, 0))     # sw zero, 0x90000410; b .
sim.mu.reg_write(UC_MIPS_REG_PC, CODE)
sim.run(max_instructions=sim.instruction_count + 2000)
check(sim.mu.reg_read(UC_MIPS_REG_PC) & 0xFFFFFFF8 == CODE + 0x10 and bytes(sim.peek(0x90000410, 4)) == image[0x410:0x414] != bytes(4),
      "a store into the flash window changes nothing, and the program goes on")

# ---- the timers ----
ic, timers = sim.montage_intc, sim.montage_timers
w32(ic.mask, 0xFFFFFFFF & ~(1 << 3))
w32(timers.base + intc.TIMER_LOADS[0], 0x100000000 - 270_000)           # a millisecond
w8(timers.base + intc.CONTROL, intc.RUN | intc.RELOAD)
timers.t0[0] -= 0.0005
timers.service()
early = sim._ext_ip
timers.t0[0] -= 0.0006
timers.service()
check(early == 0 and r32(ic.current) == 3 and timers.lines == (3, 4, 5, 6), "the timers count 270 MHz, and the first one interrupts on line 3")
w8(timers.base + intc.CONTROL, 0)
w32(intc.BASE + intc.EOI, 4)

# ---- the 2D engine ----
S, D, P = 0x00500000, 0x00520000, 0x00540000
ARGB1555, RGB565, ARGB8888 = 0x30300001, 0x10300001, 0x40300001
engine = sim.montage_gpe


def surface(first, config, base, pitch, x, y, position, size=None, w=0, h=0):
    """The registers from `first` on; the first pixel's byte phase goes into the format word."""
    bits = {ARGB8888: 4}.get(config, 2)
    for off, value in ((first, config | (x * bits & 7) << 8), (first + 4, base), (first + 8, pitch), (position, y << 16 | x)):
        w32(gpe.BASE + off, value)
    if size is not None:
        w32(gpe.BASE + size, h << 16 | w)


def draw(control):
    w32(gpe_warriors.CONTROL, control | gpe_warriors.START)
    return r32(gpe_warriors.CONTROL) & gpe_warriors.START == 0 and r32(gpe_warriors.STATUS) & 7 == 0


def pixels16(base, pitch, h):
    return ram[base:base + pitch * h].view("<u2").reshape(h, pitch // 2)


check(type(engine) is gpe_warriors.WarriorsGpe, "the 2D engine is the older one")
ram[D:D + 0x1000] = 0
surface(0x018, ARGB1555, D, 64, 3, 1, 0x038, 0x03C, 4, 2)
w32(gpe.BASE + 0x024, 0x83FF)
through = draw(0xF000)
to = pixels16(D, 64, 8)
check(through and (to[1:3, 3:7] == 0x83FF).all() and np.count_nonzero(to) == 8 and sim.ge_ops == 1, "2D engine: a fill writes its colour in its rectangle only")
ram[S:S + 32] = np.arange(0x8000, 0x8010, dtype="<u2").view(np.uint8)
surface(0x00C, ARGB1555, S, 32, 5, 0, 0x030, 0x034, 4, 1)
surface(0x018, ARGB1555, D, 64, 2, 4, 0x038, 0x03C, 4, 1)
draw(0xCC00)
check(to[4, 1:7].tolist() == [0, 0x8005, 0x8006, 0x8007, 0x8008, 0], "2D engine: a copy from an odd column to an even one")
surface(0x018, ARGB8888, D, 64, 1, 5, 0x038, 0x03C, 2, 1)
ram[S + 10:S + 14] = np.array([0xFC00, 0x801F], "<u2").view(np.uint8)
draw(0xCC00)
check(ram[D + 5 * 64:D + 6 * 64].view("<u4")[:4].tolist() == [0, 0xFFFF0000, 0xFF0000FF, 0], "2D engine: a copy with a change of format")
ram[S:S + 8] = np.array([0x83FF, 0x9111, 0x83FF, 0x9222], "<u2").view(np.uint8)
ram[P:P + 8] = np.array([0xA001, 0xA002, 0xA003, 0xA004], "<u2").view(np.uint8)
surface(0x00C, ARGB1555, S, 32, 0, 0, 0x030, 0x034, 4, 1)
surface(0x068, ARGB1555, P, 32, 0, 0, 0x074, 0x078, 4, 1)
surface(0x018, ARGB1555, D, 64, 0, 6, 0x038, 0x03C, 4, 1)
w32(gpe.BASE + 0x028, 0x83FF)
w32(gpe.BASE + 0x054, 0x110)
draw(0xCC00)
w32(gpe.BASE + 0x054, 0x010)
check(to[6, :4].tolist() == [0xA001, 0x9111, 0xA003, 0x9222], "2D engine: what lies under the source shows where that has the colour key")
surface(0x018, ARGB1555, D, 64, 0, 7, 0x038, 0x03C, 8, 1)
w32(gpe.BASE + 0x144, 1 << 16 | 4)
w32(gpe.BASE + 0x154, 1 << 16)
w32(gpe.BASE + 0x158, 0x80)                                             # half a source pixel for each one drawn
draw(0xCC00 | gpe_warriors.SCALE)
check(to[7, :8].tolist() == [0x83FF, 0x83FF, 0x9111, 0x9111, 0x83FF, 0x83FF, 0x9222, 0x9222], "2D engine: a copy twice as wide")
before, noted = to.copy(), len(engine.unknown)
draw(0x5A00)
draw(0xCC00 | gpe_warriors.BLEND)
check((to == before).all() and len(engine.unknown) == noted + 2, f"2D engine: another raster operation and a blend draw nothing and are noted ({', '.join(map(str, engine.unknown))})")

# ---- the display ----
wide = np.zeros((9, 8, 3), np.uint8)
wide[:, 4:] = 200
shown = display.to_16_9(wide)
check(shown.shape == (9, 16, 3) and (shown[:, :7] == 0).all() and (shown[:, 9:] == 200).all() and display.to_16_9(shown) is shown,
      "display: a picture too narrow for its lines is stretched to 16:9")
HEADER = D - 0x40
ram[HEADER:HEADER + 24] = np.array([3 << 28 | 3 << 20 | 1, 1 << 16 | 1, 1 << 16 | 4, 32 << 16 | 0xFF, D + 6 * 64, 0], "<u4").view(np.uint8)
for register, value in ((display.COLUMNS, 0x05000780), (display.LINES, 0), (display.MODE_COLUMNS, 1920 << 16), (display.MODE_LINES, 1080 << 16),
                        (display.LAYERS[1], HEADER // 8)):
    w32(register, value)
shot = sim.capture_screen()
check(sim.montage_display.size() == (1280, 1080) and shot.shape == (1080, 1920, 3) and shot[0, :6].any() and not shot[1:].any(),
      "display: lines that are not scaled are the video mode's, 1280 x 1080 shown as 1920 x 1080")
sim.montage_display.power_off()

# ---- the demodulator ----
PORT = reg(iic.BASES[0])


def i2c(command, byte=None):
    if byte is not None:
        w8(PORT + iic.SEND, byte)
    w8(PORT + iic.COMMAND, command)
    return r32(PORT + iic.RESULT) & 0xFF


def read_register(number):
    refused = [i2c(0xA0, 0x68 << 1), i2c(0x20, number), i2c(0xA0, 0x68 << 1 | 1), i2c(0x14)]
    value = r32(PORT + iic.RECEIVED) & 0xFF
    i2c(0x40)
    return None if any(refused) else value


check((read_register(1), read_register(2), read_register(0xB2)) == (0xD0, 0x00, 0x00), "I2C: a DS3103 answers at 0x68")
check(sim.set_signal(True)[1] is False, "and there is no lock to switch on")

# ---- the remote ----
TABLE, DRIVER = 0x00600000, 0x00610000
ram[TABLE:TABLE + 4 * len(KEYS_START)] = np.array([(0x40 + i, key) for i, key in enumerate(KEYS_START)], "<u2").view(np.uint8).ravel()
ram[DRIVER:DRIVER + 36] = np.array([1, 0, 0xDF00BF00, 0, 0, 0, 0, 300, 0], "<u4").view(np.uint8)
check(sim.key_frame("POWER") == (0x00, 0x40, 0xBF), "remote: the user code comes from a driver with eight places")

# ---- standby ----
stand, rx = sim.standby, sim.montage_ir
front, buttons, _description = make_panel(SAMTEL, log_handler=lambda m: None)
buttons = dict(buttons)
sim.setGpioHandler(front.on_gpio_write)
w32(standby.BLOCK + 0x1C, 0x481C0359)
w32(standby.POWER, 0)
start = stand.off
w32(standby.WARRIORS_POWER, 0)
check(not start and stand.off and stand.remotes() == [(None, 0x59), (None, 0x1C)] and "any/59" in sim.platform.ir_state(sim),
      "standby: 0xBFD70018 = 0 is part of the start, +38 = 0 switches the box off")
rx.send(0x00, 0x45, address_hi=0xBF)
front.press_key(buttons["OK"])
stand.listen()
asleep = not stand.wake
rx.send(0x12, 0x59, address_hi=0x34)
stand.listen()
check(asleep and stand.wake, "standby: other keys leave it off, POWER of any remote wakes it")
stand.reset()
stand.off = True
front.press_key(buttons["PWR"])
stand.listen()
check(stand.wake and stand.why and not front.master_transaction(0x4F) & 0x40, "standby: so does the front panel's POWER, once: the next start sees no key")

# ---- and back ----
sim.loadFile(OKSONY)
back = type(sim.chip) is Sonata and type(sim.montage_gpe) is gpe.Gpe and sim.standby.switch == standby.POWER
back = back and sim.montage_timers.lines == intc.TIMER_LINES and sim.montage_timers.hz == intc.Timers.HZ and 0x68 not in sim.i2c_devices
try:
    sim.mu.mem_read(0x8AAAAAA0, 4)
    back = False                    # (the memory's repetition is still there)
except Exception:                   # noqa: BLE001 -- each engine has its own error
    pass
check(back, "loadFile moved on to a Sonata image, and nothing of the older chip is left")
sim.loadFile(SAMTEL)
sim.loadFile("dump.bin")
check(sim.platform is platforms.ALI and sim.chip.name == "M3801", "and from the Warriors to an ALi image")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] the Montage Warriors' own devices")
