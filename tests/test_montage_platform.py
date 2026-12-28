#!/usr/bin/env python3
"""
The Montage platform (platforms.py, montage/, chips/sonata.py) without running a
firmware, each device model driven through the physical register window, the way the
guest's loads and stores reach it (the older chip's own: test_montage_warriors.py):

  * the detection, the boot block's copy and the switch from ALi's memory map and back;
  * the serial flash's controller: the ID, an erase and a program that show in the
    window the CPU reads the flash through;
  * the part number, which needs its select bits;
  * the 2D engine: a fill (its colour is ARGB8888 whatever the destination is), a copy with a
    change of format, a blend by the source's alpha, which goes without the raster
    operation left in its register; a display region that shows the result;
  * the interrupt controller: a line, its mask, the number of the line, the end;
  * the I2C masters: a slave that answers, and an address nobody has;
  * the waiting that is skipped: the shapes of the drivers' delay and of the two idle
    loops, and a delay of 200 ms on the running CPU;
  * the infrared receiver, decoding by itself and leaving that to the program; a key by
    name from the application's table and user codes in RAM;
  * the front panel's controller: the digits and a key it scans itself, and an FD650 on
    its serial side;
  * standby: the remotes and the panel's key that wake the box, and no others;
  * TLBWI, which Montage's start-up clears the TLB with: kuseg stays mapped 1:1;
  * a `break`, an assertion's end: the exception goes to the firmware's handler (on the ALi
    platform it ends run() with an error, as before);
  * a second loadFile: the registers start from zero;
  * a program that runs through 0x80408080, the boot block's start and the flash's size on.
"""
import os
import struct
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import numpy as np

import platforms
from chips.sonata import KEYS_START, Sonata, boot_header
from montage import display, gpe, iic, intc, ir, panel as panel_mod, reg, spi, standby, waits
from simulator import AliMipsSimulator, resolve_dump
from unicorn import UcError
from uc_const import UC_MIPS_REG_PC, UC_MIPS_REG_S0, UC_MIPS_REG_S2, UC_MIPS_REG_S3, UC_MIPS_REG_T1

OKSONY = "OK SONY HMS050S2-C/OK SONY make.believe HMS050S2-C.bin"
SAMTEL = "SAMTEL 7100 HD/SAMTEL 7100 HD HS1032 6001-01B.bin"
ALI = "dump.bin"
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


print("=== Test: the Montage platform's detection and devices ===")
images = {}
for name in (OKSONY, SAMTEL, ALI):
    with open(resolve_dump(name), "rb") as f:
        images[name] = f.read()
check(Sonata.matches(images[OKSONY]) and Sonata.matches(images[SAMTEL]) and not Sonata.matches(images[ALI])
      and boot_header(b"") is None, "the OK Sony and the Samtel 7100 are Sonata images, dump.bin is not")

sim = AliMipsSimulator(log_handler=lambda m: None)
sim.setSPIDump(False)
sim.setUartHandler(lambda c: None)
print(f"engine: {sim.engine}")
sim.loadFile(ALI)
sim.loadFile(SAMTEL)
part = lambda: (w32(reg(0xBFEDC040), 0x40000000), r32(reg(0xBFF70030)))[1]      # noqa: E731
check(sim.platform is platforms.MONTAGE and part() == 0x6001, "loadFile moved to the Montage platform; the Samtel's part is 0x6001")
sim.loadFile(OKSONY)
check(part() == 0x6006, "the OK Sony's part is 0x6006")
check(bytes(sim.peek(0x80008000, 64)) == images[OKSONY][:64] and sim.mu.reg_read(UC_MIPS_REG_PC) == 0x80008080,
      "the boot block is in RAM and the CPU starts behind its header")

# ---- the serial flash ----
AT = 0x3F0000


def flash(op, address=None, read=0, data=b""):
    w32(spi.COMMAND, op << 24 | (address or 0))
    if data:
        sim.mu.mem_write(WINDOW + spi.DATA, data.ljust(8, b"\0"))
    w32(spi.GO, spi.START | (spi.TO_FLASH | len(data) << 16 if data else read << 16) | (spi.ADDRESS if address is not None else 0))
    return bytes(sim.mu.mem_read(WINDOW + spi.DATA, 8))[:read]


check(flash(0x9F, read=3)[2] == 0x16, f"serial flash: a 4 MB part's ID ({flash(0x9F, read=3).hex(' ')})")
flash(0x06)
flash(0xD8, AT)
erased = bytes(sim.peek(0x90000000 + AT, 8))
flash(0x06)
flash(0x02, AT + 0x10, data=b"Montage!")
check(erased == b"\xff" * 8 and bytes(sim.peek(0x90000000 + AT + 0x10, 8)) == b"Montage!" == flash(0x03, AT + 0x10, read=8),
      "serial flash: an erase and a program show in the window and in a read through the controller")

# ---- the 2D engine and the display ----
ram = np.frombuffer(sim.ram_buffer, dtype=np.uint8, count=sim.ram_size)
D, P = 0x00500000, 0x00520000
RGB565, ARGB8888 = 0x34100001, 0x35400001           # class 3, 16 bits, layout 1; 32 bits, layout 4


def surface(config, base, pitch, position, given):
    for off, value in zip(given, (config, base, pitch, position)):
        w32(gpe.BASE + off, value)


def draw(control, rop, w, h):
    w32(gpe.BASE + 0x014, h << 16 | w)
    w32(gpe.BASE + 0x010, h << 16 | w)
    w32(gpe.BASE + 0x004, rop << 8)
    w32(gpe.CONTROL, control | gpe.START)
    done = r32(gpe.STATUS)
    w32(gpe.CONTROL, control)
    return done == gpe.DONE and r32(gpe.STATUS) == gpe.IDLE


ram[D:D + 0x1000] = 0
before = sim.ge_ops
surface(RGB565, D, 64, 1 << 16 | 2, (0x020, 0x028, 0x02C, 0x030))
w32(gpe.BASE + 0x034, 0)                                    # no source
w32(gpe.BASE + 0x080, 0xFF0000FF)                           # opaque blue
finished = draw(0, 0xF0, 4, 3)
px = ram[D:D + 64 * 8].view("<u2").reshape(8, 32)
check(finished and sim.ge_ops == before + 1 and (px[1:4, 2:6] == 0x001F).all() and np.count_nonzero(px) == 12,
      "2D engine: a fill in ARGB8888 blue writes RGB565 blue in its rectangle only")
src = np.array([[0xFFFF0000, 0x80FF0000, 0x00FF0000, 0xFF00FF00]], "<u4")
ram[P:P + 16] = src.view(np.uint8).ravel()
surface(ARGB8888, P, 16, 0, (0x034, 0x03C, 0x040, 0x044))
surface(RGB565, D, 64, 2 << 16 | 2, (0x020, 0x028, 0x02C, 0x030))
draw(0, 0xCC, 4, 1)
check(px[2, 2:6].tolist() == [0xF800, 0xF800, 0xF800, 0x07E0], "2D engine: a copy from ARGB8888 to RGB565")
px[3, 2:6] = 0x001F
surface(RGB565, D, 64, 3 << 16 | 2, (0x020, 0x028, 0x02C, 0x030))
draw(gpe.BLEND, 0xF0, 4, 1)                                 # (the last fill's operation still there)
check(px[3, 2] == 0xF800 and px[3, 3] >> 11 in (15, 16) and px[3, 3] & 31 in (15, 16) and px[3, 4] == 0x001F and px[3, 5] == 0x07E0,
      f"2D engine: a blend by the source's alpha, without the raster operation ({', '.join(f'{v:04X}' for v in px[3, 2:6])})")

HEADER = D - 0x40
ram[HEADER:HEADER + 24] = np.array([1 << 28 | 3 << 20 | 1, 11 << 16 | 21, 18 << 16 | 52, 32 << 16 | 0xFF, D, 0], "<u4").view(np.uint8)
w32(display.LAYERS[0], HEADER // 8)
shot = sim.capture_screen()
check(shot.shape == (720, 1280, 3) and shot[11, 22].tolist() == [0, 0, 255] and shot[12, 22].tolist() == [255, 0, 0]
      and np.count_nonzero(shot.any(-1)) == 12, "display: a region of RGB565 pixels at its place")
sim.montage_display.power_off()

# ---- the interrupt controller ----
ic = sim.montage_intc
w32(ic.mask, 0xFFFFFFFF)
ic.pulse(23)
masked = sim._ext_ip
w32(ic.mask, 0xFFFFFFFF & ~(1 << 23))
raised, number = sim._ext_ip, r32(ic.current)
w32(intc.BASE + intc.EOI, 4)
check((masked, raised, number, sim._ext_ip, r32(ic.current)) == (0, intc.IP2, 23, 0, 31),
      "interrupt controller: line 23 raises IP2 only unmasked, gives its number, and the end clears it")

# ---- the I2C masters ----
class Slave:
    got = []

    def write(self, data):
        self.got.append(data)

    def read(self, n):
        return b"\x5A"


def i2c(command, byte=None):
    if byte is not None:
        w8(PORT + iic.SEND, byte)
    w8(PORT + iic.COMMAND, command)
    return r32(PORT + iic.COMMAND) & 0xFF, r32(PORT + iic.RESULT) & 0xFF


PORT = reg(iic.BASES[1])
nobody = i2c(0xA0, 0xC0)
i2c(0x40)
sim.i2c_devices[0x21] = Slave()
steps = [i2c(0xA0, 0x42), i2c(0x20, 0x05), i2c(0xA0, 0x43), i2c(0x14)]
received = r32(PORT + iic.RECEIVED) & 0xFF
i2c(0x40)
del sim.i2c_devices[0x21]
check(nobody == (iic.DONE, iic.REFUSED) and steps == [(iic.DONE, 0)] * 4 and received == 0x5A and Slave.got == [b"\x05"],
      "I2C: an address nobody has is not acknowledged; a slave gets the register number and sends its byte")

# ---- the waiting ----
LOOP = 0x80700000
delay = [0x0260F809, 0, 0x00521023, 0x0202102B, 0x1040FFFB, 0, 0x1000FFFF, 0,       # do now = s3() while now - s2 <= s0; stop: b .
         0x3C02BFE5, 0x8C420030, 0x03E00008, 0]                                     # s3: the count of timer 0
idle = [0x0200F809, 0, 0x0200F809, 0, 0x08000000 | (LOOP + 0x40 & 0x0FFFFFFF) >> 2, 0]
os_idle = [0x0C1C0000, 0, 0x8E037080, 0x00402021, 0x24630001, 0xAE037080, 0x0C1C0010, 0, 0x0C1C0020, 0,     # s = off(); count++; on(s); hook()
           0x08000000 | (LOOP + 0x60 & 0x0FFFFFFF) >> 2, 0]
program = np.array(delay + [0] * 4 + idle + [0] * 2 + os_idle + [0] * 8, "<u4")
check(waits.find_loops(program, LOOP) == ({LOOP: (16, 18)}, [LOOP + 0x40, LOOP + 0x60]), "waiting: the three loops are found by their shape")
sim.mu.mem_write(LOOP, program.tobytes())
w8(intc.BASE + intc.CONTROL, intc.RUN)
for r, value in ((UC_MIPS_REG_S0, sim.montage_timers.HZ // 5), (UC_MIPS_REG_S2, sim.montage_timers.count(0)),
                 (UC_MIPS_REG_S3, LOOP + 0x20), (UC_MIPS_REG_PC, LOOP)):
    sim.mu.reg_write(r, value)
sim.calibration_slices = 0          # (the Unicorn engine counts its first slices' instructions: no time to end at)
t0 = sim._vtime()
while sim.mu.reg_read(UC_MIPS_REG_PC) & 0xFFFFFFF8 != LOOP + 0x18 and sim._vtime() < t0 + 1:
    sim.run(max_vtime=sim._vtime() + 0.005)
took = sim._vtime() - t0
check(0.2 <= took < 0.22 and sim.montage_waits.skipped > 0.15,
      f"waiting: a delay of 200 ms ends after {1000 * took:.0f} ms, {1000 * sim.montage_waits.skipped:.0f} ms of them skipped")

# ---- the infrared receiver ----
TABLE, DRIVER = 0x00600000, 0x00610000
rows = [(0x40 + i, key) for i, key in enumerate(KEYS_START)] + [(0x60, 0x15), (0xFF, 0x34)]
ram[TABLE:TABLE + 4 * len(rows)] = np.array(rows, "<u2").view(np.uint8).ravel()
ram[DRIVER:DRIVER + 0x34] = np.array([1, 0, 0xFD01BF00, 0, 0, 0, 0, 0, 0, 0, 0, 300, 0], "<u4").view(np.uint8)
frames = [sim.key_frame(key) for key in ("POWER", "1", "MENU")]
check(frames == [(0x00, 0x40, 0xBF), (0x00, 0x47, 0xBF), (0x00, 0x60, 0xBF)],
      f"remote: the user code and the commands come from the application's memory ({frames})")
try:
    sim.key_frame("SAT")
    check(False, "remote: a key the box's remote lacks")
except KeyError:
    check(True, "remote: a key the box's remote lacks (FF in the table) is refused")
rx = sim.montage_ir
w8(ir.CONTROL, 5)
w32(ic.mask, 0xFFFFFFFF & ~(1 << ir.LINE))
sim.press_key("MENU")
rx.service()
check(r32(ir.FRAME) == 0x9F60BF00 and r32(ic.current) == ir.LINE, "infrared: a frame decoded by the chip, interrupt 12")
w8(ir.STATUS, 2)
check(sim._ext_ip == 0 and not rx.busy, "infrared: the acknowledge takes the interrupt back")
w8(ir.CONTROL, 7)
rx._last = -1e9
sim.press_key("MENU")
rx.service()
n = r32(ir.LEVEL) & 0x7F
periods = [r32(ir.FIFO) for _ in range(n)]
code = sum((period >> 16 > 67) << i for i, period in enumerate(periods[1:]))
check(n == 33 and periods[0] == 540 << 16 | 360 and code == 0x9F60BF00 and r32(ir.LEVEL) & 0x7F == 0,
      "infrared: the same frame as periods, for the programs that decode it themselves")

# ---- the front panel ----
from front_panel import make_panel
front, buttons, _description = make_panel(OKSONY, log_handler=lambda m: None)
sim.setGpioHandler(front.on_gpio_write)
w8(panel_mod.MODE, 0x86)
for n, seg in enumerate((0x71, 0x71, 0x3F, 0x00)):          # the leftmost digit last
    w8(panel_mod.DIGITS + 4 * n, seg)
sim.montage_panel.service()
text = front.get_display_text()
front.press_key(dict(buttons)["OK"])
sim.montage_panel.service()
w32(ic.mask, 0xFFFFFFFF & ~(1 << panel_mod.LINE))
check(text == " OFF" and r32(panel_mod.KEY) & 0xFF == 0x08 and r32(ic.current) == panel_mod.LINE,
      f"front panel: the digits {text!r} and a key the chip scans itself, interrupt 13")
w8(panel_mod.STATUS, 0)
front, buttons, _description = make_panel(SAMTEL, log_handler=lambda m: None)
sim.setGpioHandler(front.on_gpio_write)
w8(panel_mod.MODE, 0x84)


def shift(*data, read=False):
    for i, byte in enumerate(data):
        w8(panel_mod.BYTE_OUT, byte)
        w8(panel_mod.SHIFT, panel_mod.OUT | (panel_mod.LAST if i == len(data) - 1 and not read else 0))
    if read:
        w8(panel_mod.SHIFT, panel_mod.LAST)
    return r32(panel_mod.BYTE_IN) & 0xFF


shift(0x48, 0x01)
for command, seg in zip((0x68, 0x6A, 0x6C, 0x6E), (0x00, 0x3F, 0x71, 0x71)):
    shift(command, seg)
idle = shift(0x4F, read=True)
front.press_key(dict(buttons)["OK"])
held = shift(0x4F, read=True)
check(front.get_display_text() == " OFF" and held != idle and held & 0x40, f"front panel: an FD650 on the serial side, its digits and a key ({held:02X})")

# ---- standby ----
stand = sim.standby
for off, value in ((0x1C, 0x59), (0x1D, 0x01), (0x1E, 0x1C)):
    w8(standby.BLOCK + off, value)
sim.mu.mem_write(WINDOW + standby.BLOCK + 0x66, struct.pack("<3H", 0xBF00, 0x718E, 0))
w32(standby.POWER, 1)
on = stand.off
w32(standby.POWER, 0)
sim.setGpioHandler(make_panel(OKSONY, log_handler=lambda m: None)[0].on_gpio_write)
check(not on and stand.off and sim.platform.in_standby(sim) and stand.remotes() == [(0xBF00, 0x59), (0x718E, 0x1C)],
      "standby: the power goes with the write of 0, and two remotes are listened to")
rx.send(0x00, 0x45, address_hi=0xBF)
sim.montage_panel.press(0x08)
stand.listen()
asleep = not stand.wake
rx.send(0x8E, 0x1C, address_hi=0x71)
stand.listen()
check(asleep and stand.wake, "standby: another key of the remote and the panel leaves it off, the second remote's POWER wakes it")
stand.reset()
stand.off = True
sim.montage_panel.press(0x01)
stand.listen()
check(stand.wake and stand.kept()[0] == bytes(sim.rom_image), "standby: so does the panel's POWER; the flash is kept")

# ---- a second start, and TLBWI ----
w32(display.LAYERS[0], HEADER // 8)
sim.loadFile(OKSONY)
check(r32(display.LAYERS[0]) == 0 and not sim.standby.off and part() == 0x6006, "a second loadFile starts with the registers of a chip just switched on")
CODE = 0x80600000
words = [0x40801000, 0x40801800, 0x40800000, 0x42000002, 0x8C090174, 0, 0x1000FFFF, 0]     # EntryLo0 / 1, Index = 0; tlbwi; lw t1, 0x174(zero)
sim.mu.mem_write(CODE, struct.pack("<8I", *words))
sim.mu.mem_write(0x80000174, struct.pack("<I", 0x12345678))
sim.mu.reg_write(UC_MIPS_REG_PC, CODE)
sim.run(max_instructions=sim.instruction_count + 2000)
check(sim.mu.reg_read(UC_MIPS_REG_T1) & 0xFFFFFFFF == 0x12345678, "a firmware that clears the TLB still finds kuseg mapped 1:1")

END = 0x80408080
sim.mu.mem_write(END - 8, struct.pack("<6I", 0x24090001, 0, 0x24090002, 0, 0x1000FFFF, 0))      # t1 = 1; at END t1 = 2; b .
sim.mu.reg_write(UC_MIPS_REG_PC, END - 8)
sim.run(max_instructions=sim.instruction_count + 2000)
check(sim.mu.reg_read(UC_MIPS_REG_T1) == 2, "a program runs through 0x80408080")

# Status = 0; t1 = 1; a call (jr ra); break; t1 += 2; b .  -- the handler: s0 = Cause, t1 += 0x10, EPC += 4, eret
BREAK = struct.pack("<12I", 0x40806000, 0, 0x24090001, 0x0C000000 | (CODE + 0x28 & 0x0FFFFFFF) >> 2, 0, 0x0000000D, 0x25290002, 0,
                    0x1000FFFF, 0, 0x03E00008, 0)
HANDLER = struct.pack("<12I", 0x401A7000, 0, 0x40106800, 0, 0x25290010, 0x275A0004, 0x409A7000, 0, 0, 0x42000018, 0, 0)
sim.mu.mem_write(0x80000180, HANDLER)
for exact in (False, True):
    sim.hook_every_instruction = exact
    sim.mu.mem_write(CODE, BREAK)
    if sim.engine == "unicorn":
        sim._rescan_cp0_sites([(0x80000180, len(HANDLER)), (CODE, len(BREAK))])     # (as run() does now and then)
    sim.mu.reg_write(UC_MIPS_REG_PC, CODE)
    sim.run(max_instructions=sim.instruction_count + 2000)
    code = sim.mu.reg_read(UC_MIPS_REG_S0) >> 2 & 0x1F
    check(sim.mu.reg_read(UC_MIPS_REG_T1) == 0x13 and code == 9 and not sim.cp0_status & 2,
          f"a break runs the firmware's exception handler and goes on behind it ({'exact' if exact else 'fast'} mode, ExcCode {code})")
sim.hook_every_instruction = False

sim.loadFile(ALI)
sim.mu.mem_write(CODE, BREAK)
sim.mu.reg_write(UC_MIPS_REG_PC, CODE)
try:
    sim.run(max_instructions=sim.instruction_count + 2000)
    stopped = False
except UcError:
    stopped = True
check(stopped, "on the ALi platform a break still ends the run with an error")
sim.loadFile(ALI)
check(sim.platform is platforms.ALI and sim.chip.name == "M3801", "loadFile moved back to the ALi platform")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] the Montage platform")
