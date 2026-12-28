#!/usr/bin/env python3
"""
The Sunplus platform (platforms.py, sunplus/, chips/sphe1506.py) without running a firmware,
each device model driven through its registers, the way the guest's loads and stores reach it
(the I/O processor and standby: test_sunplus_iop.py):

  * the detection, a dump that was cut short, the two sizes of the memory, and the way back;
  * the serial flash's controller: data registers and FIFO, both ways;
  * the interrupt controller, its masks by the byte, and the CPU's vectored interrupts;
  * the inflate engine with a container made here; the block mover;
  * the 2D engine: a fill, copies with a change of format, a colour key, by the alpha, stretched and
    tiled; the font engine; an OSD plane that shows the result;
  * the JPEG decoder; HDMI; the 1506F's demodulator port; the audio processor's handshake;
  * GPIO, UART, the time clock, the one-time memory, USB, the DDR calibration;
  * the routine that the Senator's firmware has unscrambled and calls: not run, the answer is no;
  * the remotes' keys, found in the application's memory in both ways they are kept.
"""
import io
import os
import struct
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import numpy as np
from PIL import Image

import platforms
from chips.sphe1506 import KEY_TASK, SPHE1506
from simulator import AliMipsSimulator, flash_size_for, resolve_dump
from sunplus import DEV_PHYS, audio, ddr, demod, display, dma, frames, glyphs, gpio, gpu, grp, hdmi, inflate, intc, jpeg, otp, scrambled, spi, stc, uart, usb
from uc_const import UC_MIPS_REG_PC, UC_MIPS_REG_S0

ZIPPER = "ECHOLINK ZIPPER 2000/Echolink Zipper 2000 HSP06C0S4-B.bin"
TELEZONE = "TELEZONE TZ662/Telezone TZ662 AO-S06F ML501 V1.1.bin"
STARTRACK = "STARTRACK 6200/Startrack 6200 KDP1100HD A15056.bin"
SENATOR = "SENATOR 9900/Senator 9900 Super Gold.bin"
ALI = "dump.bin"
failures = []


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


def w32(off, value):
    sim.mu.mem_write(DEV_PHYS + off, struct.pack("<I", value & 0xFFFFFFFF))


def w8(off, value):
    sim.mu.mem_write(DEV_PHYS + off, bytes([value]))


def r32(off):
    return struct.unpack("<I", bytes(sim.mu.mem_read(DEV_PHYS + off, 4)))[0]


def device(kind):
    return next(d for d in sim.sunplus_devices if isinstance(d, kind))


print("=== Test: the Sunplus platform's detection and devices ===")
images = {}
for name in (ZIPPER, TELEZONE, STARTRACK, SENATOR, ALI):
    with open(resolve_dump(name), "rb") as f:
        images[name] = f.read()
check([SPHE1506.matches(image) for image in images.values()] == [True] * 4 + [False], "the four boxes' images are SPHE1506 ones, dump.bin is not")

sim = AliMipsSimulator(rom_size=flash_size_for(resolve_dump(SENATOR)), log_handler=lambda m: None)
sim.setSPIDump(False)
console = []
sim.setUartHandler(console.append)
print(f"engine: {sim.engine}")
sim.loadFile(ALI)
sim.loadFile(SENATOR)
size = len(images[SENATOR])
check(sim.platform is platforms.SUNPLUS and sim.rom_size == 0x800000 and size < 0x800000 and bytes(sim.peek(0xB8000000 + size - 4, 8)) == images[SENATOR][-4:] + b"\xff" * 4,
      "loadFile moved to the Sunplus platform; the Senator's dump, cut short, is an 8 MB part with an empty end")
sim.poke(0x8FFFFFF0, b"upper")
check(sim.ram_size == 0x10000000 and bytes(sim._ram_view[0x0FFFFFF0:0x0FFFFFF5]) == b"upper", "its loader sets a second DDR interface up: 256 MB")

sim = AliMipsSimulator(log_handler=lambda m: None)
sim.setSPIDump(False)
sim.setUartHandler(console.append)
sim.loadFile(STARTRACK)
check(sim.ram_size == 0x08000000 and sim.mu.reg_read(UC_MIPS_REG_PC) & 0xFFFFFFFF == 0xBFC00000 and bytes(sim.peek(0xBFC00000, 16)) == images[STARTRACK][:16] == bytes(sim.peek(0xB8000000, 16)),
      "the StarTrack has 128 MB; the flash is at the reset vector and in its window")
ram = np.frombuffer(sim.ram_buffer, dtype=np.uint8, count=sim.ram_size)

# ---- the serial flash ----
AT = 0x3F0000


def flash(op, address=None, read=0, data=b"", fifo=None):
    """A command; `read` bytes through the data registers, or `fifo` bytes (written if they are bytes) through the FIFO."""
    w32(spi.COUNT, 0 if fifo is None else spi.USE_FIFO | (fifo if isinstance(fifo, int) else len(fifo)))
    if address is not None:
        w32(spi.ADDRESS, address & 0xFFFF), w32(spi.ADDRESS + 4, address >> 16)
    if data:
        value = int.from_bytes(data, "little")
        w32(spi.DATA, value & 0xFFFF), w32(spi.DATA + 4, value >> 16)
    out = spi.TO_FLASH if data or isinstance(fifo, bytes) else 0
    w32(spi.COMMAND, op << 8 | spi.START | out | (len(data) or read) << 2 | (3 if address is not None else 0))
    busy = bool(r32(spi.COMMAND) & spi.START)
    if isinstance(fifo, bytes):
        for i in range(0, len(fifo), 2):
            w32(spi.FIFO, int.from_bytes(fifo[i:i + 2], "little"))
        return busy, bool(r32(spi.COMMAND) & spi.START)
    if fifo:
        return b"".join(r32(spi.FIFO).to_bytes(4, "little")[:2] for _ in range(0, fifo, 2))
    return (r32(spi.DATA) & 0xFFFF | r32(spi.DATA + 4) << 16).to_bytes(4, "little")[:read]


part = flash(0x9F, read=3)
check(part[2] == 0x16, f"serial flash: a 4 MB part's ID ({part.hex(' ')})")
flash(0x06)
check(flash(0x05, read=1)[0] & 2 and r32(spi.STATUS) & 2, "serial flash: its status shows in the register of its own too")
flash(0xD8, AT)
erased = bytes(sim.peek(0xB8000000 + AT, 8))
flash(0x06)
flash(0x02, AT, data=b"Four")
flash(0x06)
waited = flash(0x02, AT + 0x10, fifo=b"Sunplus!")
check(erased == b"\xff" * 8 and bytes(sim.peek(0xB8000000 + AT, 4)) == b"Four" and waited == (True, False)
      and bytes(sim.peek(0xB8000000 + AT + 0x10, 8)) == b"Sunplus!" == flash(0x03, AT + 0x10, fifo=8),
      "serial flash: an erase and two programs, by the data registers and the FIFO, show in the window; the FIFO reads them back")

# ---- the interrupt controller ----
ic = sim.sunplus_intc
ic.pulse(intc.FIELD_END)
masked = sim._ext_ip
w8(intc.MASKS + 4 + 1, 1 << intc.FIELD_END - 40)            # the second mask, IP3's, bits 15..8
raised, shown = sim._ext_ip, r32(intc.SHOWN + 4)
ic.pulse(intc.IOP)
w32(intc.MASKS + 4 * 3, 1 << intc.IOP)                      # the first bank's, IP5's
both = sim._ext_ip
w32(intc.FLAGS[1], 1 << intc.FIELD_END - 32)
check((masked, raised, shown, both, sim._ext_ip) == (0, 0x0800, 0x200, 0x2800, 0x2000),
      "interrupt controller: a source raises its line only unmasked, writing its one clears it")

# IntCtl = 0x20 (entries 0x20 apart), Cause.IV, Status = IP2 to IP6 and IE; b .  -- the entries: s0 = 0x10 + which; b .
# OFF: Status = 0; b .
CODE, OFF = 0x80600000, 0x80600100
for at, code in ((CODE, (0x24080020, 0x40886001, 0x3C080080, 0x40886800, 0x24097C01, 0x40896000, 0x1000FFFF, 0)), (OFF, (0x40806000, 0, 0x1000FFFF, 0)),
                 *((0x80000200 + 0x20 * line, (0x24100010 | line, 0x1000FFFF, 0)) for line in range(8))):
    sim.poke(at, struct.pack(f"<{len(code)}I", *code))
if sim.engine == "unicorn":
    sim._rescan_cp0_sites([(CODE, 0x200)])                  # (as run() does now and then)


def run_at(address):
    sim.mu.reg_write(UC_MIPS_REG_PC, address)
    sim.run(max_instructions=sim.instruction_count + 2000)


for exact in (False, True):
    sim.hook_every_instruction = exact
    taken = []
    for sources in ((intc.FIELD_END,), (intc.FIELD_END, intc.IOP)):
        run_at(OFF)
        ic.reset()
        ic.pulse(*sources)
        sim.mu.reg_write(UC_MIPS_REG_S0, 0)
        run_at(CODE)
        taken.append(sim.mu.reg_read(UC_MIPS_REG_S0))
    run_at(OFF)
    check(taken == [0x13, 0x15], f"vectored interrupts: IP3 has the fourth entry; with IP5, that one's comes first ({'exact' if exact else 'fast'} mode, {taken})")
sim.hook_every_instruction = False
ic.reset()

# ---- the inflate engine ----
TEXT = bytes(range(256)) * 8 + b"The symbols are not stored as DEFLATE has them." * 40
TEXT += bytes(-len(TEXT) % 1024)
lengths = [8] * 255 + [9, 9]                                # the bytes and the block's end
order = sorted(range(257), key=lambda s: (lengths[s], s))
codes, code, first, places = {}, 0, [], []
for bits in range(1, 16):
    code <<= 1
    first.append(code)
    places.append(sum(n < bits for n in lengths))
    for symbol in (s for s in order if lengths[s] == bits):
        codes[symbol] = f"{code:0{bits}b}"
        code += 1
stream = "".join(codes[s] for s in (*TEXT, 256))
plain = int(stream[::-1], 2).to_bytes(len(stream) // 8 + 8 & ~1, "little")
stored, before = [], 0
for word in struct.unpack(f"<{len(plain) // 2}H", plain):   # the rule of inflate.symbols the other way round
    before = word ^ ((before << 1 | before >> 15 if before & 0x100 else before >> 1 | before << 15) & 0xFFFF)
    stored.append(before)
packed = struct.pack(f"<{len(stored)}H", *stored)
check(inflate.symbols(packed) == plain, "inflate engine: what a container stores gives the DEFLATE stream")
FROM, TO = 0x00400000, 0x00480000
ram[FROM:FROM + len(packed)] = np.frombuffer(packed, np.uint8)
for table, (listed, codes_at, places_at) in (((order, first, places), inflate.LITERALS), (([0, 1], [0, 4] + [0] * 13, [0] + [2] * 14), inflate.DISTANCES)):
    for at, values in zip((listed, codes_at, places_at), table):
        w32(inflate.TABLE_ADDRESS, at)
        for value in values:
            w32(inflate.TABLE_DATA, value)
# (code words of 15 bits left over after the last: how many symbols have that length)
for listed, codes_at, _places in (inflate.LITERALS, inflate.DISTANCES):
    w32(inflate.TABLE_ADDRESS, codes_at + 14)
    w32(inflate.TABLE_DATA, 0x8000)
for off, value in ((inflate.SOURCE, FROM), (inflate.SIZE, len(packed)), (inflate.DESTINATION, TO)):
    w32(off, value >> 16), w32(off + 4, value & 0xFFFF)
w32(inflate.OFFSET, 0), w32(inflate.UNIT_SIZE, 1024), w32(inflate.UNITS, len(TEXT) // 1024), w32(inflate.UNITS_PER_MESSAGE, len(TEXT) // 1024 - 1)
w32(inflate.START, 1)
status = r32(inflate.STATUS)
w32(inflate.STATUS, inflate.UNITS_READY << 8)
check(ram[TO:TO + len(TEXT)].tobytes() == TEXT and status == inflate.UNITS_READY and r32(inflate.STATUS) == 0 == r32(inflate.START) & 1,
      f"inflate engine: {len(packed)} bytes unpack to {len(TEXT)}, the message comes and goes")

# ---- the block mover ----
w32(dma.ENABLE, dma.DONE)
for kind, size, source, target, fill in ((0, 64, 0, TO, 0x11223344), (1, 32, TO, TO + 128, 0), (1, 32, 0x7FFFFFF0, TO, 0)):
    for off, value in ((dma.SIZE, size), (dma.SOURCE, source), (dma.TARGET, target), (dma.FILL, fill)):
        w32(off, value)
    w32(dma.CONTROL, dma.START | kind)
ended = r32(dma.STATUS)
w32(dma.STATUS, dma.DONE)
check(ram[TO:TO + 4].tobytes() == b"\x11\x22\x33\x44" == ram[TO + 156:TO + 160].tobytes() and ram[TO + 160] == TEXT[160]
      and (ended, r32(dma.STATUS), ic.counts[intc.CB_DMA], len(device(dma.Dma).failed)) == (dma.DONE, 0, 3, 1),
      "block mover: a fill, a copy, its interrupt; a copy from nowhere is noted")

# ---- the 2D engine ----
D, P = 0x00500000, 0x00520000
RGB565, ARGB8888 = 2, 5
pair = lambda a, b: a << 12 | b                             # noqa: E731


def command(register, value):
    w32(gpu.PORT, register << 24 | value & 0xFFFFFF)


def surface(at, address, w, h):
    command(at, address & 0xFFFF), command(at + 1, address >> 16), command(at + 6, pair(w - 1, h - 1))


def go(operation, flags=0, source=ARGB8888, functions=0):
    command(0x70, functions << 16 | RGB565 << 8 | source)
    command(0xA0, flags << 8 | operation)


ram[D:D + 0x1000] = 0
px = ram[D:D + 64 * 8].view("<u2").reshape(8, 32)
surface(0x60, D, 32, 8)
command(0x75, 0), command(0x76, pair(31, 7))
command(0x73, 0x0000FF), command(0x74, 0xFF00)              # opaque blue
command(0x80, pair(2, 1)), command(0x81, pair(3, 2))
go(gpu.FILL)
check((px[1:4, 2:6] == 0x001F).all() and np.count_nonzero(px) == 12 and r32(gpu.STATUS) == gpu.EMPTY, "2D engine: a fill, in its rectangle only")
source = np.array([[0xFFFF0000, 0x80FF0000, 0x00FF0000, 0xFF00FF00]], "<u4")
ram[P:P + 16] = source.view(np.uint8).ravel()
surface(0x50, P, 4, 1)
command(0x90, 0), command(0x91, pair(3, 0)), command(0x92, pair(2, 2))
go(gpu.COPY)
copied = px[2, 2:6].tolist()
px[2, 2:6] = 0x001F
command(0x71, 0xFF0000)
go(gpu.COPY, gpu.SOURCE_KEY)
check(copied == [0xF800, 0xF800, 0xF800, 0x07E0] and px[2, 2:6].tolist() == [0x001F, 0x001F, 0x001F, 0x07E0],
      "2D engine: a copy from ARGB8888 to RGB565, and one that leaves a colour out")
command(0x92, pair(2, 3))
go(gpu.COPY, gpu.ALPHA, functions=0x65)                     # source alpha, 1 - source alpha
blend = px[3, 2:6].tolist()
check(blend[0] == 0xF800 and blend[1] >> 11 in (15, 16) and blend[1] & 31 in (15, 16) and blend[2:] == [0x001F, 0x07E0],
      f"2D engine: a blend by the source's alpha ({', '.join(f'{v:04X}' for v in blend)})")
command(0x92, pair(8, 0)), command(0x93, pair(7, 1))
go(gpu.STRETCH)
stretched = px[:2, 8:16].copy()
command(0x92, pair(0xFFF, 0))
command(0x75, pair(0, 7)), command(0x76, pair(31, 7))
go(gpu.TILE)
check((stretched == np.repeat([0xF800, 0xF800, 0xF800, 0x07E0], 2)).all() and px[7, :5].tolist() == [0xF800, 0xF800, 0x07E0, 0xF800, 0xF800],
      "2D engine: a copy at twice the size, and tiles from a place left of the target on")
go(9)
check(device(gpu.Gpu).skipped == {(9, 0, RGB565 << 8 | ARGB8888): 1}, "2D engine: an operation it does not know is noted")

# ---- the font engine ----
GLYPH = 0x00530000
ram[GLYPH:GLYPH + 64] = 0
for number, value in ((0x10, 0), (0x11, GLYPH), (0x12, 8 << 16 | 8), (0x13, 4 << 8 | 2), (0x14, 2 << 16 | 3),
                      (0x20, 256 << 16 | 1 << 8), (0x20, (-256 & 0xFFFF) << 16 | 3 << 8), (0x20, 128 << 16 | 0 << 8 | 1)):
    w32(glyphs.PORT, value), w32(glyphs.PORT, number << 24)
w32(glyphs.PORT, (-128 & 0xFFFF) << 16 | 2 << 8 | 1), w32(glyphs.PORT, 0x21 << 24)
glyph = ram[GLYPH:GLYPH + 64].reshape(8, 8)
check(glyph[4].tolist() == [0, 0, 0, 255, 255, 0, 0, 0] and glyph[3].tolist() == [0, 0, 128, 128, 0, 0, 0, 0] and np.count_nonzero(glyph) == 4,
      "font engine: two rows of a glyph from their cells, full and half covered, the first row at the bottom")

# ---- the display ----
HEADER, PLANE = 0x00540000, display.PLANES[0]
ram[HEADER:HEADER + 32] = np.array([8 << 24 | 0x1000, 3 << 16 | 4, 11 << 16 | 22, 0, 0, 32, 0, D + 64 + 4], ">u4").view(np.uint8)
for register, value in ((2, HEADER & 0xFFFF), (3, HEADER >> 16), (17, 1280), (19, 720), (1, 1)):
    w32(grp(PLANE, register), value)
shot = sim.capture_screen()
check(shot.shape == (720, 1280, 3) and shot[11, 22].tolist() == [0, 0, 255] and shot[12, 25].tolist() == [0, 255, 0]
      and np.count_nonzero(shot.any(-1)) == 12 and sim.platform.describe_output(sim) == "display: 4x3 at 22,11", "display: a region of RGB565 pixels at its place")
PALETTE = HEADER + 0x1000
ram[PALETTE:PALETTE + 32] = np.array([2 << 24 | 1 << 31, 1 << 16 | 2, 0, 0, 0, 2, 0, PALETTE + 0x600], ">u4").view(np.uint8)
ram[PALETTE + 0x80:PALETTE + 0x88] = (0xFF, 1, 2, 3, 0x80, 200, 100, 0)
ram[PALETTE + 0x600:PALETTE + 0x602] = (0, 1)
for register, value in ((2, PALETTE & 0xFFFF), (3, PALETTE >> 16)):
    w32(grp(PLANE, register), value)
shot = sim.capture_screen()
check(shot[0, 0].tolist() == [1, 2, 3] and abs(int(shot[0, 1, 0]) - 100) < 2 and not shot[1:].any(), "display: a region with a palette, one colour half transparent")
size, sim.rom_size = sim.rom_size, 0x800000
check(sim._end_address() == 0xC0000000, "the end address stays below kseg2 with 8 MB of flash")
sim.rom_size = size
fields = ic.counts.get(intc.FIELD_START, 0)
sim.sunplus_display.next = 0
sim.sunplus_display.service()
check(ic.counts[intc.FIELD_START] == ic.counts[intc.FIELD_END] == fields + 1 and intc.USER1 not in ic.counts, "display: a field's interrupts")
line = r32(display.BEAM) & display.LINE
w32(display.USER1_LINE, line - 20)
sim.sunplus_display.next = 0
sim.sunplus_display.service()
check(20 < line < display.LINES and ic.counts.get(intc.USER1) == 1, "display: the beam's line, and the interrupt at a line")

# ---- the JPEG decoder ----
picture = io.BytesIO()
Image.new("RGB", (48, 32), (200, 40, 40)).save(picture, "JPEG", quality=95)
data = picture.getvalue()
FILE, LUMA, CHROMA = 0x00600000, 0x00610000, 0x00618000
JPEG = next(n for n, device in enumerate(sim.sunplus_devices) if isinstance(device, jpeg.JpegDecoder))
ram[FILE:FILE + len(data)] = np.frombuffer(data, np.uint8)
scan = data.index(b"\xFF\xDA")
at = FILE + scan + 2 + int.from_bytes(data[scan + 2:scan + 4], "big")
w32(frames.LUMA, LUMA >> 10), w32(frames.CHROMA, 0x100000), w32(frames.CHROMA + 4, CHROMA >> 10), w32(frames.PITCH, 64)
w32(jpeg.ADDRESS, at >> 16), w32(jpeg.ADDRESS + 4, at & 0xFFFF)
w32(jpeg.GO, jpeg.START)
luma, chroma = ram[LUMA:LUMA + 64 * 32].reshape(32, 64), ram[CHROMA:CHROMA + 64 * 16].reshape(16, 64)
check(r32(jpeg.GO) & jpeg.ENDED and not r32(jpeg.ERROR) and abs(int(luma[31, 47]) - 88) < 3 and not luma[:, 48:].any()
      and abs(int(chroma[15, 0]) - 101) < 3 and abs(int(chroma[15, 1]) - 208) < 3, "JPEG decoder: a file's luma and chroma in the frame buffer")
check(sim.sunplus_display.video() is None, "video plane: off")
w32(grp(80, 17), LUMA >> 10), w32(grp(80, 18), CHROMA >> 10 & 0x7FFF), w32(grp(80, 31), CHROMA >> 25)
w32(grp(80, 2), 48), w32(grp(80, 3), 32), w32(grp(80, 13), 0xB0)
w32(grp(PLANE, 1), 0)
shot = sim.capture_screen()
check(shot.shape == (32, 48, 3) and abs(shot.astype(int) - (200, 40, 40)).max() < 4 and sim.platform.describe_output(sim) == "display: a picture of 48x32",
      "video plane: shows the picture in its colours")
w32(grp(PLANE, 1), 1)
shot = sim.capture_screen()
check(shot.shape == (32, 48, 3) and abs(shot[31, 47].astype(int) - (200, 40, 40)).max() < 4 and shot[0, 0].tolist() == [1, 2, 3], "video plane: under the OSD")
w32(grp(80, 13), 1)

rng = np.random.default_rng(6)
picture = io.BytesIO()
Image.fromarray(rng.integers(0, 256, (64, 64, 3), np.uint8)).save(picture, "JPEG", quality=95)
data = picture.getvalue()
scan = data.index(b"\xFF\xDA")
at = FILE + scan + 2 + int.from_bytes(data[scan + 2:scan + 4], "big")
END, STOP = FILE + 0x1000, FILE + 0x800     # a buffer of 4 KB, and the file is longer
ram[FILE:END] = np.frombuffer(data[:0x1000], np.uint8)
w32(jpeg.LIMIT, jpeg.LIMITED | STOP >> 18), w32(jpeg.LIMIT + 4, 0x8000 | STOP >> 10 & 0xFF)
w32(jpeg.ADDRESS, at >> 16), w32(jpeg.ADDRESS + 4, at & 0xFFFF)
w32(jpeg.GO, jpeg.START)
hungry, decoded, taken = 0, len(sim.sunplus_devices[JPEG].decoded), 0x1000
while r32(jpeg.GO) & jpeg.HUNGRY and hungry < 20:           # as the firmwares do: the rest to the start, then more
    hungry += 1
    left = 0x800 - (at & 0xE0)
    ram[FILE:FILE + left] = ram[END - left:END].copy()
    more = np.frombuffer(data[taken:taken + 0x1000 - left], np.uint8)
    ram[FILE + left:FILE + left + len(more)] = more
    taken += len(more)
    w32(jpeg.ADDRESS, FILE >> 16), w32(jpeg.ADDRESS + 4, FILE & 0xFFFF)
    at = FILE
    w32(jpeg.GO, r32(jpeg.GO) & 0xFFFF | jpeg.GO_ON)
expected = jpeg.planes(data)
check(hungry > 1 and r32(jpeg.GO) & jpeg.ENDED and len(sim.sunplus_devices[JPEG].decoded) == decoded + 1
      and np.array_equal(ram[LUMA:LUMA + 64 * 64].reshape(64, 64), expected[0]), "JPEG decoder: a file in pieces")
w32(jpeg.LIMIT, 0)
w32(jpeg.ADDRESS + 4, 0x8000)
w32(jpeg.GO, jpeg.START)
check(r32(jpeg.ERROR) & jpeg.FAILED, "JPEG decoder: no picture there, an error")

# ---- HDMI, the demodulator's port, the audio processor ----


def transmitter(register, value=None):
    w32(hdmi.DEVICE, hdmi.TRANSMITTER), w32(hdmi.REGISTER, register)
    if value is not None:
        w32(hdmi.DATA, value)
    w32(hdmi.GO, hdmi.READ if value is None else hdmi.WRITE)
    return r32(hdmi.DATA) if not r32(hdmi.GO) else None


transmitter(0x08, 0x35)
check([transmitter(at) for at in (0x02, 0x03, 0x08, hdmi.STATE)] == [0x34, 0x91, 0x35, hdmi.TV], "HDMI: the SiI9134's ID, a register that keeps what is written, a TV plugged in")


def core(*request):
    request = bytes((len(request) + 1, *request)).ljust(-(-(len(request) + 1) // 4) * 4, b"\0")
    w32(demod.PORT, int.from_bytes(request[:4], "big"))
    for i in range(4, len(request), 4):
        w32(demod.PORT + 4, int.from_bytes(request[i:i + 4], "big"))
    return b"".join(r32(demod.PORT + 4 * i).to_bytes(4, "big") for i in range(2))


core(0, 3, 0, 0x14, 0x04, 0x00, 0x00)
chip = core(1, 4, 0, 0x14)
core(0, 7, 0, 0x14, 0x11, 0x08, 0x40, 0, 0, 0, 0)
core(0, 3, 0, 0x14, 0x00, 0x00, 0xA0)
check(chip[2:6] == demod.AVL1506F.to_bytes(4, "big") and core(1, 4, 0, 0x14)[2:6] == demod.RUNS.to_bytes(4, "big"),
      "the 1506F's demodulator: which chip it is, and that its program runs once it is let go")

w32(audio.CONTROL, audio.START)
state = r32(audio.STATES)
w32(audio.COMMAND, 0x00010004)
w32(audio.REQUEST, 1)
check((state, r32(audio.STATES), r32(audio.COMMAND), r32(audio.REQUEST)) == (1, 0x41, 0x80010004, 0),
      "audio processor: its program comes up in state 1, takes a command and puts a decoder into state 4")

# ---- the smaller ones ----


class Board:
    writes = []

    def on_gpio_write(self, offset, size, value):
        self.writes.append((offset, value))

    def di_override(self, offset, value):
        return value & ~(1 << 7)


board = Board()
sim.gpio_devices.append(board)
w32(gpio.DRIVEN + 4, 1 << 3)
w32(gpio.OUTPUT + 4, 0)
low = r32(gpio.INPUT + 4)
sim.gpio_devices.remove(board)
check(board.writes[-1] == (gpio.DO_OFFSETS[1], 0xFFFFFFF7) and low == 0xFFFFFFFF & ~(1 << 3 | 1 << 7), "GPIO: a pin driven low, a pin the board pulls low, the others high")
console.clear()
for byte in b"Ok":
    w32(uart.DATA, byte)
sim.sunplus_uart.received.append(0x41)
ready = r32(uart.STATUS)
check([c if isinstance(c, int) else ord(c) for c in console] == [0x4F, 0x6B] and ready & uart.RX_READY and r32(uart.DATA) == 0x41 and not r32(uart.STATUS) & uart.RX_READY,
      "UART: two bytes out, one in")
w32(stc.COUNT, 90_000)
check(90_000 <= r32(stc.COUNT) < 90_100, "time clock: it counts from what is stored")
w32(otp.ADDRESS, 0x10)
w8(otp.COMMAND, otp.READ)
check(r32(otp.STATUS) & otp.READ_DONE and r32(otp.DATA) == 0 and sim.sunplus_otp.reads[-1] == 0x10, "one-time memory: a word reads 0, the read is noted")
host = usb.HOSTS[0]
stopped = r32(host + usb.STATUS) & usb.HALTED
w32(host + usb.COMMAND, usb.RUN | usb.RESET)
w32(host + usb.PORT, 0x1000 | usb.PORT_CHANGES)
check(stopped and not r32(host + usb.STATUS) & usb.HALTED and r32(host + usb.COMMAND) == usb.RUN and r32(host + usb.PORT) == 0x1000,
      "USB: a host starts, its reset ends at once, a port's change bits go")
w32(ddr.INDEX, 0x20)
trained = r32(ddr.WINDOW + 4 * 20) >> 16
w32(ddr.TEST, 0x02)
check(r32(ddr.INDEX) & ddr.IDLE and trained == 0x8000 and r32(ddr.TEST) & ddr.TEST_ENDED and r32(ddr.ERRORS) == 0, "DDR controller: trained, and its test finds no error")
w32(scrambled.ADDRESS, 0xBFFC0400)
w32(scrambled.GO, 1)
check(bytes(sim.peek(0xBFFC0400, 12)) == struct.pack("<3I", *scrambled.REFUSE), "the routine to unscramble is not run: it returns 0")

# ---- the remotes ----


def remote(*keys):
    table = bytearray(b"\xA8" * 0x60)
    for at, number in keys:
        table[at] = number
    return np.frombuffer(bytes(table), np.uint8)


try:
    sim.key_frame("POWER")
    check(False, "remote: no application, no key")
except RuntimeError:
    check(True, "remote: no application, no key")
LISTS, TABLES = 0x00700000, 0x00710000
ram[TABLES:TABLES + 0x60] = remote((0x0A, 0x0D), (0x40, 0x17), (0x41, 0x99), (0x42, 0x99))
ram[LISTS:LISTS + 20] = np.array([0xBF, 0x80000000 | TABLES, 0x60, 0x50, 0x0D], "<u4").view(np.uint8)      # POWER is 0x0A: 0x50 mirrored
check([sim.key_frame(key) for key in ("POWER", "MENU", "EXIT")] == [(0x02, 0x0A, 0xFD), (0x02, 0x40, 0xFD), (0x02, 0x41, 0xFD)],
      "remote: its address and commands come from the application's list")
try:
    sim.key_frame("FAV")
    check(False, "remote: a key this one lacks")
except KeyError:
    check(True, "remote: a key this one lacks is refused")
ram[LISTS:LISTS + 20] = 0
sim.chip.start()
GP, TASK, SECOND = 0x80730000, 0x00720000, 0x00712000
ram[SECOND:SECOND + 0x60] = remote((0x51, 0x0D), (0x02, 0x94))
task = np.zeros(33, "<u4")
for i, like in KEY_TASK.items():
    task[i] = like
task[[0, 7, 11, 24, 29, 31]] |= np.array([0x10, SECOND >> 16 | 0x8000, SECOND & 0xFFFF, 0x14, 0x18, 0x1C], "<u4")
ram[TASK:TASK + 132] = task.view(np.uint8)
ram[TASK - 8:TASK] = np.array([0x3C1C0000 | GP >> 16, 0x279C0000], "<u4").view(np.uint8)
ram[GP & 0xFFFFFFF:][0x10:0x20] = np.array([0xFF, 0x60, 0xB8, 0x80000000 | TABLES], "<u4").view(np.uint8)
check([sim.key_frame(key) for key in ("POWER", "MENU", "TVRADIO")] == [(0x00, 0x0A, 0xFF), (0x00, 0x40, 0xFF), (0xE2, 0x02, 0x1D)]
      and set(sim.chip.remotes()) == {0xFF, 0xB8}, "remote: the Senator's way, two tables that its key task takes in turn")

# ---- a second start, and the way back ----
sim.loadFile(TELEZONE)
check(r32(grp(PLANE, 1)) == 0 and sim.chip.name == "SPHE1506" and not sim.capture_screen().any(), "a second loadFile starts with the registers of a chip just switched on")
def entry():
    """Where IP3's interrupt goes with Cause.IV set."""
    status, sim.cp0_status, sim.cp0_cause = sim.cp0_status, 0x0801, 0x00800800
    at = sim._enter_interrupt(sim.mu, 0x80100000)
    sim.cp0_status, sim.cp0_cause = status, 0
    return at & 0xFFF


sim._cp0_write(sim.mu, 12, 1, 0x20)
vectored = entry()
sim.loadFile(ALI)
check(sim.platform is platforms.ALI and sim.chip.name == "M3801", "loadFile moved back to the ALi platform")
check((vectored, entry()) == (0x260, 0x200), f"and its interrupts have one entry again (0x{vectored:X}, then 0x{entry():X})")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] the Sunplus platform")
