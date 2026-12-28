"""
The older chip's 2D engine (0xBFE20000 too; the firmware's gpe_warriors.c), with other
registers than gpe.py's.  The driver fills them, sets +000 bit 0, which clears itself,
and waits until the low bits of +0C0 are not 1 to 6; an operation is carried out at once.

  +000  bit 0 start, 4 blend, 15..8 the raster operation, 20 scale, 28 reset
  +004  blending: bits 0, 1, 2 the surfaces S, P, M take part, 10..8 how
  +024  the fill colour, in D's format; +028 the colour key, in S's
  +054  bits 5..0 the bits per pixel of those two, bit 8 keys: P shows through (the driver gives D's)
  +0C0  status
  S, the source:       +00C format, +010 base, +014 pitch, +030 position, +034 size, +058 palette
  D, the destination:  +018 format, +01C base, +020 pitch, +038 position, +03C size
  P, what is under S:  +068 format, +06C base, +070 pitch, +074 position, +078 size
  M, the mask:         +08C format, +090 base, +094 pitch, +098 position, +09C size
  +144  scaling: the source's size; +154 / +158 the step down / across, whole << 16 | fraction / 256

A format word: bit 0 enable, 10..8 the byte (of 8) the first pixel starts at, 21..20 the
class (0 / 1 palette of YUV / RGB colours, 2 YUV, 3 RGB), 26..24 a palette format's depth,
30..28 the layout: the display's own numbers (display.py).  In D's, 14..12 is the byte
after a row's last.  A base is a multiple of 8, positions and sizes are y << 16 | x.

Blending and other raster operations than a copy and a fill have no model: the one
program seen with this chip (Samtel 1024) does neither.
"""
from montage import gpe, pixels, write32

CONTROL, STATUS = gpe.BASE, gpe.BASE + 0xC0
START, BLEND, SCALE = 0x000001, 0x000010, 0x100000
IDLE = 0x8F00
KEYED = 0x100
YUV, RGB = 2, 3
DEPTHS = {0: 2, 1: 4, 2: 8, 5: 8, 6: 16}        # a palette format's bits per pixel (5, 6: half of them alpha)


class Surface(gpe.Surface):
    swapped = opaque = False

    def __init__(self, engine, config, base, pitch, position, palette=0):
        self.gpe, self.config, self.pitch, self.palette = engine, engine.r(config), engine.r(pitch) & 0x1FF8, palette
        at = engine.r(position)
        self.x, self.y = at & 0x7FF, at >> 16 & 0x7FF
        self.kind, self.depth, self.layout = self.config >> 20 & 3, self.config >> 24 & 7, self.config >> 28 & 7
        if self.kind == RGB:
            self.bits = {pixels.RGB332: 8, pixels.ARGB8888: 32}.get(gpe.LAYOUTS[self.layout][0], 16)
        else:
            self.bits = 32 if self.kind == YUV else DEPTHS.get(self.depth, 8)
        self.base = engine.r(base) & 0x0FFFFFF8
        if self.bits >= 8:
            self.base += (self.config >> 8 & 7) - self.x * self.bits // 8 & 7

    def same_layout(self, other):
        return (self.kind, self.depth, self.layout) == (other.kind, other.depth, other.layout)

    def decode(self, v):
        if self.kind == RGB:
            return pixels.decode(v, *gpe.LAYOUTS[self.layout])
        np = gpe._np()
        if self.kind == YUV:
            px = np.empty(v.shape + (4,), np.uint8)
            px[..., :3] = pixels.yuv(v >> 16 & 255, v >> 8 & 255, v & 255)
            px[..., 3] = v >> 24
            return px
        low = self.bits // 2 if self.depth >= 5 else self.bits
        px = self.gpe.palette(self.palette)[v & (1 << low) - 1]
        if low != self.bits:
            px[..., 3] = (v >> low) * (17 if low == 4 else 1)
        return px

    def encode(self, px):
        if self.kind != RGB:
            self.gpe.note(f"destination class {self.kind}")
        return pixels.encode(px, *gpe.LAYOUTS[self.layout])


class WarriorsGpe(gpe.Gpe):
    def wire(self):
        self.sim._mmio_on('w', self._w_control, CONTROL, CONTROL + 3)
        self.sim._mmio_on('w', self._w_status, STATUS, STATUS + 3)

    def unwire(self):
        self.sim._mmio_off('w', self._w_control, CONTROL, CONTROL + 3)
        self.sim._mmio_off('w', self._w_status, STATUS, STATUS + 3)

    def reset(self):
        super().reset()
        write32(self.sim, gpe.STATUS, 0)            # (a scaler's register here)
        write32(self.sim, STATUS, IDLE)

    def _w_status(self, uc, access, address, size, value, user_data):
        return IDLE

    def _w_control(self, uc, access, address, size, value, user_data):
        if value & START:
            self.carry_out(value)
        return value & ~START

    def run(self, control):
        np = gpe._np()
        rop = control >> 8 & 0xFF
        self.ops[control & ~START, rop] += 1
        self.sim.ge_ops += 1
        w, h = self.r(0x03C) & 0x7FF, self.r(0x03C) >> 16 & 0x7FF
        if not w or not h:
            return
        if control & BLEND:
            return self.note("blending")
        d = Surface(self, 0x018, 0x01C, 0x020, 0x038)
        if rop == 0xF0:
            return d.store(np.full((h, w), self.r(0x024) & (1 << d.bits) - 1))
        if rop != 0xCC:
            return self.note(f"raster operation {rop:02X}")
        s = Surface(self, 0x00C, 0x010, 0x014, 0x030, self.r(0x058))
        values = self.sample(s, w, h) if control & SCALE else s.raw(w, h)
        out = values if s.same_layout(d) else d.encode(s.decode(values))
        if self.r(0x054) & KEYED:
            under = Surface(self, 0x068, 0x06C, 0x070, 0x074)
            out = np.where(values == self.r(0x028) & (1 << s.bits) - 1, under.raw(w, h), out)
        d.store(out)

    def sample(self, s, w, h):
        """S's rectangle stretched to w x h, the nearest pixels."""
        np = gpe._np()
        size, down, across = self.r(0x034), self.r(0x154), self.r(0x158)
        sw, sh = size & 0x3FFF, size >> 16 & 0x3FFF
        xs = np.arange(w, dtype=np.int64) * ((across >> 16 & 0x1FF) << 8 | across & 0xFF) >> 8
        ys = np.arange(h, dtype=np.int64) * ((down >> 16 & 0xFFF) << 8 | down & 0xFF) >> 8
        return s.raw(sw, sh)[np.clip(ys, 0, sh - 1)][:, np.clip(xs, 0, sw - 1)]
