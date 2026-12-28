"""
The 2D engine (0xBFE20000; the firmware's gpe_sonata.c).  The driver fills the
registers, sets +000 bit 0, waits for DONE in the status word, clears the bit
and waits for IDLE; an operation is carried out at once here.

  +000  bit 0 start, bit 4 blend, bit 8 scale
  +004  the raster operation (a Windows ROP3) << 8; blending goes without: it takes the source, or
        with none the pattern (the driver leaves the last fill's operation there for text)
  +008  blend: bit 0 multiply by the global alpha (bits 15..8), bit 4 by the mask
  +010 / +014  the source's / destination rectangle's size, height << 16 | width
  +018, +01C  unused by the driver
  P, the source:       +034 format, +038 size, +03C base, +040 pitch, +044 position,
                       +048 colour key, +084 palette, +088 palette format
  D, the destination:  +020 format, +024 size, +028 base, +02C pitch, +030 position
  S, what is blended under P (the driver gives D's):  +04C, +050 .. +05C likewise
  M, the mask:         +060 format, +064 base, +068 pitch, +06C position
  +080  the pattern (fill) colour, always ARGB8888 (the engine converts it to D's format)
  +100  scaling: the first sample's fraction; +104 / +108 the step's fraction / whole part
        (x << 16 | y each); +110 the filters
  +1A0  status; +1A8 a scratch word (the driver tests it)

A format word: bit 0 enable, bit 4 colour key, bit 8 no alpha per pixel, bit 12
the bytes swapped, bits 23..20 the layout, 26..24 log2 of the bits per pixel,
31..28 the class (0 palette, 1 alpha + palette, 2 alpha, 3 RGB, 4 AYUV, 5 YUV 4:2:2).
"""
import collections

from montage import pixels, read32, reg, write32

BASE = reg(0xBFE20000)
CONTROL, STATUS = BASE, BASE + 0x1A0
IDLE, DONE = 0x80008F00, 0x88008F07
START, BLEND, SCALE = 0x001, 0x010, 0x100
KEYED, OPAQUE, SWAPPED_BYTES = 0x10, 0x100, 0x1000
PALETTE, ALPHA_PALETTE, ALPHA, RGB, AYUV, YUV422 = range(6)
# layout number -> (pixels.py kind, alpha in the low bits)
LAYOUTS = {0: (pixels.RGB332, False), 1: (pixels.RGB565, False), 2: (pixels.ARGB4444, False), 3: (pixels.ARGB1555, False),
           4: (pixels.ARGB8888, False), 5: (pixels.ARGB4444, True), 6: (pixels.ARGB1555, True), 7: (pixels.ARGB8888, True)}


def _np():
    import numpy
    return numpy


class Surface:
    def __init__(self, gpe, config, base, pitch, position, palette=0):
        self.gpe, self.config, self.base, self.pitch = gpe, gpe.r(config), gpe.r(base) & 0x1FFFFFFF, gpe.r(pitch) & 0xFFFF
        at = gpe.r(position) if position is not None else 0
        self.x, self.y = at & 0xFFFF, at >> 16
        self.kind, self.layout = self.config >> 28, self.config >> 20 & 7
        self.bits = 1 << (self.config >> 24 & 7)
        self.palette = palette
        self.swapped, self.opaque = bool(self.config & SWAPPED_BYTES), bool(self.config & OPAQUE)

    @property
    def enabled(self):
        return bool(self.config & 1)

    def same_layout(self, other):
        mask = 0xF7F01000
        return self.config & mask == other.config & mask

    def raw(self, w, h):
        """The rectangle's pixel values [h, w], as the memory holds them."""
        np = _np()
        rows = self.gpe.rows(self.base + self.y * self.pitch, self.pitch, h)
        if self.bits < 8:                               # leftmost pixel in the top bits
            xs = np.arange(self.x, self.x + w)
            per = 8 // self.bits
            return rows[:, xs // per] >> (per - 1 - xs % per).astype(np.uint8) * self.bits & (1 << self.bits) - 1
        size = self.bits // 8
        v = rows[:, self.x * size:(self.x + w) * size]
        v = np.ascontiguousarray(v).view(f"<u{size}")
        return v.byteswap() if self.swapped else v

    def store(self, values):
        np = _np()
        h, w = values.shape
        size = self.bits // 8
        if not size:
            return self.gpe.note(f"a {self.bits}-bit destination")
        values = np.ascontiguousarray(values, dtype=f"<u{size}")
        if self.swapped:
            values = values.byteswap()
        rows = self.gpe.rows(self.base + self.y * self.pitch, self.pitch, h)
        rows[:, self.x * size:(self.x + w) * size] = values.view(np.uint8).reshape(h, w * size)

    def decode(self, v):
        """Pixel values -> [h, w, 4] R, G, B, A."""
        np = _np()
        if self.kind == RGB:
            px = pixels.decode(v, *LAYOUTS[self.layout])
        elif self.kind in (PALETTE, ALPHA_PALETTE):
            colours = self.gpe.palette(self.palette)
            low = self.bits // 2
            px = colours[v if self.kind == PALETTE else v & (1 << low) - 1]
            if self.kind == ALPHA_PALETTE:
                px[..., 3] = (v >> low) * (17 if low == 4 else 1)
        elif self.kind == ALPHA:
            px = np.zeros(v.shape + (4,), np.uint8)
            px[..., 3] = v
        elif self.kind == AYUV:
            px = np.empty(v.shape + (4,), np.uint8)
            px[..., :3] = pixels.yuv(v >> 16 & 255, v >> 8 & 255, v & 255)
            px[..., 3] = v >> 24
        else:
            self.gpe.note(f"source class {self.kind}")
            px = np.zeros(v.shape + (4,), np.uint8)
        if self.opaque:
            px[..., 3] = 255
        return px

    def encode(self, px):
        if self.kind == ALPHA:
            return px[..., 3]
        if self.kind != RGB:
            self.gpe.note(f"destination class {self.kind}")
        return pixels.encode(px, *LAYOUTS[self.layout])


class Gpe:
    def __init__(self, sim):
        self.sim = sim
        self.ops = collections.Counter()        # (control, rop) -> operations carried out
        self.unknown = set()
        self.trace = None                       # a list: every operation's registers go there
        self._ram = None
        self.wire()

    def wire(self):
        self.sim._mmio_on('w', self._w_control, CONTROL, CONTROL + 3)
        self.sim._mmio_on('w', self._w_status, STATUS, STATUS + 3)

    def unwire(self):
        """The registers are another model's (chips/warriors.py)."""
        self.sim._mmio_off('w', self._w_control, CONTROL, CONTROL + 3)
        self.sim._mmio_off('w', self._w_status, STATUS, STATUS + 3)

    def reset(self):
        self.ops.clear()
        self._ram = None
        write32(self.sim, STATUS, IDLE)

    def r(self, off):
        return read32(self.sim, BASE + off)

    def note(self, text):
        if text not in self.unknown:
            self.unknown.add(text)
            self.sim.log("[GPE] no model for " + text)

    @property
    def ram(self):
        if self._ram is None:
            self._ram = _np().frombuffer(self.sim.ram_buffer, dtype=_np().uint8, count=self.sim.ram_size)
        return self._ram

    def rows(self, address, pitch, h):
        if address < 0 or not pitch or address + pitch * h > len(self.ram) + pitch:
            raise ValueError(f"buffer {address:08X} pitch {pitch:X} x {h} outside the memory")
        if address + pitch * h > len(self.ram):
            raise ValueError("buffer reaches past the memory")
        return self.ram[address:address + pitch * h].reshape(h, pitch)

    def palette(self, base):
        base &= 0x1FFFFFFF
        return pixels.decode(_np().frombuffer(self.ram[base:base + 0x400].tobytes(), "<u4"), pixels.ARGB8888)

    def colour(self):
        return pixels.decode(_np().array(self.r(0x080), _np().uint32), pixels.ARGB8888)

    def _w_status(self, uc, access, address, size, value, user_data):
        return read32(self.sim, STATUS)

    def _w_control(self, uc, access, address, size, value, user_data):
        if not value & START:                   # the mode bits go with it: the driver only ever sets them
            write32(self.sim, STATUS, IDLE)
            return 0
        if not self.r(0) & START:
            write32(self.sim, STATUS, DONE)
            self.carry_out(value)

    def carry_out(self, control):
        """An operation, at once.  A gap in the model must not stop the firmware."""
        if self.trace is not None:
            self.trace.append((self.sim._vtime(), control, {o: self.r(o) for o in range(4, 0x1A4, 4)}))
        try:
            self.run(control)
        except Exception as e:
            import traceback
            if type(e).__name__ not in self.unknown:
                self.sim.log(traceback.format_exc(limit=-3))
            self.note(f"operation {control:X}, +004 {self.r(4):X}: {type(e).__name__}")

    def run(self, control):
        np = _np()
        rop = self.r(0x004) >> 8 & 0xFF
        self.ops[control, rop] += 1
        self.sim.ge_ops += 1                    # (the simulator's GE command count, every platform's)
        w, h = self.r(0x014) & 0xFFFF, self.r(0x014) >> 16
        if not w or not h:
            return
        d = Surface(self, 0x020, 0x028, 0x02C, 0x030)
        p = Surface(self, 0x034, 0x03C, 0x040, 0x044, self.r(0x084))
        uses_p = p.enabled and (control & BLEND or (rop >> 2 & 0x33) != (rop & 0x33))
        if not control & BLEND and not (uses_p and (control & SCALE or not p.same_layout(d) or p.kind == PALETTE)):
            return self.combine(d, p if uses_p else None, rop, w, h)       # on the pixel values themselves
        if uses_p:
            values = self.sample(p, w, h) if control & SCALE else p.raw(w, h)
            px = p.decode(values)
            if p.config & KEYED:
                keyed = values == self.r(0x048) & (1 << p.bits) - 1
        else:
            px = np.empty((h, w, 4), np.uint8)
            px[:] = self.colour()
        keyed = keyed if uses_p and p.config & KEYED else None
        if not control & BLEND:
            out = d.encode(px)
            if rop not in (0xCC, 0xF0):
                self.note(f"raster operation {rop:02X} between two formats")
            d.store(out if keyed is None else np.where(keyed, d.raw(w, h), out))
            return
        s = Surface(self, 0x04C, 0x050, 0x054, 0x058)
        under = (s if s.enabled else d)
        below = under.decode(under.raw(w, h)).astype(np.uint32)
        alpha = px[..., 3].astype(np.uint32)
        how = self.r(0x008)
        if how & 0x01:
            alpha = alpha * (how >> 8 & 0xFF) // 255
        if how & 0x10:
            alpha = alpha * Surface(self, 0x060, 0x064, 0x068, 0x06C).raw(w, h) // 255
        if keyed is not None:
            alpha = np.where(keyed, 0, alpha)
        a = alpha[..., None]
        out = np.empty((h, w, 4), np.uint8)
        out[..., :3] = (px[..., :3] * a + below[..., :3] * (255 - a) + 127) // 255
        out[..., 3] = alpha + below[..., 3] * (255 - alpha) // 255
        d.store(np.where(alpha == 0, d.raw(w, h), d.encode(out)) if d.same_layout(under) else d.encode(out))

    def sample(self, p, w, h):
        """P's rectangle stretched to w x h, the nearest pixels."""
        np = _np()
        size, phase, part, whole = self.r(0x010), self.r(0x100), self.r(0x104), self.r(0x108)
        sw, sh = size & 0xFFFF, size >> 16
        xs = (np.arange(w, dtype=np.int64) * (whole & 0xFFFF0000 | part >> 16) + (phase >> 16)) >> 16
        ys = (np.arange(h, dtype=np.int64) * ((whole & 0xFFFF) << 16 | part & 0xFFFF) + (phase & 0xFFFF)) >> 16
        return p.raw(sw, sh)[np.clip(ys, 0, sh - 1)][:, np.clip(xs, 0, sw - 1)]

    def combine(self, d, p, rop, w, h):
        """A raster operation on pixel values: pattern, source and destination bits pick one of its eight."""
        np = _np()
        old = d.raw(w, h) if rop not in (0xCC, 0xF0) or p is not None and p.config & KEYED else None
        kind = np.dtype(f"<u{max(d.bits // 8, 1)}")
        full = (1 << d.bits) - 1
        pattern = np.full((h, w), (d.encode(self.colour()) if d.kind == RGB else self.r(0x080)) & full, kind)
        source = p.raw(w, h).copy() if p is not None else None
        if rop == 0xF0:
            out = pattern
        elif rop == 0xCC and source is not None:
            out = source
        else:
            src = source if source is not None else np.zeros((h, w), kind)
            out = np.zeros((h, w), kind)
            for i in range(8):
                if rop >> i & 1:
                    out |= (pattern if i & 4 else ~pattern) & (src if i & 2 else ~src) & (old if i & 1 else ~old)
        if p is not None and p.config & KEYED:
            out = np.where(source == self.r(0x048) & full, old, out)
        d.store(out)
