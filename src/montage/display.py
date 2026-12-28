"""
The display (0xBFD20000; the firmware's display_sonata.c): the graphics planes
as the picture they show, and the vertical sync interrupt (line 23).

  +038 / +03C  the video mode: columns / lines << 16 | ...
  +110 / +128  the main graphics plane's scaler: columns / lines in << 16 | out, 0 if there is nothing to scale
  +1020..1030  the layers' first region headers, address / 8

A region header (24 bytes) lies 0x40 bytes before the region's pixels, or 0x440
with the palette after it:
  +00  bits 31..28 the pixel layout, 27..24 a palette format's depth, 23..20 the class
       (0 / 1 palette of YUV / RGB colours, 2 YUV, 3 RGB), 19 the alpha in the low bits,
       18..16 one alpha for the region, 12 ?, 8 another region follows, 4 has a palette, 0 on
  +04 / +08  the first / last pixel, y << 16 | x, counted from 1
  +0C  pixels per line << 16 | ... | bits 7..0 the region's alpha
  +10  the pixels' address
  +14  the next region's header
"""
from montage import pixels, read32, reg, write32

BASE = reg(0xBFD20000)
COLUMNS, LINES = BASE + 0x110, BASE + 0x128
MODE_COLUMNS, MODE_LINES = BASE + 0x038, BASE + 0x03C
LAYERS = (BASE + 0x1030, BASE + 0x1028, BASE + 0x1024)      # bottom to top: the driver's layers 5, 6, 7
VSYNC_LINE = 23
FIELD = 1 / 50


def to_16_9(rgb):
    """A picture with more lines than a 16:9 one of its width, whose pixels the
    scaler makes wider (1280 x 1080 on a 1920 x 1080 output), as the TV shows it."""
    import numpy as np
    h, w = rgb.shape[:2]
    wide = h * 16 // 9
    if wide <= w:
        return rgb
    at = np.clip(((2 * np.arange(wide) + 1) * w * 128 // wide) - 128, 0, (w - 1) * 256)     # in 1/256 pixels
    left, part = at >> 8, (at & 0xFF).astype(np.uint16)[:, None]
    right = np.minimum(left + 1, w - 1)
    return ((rgb[:, left] * (256 - part) + rgb[:, right] * part) >> 8).astype(np.uint8)


class Display:
    def __init__(self, sim):
        self.sim = sim
        self.next = 0.0
        sim.slice_services.append(self.service)

    def reset(self):
        self.next = 0.0

    def power_off(self):
        for layer in LAYERS:
            write32(self.sim, layer, 0)

    def service(self):
        now = self.sim._vtime()
        if now >= self.next:
            self.next = max(self.next + FIELD, now)
            intc = self.sim.montage_intc
            if not read32(self.sim, intc.mask) >> VSYNC_LINE & 1:
                intc.pulse(VSYNC_LINE)

    def _words(self, address, n):
        ram = self.sim.ram_buffer
        return [int.from_bytes(ram[address + 4 * i:address + 4 * i + 4], "little") for i in range(n)]

    def regions(self, layer):
        """A layer's regions that are on: dicts, in the chain's order."""
        out = []
        address = (read32(self.sim, layer) & 0x1FFFFFF) * 8
        while address and address + 24 <= self.sim.ram_size and len(out) < 64:
            how, first, last, line, data, following = self._words(address, 6)
            x0, y0, x1, y1 = first & 0xFFFF, first >> 16, last & 0xFFFF, last >> 16
            if how & 1 and x1 >= x0 > 0 and y1 >= y0 > 0:
                out.append(dict(how=how, x=x0 - 1, y=y0 - 1, w=x1 - x0 + 1, h=y1 - y0 + 1, pitch=line >> 16,
                                alpha=line & 0xFF, data=data & 0x1FFFFFFF, header=address))
            address = following & 0x1FFFFFFF if how & 0x100 else 0
        return out

    def size(self):
        """What the planes' positions are counted in."""
        w, h = ((read32(self.sim, scaler) or read32(self.sim, mode)) >> 16 & 0x7FF
                for scaler, mode in ((COLUMNS, MODE_COLUMNS), (LINES, MODE_LINES)))
        return (w, h) if w and h else (1280, 720)

    def _pixels(self, r):
        """A region's [h, w, 4]."""
        import numpy as np
        how, ram = r['how'], self.sim.montage_gpe.ram
        layout, depth, kind, swapped = how >> 28, how >> 24 & 7, how >> 20 & 7, bool(how >> 19 & 1)
        bits = ({0: 2, 1: 4, 2: 8, 5: 8, 6: 16}.get(depth, 8) if kind < 2
                else 32 if layout == 7 or kind == 3 and layout == 4 else 8 if kind == 3 and layout == 0 else 16)
        pitch = r['pitch'] * bits // 8
        rows = ram[r['data']:r['data'] + pitch * r['h']].reshape(r['h'], pitch)
        if bits < 8:
            xs, per = np.arange(r['w']), 8 // bits
            v = rows[:, xs // per] >> (per - 1 - xs % per).astype(np.uint8) * bits & (1 << bits) - 1
        else:
            v = np.ascontiguousarray(rows[:, :r['w'] * bits // 8]).view(f"<u{bits // 8}")
        if kind == 3:
            return pixels.decode(v, layout, swapped)
        if kind < 2:
            colours = pixels.decode(np.frombuffer(ram[r['data'] - 0x400:r['data']].tobytes(), "<u4"), pixels.ARGB8888)
            low = bits // 2 if depth >= 5 else bits
            px = colours[v & (1 << low) - 1]
            if depth >= 5:
                px[..., 3] = (v >> low) * (17 if low == 4 else 1)
            return px
        px = np.full(v.shape + (4,), 255, np.uint8)
        if layout == 7:
            px[..., :3], px[..., 3] = pixels.yuv(v >> 16 & 255, v >> 8 & 255, v & 255), v >> 24
        return px

    def capture(self):
        """[h, w, 3] of the graphics planes over black, or None when nothing is shown."""
        import numpy as np
        w, h = self.size()
        screen, shown = np.zeros((h, w, 3), np.uint32), False
        for layer in LAYERS:
            for r in self.regions(layer):
                cw, ch = min(r['w'], w - r['x']), min(r['h'], h - r['y'])
                if cw <= 0 or ch <= 0 or not r['data']:
                    continue
                try:
                    px = self._pixels(r)[:ch, :cw].astype(np.uint32)
                except ValueError:                      # (a header not filled in yet)
                    continue
                a = px[..., 3:] * r['alpha'] // 255
                part = screen[r['y']:r['y'] + ch, r['x']:r['x'] + cw]
                part[:] = (px[..., :3] * a + part * (255 - a) + 127) // 255
                shown = True
        return to_16_9(screen.astype(np.uint8)) if shown else None
