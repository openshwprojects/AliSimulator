"""
The 2D engine, group 107 (the firmwares' DirectFB driver "spgraphic").  A driver writes commands
one word at a time to +1 while +6 says that there is room (bit 0 full, bit 1 empty, bit 2 busy).

A command names one of the engine's own registers in its top byte; its other 24 bits are the value:

  50/51  the source's address, low and high 16 bits       56  its width - 1 and height - 1
  60/61  the target's                                     66  its
  70     formats: bits 7..0 the source's, 15..8 the target's; blend functions: 19..16 for the
         new pixels, 23..20 for the old ones
  71/72  the colour that is left out (source, target)
  73/74  the colour: green and blue, alpha and red (alpha is the index for a palette target)
  75/76  the first and the last pixel that may change
  77/78  the source palette's address (alpha, red, green, blue: a byte each)
  80/81  a filled rectangle: where, width - 1 and height - 1
  82/83  a line: from, to                                 84..86  a triangle's corners
  90/91  the source rectangle: where, width - 1 and height - 1
  92/93  where it goes; how large it gets there (- 1), for a stretched copy
  94     a tiled copy, all over the target: the source rectangle's place again; one tile starts at
         the place in 92, signed
  A0     go: bits 3..0 what (OPERATIONS), bits 22..8 DirectFB's blitting flags

Pairs are x (or a width) in bits 23..12 and y (a height) in bits 11..0.  Formats are DirectFB's
numbers + 1; a line of a surface takes its width in bytes, no more.
"""
import numpy as np

from sunplus import grp, write32, takes_effect

PORT, STATUS = grp(107, 1), grp(107, 6)
EMPTY = 2

LUT8 = 12
# the true colour formats: bytes, then (shift, bits) of alpha, red, green and blue
COLOURS = {
    1: (2, ((15, 1), (10, 5), (5, 5), (0, 5))),
    2: (2, (None, (11, 5), (5, 6), (0, 5))),
    4: (4, (None, (16, 8), (8, 8), (0, 8))),
    5: (4, ((24, 8), (16, 8), (8, 8), (0, 8))),
    19: (2, ((12, 4), (8, 4), (4, 4), (0, 4))),
}
FILL, LINE, TRIANGLE, COPY, STRETCH, TILE = range(6)
# the blitting flags that are modelled
ALPHA, COLOUR_ALPHA, COLORIZE, SOURCE_KEY, TARGET_KEY = 1, 2, 4, 8, 0x10
PREMULTIPLY, PREMULTIPLY_TARGET, DEMULTIPLY = 0x20, 0x40, 0x80
DRAW_BLEND = 0x4000
KNOWN = (ALPHA | COLOUR_ALPHA | COLORIZE | SOURCE_KEY | TARGET_KEY | PREMULTIPLY | PREMULTIPLY_TARGET |
         DEMULTIPLY | DRAW_BLEND)


def unpack(pixels, form):
    """Pixels of a true colour format as alpha, red, green, blue, 0..255 (int32, last axis)."""
    out = np.empty(pixels.shape + (4,), np.int32)
    for i, field in enumerate(COLOURS[form][1]):
        if field is None:
            out[..., i] = 255
        else:
            shift, bits = field
            out[..., i] = (pixels >> shift & (1 << bits) - 1).astype(np.int32) * 255 // ((1 << bits) - 1)
    return out


def pack(argb, form):
    size, fields = COLOURS[form]
    out = np.zeros(argb.shape[:-1], np.uint32)
    for i, field in enumerate(fields):
        if field is not None:
            shift, bits = field
            out |= (np.clip(argb[..., i], 0, 255) >> 8 - bits).astype(np.uint32) << shift
    return out.astype("<u%d" % size)


def factor(function, source, target):
    """DirectFB's blend functions (DSBF_...), 0..255."""
    sa, da = source[..., :1], target[..., :1]
    return {1: 0, 2: 255, 3: source, 4: 255 - source, 5: sa, 6: 255 - sa, 7: da, 8: 255 - da,
            9: target, 10: 255 - target, 11: np.minimum(sa, 255 - da)}.get(function, 255)


class Gpu:
    def __init__(self, sim):
        self.sim = sim
        sim._mmio_on('w', self._w_port, PORT, PORT + 3)
        sim._mmio_on('r', self._r_status, STATUS, STATUS + 3)
        self.reset()

    def reset(self):
        self.regs = [0] * 256
        self.done = {}                      # how often each operation ran
        self.skipped = {}                   # and what is not modelled: (operation, flags, formats)

    def _r_status(self, uc, access, address, size, value, user_data):
        write32(self.sim, STATUS, EMPTY)

    def _w_port(self, uc, access, address, size, value, user_data):
        if not takes_effect(self.sim, uc, 'w', address, value):
            return
        self.regs[value >> 24 & 0xFF] = value & 0xFFFFFF
        if value >> 24 & 0xFF == 0xA0:
            self._go(value & 0xF, value >> 8 & 0x7FFF)

    def _pair(self, register):
        value = self.regs[register]
        return value >> 12, value & 0xFFF

    def _address(self, register):
        return self.regs[register] & 0xFFFF | (self.regs[register + 1] & 0xFFF) << 16

    def _surface(self, address, size, form):
        """A surface in RAM as a 2D array of its pixels, or None."""
        width, height = (n + 1 for n in self._pair(size))
        bytes_ = 1 if form == LUT8 else COLOURS[form][0] if form in COLOURS else 0
        start = self._address(address)
        if not bytes_ or start % bytes_ or start + width * height * bytes_ > self.sim.ram_size:
            return None
        return np.frombuffer(self.sim._ram_view, "<u%d" % bytes_, width * height, start).reshape(height, width)

    def _go(self, operation, flags):
        form = self.regs[0x70]
        self.done[operation] = self.done.get(operation, 0) + 1
        ok = not flags & ~KNOWN
        target = self._surface(0x60, 0x66, form >> 8 & 0xFF)
        if target is None:
            ok = False
        elif operation == FILL:
            x, y = self._pair(0x80)
            w, h = (n + 1 for n in self._pair(0x81))
            self._draw(target, x, y, np.ones((h, w), bool), flags)
        elif operation == LINE:
            self._line(target, flags)
        elif operation == TRIANGLE:
            self._triangle(target, flags)
        elif operation in (COPY, STRETCH, TILE):
            ok = self._copy(target, operation, flags) and ok
        else:
            ok = False
        if not ok:
            key = operation, flags, form
            self.skipped[key] = self.skipped.get(key, 0) + 1

    def _clip(self, target, x, y, w, h):
        """The part of a rectangle that may change: x0, y0, x1, y1 (the last two not in it)."""
        (cx0, cy0), (cx1, cy1) = self._pair(0x75), self._pair(0x76)
        return (max(x, cx0), max(y, cy0), min(x + w, cx1 + 1, target.shape[1]), min(y + h, cy1 + 1, target.shape[0]))

    # ---- drawing ------------------------------------------------------------------
    def _colour(self):
        low, high = self.regs[0x73], self.regs[0x74]
        return np.array([high >> 8 & 0xFF, high & 0xFF, low >> 8 & 0xFF, low & 0xFF], np.int32)

    def _draw(self, target, x, y, shape, flags):
        """Puts the colour where `shape` is set."""
        h, w = shape.shape
        x0, y0, x1, y1 = self._clip(target, x, y, w, h)
        if x0 >= x1 or y0 >= y1:
            return
        part, shape, form = target[y0:y1, x0:x1], shape[y0 - y:y1 - y, x0 - x:x1 - x], self.regs[0x70] >> 8 & 0xFF
        colour = self._colour()
        if form == LUT8:
            part[shape] = colour[0]
            return
        if flags & (COLOUR_ALPHA | DRAW_BLEND):
            new = np.broadcast_to(colour, part.shape + (4,)).copy()
            if flags & PREMULTIPLY:
                new[..., 1:] = new[..., 1:] * new[..., :1] // 255
            new = self._blend(new, unpack(part, form), flags)
        else:
            new = np.broadcast_to(colour, part.shape + (4,))
        part[shape] = pack(new, form)[shape]

    def _line(self, target, flags):
        (x0, y0), (x1, y1) = self._pair(0x82), self._pair(0x83)
        n = max(abs(x1 - x0), abs(y1 - y0)) + 1
        left, top = min(x0, x1), min(y0, y1)
        shape = np.zeros((abs(y1 - y0) + 1, abs(x1 - x0) + 1), bool)
        shape[np.linspace(y0 - top, y1 - top, n).round().astype(int), np.linspace(x0 - left, x1 - left, n).round().astype(int)] = True
        self._draw(target, left, top, shape, flags)

    def _triangle(self, target, flags):
        corners = [self._pair(n) for n in (0x84, 0x85, 0x86)]
        left, top = (min(c[i] for c in corners) for i in (0, 1))
        w, h = (max(c[i] for c in corners) - low + 1 for i, low in ((0, left), (1, top)))
        ys, xs = np.mgrid[top:top + h, left:left + w]
        sides = [(bx - ax) * (ys - ay) - (by - ay) * (xs - ax)
                 for (ax, ay), (bx, by) in zip(corners, corners[1:] + corners[:1])]
        shape = np.all([s >= 0 for s in sides], axis=0) | np.all([s <= 0 for s in sides], axis=0)
        self._draw(target, left, top, shape, flags)

    # ---- copying ------------------------------------------------------------------
    def _blend(self, source, target, flags):
        functions = self.regs[0x70]
        if flags & PREMULTIPLY_TARGET:
            target[..., 1:] = target[..., 1:] * target[..., :1] // 255
        new = np.minimum((source * factor(functions >> 16 & 0xF, source, target) +
                          target * factor(functions >> 20 & 0xF, source, target)) // 255, 255)
        if flags & DEMULTIPLY:
            new[..., 1:] = np.minimum(new[..., 1:] * 255 // np.maximum(new[..., :1], 1), 255)
        return new

    def _copy(self, target, operation, flags):
        form = self.regs[0x70]
        form, to_form = form & 0xFF, form >> 8 & 0xFF
        source = self._surface(0x50, 0x56, form)
        if source is None:
            return False
        (sx, sy), (sw, sh) = self._pair(0x90), self._pair(0x91)
        sw, sh = min(sw + 1, source.shape[1] - sx), min(sh + 1, source.shape[0] - sy)
        x, y = self._pair(0x92)
        w, h = sw, sh
        if sw <= 0 or sh <= 0:
            return True
        if operation == STRETCH:
            w, h = (n + 1 for n in self._pair(0x93))
        elif operation == TILE:
            x = y = 0
            h, w = target.shape
        x0, y0, x1, y1 = self._clip(target, x, y, w, h)
        if x0 >= x1 or y0 >= y1:
            return True
        columns, rows = np.arange(x0 - x, x1 - x), np.arange(y0 - y, y1 - y)
        if operation == STRETCH:
            columns, rows = columns * sw // w, rows * sh // h
        elif operation == TILE:
            phase = [(n ^ 0x800) - 0x800 for n in self._pair(0x92)]
            columns, rows = (columns - phase[0]) % sw, (rows - phase[1]) % sh
        pixels = source[(sy + rows)[:, None], sx + columns]     # (a copy: the two may overlap)
        part = target[y0:y1, x0:x1]
        colour_bits = 0xFF if form == LUT8 else 0xFFFFFF if COLOURS[form][0] == 4 else 0xFFFF
        keep = np.zeros(part.shape, bool)
        if flags & SOURCE_KEY:
            keep |= pixels & colour_bits == self.regs[0x71] & colour_bits
        if flags & TARGET_KEY:
            keep |= part & 0xFFFFFF != self.regs[0x72]
        if form == LUT8 and to_form == LUT8:
            new = pixels
        elif to_form == LUT8:
            return False
        else:
            new = self._true_colour(pixels, form, part, to_form, flags)
        np.copyto(part, new, where=~keep)
        return True

    def _true_colour(self, pixels, form, part, to_form, flags):
        blending = flags & (ALPHA | COLOUR_ALPHA)
        if form == to_form and not blending and not flags & (COLORIZE | PREMULTIPLY):
            return pixels
        if form == LUT8:
            palette = np.frombuffer(self.sim._ram_view, ">u4", 256, self._address(0x77) & ~3).astype(np.uint32)
            new = unpack(palette[pixels], 5)
        else:
            new = unpack(pixels, form)
        colour = self._colour()
        if flags & COLOUR_ALPHA:
            new[..., 0] = new[..., 0] * colour[0] // 255 if flags & ALPHA else colour[0]
        if flags & COLORIZE:
            new[..., 1:] = new[..., 1:] * colour[1:] // 255
        if flags & PREMULTIPLY:
            new[..., 1:] = new[..., 1:] * new[..., :1] // 255
        if blending:
            new = self._blend(new, unpack(part, to_form), flags)
        return pack(new, to_form)
