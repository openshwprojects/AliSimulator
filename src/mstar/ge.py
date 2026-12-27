"""
The MStar GE, the 2D graphics engine (RIU bank 0x1028, 0xBF205000): the
firmware draws its OSD -- menus, banners, fonts -- with GE commands into DRAM
buffers, and a GOP (mstar/gop.py) shows one of them.  The model carries out
each command on the simulator's RAM when the firmware writes the command
register, so the buffers get their real content.

The register meanings are the ones worked out for the same engine in an MStar
TV chip's firmware (an MSD308 emulator: MStar's regGE.h names, each checked
against what that firmware wrote):

  00 EN        bit0 engine on, bit2 alpha blend, bit5 ROP2, bit6 source colour
               key, bit7 destination colour key
  01 CFG       bit4 stretch blit (bit6 italic: drawn upright)
  07 STAT      [15:11] free command-queue slots, [7:3] 16 when idle, bit0 busy:
               the model is synchronous, so it always reads 0x8080 (ReadyBits)
  10 ROP2      raster operation (low 4 bits) when EN bit5
  11 ABL_COEF  blend coefficient: 0 one, 1 constant, 2 source alpha, 3
               destination alpha, 8 zero, 9..11 their inverses
  12 DB_ABL    bits 11:8 where the written alpha comes from: 0 constant, 1
               source, 2 destination (3 / 7 combinations)
  13 ABL_CONST constant alpha
  14..1B       source / destination colour key ranges (B,G | R,A words), 1C
               bit0 / bit1 invert them
  20/21 26/27  source / destination buffer address (byte offset in DRAM)
  2D/2E/2F     I8 palette: the colour words, then the index (writing 2F stores it)
  30 33        source / destination pitch in bytes
  34           low byte source format, high byte destination format
  35..54       the I1 / I2 / I4 formats' 16 colours (two words each)
  55..58       clip left, right, top, bottom (inclusive)
  5E 5F 64 65  stretch: start offsets and steps x / y (4096 = 1.0)
  60 CMD       writing it starts the primitive: bits 6:4 = 1 line, 3 rectangle
               fill, 4 bitblt; bits 7 / 8 source x / y reversed, 9 / 10
               destination x / y reversed
  68..6B       V0 (destination left, top), V1 (right, bottom, inclusive)
  6C 6D 6E 6F  source x, y, width, height
  70 71        fill colour (B,G | R,A)

Pixels travel as RGBA uint8 arrays; formats are GE codes (FMT_NAME).
"""
import collections

from chips.base import ReadyBits
from mstar import read16, reg, takes_effect

BANK = 0x1028
BASE = reg(BANK, 0)
CMD = reg(BANK, 0x60)
PAL_INDEX = reg(BANK, 0x2F)
STAT_READY = {reg(BANK, 0x07): 0x80, reg(BANK, 0x07) + 1: 0x80}

FMT_NAME = {0: 'I1', 1: 'I2', 2: 'I4', 4: 'I8', 6: 'FaBaFgBg2266', 7: '1ABFgBg12355', 8: 'RGB565',
            9: 'ARGB1555', 0xA: 'ARGB4444', 0xC: 'ARGB1555_DST', 0xE: 'YUV422', 0xF: 'ARGB8888'}
FMT_BITS = {0: 1, 1: 2, 2: 4, 4: 8, 6: 16, 7: 16, 8: 16, 9: 16, 0xA: 16, 0xC: 16, 0xE: 16, 0xF: 32}


def _np():
    import numpy
    return numpy


def decode16(v, fmt):
    """uint16 array -> uint8 array [..., 4] = R, G, B, A."""
    np = _np()
    out = np.empty(v.shape + (4,), np.uint8)
    if fmt == 8:                                    # RGB565
        r, g, b = (v >> 11) & 31, (v >> 5) & 63, v & 31
        out[..., 0] = (r << 3) | (r >> 2)
        out[..., 1] = (g << 2) | (g >> 4)
        out[..., 2] = (b << 3) | (b >> 2)
        out[..., 3] = 255
    elif fmt == 0xA:                                # ARGB4444
        out[..., 0] = ((v >> 8) & 15) * 17
        out[..., 1] = ((v >> 4) & 15) * 17
        out[..., 2] = (v & 15) * 17
        out[..., 3] = ((v >> 12) & 15) * 17
    else:                                           # ARGB1555 (and a fallback for the rare 16-bit formats)
        r, g, b = (v >> 10) & 31, (v >> 5) & 31, v & 31
        out[..., 0] = (r << 3) | (r >> 2)
        out[..., 1] = (g << 3) | (g >> 2)
        out[..., 2] = (b << 3) | (b >> 2)
        out[..., 3] = (v >> 15) * 255
    return out


def encode16(px, fmt):
    np = _np()
    r, g, b, a = (px[..., i].astype(np.uint16) for i in range(4))
    if fmt == 8:
        return ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3)
    if fmt == 0xA:
        return ((a >> 4) << 12) | ((r >> 4) << 8) | ((g >> 4) << 4) | (b >> 4)
    return ((a >> 7) << 15) | ((r >> 3) << 10) | ((g >> 3) << 5) | (b >> 3)


class Ge:
    def __init__(self, sim):
        self.sim = sim
        self.ops = collections.Counter()        # primitive type -> commands carried out
        self.targets = collections.OrderedDict()  # destination base -> {pitch, fmt, w, h, ops}
        self.unknown = set()                    # notes already logged
        self.trace = False
        self._ram = None
        self._pal = None
        sim._mmio_on('w', self._w_cmd, CMD, CMD)
        sim._mmio_on('w', self._w_pal, PAL_INDEX, PAL_INDEX)
        self.ready = ReadyBits(sim, STAT_READY)

    @property
    def ram(self):
        if self._ram is None:
            np = _np()
            self._ram = np.frombuffer(self.sim.ram_buffer, dtype=np.uint8, count=self.sim.ram_size)
        return self._ram

    @property
    def pal(self):
        if self._pal is None:
            self._pal = _np().zeros((256, 4), _np().uint8)
        return self._pal

    def reset(self):
        self.ops.clear()
        self.targets.clear()
        self._ram = None
        self._pal = None

    # ---- registers ----
    def r(self, n):
        return read16(self.sim, BASE + 4 * n)

    def col(self, lo, hi):
        """Two colour words (B,G | R,A) -> R, G, B, A."""
        return _np().array([hi & 0xFF, lo >> 8, lo & 0xFF, hi >> 8], _np().uint8)

    def note(self, key, text):
        if key not in self.unknown:
            self.unknown.add(key)
            self.sim.log('[GE] ' + text)

    def _w_pal(self, uc, access, address, size, value, user_data):
        self.pal[value & 0xFF] = self.col(self.r(0x2D), self.r(0x2E))

    def _w_cmd(self, uc, access, address, size, value, user_data):
        if not takes_effect(self.sim, uc, 'gecmd', address, value):
            return
        try:
            self.command(value & 0xFFFF)
        except Exception as e:                  # (a model gap must not stop the firmware)
            import traceback
            self.note(('error', type(e).__name__), f"command {value & 0xFFFF:04X} failed: {e!r}\n"
                                                   + traceback.format_exc(limit=-3))

    # ---- pixels ----
    def read_px(self, base, pitch, fmt, xs, ys, raw_index=False, pal=None):
        """RGBA of the pixel grid ys x xs (1-D integer arrays, any order).
        raw_index: an I8 buffer's index itself in the B channel (blits into an
        I8 buffer copy indices); pal: a palette instead of the GE's."""
        np = _np()
        bits = FMT_BITS.get(fmt)
        if bits is None:
            self.note(('fmt', fmt), f'source format {fmt:X} has no model, read as ARGB1555')
            bits, fmt = 16, 9
        y0, y1 = int(ys.min()), int(ys.max())
        a0 = base + y0 * pitch
        n = (y1 - y0 + 1) * pitch
        ram = self.ram
        if a0 < 0 or a0 + n > len(ram) or pitch <= 0:
            self.note(('range', base), f'buffer {base:08X} pitch {pitch:X} outside DRAM, read as zero')
            return np.zeros((len(ys), len(xs), 4), np.uint8)
        rows = ram[a0:a0 + n].reshape(y1 - y0 + 1, pitch)[ys - y0]
        if bits == 16:
            return decode16(rows.view('<u2')[:, xs], fmt)
        if bits == 32:
            v = rows.view('<u4')[:, xs]
            out = np.empty(v.shape + (4,), np.uint8)
            out[..., 0] = (v >> 16) & 0xFF
            out[..., 1] = (v >> 8) & 0xFF
            out[..., 2] = v & 0xFF
            out[..., 3] = v >> 24
            return out
        if bits == 8:
            idx = rows[:, xs]
            if raw_index:
                out = np.zeros(idx.shape + (4,), np.uint8)
                out[..., 2] = idx
                out[..., 3] = 255
                return out
            return (self.pal if pal is None else pal)[idx]
        per = 8 // bits                             # I1 / I2 / I4: leftmost pixel in the top bits
        byte = rows[:, xs // per]
        idx = (byte >> ((per - 1 - (xs % per)) * bits)) & ((1 << bits) - 1)
        ipal = np.array([self.col(self.r(0x35 + 2 * k), self.r(0x36 + 2 * k)) for k in range(16)], np.uint8)
        return ipal[idx]

    def write_px(self, base, pitch, fmt, xs, ys, px):
        """xs, ys ascending contiguous ranges; px [len(ys), len(xs), 4]."""
        np = _np()
        bits = FMT_BITS.get(fmt, 16)
        if bits not in (8, 16, 32):
            self.note(('dfmt', fmt), f'destination format {fmt:X} has no model, nothing written')
            return
        bpp = bits // 8
        x0, y0 = int(xs[0]), int(ys[0])
        w, h = len(xs), len(ys)
        ram = self.ram
        if base + y0 * pitch < 0 or base + (y0 + h) * pitch > len(ram) or (x0 + w) * bpp > pitch:
            self.note(('wrange', base), f'write to {base:08X} pitch {pitch:X} x {x0}..{x0 + w - 1} '
                                        f'y {y0}..{y0 + h - 1} outside the buffer, skipped')
            return
        if bits == 8:
            data = px[..., 2]                       # (a palette index travels in the B channel)
        elif bits == 16:
            data = np.ascontiguousarray(encode16(px, fmt), dtype='<u2').view(np.uint8).reshape(h, w * 2)
        else:
            p = px.astype(np.uint32)
            data = np.ascontiguousarray((p[..., 3] << 24) | (p[..., 0] << 16) | (p[..., 1] << 8) | p[..., 2],
                                        dtype='<u4').view(np.uint8).reshape(h, w * 4)
        a0 = base + y0 * pitch
        rows = ram[a0:a0 + h * pitch].reshape(h, pitch)
        rows[:, x0 * bpp:(x0 + w) * bpp] = data

    # ---- primitives ----
    def command(self, cmd):
        np = _np()
        r = self.r
        prim = (cmd >> 4) & 7
        en = r(0x00)
        dfmt = (r(0x34) >> 8) & 0x1F
        sfmt = r(0x34) & 0x1F
        dbase = r(0x26) | r(0x27) << 16
        dpitch = r(0x33)
        clip = (r(0x55), r(0x57), r(0x56), r(0x58))          # left, top, right, bottom
        x0, y0, x1, y1 = r(0x68), r(0x69), r(0x6A), r(0x6B)
        self.ops[prim] += 1
        self.sim.ge_ops += 1                    # (the simulator's GE command count, every platform's)
        t = self.targets.get(dbase)
        if t is None:
            t = self.targets[dbase] = dict(pitch=dpitch, fmt=dfmt, w=0, h=0, ops=0)
        t['pitch'], t['fmt'] = dpitch, dfmt
        t['ops'] += 1
        self.targets.move_to_end(dbase)
        if len(self.targets) > 64:
            self.targets.popitem(last=False)
        if self.trace:
            self.sim.log(f"[GE] cmd {cmd:04X} prim {prim} dst {dbase:08X}/{dpitch:X} {FMT_NAME.get(dfmt, dfmt)} "
                         f"({x0},{y0})-({x1},{y1}) clip {clip} en {en:04X} src {r(0x20) | r(0x21) << 16:08X}/"
                         f"{r(0x30):X} {FMT_NAME.get(sfmt, sfmt)} v2 ({r(0x6C)},{r(0x6D)}) {r(0x6E)}x{r(0x6F)}")
        if prim == 1:
            self.line(dbase, dpitch, dfmt, clip, t)
            return
        dx_inv, dy_inv = bool(cmd & 0x200), bool(cmd & 0x400)
        xs = np.arange(x0, x1 - 1, -1) if dx_inv else np.arange(x0, x1 + 1)     # as the engine walks V0 -> V1
        ys = np.arange(y0, y1 - 1, -1) if dy_inv else np.arange(y0, y1 + 1)
        if len(xs) == 0 or len(ys) == 0:
            return
        if prim == 3:                                         # rectangle fill
            if cmd & 0x3000:
                self.note('grad', 'gradient rectangle fill drawn as a flat colour')
            src = None
            colr = self.col(r(0x70), r(0x71))
        elif prim == 4:                                       # bitblt
            sbase, spitch = r(0x20) | r(0x21) << 16, r(0x30)
            sx0, sy0 = r(0x6C), r(0x6D)
            if r(0x01) & 0x10:                                # stretch: steps in 1/4096 source pixels
                stepx, stepy = r(0x64), r(0x65)
                ix, iy = r(0x5E) & 0x1FFF, r(0x5F) & 0x1FFF   # 13-bit two's complement start offsets
                ix -= 0x2000 if ix & 0x1000 else 0
                iy -= 0x2000 if iy & 0x1000 else 0
                sw, sh = max(r(0x6E), 1), max(r(0x6F), 1)
                sxs = sx0 + np.clip((ix + np.arange(len(xs), dtype=np.int64) * stepx + 0x800) >> 12, 0, sw - 1)
                sys_ = sy0 + np.clip((iy + np.arange(len(ys), dtype=np.int64) * stepy + 0x800) >> 12, 0, sh - 1)
            else:
                sxs = sx0 + np.arange(len(xs))
                sys_ = sy0 + np.arange(len(ys))
            if cmd & 0x80:
                sxs = sx0 - (sxs - sx0)
            if cmd & 0x100:
                sys_ = sy0 - (sys_ - sy0)
            if r(0x01) & 0x40:
                self.note('italic', 'italic blit drawn upright')
            src = (sbase, spitch, sfmt, sxs, sys_)
        else:
            self.note(('prim', prim), f'primitive type {prim} (command {cmd:04X}) has no model')
            return
        kx = (xs >= clip[0]) & (xs <= clip[2])               # clip in destination space
        ky = (ys >= clip[1]) & (ys <= clip[3])
        if not kx.any() or not ky.any():
            return
        xs, ys = xs[kx], ys[ky]
        raw = FMT_BITS.get(dfmt) == 8
        if src is not None:
            s = self.read_px(src[0], src[1], src[2], src[3][kx], src[4][ky], raw_index=raw)
        else:
            s = np.broadcast_to(colr, (len(ys), len(xs), 4))
        ox, oy = np.argsort(xs), np.argsort(ys)               # the destination in ascending order
        xs, ys = xs[ox], ys[oy]
        s = s[oy][:, ox]
        t['w'] = max(t['w'], int(xs[-1]) + 1)
        t['h'] = max(t['h'], int(ys[-1]) + 1)
        if raw:
            en &= ~0x04                                       # (no blending between palette indices)
        if en & 0xE4:
            d = self.read_px(dbase, dpitch, dfmt, xs, ys, raw_index=raw)
            out = self.combine(s, d, en)
        else:
            out = s
        self.write_px(dbase, dpitch, dfmt, xs, ys, out)

    def combine(self, s, d, en):
        np = _np()
        r = self.r
        s16 = s.astype(np.uint16)
        d16 = d.astype(np.uint16)
        ac = r(0x13) & 0xFF
        if en & 0x20:                                         # ROP2
            rop = r(0x10) & 0xF
            S, D = s[..., :3], d[..., :3]
            res = np.zeros_like(S)
            if rop & 8:
                res |= S & D
            if rop & 4:
                res |= S & ~D
            if rop & 2:
                res |= ~S & D
            if rop & 1:
                res |= ~S & ~D
            s16 = s16.copy()
            s16[..., :3] = res
        if en & 0x04:                                         # alpha blend
            coef = r(0x11) & 0xF
            As, Ad = s16[..., 3:4], d16[..., 3:4]
            if coef in (0, 8):
                k = np.full_like(As, 255 if coef == 0 else 0)
            elif coef in (1, 9):
                k = np.full_like(As, ac)
            elif coef in (2, 10):
                k = As
            elif coef in (3, 11):
                k = Ad
            else:
                self.note(('coef', coef), f'blend coefficient {coef} approximated as source alpha x constant')
                k = (As * ac + 127) // 255
            if 9 <= coef <= 11:
                k = 255 - k
            rgb = (s16[..., :3] * k + d16[..., :3] * (255 - k) + 127) // 255
            asel = (r(0x12) >> 8) & 0xF
            if asel == 0:
                a = np.full_like(As, ac)
            elif asel == 1:
                a = As
            elif asel == 2:
                a = Ad
            else:
                if asel not in (3, 7):
                    self.note(('asel', asel), f'alpha source {asel} approximated')
                sa = (As * ac + 127) // 255
                a = sa if asel == 3 else sa + (Ad * (255 - sa) + 127) // 255
            out = np.concatenate([rgb, a], axis=-1).astype(np.uint8)
        else:
            out = s16.astype(np.uint8)
        keep = None
        if en & 0x40:                                         # source colour key: matching pixels not drawn
            hi, lo = self.col(r(0x14), r(0x15)), self.col(r(0x16), r(0x17))
            m = np.all((s[..., :3] >= lo[:3]) & (s[..., :3] <= hi[:3]), axis=-1)
            keep = ~m if r(0x1C) & 1 else m
        if en & 0x80:                                         # destination colour key: drawn only on matches
            hi, lo = self.col(r(0x18), r(0x19)), self.col(r(0x1A), r(0x1B))
            m = ~np.all((d[..., :3] >= lo[:3]) & (d[..., :3] <= hi[:3]), axis=-1)
            m = ~m if r(0x1C) & 2 else m
            keep = m if keep is None else (keep | m)
        if keep is not None:
            out = np.where(keep[..., None], d, out)
        return out

    def line(self, dbase, dpitch, dfmt, clip, t):
        np = _np()
        r = self.r
        x0, y0, x1, y1 = r(0x68), r(0x69), r(0x6A), r(0x6B)
        n = max(abs(x1 - x0), abs(y1 - y0)) + 1
        colr = self.col(r(0x70), r(0x71))
        raw = FMT_BITS.get(dfmt) == 8
        en = r(0x00) & ~(0x44 if raw else 0x40)
        if x0 == x1 or y0 == y1:                              # along a row or a column: its pixels at once
            xs = np.arange(max(min(x0, x1), clip[0]), min(max(x0, x1), clip[2]) + 1)
            ys = np.arange(max(min(y0, y1), clip[1]), min(max(y0, y1), clip[3]) + 1)
            if len(xs) and len(ys):
                d = self.read_px(dbase, dpitch, dfmt, xs, ys, raw_index=raw)
                out = self.combine(np.broadcast_to(colr, (len(ys), len(xs), 4)), d, en)
                self.write_px(dbase, dpitch, dfmt, xs, ys, out)
                t['w'] = max(t['w'], int(xs[-1]) + 1)
                t['h'] = max(t['h'], int(ys[-1]) + 1)
            return
        for i in range(n):
            x = x0 + (x1 - x0) * i // max(n - 1, 1)
            y = y0 + (y1 - y0) * i // max(n - 1, 1)
            if clip[0] <= x <= clip[2] and clip[1] <= y <= clip[3]:
                xs, ys = np.array([x]), np.array([y])
                d = self.read_px(dbase, dpitch, dfmt, xs, ys, raw_index=raw)
                out = self.combine(np.broadcast_to(colr, (1, 1, 4)), d, en)
                self.write_px(dbase, dpitch, dfmt, xs, ys, out)
                t['w'] = max(t['w'], x + 1)
                t['h'] = max(t['h'], y + 1)
