"""
The MStar GOP ("graphics output path"): the OSD planes over the video.  Each
GOP shows windows (GWINs) of DRAM frame buffers, which the firmware draws with
the GE (mstar/ge.py).  On the Kronus every GOP register sits behind one RIU
bank, 0x101F (0xBF203E00): its register 0x7F (bits 3..0) selects which GOP
sub-bank the other 127 registers show -- the firmware's GOP HAL writes the
selector before each register of another sub-bank.  The model keeps every
sub-bank's registers and swaps them into the window when the selector
changes, so all the other accesses stay plain memory (the C++ core serves them
itself); only the selector writes come to Python.

Sub-banks, from the registers the firmware writes (the register layout is
the MSD308's GOP's, whose banks are separate RIU banks there; addresses and
widths count 8-byte MIU words on the Kronus, 16-byte ones on the MSD308 and
the Kriti -- `unit`, the chip family's):

  3 n     GOP n's control bank: 00 control, 05 palette write (03 / 04 the
          colour words), 30 stretch-window width / 2, 31 height, 32 / 34 start
          x / y, 35 / 36 horizontal / vertical scale (0x1000 = 1:1, 0x800 = 2x)
  3 n + 1 its windows, one per 0x20 registers: +0 bit 0 on, bits 7:4 pixel
          format, +1 / +2 buffer address, +4 / +5 horizontal start / end (both
          in units), +6 / +8 vertical start / end in lines, +9 pitch in units
  (3 n + 2: not written by the Comsat's firmware; 12 / 13: the GOP mux / DWIN)

GOP0 is the HD output (the Comsat's: 1920x1080 from a 960x1080 RGB565 window
stretched 2x across), GOP1 the SD one (720x576).

capture() composes the enabled windows of every GOP into an RGB picture of
the output size (the stretch window scaled to it).
"""
from mstar import reg

BANK = 0x101F
WINDOW = reg(BANK, 0)
SELECT = reg(BANK, 0x7F)
NREG = 0x7F                         # registers 0x00..0x7E are banked; 0x7F is the selector
SUBBANKS = 16

# GOP pixel format code -> GE format code (mstar/ge.py FMT_BITS)
FMT = {6: 9, 1: 8, 2: 0xA, 5: 0xF, 4: 4, 0: 8, 3: 0xA}
GOPS = 4


class Gop:
    def __init__(self, sim):
        self.sim = sim
        self.unit = 8                   # bytes per address / width unit (the MIU word)
        self.banks = [bytearray(NREG * 4) for _ in range(SUBBANKS)]
        self.sel = 0
        self.selects = 0
        sim._mmio_on('w', self._w_select, SELECT, SELECT + 1)

    def reset(self):
        for b in self.banks:
            b[:] = bytes(len(b))
        self.sel = 0

    def _w_select(self, uc, access, address, size, value, user_data):
        off = address & 0xFFFFFF
        v = self.sim._mmio_view
        cur = v[SELECT] | (v[SELECT + 1] << 8)
        shift = (off - SELECT) * 8
        mask = ((1 << (8 * size)) - 1) << shift
        new = (cur & ~mask) | ((value << shift) & mask)
        sel = new & (SUBBANKS - 1)
        if sel != self.sel:
            self.banks[self.sel][:] = v[WINDOW:WINDOW + NREG * 4]
            v[WINDOW:WINDOW + NREG * 4] = self.banks[sel]
            self.sel = sel
            self.selects += 1

    def regs(self, sub):
        """Sub-bank `sub`'s registers as a list of 16-bit values (the live window for the selected one)."""
        v = self.sim._mmio_view
        data = v[WINDOW:WINDOW + NREG * 4] if sub == self.sel else self.banks[sub]
        return [data[4 * r] | (data[4 * r + 1] << 8) for r in range(NREG)]

    def windows(self):
        """The enabled GWINs: [dict(gop, gwin, fmt, addr, pitch, hs, he, vs, ve, stretch...)]."""
        from mstar.ge import FMT_BITS
        out, unit = [], self.unit
        for g in range(GOPS):
            ctl, win = self.regs(3 * g), self.regs(3 * g + 1)
            for k in range(4):
                b = 0x20 * k
                if b + 9 >= NREG:
                    break
                c = win[b]
                if not c & 1:
                    continue
                fmt = FMT.get((c >> 4) & 0xF)
                bpp = FMT_BITS.get(fmt, 16) // 8 if fmt is not None else 2
                out.append(dict(gop=g, gwin=k, ctrl=c, fmt=fmt,
                                addr=(win[b + 1] | win[b + 2] << 16) * unit, pitch=win[b + 9] * unit,
                                hs=win[b + 4] * unit // bpp, he=win[b + 5] * unit // bpp, vs=win[b + 6], ve=win[b + 8],
                                sw=ctl[0x30] * 2, sh=ctl[0x31], sx=ctl[0x32], sy=ctl[0x34],
                                hr=ctl[0x35] or 0x1000, vr=ctl[0x36] or 0x1000))
        return out

    def output_size(self, gop=0):
        """The size a GOP's stretch window comes out at (its scale registers applied)."""
        ctl = self.regs(3 * gop)
        sw, sh = ctl[0x30] * 2, ctl[0x31]
        hr, vr = ctl[0x35] or 0x1000, ctl[0x36] or 0x1000
        return round(sw * 0x1000 / hr), round(sh * 0x1000 / vr)

    def capture(self, gop=0):
        """The picture of one output -- GOP `gop` and every other GOP whose
        output has the same size -- over black (no video): an RGB uint8 array
        (height, width, 3), or None when nothing is enabled there.  Windows
        are scaled to the output with nearest-neighbour sampling, so a 2x
        stretch shows each OSD pixel twice."""
        import numpy as np
        ge = self.sim.mstar_ge
        size = self.output_size(gop)
        if size[0] <= 0 or size[1] <= 0:
            return None
        out = np.zeros((size[1], size[0], 3), np.uint8)
        shown = False
        for w in self.windows():
            if w['fmt'] is None or (w['gop'] != gop and self.output_size(w['gop']) != size):
                continue
            wpx, hpx = w['he'] - w['hs'], w['ve'] - w['vs']
            if wpx <= 0 or hpx <= 0 or w['pitch'] <= 0:
                continue
            px = ge.read_px(w['addr'], w['pitch'], w['fmt'], np.arange(wpx), np.arange(hpx))
            sx, sy = w['hr'] / 0x1000, w['vr'] / 0x1000       # output pixel -> stretch-window pixel
            ox0, oy0 = round((w['sx'] + w['hs']) / sx), round((w['sy'] + w['vs']) / sy)
            ow, oh = min(size[0] - ox0, round(wpx / sx)), min(size[1] - oy0, round(hpx / sy))
            if ow <= 0 or oh <= 0:
                continue
            xs = np.minimum((np.arange(ow) * sx).astype(np.int64), wpx - 1)
            ys = np.minimum((np.arange(oh) * sy).astype(np.int64), hpx - 1)
            layer = px[ys][:, xs]
            a = layer[..., 3:4].astype(np.uint16) if w['fmt'] in (9, 0xA, 0xF) else 255
            dst = out[oy0:oy0 + oh, ox0:ox0 + ow]
            dst[:] = ((layer[..., :3].astype(np.uint16) * a + dst.astype(np.uint16) * (255 - a)) // 255).astype(np.uint8)
            shown = True
        return out if shown else None
