"""Screen capture of the ALi M36F display layer (GMA) -- what the OSD shows.

The display engine has no fixed framebuffer.  Each GMA layer has an enable
register and a "base address" register (layer 0: 0xB8006300 / 0xB8006304)
holding the physical address of the first hardware region head in RAM; heads
are chained.  A head (0x28 bytes, filled by gma_m36f_lld's gma_block_create /
gma_m36f_init_head / gma_fill_hw_head) is:
  +00  b0 enable, b4-7 pixel format (GE HW code: 0x0C CLUT8, 0x01 ARGB8888,
       0x03 ARGB4444, 0x05 ARGB1555, 0x06 RGB565, 0x0A CLUT4 ...),
       b10 palette present, b16-22 0x20, b24-31 0xAA (signature)
  +04  palette address (256 x 32-bit entries)
  +08  x start | x end << 16  (11 bits each)
  +0C  y start | y end << 16
  +10  bitmap width | bitmap height << 16  (source size before GMA scaling)
  +14  b0-7 global alpha, b8-11 palette alpha level, b16-29 pitch in bytes
  +18  next head (physical; the chain ends at a head pointing to itself / 0)
  +1C  bitmap address (physical)
The GE (ali/ge_m36f.py) draws the bitmaps; this module only reads them.
A layer's colours are RGB, as the original applications' palettes are.  On
a revision-1 S3811 (the chip word's low byte non-zero; capture's
head_matrix, chips/m3801.py) a head is a 0x280-byte block whose words at
+0x240 hold the matrix the chip converts the colours to YCbCr with (12 signed
words, x512: the rows Y, Cb, Cr of R, G, B and an offset; both original
applications write BT.709's for an HD output, BT.601's for SD, then 45): the
capture converts through it and back as the TV decodes the output (BT.709
for HD, BT.601 for SD) -- an all-zero matrix shows every colour black,
alpha still applying, as a real box did (a Comsat TE 1050 HD with the
Maciej demo v4).  Where the family names a YCbCr bit of the layer's enable
register (capture's ycbcr_bit; the S3811's bit 19, which the originals
clear) and the register has it set, the chip skips the matrix: a pixel's or
palette entry's red, green and blue fields are taken as Cr, Y and Cb -- also
measured on that box, where dark RGB colours came out green.

The M3602's display layers (the SDK's ge_m36.c / ge_lld.c, which the
Ferguson T50 runs) are older: 0xB80061A0 holds layer 0's enable in bit 0
and layer 1's in bit 8, 0xB80061A8 / 0xB80061AC the address of each one's
head, which ge_hal_m36_set_gma fills in:
  +04  bitmap address
  +08  x start (bits 0..10) | pixel format (bits 13..16: 2 AYCbCr8888,
       0xD / 0xE CLUT8, gma_pixel_fmt_convt) | x end (bits 17..27)
  +0C  y start (bits 0..10) | y end (bits 12..22) | alpha (bits 23..30)
  +14  pitch in bytes
  +18  the palette's address (32-byte aligned)
A pixel or palette entry is Cb, Y, Cr and a 7-bit alpha.  The coordinates
are the output's: the T50's OSD driver has the GE scale its 912 x 640 CLUT8
screen to the TV system's size itself (513 x 512 for PAL, at 103, 32), so
the capture scales the layer up to its 1280 x 720 canvas (output_scale).

The M3329's OSD (OSD_M3327 / OSD_M3327C, chips/m3329.py) has two layers, enabled
by bits 0 and 16 of 0xB80041A0, whose registers at 0xB80041A4 / 0xB80041C4 hold
either a direct pixel framebuffer address when the older OSD_M3327 window-size
register (0xB80041A8 / 0xB80041CC: pitch_bytes << 16 | height, with x0/x1 at
0x41B0 / 0x41D0 and y0/y1 at 0x41B4 / 0x41D4) is configured, or the address of
the first of a chain of 16-byte region headers in RAM on OSD_M3327C / OSD_S36
(m3327_regions); a region is a 2, 4 or 8 bpp bitmap through its layer's
256-entry palette, which the driver writes through a port (0xB80041AC /
0xB80041C8) and the simulator records, a 4 bpp region using one bank of 16.
The application's PAL output (0xB800400C) is scaled to the canvas.
The M3105 -- to its drivers an M3101 from revision 6 on -- has a newer OSD
behind the same registers: its region headers are 64 bytes, with the pixel
format as one of the GE's codes, the bitmap's size and pitch apart from the
window it is shown in, and whole addresses (m3327_wide_headers).

The newer display engine of the Ferguson T750i (an M3821 with the SDK's
dual-CPU build) and C3505 family has graphics layers G0 at 0xB8006900, G1 at
0xB8006A00 and VSD0 at 0xB8006B00, which no CPU store sets: the drivers build
register lists in RAM and hand them to the display engine's 8-byte DMA channels
(DE_LIST_CHANNELS at 0x6080, 0x6088, 0x6090..0x60B0: the list's physical
address, then a load-enable bit at +4), which loads them every frame.  A list
is a 0x20-byte header (+4 the next list, +8 the number of pairs) and that many
(register's physical address, value) pairs.  A layer (DE_LAYERS) then has its
control word at +0 (b0-4 the FXDE pixel format), its bitmap's size at +18 / +1C
(in the upper halves), its pitch in pixels at +34, an enable bit at +A4, at +E0
a head in RAM whose second word is the bitmap address, and at +EC (0x6AEC) the
256-entry ARGB8888 CLUT palette address for CLUT2/4/8/ACLUT88 layers.
de_registers() and de_layers() read that the way the hardware does, at the
moment of the capture.

The S3922's display engine (chips/s3922.py) has the same lists and layer bases
but another register layout, read here from its driver (the Amiko HD9265+'s
register setter at 0x807DF1E4 and its callers): +4 holds the pixel format in
bits 12..15 (for formats 0 and 1 a variant in bits 4..5; DE2_FORMATS: the two
the firmwares seen use), +20 the pitch in pixels, +2C the bitmap's width << 16 |
height, +90 and +94 the window on the output, first << 16 | last column and
line, +98 the layer's alpha in its low byte, and +A0 the address of a block in
RAM whose word +10 is the bitmap address.  The output's size is in 0xB8006204
(height << 16 | width): a 1280 x 720 OSD fills a 1920 x 1080 window.
"""
import ctypes
import struct

import numpy as np

from ali import ge_m36f

try:
    import cpp_core as _cpp_core
except Exception:
    _cpp_core = None


def _get_cpp_lib():
    if _cpp_core is not None and _cpp_core.available():
        try:
            return _cpp_core.lib()
        except Exception:
            return None
    return None

LAYER_REGS = (0x6300, 0x6380)       # (enable, base address) register pairs of GMA layers 0 / 1 (offsets in 0xB8000000)
PHYS = 0x07FFFFFF
HEAD_MATRIX = 0x240                 # a revision-1 S3811 head's RGB -> YCbCr matrix (12 words, then a 'sharpness' word)


def _phys(ram):
    n = len(ram)
    return (n - 1) if n and not (n & (n - 1)) else PHYS


def _w(ram, a, o=0):
    a = (a + o) & _phys(ram)
    return int(ram[a:a + 4].view('<u4')[0]) if a + 4 <= ram.size else 0


def parse_head(ram, addr):
    w = [_w(ram, addr, 4 * i) for i in range(10)]
    h = {
        'addr': addr,
        'words': w,
        'enable': w[0] & 1,
        'format': (w[0] >> 4) & 0xF,
        'has_palette': (w[0] >> 10) & 1,
        'signature': w[0] >> 24,
        'palette': w[1] & 0x0FFFFFFF,
        'x0': w[2] & 0x7FF, 'x1': (w[2] >> 16) & 0x7FF,
        'y0': w[3] & 0x7FF, 'y1': (w[3] >> 16) & 0x7FF,
        'bitmap_w': w[4] & 0xFFF, 'bitmap_h': (w[4] >> 16) & 0xFFF,
        'alpha': w[5] & 0xFF,
        'pal_alpha_level': (w[5] >> 8) & 0xF,
        'pitch': (w[5] >> 16) & 0x3FFF,
        'next': w[6] & 0x0FFFFFFF,
        'bitmap': w[7] & 0x0FFFFFFF,
    }
    return h


def head_matrix(ram, addr):
    """The 12 signed words of the RGB -> YCbCr matrix at +0x240 of the head at
    addr (a revision-1 S3811's 0x280-byte head block); None past RAM's end."""
    a = (addr + HEAD_MATRIX) & _phys(ram)
    if a + 48 > ram.size:
        return None
    return list(struct.unpack_from('<12i', ram, a))


def layer_heads(ram, dev, layer=0, limit=64, ycbcr_bit=0, matrix=False):
    """Heads of a GMA layer (list of dicts) and whether the layer is enabled.
    Each head's 'ycbcr' is whether its colours are YCbCr: the layer's enable
    register has `ycbcr_bit` set (0: the family has no such bit); with
    `matrix` (a revision-1 S3811) a head whose colours are not YCbCr gets its
    'matrix' (head_matrix) too."""
    en_off, base_off = LAYER_REGS[layer], LAYER_REGS[layer] + 4
    control = struct.unpack_from('<I', dev, en_off)[0]
    enabled = control & 1
    ycbcr = bool(control & ycbcr_bit)
    a = struct.unpack_from('<I', dev, base_off)[0] & 0x0FFFFFFF
    heads, seen = [], set()
    while a and a not in seen and len(heads) < limit and a + 0x28 <= ram.size:
        seen.add(a)
        h = parse_head(ram, a)
        if h['signature'] != 0xAA:
            break
        h['ycbcr'] = ycbcr
        if matrix and not ycbcr:
            h['matrix'] = head_matrix(ram, a)
        heads.append(h)
        a = h['next']
    return enabled, heads


def _palette(ram, h):
    n = 256
    raw = ram[h['palette']:h['palette'] + 4 * n].view('<u4').astype(np.uint32)
    a = (raw >> 24).astype(np.float32)
    lvl = h['pal_alpha_level']
    amax = a.max() if a.size else 255
    if amax <= 15:
        a = a * 17.0
    elif amax <= 127:
        a = np.minimum(a * 2.0, 255.0)
    pal = np.stack([a, ((raw >> 16) & 255).astype(np.float32), ((raw >> 8) & 255).astype(np.float32),
                    (raw & 255).astype(np.float32)], -1)
    return pal, lvl


def _shown_rgb(rgb, h):
    """The colours (..., 3 float R, G, B as the head's pixels or palette hold
    them) as the TV shows them, decoded as it decodes the output (h['bt709']:
    BT.709 for HD, else BT.601): a head under the YCbCr bit holds Cr, Y, Cb; a
    head with a matrix (a revision-1 S3811) is converted to YCbCr through it --
    the chip adding 16 / 128 / 128, so an all-zero matrix gives black; the
    offset column in the coefficients' x512 scale (the originals' brightness
    setting: 0 at their default).  None when the colours are shown as they are."""
    bt709 = 1 if h.get('bt709', True) else 0
    if h.get('ycbcr'):
        return ge_m36f.GeM36F._ycbcr_to_rgb(rgb[..., [1, 2, 0]], bt709)
    m = h.get('matrix')
    if m is None:
        return None
    k = np.array(m, np.float32).reshape(3, 4) / np.float32(512.0)
    ycc = rgb @ k[:, :3].T + (k[:, 3] + np.array((16.0, 128.0, 128.0), np.float32))
    return ge_m36f.GeM36F._ycbcr_to_rgb(ycc, bt709)


_SHOWN_LUT = {}


def _shown_packed16(g, raw, fmt, pfreg, ga, h):
    """uint8 RGBA of a converted 16-bit head's pixels (_shown_rgba), through a
    cached 65536-entry table: as fast as an unconverted head's decode."""
    m = h.get('matrix')
    key = (fmt, pfreg & 0x030E0000, ga, bool(h.get('ycbcr')), None if m is None else tuple(m), bool(h.get('bt709', True)))
    lut = _SHOWN_LUT.get(key)
    if lut is None:
        every = np.arange(65536, dtype=np.uint16).reshape(1, 65536)
        rgba = _shown_rgba(g.decode_rgba_u8(every, fmt, pfreg, ga), h)
        lut = np.ascontiguousarray(rgba.reshape(65536, 4)).view(np.uint32).reshape(-1)
        if len(_SHOWN_LUT) >= 64:
            _SHOWN_LUT.clear()
        _SHOWN_LUT[key] = lut
    idx = raw if raw.dtype == np.uint16 else (raw & 0xFFFF)
    return lut[idx].view(np.uint8).reshape(*raw.shape, 4)


def _shown_palette(pal, h):
    """A palette (n, 4: A, R, G, B float) as the TV shows it (_shown_rgb)."""
    rgb = _shown_rgb(pal[:, 1:4], h)
    if rgb is None:
        return pal
    out = pal.copy()
    out[:, 1:4] = rgb
    return out


def _shown_rgba(rgba, h):
    """uint8 RGBA pixels as the TV shows them (_shown_rgb)."""
    rgb = _shown_rgb(rgba[..., :3].astype(np.float32), h)
    if rgb is None:
        return rgba
    out = np.empty_like(rgba)
    out[..., 3] = rgba[..., 3]
    out[..., :3] = np.clip(rgb + 0.5, 0, 255).astype(np.uint8)
    return out


def _clut_rgba(pal, raw, ga=0xFF):
    if ga != 0xFF:
        pal[:, 0] *= ga / 255.0
    pal_rgba = np.clip(pal[:, [1, 2, 3, 0]] + 0.5, 0, 255).astype(np.uint8)
    if raw.dtype == np.uint8 and pal_rgba.shape[0] >= 256:
        return pal_rgba[raw]
    return pal_rgba[np.minimum(raw, pal_rgba.shape[0] - 1)]


def _resample_to(img, th, tw):
    rh, rw = img.shape[:2]
    rows = np.minimum((np.arange(th, dtype=np.int64) * rh // th).astype(np.int32), rh - 1)
    cols = np.minimum((np.arange(tw, dtype=np.int64) * rw // tw).astype(np.int32), rw - 1)
    lib = _get_cpp_lib()
    if lib is not None and img.dtype == np.uint8 and img.ndim == 3 and img.shape[2] in (3, 4) and img.flags.c_contiguous:
        out = np.empty((th, tw, img.shape[2]), dtype=np.uint8)
        lib.ali_gma_scale_u8(int(img.ctypes.data), rw, rh, img.shape[2],
                             int(out.ctypes.data), int(rows.ctypes.data), th,
                             int(cols.ctypes.data), tw)
        return out
    return img[rows][:, cols]


def _scale_by(img, fx, fy):
    h, w = img.shape[:2]
    dh, dw = round(h * fy), round(w * fx)
    rows = np.minimum((np.arange(dh) / fy).astype(np.int32), h - 1)
    cols = np.minimum((np.arange(dw) / fx).astype(np.int32), w - 1)
    lib = _get_cpp_lib()
    if lib is not None and img.dtype == np.uint8 and img.ndim == 3 and img.shape[2] in (3, 4) and img.flags.c_contiguous:
        out = np.empty((dh, dw, img.shape[2]), dtype=np.uint8)
        lib.ali_gma_scale_u8(int(img.ctypes.data), w, h, img.shape[2],
                             int(out.ctypes.data), int(rows.ctypes.data), dh,
                             int(cols.ctypes.data), dw)
        return out
    return img[rows][:, cols]


def render_head(ram, h):
    """(rgba uint8 (h, w, 4), x, y) of one region."""
    fmt = h['format']
    bpp = ge_m36f.BPP.get(fmt, 8)
    x0, x1, y0, y1 = h['x0'], h['x1'], h['y0'], h['y1']
    width = max(1, x1 - x0 + 1) if x1 >= x0 else max(1, h['pitch'] * 8 // bpp)
    height = max(1, y1 - y0 + 1) if y1 >= y0 else 1
    pitch_px = h['pitch'] * 8 // bpp if h['pitch'] else width
    width = min(width, pitch_px)
    g = ge_m36f.GeM36F(ram)
    pfreg = (fmt << 12) | (pitch_px & 0xFFF)
    raw = g._read_raw(h['bitmap'], pfreg, 0, 0, width, height)
    ga = h['alpha']
    if ga <= 0x0F:                      # 4-bit global alpha (the driver sets 0x0F = opaque)
        ga *= 17
    if fmt in ge_m36f.CLUT_FORMATS:
        pal, _ = _palette(ram, h)
        pal = _shown_palette(pal, h)
        if fmt not in (0x0E, 0x0B):
            return _clut_rgba(pal, raw, ga), x0, y0
        px = g._decode(raw, fmt, pfreg, pal)
        if ga != 0xFF:
            px[..., 0] *= ga / 255.0
        rgba = np.clip(px[..., [1, 2, 3, 0]] + 0.5, 0, 255).astype(np.uint8)
    elif (h.get('ycbcr') or h.get('matrix') is not None) and fmt in ge_m36f._PACKED16_FMTS and raw.size >= 64:
        rgba = _shown_packed16(g, raw, fmt, pfreg, ga, h)
    else:
        rgba = _shown_rgba(g.decode_rgba_u8(raw, fmt, pfreg, ga), h)
    return rgba, x0, y0


M3602_LAYER_ON = 0x61A0
M3602_HEADS = ((0x61A8, 0x001), (0x61AC, 0x100))        # (head address register, its bit in M3602_LAYER_ON)


def m3602_layers(ram, dev):
    """The M3602's enabled display layers: dicts with the head's fields."""
    phys = _phys(ram)
    on = struct.unpack_from('<I', dev, M3602_LAYER_ON)[0]
    layers = []
    for reg, bit in M3602_HEADS:
        a = struct.unpack_from('<I', dev, reg)[0] & phys
        if not on & bit or not a:
            continue
        w = [_w(ram, a, 4 * i) for i in range(8)]
        layers.append({
            'head': a, 'words': w,
            'bitmap': w[1] & phys,
            'x0': w[2] & 0x7FF, 'x1': (w[2] >> 17) & 0x7FF, 'format': (w[2] >> 13) & 0xF,
            'y0': w[3] & 0x7FF, 'y1': (w[3] >> 12) & 0x7FF, 'alpha': (w[3] >> 23) & 0xFF,
            'pitch': w[5] & 0xFFFF,
            'palette': w[6] & (phys & ~0x1F),
        })
    return layers


def render_m3602(ram, layer):
    """rgba uint8 (h, w, 4) of an M3602 layer's bitmap; None for a format not modelled."""
    width, height = layer['x1'] - layer['x0'] + 1, layer['y1'] - layer['y0'] + 1
    pitch, fmt, a = layer['pitch'], layer['format'], layer['bitmap']
    bpp = 4 if fmt == 2 else 1 if fmt in (0xD, 0xE) else 0
    if not bpp or width <= 0 or height <= 0 or pitch < width * bpp or a + height * pitch > ram.size:
        return None
    rows = ram[a:a + height * pitch].reshape(height, pitch)[:, :width * bpp]
    if bpp == 1:
        pal = layer['palette']
        if pal + 1024 > ram.size:
            return None
        pal_px = ram[pal:pal + 1024].reshape(256, 4)
        rgb_lut = ge_m36f.GeM36F._ycbcr_to_rgb(pal_px[:, [1, 0, 2]].astype(np.float32), 0)
        alpha_lut = np.minimum(pal_px[:, 3:4].astype(np.float32) * (255.0 / 127.0), 255.0)
        lut_u8 = np.clip(np.concatenate([rgb_lut, alpha_lut], -1) + 0.5, 0, 255).astype(np.uint8)
        lut_u32 = np.ascontiguousarray(lut_u8).view(np.uint32).reshape(-1)
        return lut_u32[rows].view(np.uint8).reshape(height, width, 4)
    px = rows.reshape(height, width, 4)
    rgb = ge_m36f.GeM36F._ycbcr_to_rgb(px[..., [1, 0, 2]].astype(np.float32), 0)
    alpha = np.minimum(px[..., 3].astype(np.float32) * (255.0 / 127.0), 255.0)
    return np.clip(np.concatenate([rgb, alpha[..., None]], -1) + 0.5, 0, 255).astype(np.uint8)


M3327_LAYER_ON = 0x41A0
# (base/header register, enable bit in M3327_LAYER_ON, mode shift, OSD_M3327 pitch<<16|height, x0<<10|x1, y0<<10|y1)
M3327_LAYERS = (
    (0x41A4, 0x00001, 1, 0x41A8, 0x41B0, 0x41B4),
    (0x41C4, 0x10000, 17, 0x41CC, 0x41D0, 0x41D4),
)
M3327_HEADS = ((0x41A4, 0x00001), (0x41C4, 0x10000))    # kept for callers inspecting (reg, enable_bit)
M3327_TIMING_REG = 0x400C           # b16-26 the video output's total lines, as DE_TIMING_REG
M3327_BPP = {0: 2, 1: 4, 2: 8, 3: 4}
M3327_DIRECT_BPP = {0: 2, 1: 4, 2: 4, 3: 8, 4: 8, 7: 8}
M3327_WIDE_BPP = {0x8: 2, 0xA: 4, 0xC: 8}      # a 64-byte header's palette formats (the GE's codes, ge_m36f.BPP)


def m3327_wide_headers(dev):
    """Whether the chip's OSD takes 64-byte region headers: OSD_M3327C builds
    them for an M3101 from revision 6 on -- the M3105 -- and 16-byte ones for
    every other chip, the chip word's revision byte read as a signed number
    (so the 0xF0 the older boards' word has here is no revision 6)."""
    word = struct.unpack_from('<I', dev, 0)[0]
    return word >> 16 == 0x3101 and 6 <= (word & 0xFF) < 0x80


def m3327_regions(ram, dev):
    """The M3329's OSD regions (OSD_M3327 direct framebuffer or OSD_M3327C /
    OSD_S36 16-byte header chain on M3329C / M3329E): [(layer, region dict)] of
    the enabled layers.
      * the M3105's 64-byte headers (m3327_wide_headers), from 0x41A4 / 0x41C4:
          +00  b0 the chain's last, b2 shown at another width than the
               bitmap's, b4-7 the pixel format (M3327_WIDE_BPP: 8 is 2 bpp,
               0xA 4 bpp, 0xC 8 bpp; the others have no palette), b8 no alpha
               of the region's own
          +08  b0-10 x start, b16-26 x end
          +0C  b0-10 y start, b16-26 y end
          +10  b0-10 the bitmap's width, b16-26 its height
          +14  b0-7 the region's alpha, b8-11 the palette bank of a 2 / 4 bpp
               region, b16-29 the bitmap's pitch in bytes
          +18  the next header (0 ends)
          +1C  the bitmap's address
      * OSD_M3327 direct-window mode (0x41A8 / 0x41CC non-zero): 0x41A4 / 0x41C4
        points directly to the pixel framebuffer in RAM, 0x41A8 / 0x41CC holds
        (pitch_bytes << 16) | height, 0x41B0 / 0x41D0 holds (x0 << 16) | x1, and
        0x41B4 / 0x41D4 holds (y0 << 16) | y1.
      * OSD_M3327C / OSD_S36 region-header chain (0x41A8 / 0x41CC == 0): 16-byte
        headers in RAM from 0x41A4 / 0x41C4:
          +0  b2-3 colour mode (0 2 bpp, 1 4 bpp, 2 8 bpp, 3 4 bpp), b4-22 the
              next header within the 8 MB segment (0 ends), b24-27 the palette
              bank of a 2 / 4 bpp region
          +4  b0-18 the bitmap address >> 4 within the 8 MB segment, b20
              end-of-chain on M3329E, b22-31 x end
          +8  b0-9 the height, b22-31 x start
          +C  b0-9 y end, b16-25 y start
        a bitmap's rows being the width's bytes rounded up to 16."""
    on = struct.unpack_from('<I', dev, M3327_LAYER_ON)[0]
    wide = m3327_wide_headers(dev)
    regions = []
    for layer, (reg, bit, mode_shift, stride_reg, x_reg, y_reg) in enumerate(M3327_LAYERS):
        if not (on & bit):
            continue
        raw_head = struct.unpack_from('<I', dev, reg)[0]
        if wide:
            a, seen = raw_head & 0x0FFFFFC0, set()
            while a and a not in seen and len(seen) < 64:
                seen.add(a)
                w = tuple(_w(ram, a, 4 * i) for i in range(8))
                x0, x1 = w[2] & 0x7FF, (w[2] >> 16) & 0x7FF
                y0, y1 = w[3] & 0x7FF, (w[3] >> 16) & 0x7FF
                regions.append((layer, {
                    'header': a, 'words': w, 'format': (w[0] >> 4) & 0xF,
                    'bpp': M3327_WIDE_BPP.get((w[0] >> 4) & 0xF, 0), 'bank': (w[5] >> 8) & 0xF,
                    'x0': x0, 'y0': y0, 'width': w[4] & 0x7FF, 'height': (w[4] >> 16) & 0x7FF,
                    'shown': (x1 - x0 + 1, y1 - y0 + 1),
                    'bitmap': w[7] & 0x0FFFFFFF, 'pitch': (w[5] >> 16) & 0x3FFF,
                    'alpha': None if w[0] & 0x100 else w[5] & 0xFF,
                }))
                a = 0 if w[0] & 1 else w[6] & 0x0FFFFFC0
            continue
        seg_base = raw_head & 0x07800000
        a = raw_head & 0x07FFFFF0
        if not a:
            continue
        stride_h = struct.unpack_from('<I', dev, stride_reg)[0]
        pitch_bytes, direct_h = stride_h >> 16, stride_h & 0xFFFF
        if pitch_bytes and direct_h:
            xy_x = struct.unpack_from('<I', dev, x_reg)[0]
            xy_y = struct.unpack_from('<I', dev, y_reg)[0]
            x0, x1 = (xy_x >> 16) & 0x3FF, xy_x & 0x3FF
            y0, y1 = (xy_y >> 16) & 0x3FF, xy_y & 0x3FF
            width = (x1 - x0 + 1) if x1 >= x0 else 0
            height = (y1 - y0 + 1) if y1 >= y0 else direct_h
            mode_bits = (on >> mode_shift) & 7
            inferred_bpp = (pitch_bytes * 8 // width) if width > 0 else 0
            bpp = M3327_DIRECT_BPP.get(mode_bits, inferred_bpp if inferred_bpp in (2, 4, 8) else 8)
            if width <= 0:
                width = pitch_bytes * 8 // bpp
            regions.append((layer, {
                'header': None, 'words': (on, raw_head, stride_h, xy_x), 'bpp': bpp, 'bank': 0,
                'x0': x0, 'y0': y0, 'width': width, 'height': min(height, direct_h),
                'bitmap': a, 'pitch': pitch_bytes,
            }))
            continue
        seen = set()
        while a and a not in seen and len(seen) < 64:
            seen.add(a)
            w0, w1, w2, w3 = (_w(ram, a, 4 * i) for i in range(4))
            bpp = M3327_BPP[(w0 >> 2) & 3]
            x0, x1, y0, y1 = w2 >> 22, w1 >> 22, (w3 >> 16) & 0x3FF, w3 & 0x3FF
            width = x1 - x0 + 1
            regions.append((layer, {
                'header': a, 'words': (w0, w1, w2, w3), 'bpp': bpp, 'bank': (w0 >> 24) & 0xF,
                'x0': x0, 'y0': y0, 'width': width, 'height': y1 - y0 + 1,
                'bitmap': seg_base | ((w1 & 0x7FFFF) << 4), 'pitch': ((width * bpp + 7) // 8 + 15) & ~15,
            }))
            nxt = w0 & 0x7FFFF0
            a = (seg_base | nxt) if (nxt and not (w1 & 0x100000)) else 0
    return regions


def render_m3327(ram, region, palette):
    """rgba uint8 (h, w, 4) of an M3327 OSD region through its layer's palette
    ({index: Y << 16 | Cb << 8 | Cr}, chips/m3329.Osd); None if it does not fit."""
    w, h, pitch, a = region['width'], region['height'], region['pitch'], region['bitmap']
    bpp = region['bpp']
    if w <= 0 or h <= 0 or w > 1024 or h > 1024 or a + h * pitch > ram.size:
        return None
    if bpp not in (2, 4, 8) or pitch * 8 < w * bpp:     # (no palette format; rows too short for the width)
        return None
    raw = ram[a:a + h * pitch].reshape(h, pitch)
    if bpp == 8:
        idx = raw[:, :w].astype(np.int32)
    else:
        shifts = range(8 - bpp, -1, -bpp)
        idx = np.stack([(raw >> s) & ((1 << bpp) - 1) for s in shifts], -1).reshape(h, -1)[:, :w].astype(np.int32)
        idx += region['bank'] << bpp
    lut = np.zeros((256, 4), np.float32)
    for i, v in palette.items():
        cb, cr = (v >> 8) & 0xFF, v & 0xFF
        lut[i & 0xFF] = (v >> 16, cb & 0xFC, cr & 0xFC, (((cb & 3) << 2) | (cr & 3)) * 17)
    rgb_lut = ge_m36f.GeM36F._ycbcr_to_rgb(lut[:, :3], 0)
    lut_u8 = np.clip(np.concatenate([rgb_lut, lut[:, 3:4]], -1) + 0.5, 0, 255).astype(np.uint8)
    lut_u32 = np.ascontiguousarray(lut_u8).view(np.uint32).reshape(-1)
    return lut_u32[idx & 0xFF].view(np.uint8).reshape(h, w, 4)


DE_LIST_CHANNELS = (0x6080, 0x6088, 0x6090, 0x6098, 0x60A0, 0x60A8, 0x60B0)     # (list address, +4 load enable) 8-byte DMA channels
DE_LAYERS = (0x6900, 0x6A00, 0x6B00)
# the FXDE layer control register's pixel format (bits 0..4 of +0) -> the GE's HW format codes
# ge_m36f decodes, including CLUT2/4/8/ACLUT88 (0x0B..0x0E) whose 256-entry ARGB8888 palette
# address sits at +0xEC (0x6AEC)
DE_FORMATS = {
    0x00: 0x06, 0x01: 0x00, 0x02: 0x04, 0x03: 0x02, 0x05: 0x01, 0x06: 0x05, 0x07: 0x03,
    0x0B: 0x08, 0x0C: 0x0A, 0x0D: 0x0C, 0x0E: 0x0E,
}


# the S3922's layers: (+4 bits 12..15, for formats 0 and 1 also bits 4..5) -> the GE's HW format codes
DE2_FORMATS = {(1, 1): 0x05, (3, 0): 0x01}
DE2_OUTPUT_SIZE = 0x6204            # its output frame, height << 16 | width


def de_registers(ram, dev):
    """{register offset: value} the display engine's enabled register lists
    set (a later list's value for a register wins)."""
    phys = _phys(ram)
    regs = {}
    for channel in DE_LIST_CHANNELS:
        head, enabled = struct.unpack_from('<II', dev, channel)
        seen = set()
        while enabled & 1 and head and head not in seen and len(seen) < 64:
            seen.add(head)
            _flags, nxt, count = (_w(ram, head, 4 * i) for i in range(3))
            if count > 512:
                break
            for i in range(count):
                reg = _w(ram, head, 0x20 + 8 * i)
                if reg >> 24 & 0x1F == 0x18:                    # (a register of the device window)
                    regs[reg & 0xFFFFFF] = _w(ram, head, 0x24 + 8 * i)
            head = nxt & phys
    return regs


def de_layers(ram, dev):
    """The display engine's layers the register lists configure: dicts with
    the layer's base, whether it is on, its bitmap (address, HW format,
    palette, width, height, pitch in pixels) and where it starts on the screen
    (the low halves of +10 / +14)."""
    phys = _phys(ram)
    regs = de_registers(ram, dev)
    layers = []
    for base in DE_LAYERS:
        head = regs.get(base + 0xE0)
        if not head:
            if regs.get(base + 0xA0) and regs.get(base + 0x2C) and base + 0x94 in regs:
                layers.append(_de2_layer(ram, dev, regs, base))
            continue
        fmt = DE_FORMATS.get(regs.get(base, 0) & 0x1F)
        palette = (regs.get(base + 0xEC) or regs.get(0x6AEC) or 0) & phys
        is_clut = fmt in ge_m36f.CLUT_FORMATS
        layers.append({
            'base': base,
            'enabled': bool(regs.get(base + 0xA4, 0) & 1) and fmt is not None and (not is_clut or bool(palette)),
            'format': fmt,
            'bitmap': _w(ram, head, 4) & phys,
            'palette': palette,
            'width': regs.get(base + 0x18, 0) >> 16,
            'height': regs.get(base + 0x1C, 0) >> 16,
            'pitch': regs.get(base + 0x34, 0) & 0xFFFF,
            'x': regs.get(base + 0x10, 0) & 0x7FF,
            'y': regs.get(base + 0x14, 0) & 0x7FF,
        })
    return layers


def _de2_layer(ram, dev, regs, base):
    """A layer of the S3922's display engine, as de_layers() describes them:
    x and y on the output frame, whose size and the window's are there too."""
    control, size = regs.get(base + 4, 0), regs[base + 0x2C]
    cols, rows = regs.get(base + 0x90, 0), regs[base + 0x94]
    fmt = control >> 12 & 0xF
    hw = DE2_FORMATS.get((fmt, control >> 4 & 3 if fmt < 2 else 0))
    out = struct.unpack_from('<I', dev, DE2_OUTPUT_SIZE)[0]
    x0, y0 = cols >> 16 & 0x1FFF, rows >> 16 & 0x1FFF
    return {
        'base': base,
        'enabled': hw is not None,
        'format': hw,
        'bitmap': _w(ram, regs[base + 0xA0], 0x10) & _phys(ram),
        'palette': 0,
        'width': size >> 16,
        'height': size & 0xFFFF,
        'pitch': regs.get(base + 0x20, 0) & 0xFFFF,
        'x': x0,
        'y': y0,
        'window': ((cols & 0x1FFF) - x0 + 1, (rows & 0x1FFF) - y0 + 1),
        'output': (out & 0xFFFF, out >> 16),
        'alpha': regs.get(base + 0x98, 0xFF) & 0xFF,
    }


def render_de_layer(ram, layer):
    """rgba uint8 (h, w, 4) of a display-engine layer's bitmap."""
    fmt, width, height = layer['format'], layer['width'], layer['height']
    pitch = layer['pitch'] or width
    g = ge_m36f.GeM36F(ram)
    pfreg = (fmt << 12) | (pitch & 0xFFF)
    raw = g._read_raw(layer['bitmap'], pfreg, 0, 0, width, height)
    if fmt in ge_m36f.CLUT_FORMATS:
        pal, _ = _palette(ram, {'palette': layer['palette'], 'pal_alpha_level': 0})
        if fmt not in (0x0E, 0x0B):
            return _clut_rgba(pal, raw)
        px = g._decode(raw, fmt, pfreg, pal)
        return np.clip(px[..., [1, 2, 3, 0]] + 0.5, 0, 255).astype(np.uint8)
    return g.decode_rgba_u8(raw, fmt, pfreg, layer.get('alpha', 0xFF))


DE_TIMING_REG = 0x600C              # b16-26 total lines of the output TV mode (625 PAL, 525 NTSC, 750 720p, 1125 1080i)
OUTPUT_SIZE = {625: (720, 576), 525: (720, 480), 750: (1280, 720), 1125: (1920, 1080)}


def output_mode(dev):
    """(total lines, (width, height)) of the display engine's output TV mode,
    (0, None) when its timing register is not programmed."""
    lines = (struct.unpack_from('<I', dev, DE_TIMING_REG)[0] >> 16) & 0x7FF
    return lines, OUTPUT_SIZE.get(lines)


def output_scale(dev, screen=(1280, 720)):
    """(fx, fy): how much larger the OSD's own 1280 x 720 canvas is than the
    display engine's output frame.  A firmware driving another TV mode has
    the display engine scale its GMA layer to the output, and the region
    heads then hold OUTPUT coordinates: the Strong Prima VIII and SRT 8115
    drive PAL (720 x 576), the Prima's banner region being 77..643 x 32..543
    (567 x 512) for a 1008 x 640 bitmap; the Cabletechs drive 1080i (the
    URZ0083Q / URZ0194S switch to it when their wizard starts, the URZ0195's
    2012 firmware from the start), a 1008 x 640 bitmap shown 1.5x larger in a
    1512 x 960 window at (204, 60), centred in the 1920 x 1080 frame.  (1, 1)
    for 720p and when the timing register is not programmed."""
    lines, out = output_mode(dev)
    if not out:
        return 1.0, 1.0
    return screen[0] / out[0], screen[1] / out[1]


def _place_rgb_u8(rgb, x0, y0, screen, background):
    W, H = screen
    hh, ww = rgb.shape[:2]
    hh, ww = min(hh, H - y0), min(ww, W - x0)
    if x0 == 0 and y0 == 0 and hh == H and ww == W:
        return np.ascontiguousarray(rgb[:hh, :ww])
    out = np.empty((H, W, 3), np.uint8)
    out[...] = background
    if hh > 0 and ww > 0:
        out[y0:y0 + hh, x0:x0 + ww] = rgb[:hh, :ww]
    return out


def _render_head_on_bg(ram, h, screen, background):
    fmt = h['format']
    converted = h.get('ycbcr') or h.get('matrix') is not None
    if fmt not in (0x08, 0x09, 0x0A, 0x0C) and (fmt not in ge_m36f._PACKED16_FMTS or converted):
        return None                     # (16-bit colours the TV sees converted: render_head + _blend)
    bpp = ge_m36f.BPP.get(fmt, 8)
    x0, x1, y0, y1 = h['x0'], h['x1'], h['y0'], h['y1']
    width = max(1, x1 - x0 + 1) if x1 >= x0 else max(1, h['pitch'] * 8 // bpp)
    height = max(1, y1 - y0 + 1) if y1 >= y0 else 1
    pitch_px = h['pitch'] * 8 // bpp if h['pitch'] else width
    width = min(width, pitch_px)
    W, H = screen
    hh, ww = min(height, H - y0), min(width, W - x0)
    if hh <= 0 or ww <= 0:
        out = np.empty((H, W, 3), np.uint8)
        out[...] = background
        return out
    g = ge_m36f.GeM36F(ram)
    pfreg = (fmt << 12) | (pitch_px & 0xFFF)
    raw = g._read_raw(h['bitmap'], pfreg, 0, 0, ww, hh)
    ga = h['alpha']
    if ga <= 0x0F:
        ga *= 17
    if fmt in (0x08, 0x09, 0x0A, 0x0C):
        pal, _ = _palette(ram, h)
        pal = _shown_palette(pal, h)
        if ga != 0xFF:
            pal[:, 0] *= ga / 255.0
        pal_rgba = np.clip(pal[:, [1, 2, 3, 0]] + 0.5, 0, 255).astype(np.uint8)
        a = pal_rgba[:, 3:4].astype(np.float32) / 255.0
        bg_f = np.array(background, dtype=np.float32)
        rgb_f = pal_rgba[:, :3].astype(np.float32) * a + bg_f * (1.0 - a)
        lut_u8 = np.zeros((pal_rgba.shape[0], 4), np.uint8)
        lut_u8[:, :3] = np.clip(rgb_f + 0.5, 0, 255).astype(np.uint8)
        lut_u32 = lut_u8.view(np.uint32).reshape(-1)
        idx = raw if (raw.dtype == np.uint8 and lut_u32.shape[0] >= 256) else np.minimum(raw, lut_u32.shape[0] - 1)
        rgb = lut_u32[idx].view(np.uint8).reshape(hh, ww, 4)[..., :3]
        return _place_rgb_u8(rgb, x0, y0, screen, background)
    rgb = g.decode_rgb_on_bg_u8(raw, fmt, pfreg, ga, background)
    return _place_rgb_u8(rgb, x0, y0, screen, background) if rgb is not None else None


def _render_de_on_bg(ram, layer, screen, background):
    fmt, width, height = layer['format'], layer['width'], layer['height']
    if fmt not in ge_m36f._PACKED16_FMTS or 'window' in layer:
        return None
    x0, y0 = layer['x'], layer['y']
    W, H = screen
    if x0 + width > W or y0 + height > H:
        return None
    hh, ww = min(height, H - y0), min(width, W - x0)
    if hh <= 0 or ww <= 0:
        out = np.empty((H, W, 3), np.uint8)
        out[...] = background
        return out
    pitch = layer['pitch'] or width
    g = ge_m36f.GeM36F(ram)
    pfreg = (fmt << 12) | (pitch & 0xFFF)
    raw = g._read_raw(layer['bitmap'], pfreg, 0, 0, ww, hh)
    rgb = g.decode_rgb_on_bg_u8(raw, fmt, pfreg, 0xFF, background)
    return _place_rgb_u8(rgb, x0, y0, screen, background) if rgb is not None else None


def capture(ram, dev, screen=(1280, 720), background=(0, 0, 0), m3327_palettes=None, video_rgb=None, ycbcr_bit=0,
            head_matrix=False):
    """Composite all enabled regions of GMA layers 0 and 1 over a solid
    background (or over `video_rgb`, the video plane).  Returns (rgb uint8
    (H, W, 3), info dict).  ycbcr_bit: the bit of a GMA layer's enable
    register with which the chip shows the layer's colours as YCbCr (the
    family's gma_ycbcr_bit; 0 = none).  head_matrix: whether the chip, on a
    revision-1 part (the low byte of the chip word at dev[0] non-zero),
    converts the colours through each head's matrix (the family's
    gma_head_matrix; see the module doc).
    In an SD or 1080i output mode the regions are drawn at the size their
    bitmaps have, at the scaled-back position (the display engine's scaling
    undone, see output_scale), so the picture is what the TV shows, at the
    OSD's own resolution; a bitmap the display engine enlarges beyond that (the
    GSR-GN410's 608 x 430 one in a 1622 x 806 window of its 1080i output) is
    enlarged to its window's size on the canvas.  m3327_palettes: the M3329's OSD layers' palettes
    (chips/m3329.Osd) -- its regions are drawn too, scaled from its output
    frame to the canvas like the M3602's."""
    W, H = screen
    fx, fy = output_scale(dev, screen)
    info = {'layers': [], 'output_scale': (fx, fy)}
    active_heads = []
    matrix = bool(head_matrix and dev[0])
    lines, out_size = output_mode(dev)
    bt709 = not lines or lines >= 750           # (the TV decodes an HD output as BT.709; not yet set up: HD)
    for layer in range(len(LAYER_REGS)):
        enabled, heads = layer_heads(ram, dev, layer, ycbcr_bit=ycbcr_bit, matrix=matrix)
        for h in heads:
            h['bt709'] = bt709
        info['layers'].append({'enabled': enabled, 'heads': heads})
        if not enabled:
            continue
        for h in heads:
            if not h['enable'] or not h['bitmap']:
                continue
            if out_size and h['x1'] >= h['x0'] and h['y1'] >= h['y0']:
                # the window the output shows, scaled back to the bitmap's pixels --
                # only when the bitmap was scaled to the output; a Full HD 1920 x 1080
                # bitmap shown 1:1 on a 1080i/1080p output (e.g. Amiko HD8260+) is
                # resampled onto the canvas instead of cropped to its top-left corner.
                out_w = h['x1'] - h['x0'] + 1
                vw = round(out_w * fx)
                vh = round((h['y1'] - h['y0'] + 1) * fy)
                pitch_px = h['pitch'] * 8 // ge_m36f.BPP.get(h['format'], 8) if h['pitch'] else 0
                src_w = h.get('bitmap_w') or pitch_px
                if (fx, fy) == (1.0, 1.0) and vw <= pitch_px + 16:
                    pass
                elif fx < 1.0 and src_w > vw + 16 and out_w <= pitch_px + 16:
                    h = dict(h, resample=(fx, fy))
                elif vw <= pitch_px + 16:
                    # (a window a few pixels wider than the bitmap is the firmware's own
                    # rounding of the scaled size: the SRT 8115's 568-px PAL window
                    # scales back to 1010 for its 1008-px bitmap, the Prima's 567 to 1008)
                    vw = min(vw, pitch_px)
                    h = dict(h, x0=round(h['x0'] * fx), y0=round(h['y0'] * fy))
                    h['x1'], h['y1'] = h['x0'] + vw - 1, h['y0'] + vh - 1
                    h['scaled_back'] = (fx, fy)
                elif h['bitmap_w'] and h['bitmap_h'] and h['bitmap_w'] <= pitch_px:
                    h = dict(h, enlarged=(vw, vh, round(h['x0'] * fx), round(h['y0'] * fy)))
                    h['x1'], h['y1'] = h['x0'] + h['bitmap_w'] - 1, h['y0'] + h['bitmap_h'] - 1
            active_heads.append(h)
    info['m3602_layers'] = m3602_layers(ram, dev)
    if m3327_palettes is not None:
        info['m3327_regions'] = m3327_regions(ram, dev)
    info['de_layers'] = de_layers(ram, dev)
    active_de = [layer for layer in info['de_layers']
                 if layer['enabled'] and layer['bitmap'] and layer['width'] and layer['height']]
    if video_rgb is None and not info['m3602_layers'] and not info.get('m3327_regions'):
        if not active_heads and not active_de:
            out = np.empty((H, W, 3), np.uint8)
            out[...] = background
            return out, info
        if len(active_heads) == 1 and not active_de and not {'resample', 'enlarged'} & active_heads[0].keys():
            res = _render_head_on_bg(ram, active_heads[0], screen, background)
            if res is not None:
                return res, info
        elif len(active_de) == 1 and not active_heads:
            res = _render_de_on_bg(ram, active_de[0], screen, background)
            if res is not None:
                return res, info
    if video_rgb is not None:
        vh, vw = video_rgb.shape[:2]
        video_bg = _resample_to(video_rgb, H, W) if (vw, vh) != (W, H) else video_rgb
        if not info['m3602_layers'] and not info.get('m3327_regions') and not active_heads and not active_de:
            return video_bg.copy(), info
        canvas = video_bg.astype(np.float32)
    else:
        canvas = np.empty((H, W, 3), np.float32)
        canvas[...] = background
    for h in active_heads:
        rgba, x, y = render_head(ram, h)
        if 'resample' in h:
            rx, ry = h['resample']
            rh, rw = rgba.shape[:2]
            rgba = _resample_to(rgba, max(1, round(rh * ry)), max(1, round(rw * rx)))
            x, y = round(x * rx), round(y * ry)
        elif 'enlarged' in h:
            tw, th, x, y = h['enlarged']
            rgba = _resample_to(np.ascontiguousarray(rgba), th, tw)
        _blend(canvas, rgba, x, y)
    # the M3602's layers (the T50), in the output's coordinates: scaled up to the canvas
    for layer in info['m3602_layers']:
        rgba = render_m3602(ram, layer)
        if rgba is None:
            continue
        _blend(canvas, _scale_by(rgba, fx, fy), round(layer['x0'] * fx), round(layer['y0'] * fy))
    # the M3329's OSD layers, in its PAL output's coordinates: scaled up to the canvas
    if m3327_palettes is not None:
        lines = (struct.unpack_from('<I', dev, M3327_TIMING_REG)[0] >> 16) & 0x7FF
        out = OUTPUT_SIZE.get(lines, (720, 576))
        gx, gy = W / out[0], H / out[1]
        for layer, region in info['m3327_regions']:
            rgba = render_m3327(ram, region, m3327_palettes[layer])
            if rgba is None:
                continue
            shown = region.get('shown')             # (a 64-byte header's window, when not the bitmap's size)
            if shown and shown != (region['width'], region['height']) and shown[0] > 0 and shown[1] > 0:
                rgba = _resample_to(np.ascontiguousarray(rgba), shown[1], shown[0])
            _blend(canvas, _scale_by(rgba, gx, gy), round(region['x0'] * gx), round(region['y0'] * gy))
    # the newer display engine's layers (T750i G0 at 0x6900, C3505 G1 at 0x6A00), on top;
    # Full HD 1920 x 1080 layers are resampled onto the 1280 x 720 canvas like active_heads.
    for layer in active_de:
        rgba = render_de_layer(ram, layer)
        lx, ly = layer['x'], layer['y']
        rh, rw = rgba.shape[:2]
        if 'window' in layer:            # (the S3922: the window on its output frame, to the canvas)
            (ww, wh), (ow, oh) = layer['window'], layer['output']
            rx, ry = W / (ow or W), H / (oh or H)
            tw, th = round(ww * rx), round(wh * ry)
            if tw <= 0 or th <= 0:
                continue
            if (tw, th) != (rw, rh):
                rgba = _resample_to(rgba, th, tw)
            lx, ly = round(lx * rx), round(ly * ry)
        elif lx + rw > W or ly + rh > H:
            out_w, out_h = max(W, lx + rw), max(H, ly + rh)
            rx, ry = W / out_w, H / out_h
            rgba = _resample_to(rgba, max(1, round(rh * ry)), max(1, round(rw * rx)))
            lx, ly = round(lx * rx), round(ly * ry)
        _blend(canvas, rgba, lx, ly)
    canvas += 0.5
    np.clip(canvas, 0, 255, out=canvas)
    return canvas.astype(np.uint8), info


def _blend(canvas, rgba, x, y):
    """Alpha-blend an RGBA image onto the canvas at (x, y), clipped to it."""
    H, W = canvas.shape[:2]
    hh, ww = rgba.shape[:2]
    lib = _get_cpp_lib()
    if lib is not None and x >= 0 and y >= 0 and canvas.dtype == np.float32 and canvas.flags.c_contiguous \
            and rgba.dtype == np.uint8 and rgba.flags.c_contiguous:
        lib.ali_gma_blend(int(canvas.ctypes.data), W, H, int(rgba.ctypes.data), ww, hh, int(x), int(y))
        return
    hh, ww = min(hh, H - y), min(ww, W - x)
    if hh <= 0 or ww <= 0:
        return
    alpha_u8 = rgba[:hh, :ww, 3]
    if int(alpha_u8.max()) == 0:
        return
    dst = canvas[y:y + hh, x:x + ww]
    if int(alpha_u8.min()) == 255:
        dst[:] = rgba[:hh, :ww, :3]
        return
    a = alpha_u8[..., None].astype(np.float32)
    a /= 255.0
    src_rgb = rgba[:hh, :ww, :3].astype(np.float32)
    src_rgb *= a
    dst *= (1.0 - a)
    dst += src_rgb


def save_png(path, rgb):
    import os
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    try:
        from PIL import Image
        Image.fromarray(rgb).save(path, compress_level=1)
        return
    except ImportError:
        pass
    import zlib
    h, w = rgb.shape[:2]
    raw = b"".join(b"\x00" + rgb[y].tobytes() for y in range(h))

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) +
                chunk(b"IDAT", zlib.compress(raw, 1)) + chunk(b"IEND", b""))
