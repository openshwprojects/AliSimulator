"""
Pixel formats of the display and the 2D engine.  Both name a layout with small
numbers (kind); 'swapped' is the variant with the alpha in the low bits.
"""
RGB332, RGB565, ARGB4444, ARGB1555, ARGB8888 = range(5)


def _np():
    import numpy
    return numpy


def _wide(v, bits):
    """bits-wide components -> 8 bits, the top bits repeated below."""
    return v << 8 - bits | v >> 2 * bits - 8 if bits >= 4 else v * 255 // ((1 << bits) - 1)


def decode(v, kind, swapped=False):
    """uint8 / uint16 / uint32 pixels -> uint8 array [..., 4] = R, G, B, A."""
    np = _np()
    v = v.astype(np.uint32)
    out = np.empty(v.shape + (4,), np.uint8)
    out[..., 3] = 255
    if kind == RGB332:
        parts = ((v >> 5 & 7, 3), (v >> 2 & 7, 3), (v & 3, 2))
    elif kind == RGB565:
        parts = ((v >> 11 & 31, 5), (v >> 5 & 63, 6), (v & 31, 5))
    elif kind == ARGB1555:
        a, c = (v & 1, v >> 1) if swapped else (v >> 15 & 1, v)
        out[..., 3] = a * 255
        parts = ((c >> 10 & 31, 5), (c >> 5 & 31, 5), (c & 31, 5))
    elif kind == ARGB4444:
        a, c = (v & 15, v >> 4) if swapped else (v >> 12 & 15, v)
        out[..., 3] = a * 17
        parts = ((c >> 8 & 15, 4), (c >> 4 & 15, 4), (c & 15, 4))
    else:
        a, c = (v & 255, v >> 8) if swapped else (v >> 24, v)
        out[..., 3] = a
        parts = ((c >> 16 & 255, 8), (c >> 8 & 255, 8), (c & 255, 8))
    for i, (part, bits) in enumerate(parts):
        out[..., i] = _wide(part, bits) if bits < 8 else part
    return out


def encode(px, kind, swapped=False):
    """The reverse: [..., 4] uint8 -> uint32 pixel values."""
    np = _np()
    r, g, b, a = (px[..., i].astype(np.uint32) for i in range(4))
    if kind == RGB332:
        return r >> 5 << 5 | g >> 5 << 2 | b >> 6
    if kind == RGB565:
        return r >> 3 << 11 | g >> 2 << 5 | b >> 3
    if kind == ARGB1555:
        c, a, n, abits = r >> 3 << 10 | g >> 3 << 5 | b >> 3, a >> 7, 15, 1
    elif kind == ARGB4444:
        c, a, n, abits = r >> 4 << 8 | g >> 4 << 4 | b >> 4, a >> 4, 12, 4
    else:
        c, n, abits = r << 16 | g << 8 | b, 24, 8
    return c << abits | a if swapped else a << n | c


def yuv(y, u, v):
    """BT.601 studio-range Y, Cb, Cr arrays -> uint8 [..., 3] = R, G, B."""
    np = _np()
    y, u, v = (y.astype(np.float32) - 16) * 1.164, u.astype(np.float32) - 128, v.astype(np.float32) - 128
    return np.clip(np.stack((y + 1.596 * v, y - 0.392 * u - 0.813 * v, y + 2.017 * u), -1) + 0.5, 0, 255).astype(np.uint8)
