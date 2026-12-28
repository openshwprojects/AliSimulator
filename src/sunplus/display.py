"""
The display: its fields and their interrupts, and the video plane with the OSD planes over it as the
picture they show.

  (106, 13)  bit 12: which field is shown, changes with each; bits 10..0: the line the beam is at
  (106, 2)   the line at which USER1 comes, the Senator's cue to set the video plane up (it wants
             it 20 lines in front of the field's end)

The video plane (groups 80 and 81) shows a frame buffer (sunplus/frames.py):
  (80, 2 / 3)  its columns and lines   (80, 13)  bits 5, 4: on, bit 0: off
  (80, 17)   the luma's address in units of 1 KB, bits 14..0; (80, 18) the chroma's; (80, 31) their
             bits 20..15, the luma's << 8

An OSD plane (group 83, group 95 above it):
  +1  bit 0: on
  +2 / +3    the first region's header: address bits 15..0 / 31..16
  +6 / +7    another chip version's: where the addresses count from (/ 1024); +2 / +3 are then in
             units of 32 bytes from there
  +10 / +11  scale across / down: bit 15 on, the rest 0x200 * in / out
  +12 / +13  columns / lines the regions' places are counted in
  +17 / +19  columns / lines of the output

A region's header, all of it big-endian:
  +00  bit 31 a palette, 27..24 the pixel layout, 12 pixels little-endian, 10 the region's alpha
       counts, 7..0 that alpha
  +04  height << 16 | width            +08  first line << 16 | first column
  +0C  the pixels' address: units of 32 bytes, bits 15..0; the next region's header, bits 15..0
  +10  their bits 18..16 (<< 16 / << 0)
  +14  pixels per line in the memory
  +18  the next region's header        +1C  the pixels' address, when addresses count from 0
  +80  the palette, 256 (16) x ARGB
"""
from sunplus import frames, grp, read32, write32
from sunplus.intc import FIELD_END, FIELD_START, USER1

BEAM, USER1_LINE = grp(106, 13), grp(106, 2)
SECOND_FIELD, LINE = 0x1000, 0x7FF
FIELD = 1 / 50
LINES, LAST_LINE = 562, 560         # of a field of 1080i; the last with a picture
VIDEO, VIDEO_ON, VIDEO_OFF = 80, 0x30, 1
PLANES = (83, 95)                   # bottom to top
PALETTE = 0x80
LAST = 0x7FFFF                      # no region, where addresses count from a base
BITS = {1: 4, 2: 8, 8: 16, 9: 16, 10: 16, 11: 16, 13: 32, 14: 32}


class Display:
    def __init__(self, sim, intc):
        self.sim, self.intc = sim, intc
        self.next = self.ended = 0.0
        self._picture = None                # (what it was made of, its colours): _draw_video
        sim._mmio_on('r', self._r_beam, BEAM, BEAM + 3)
        sim.slice_services.append(self.service)

    def reset(self):
        self.next = self.ended = 0.0
        self._picture = None

    def _r_beam(self, uc, access, address, size, value, user_data):
        now = self.sim._vtime()
        line = (LAST_LINE + int((now - self.ended) / FIELD * LINES)) % LINES
        write32(self.sim, BEAM, line | (SECOND_FIELD if int(now / FIELD) & 1 else 0))

    def service(self):
        now = self.sim._vtime()
        if now >= self.next:
            self.next, self.ended = max(self.next + FIELD, now), now
            wanted = read32(self.sim, USER1_LINE) & LINE
            self.intc.pulse(FIELD_START, FIELD_END, *([USER1] if 0 < wanted < LINES else []))

    def _plane(self, plane, register):
        return read32(self.sim, grp(plane, register))

    def size(self, plane):
        """The columns and lines the plane's regions are placed in, None before it is set up."""
        across, down = self._plane(plane, 10), self._plane(plane, 11)
        w = self._plane(plane, 12 if across & 0x8000 else 17) & 0xFFF
        h = self._plane(plane, 13 if down & 0x8000 else 19) & 0xFFF
        return (w, h) if w and h else None

    def regions(self, plane):
        """A plane's regions, dicts in the chain's order."""
        out, seen = [], set()
        if not self._plane(plane, 1) & 1:
            return out
        base = (self._plane(plane, 6) & 0xFFFF) << 10
        address = self._plane(plane, 2) & 0xFFFF | (self._plane(plane, 3) & 0xFFFF) << 16
        if base:
            address = base + address * 32
        ram = self.sim.ram_buffer
        while address not in seen and len(seen) < 64:
            seen.add(address)
            address &= 0x0FFFFFFF
            if address + 0x20 > self.sim.ram_size or address == base + LAST * 32 != LAST * 32:
                break
            head = [int.from_bytes(ram[address + 4 * i:address + 4 * i + 4], "big") for i in range(8)]
            if head[1] >> 16 and head[1] & 0xFFFF:      # (without a size: the end of a chain, or an empty one)
                out.append(dict(how=head[0], header=address, h=head[1] >> 16, w=head[1] & 0xFFFF,
                                y=head[2] >> 16 & 0xFFF, x=head[2] & 0xFFF, pitch=head[5] & 0xFFFF,
                                data=base + (head[3] >> 16 | (head[4] >> 16 & 7) << 16) * 32 if base
                                else head[7] & 0x0FFFFFFF))
            address = base + (head[3] & 0xFFFF | (head[4] & 7) << 16) * 32 if base else head[6]
        return out

    def _pixels(self, r):
        """A region's [h, w, 4]: red, green, blue, alpha."""
        import numpy as np
        ram, layout = np.frombuffer(self.sim.ram_buffer, np.uint8, self.sim.ram_size), r['how'] >> 24 & 15
        bits, w, h = BITS[layout], r['w'], r['h']
        pitch = r['pitch'] * bits // 8
        rows = ram[r['data']:r['data'] + pitch * h].reshape(h, pitch)
        if bits <= 8:
            v = rows[:, :w] if bits == 8 else rows[:, np.arange(w) // 2] >> (4 * (1 - np.arange(w) % 2)).astype(np.uint8) & 15
            colours = ram[r['header'] + PALETTE:][:4 << bits].reshape(-1, 4)
            return colours[v][..., [1, 2, 3, 0]]
        order = '<' if r['how'] & 0x1000 else '>'
        v = np.ascontiguousarray(rows[:, :w * bits // 8]).view(f"{order}u{bits // 8}").astype(np.uint32)
        fields = {8: ((11, 5), (5, 6), (0, 5), None), 9: ((10, 5), (5, 5), (0, 5), (15, 1)),
                  10: ((12, 4), (8, 4), (4, 4), (0, 4)), 11: ((8, 4), (4, 4), (0, 4), (12, 4)),
                  13: ((24, 8), (16, 8), (8, 8), (0, 8)), 14: ((16, 8), (8, 8), (0, 8), (24, 8))}[layout]
        px = np.full(v.shape + (4,), 255, np.uint8)
        for i, field in enumerate(fields):
            if field:
                top = (1 << field[1]) - 1
                px[..., i] = (v >> field[0] & top) * 255 // top
        return px

    def _draw(self, plane, size):
        """A plane's [h, w, 4]: red, green, blue, alpha; None if it shows nothing."""
        import numpy as np
        w, h = size
        layer = None
        for r in self.regions(plane):
            cw, ch = min(r['w'], w - r['x']), min(r['h'], h - r['y'])
            if cw <= 0 or ch <= 0 or not r['data'] or r['how'] >> 24 & 15 not in BITS:
                continue
            try:
                px = self._pixels(r)[:ch, :cw]
            except ValueError:                      # (a header not filled in yet)
                continue
            if r['how'] & 0x400:
                px = np.concatenate((px[..., :3], (px[..., 3:].astype(np.uint16) * (r['how'] & 0xFF) // 255).astype(np.uint8)), -1)
            if layer is None:
                layer = np.zeros((h, w, 4), np.uint8)
            layer[r['y']:r['y'] + ch, r['x']:r['x'] + cw] = px
        return layer

    def video(self):
        """(luma's address, chroma's, columns, lines) of the frame on the video plane, None when it is off."""
        how, w, h = self._plane(VIDEO, 13), self._plane(VIDEO, 2) & 0xFFF, self._plane(VIDEO, 3) & 0xFFF
        if how & VIDEO_ON != VIDEO_ON or how & VIDEO_OFF or not w or not h:
            return None
        high = self._plane(VIDEO, 31)
        return tuple((self._plane(VIDEO, 17 + n) & 0x7FFF | (high >> 8 * (1 - n) & 0x3F) << 15) << 10 for n in (0, 1)) + (w, h)

    def _draw_video(self):
        """The video plane's [h, w, 3], None when it is off.  A picture stays for long: it is worked out once."""
        import numpy as np
        shown = self.video()
        if shown is None:
            return None
        luma, chroma, w, h = shown
        pitch, w, h = frames.pitch(self.sim), w & ~1, h & ~1
        ram = np.frombuffer(self.sim.ram_buffer, np.uint8, self.sim.ram_size)
        if w > pitch or max(luma + pitch * h, chroma + pitch * h // 2) > len(ram):
            return None
        y, c = (ram[base:base + pitch * n].reshape(n, pitch)[:, :w] for base, n in ((luma, h), (chroma, h // 2)))
        if self._picture is not None and np.array_equal(self._picture[0], y) and np.array_equal(self._picture[1], c):
            return self._picture[2]
        y, c = y.copy(), c.copy()
        cb, cr = (c.reshape(h // 2, w // 2, 2).repeat(2, 0).repeat(2, 1).astype(np.int32) - 128).transpose(2, 0, 1)
        # (the whole range 0..255, as the JPEG decoder leaves it)
        rgb = np.stack((y + (91881 * cr + 32768 >> 16), y - (22554 * cb + 46802 * cr + 32768 >> 16), y + (116130 * cb + 32768 >> 16)), -1)
        self._picture = y, c, rgb.clip(0, 255).astype(np.uint8)
        return self._picture[2]

    def capture(self):
        """[h, w, 3] of the planes over black, or None when nothing is shown."""
        import numpy as np
        screen = self._draw_video()
        screen = None if screen is None else screen.copy()
        for plane in PLANES:
            size = self.size(plane)
            layer = self._draw(plane, size) if size else None
            if layer is None:
                continue
            if screen is None:
                screen = np.zeros((size[1], size[0], 3), np.uint8)
            h, w = screen.shape[:2]
            if size != (w, h):
                layer = layer[np.arange(h) * size[1] // h][:, np.arange(w) * size[0] // w]
            alpha = layer[..., 3]
            np.copyto(screen, layer[..., :3], where=(alpha == 255)[..., None])
            mixed = np.flatnonzero((alpha > 0) & (alpha < 255))
            if len(mixed):
                over, a, under = layer.reshape(-1, 4)[mixed, :3], alpha.reshape(-1)[mixed, None].astype(np.uint32), screen.reshape(-1, 3)
                under[mixed] = (over * a + under[mixed] * (255 - a) + 127) // 255
        return screen
