"""
The JPEG decoder, group 109 (110 its data mover, 111 the quantisation tables): decodes a picture
into a frame buffer (sunplus/frames.py).

  +0       bit 4 set while it works
  +1       bit 4 starts it; bit 5: it ended, bit 6: it needs more data, bit 7 goes on with them
  +6, +7   the picture in macroblocks
  +15/+16  where it stops for more: in units of 256 KB (bits 12..0, bit 13: it does stop) and of 1 KB
           (bits 7..0), plus bits 7..5 of the address it began at.  The drivers set it 2 KB in front
           of their buffer's end, and go on with the data from there at the buffer's start
  +17/+18  where the coded data are: high half, low half of the address
  +26      bit 9: an error
  +29      bit 6: idle

The drivers take a file's headers apart and load the tables from them.  Here the headers are looked
for in front of the data, and the file is decoded when its end has come.
"""
import io

import numpy as np

from sunplus import frames, grp, read32, write32, takes_effect

STATE, GO, WIDTH, HEIGHT = grp(109, 0), grp(109, 1), grp(109, 6), grp(109, 7)
LIMIT, ADDRESS, ERROR, IDLE = grp(109, 15), grp(109, 17), grp(109, 26), grp(109, 29)
WORKS, START, ENDED, HUNGRY, GO_ON = 0x10, 0x10, 0x20, 0x40, 0x80
FAILED, IS_IDLE = 0x200, 0x40
LIMITED = 0x2000
HEADERS = 0x10000                                       # as far before the data as headers are looked for
LONGEST = 0x400000


def headers_before(ram, at):
    """The headers of the JPEG file in memory whose coded data begin at `at`, or None."""
    start = at
    while (start := bytes(ram[max(at - HEADERS, 0):start]).rfind(b"\xFF\xD8\xFF")) >= 0:
        start += max(at - HEADERS, 0)
        place = start + 2
        while place + 4 <= at and ram[place] == 0xFF:
            length = int.from_bytes(ram[place + 2:place + 4], "big")
            if ram[place + 1] == 0xDA and place + 2 + length == at:
                return bytes(ram[start:at])
            place += 2 + length
    return None


def planes(data):
    """(luma, chroma) of a JPEG file as the frame buffers have them, arrays of h x w and h / 2 x w bytes."""
    from PIL import Image
    picture = Image.open(io.BytesIO(data))
    picture.draft("YCbCr", None)
    ycc = np.asarray(picture.convert("YCbCr"))
    h, w = ycc.shape[0] & ~1, ycc.shape[1] & ~1
    chroma = ycc[0:h, 0:w, 1:].astype(np.uint16)
    chroma = (chroma[0::2, 0::2] + chroma[0::2, 1::2] + chroma[1::2, 0::2] + chroma[1::2, 1::2] + 2) >> 2
    return ycc[:h, :w, 0], chroma.astype(np.uint8).reshape(h // 2, w)


class JpegDecoder:
    BUFFER = 0

    def __init__(self, sim):
        self.sim = sim
        self.decoded = []                   # (address, width, height) of the pictures, in order
        sim._mmio_on('w', self._w_go, GO, GO + 3)
        sim._mmio_on('r', self._r_idle, IDLE, IDLE + 3)
        self.reset()

    def reset(self):
        self.decoded.clear()
        self._headers, self._coded, self._first, self._said = None, bytearray(), 0, 0

    def _r_idle(self, uc, access, address, size, value, user_data):
        write32(self.sim, IDLE, read32(self.sim, IDLE) | IS_IDLE)

    def _w_go(self, uc, access, address, size, value, user_data):
        if not value & (START | GO_ON):
            return None
        sim = self.sim
        if takes_effect(sim, uc, 'w', address, value):
            at = (read32(sim, ADDRESS) & 0x1FFF) << 16 | read32(sim, ADDRESS + 4) & 0xFFFF
            if not value & GO_ON:
                self._first, self._headers = at, headers_before(sim._ram_view, at)
                self._coded.clear()
            try:
                self._said = ENDED if self._take(at) else HUNGRY
            except (OSError, ValueError, TypeError, IndexError) as error:   # (no picture that Pillow can read, no buffer)
                sim.log(f"[JPEG] the picture at 0x{self._first:08X}: {error}")
                write32(sim, ERROR, read32(sim, ERROR) | FAILED)
                self._said = ENDED
            if self._said == ENDED:
                write32(sim, STATE, read32(sim, STATE) & ~WORKS)
        return value & ~(GO_ON | HUNGRY | ENDED) | self._said

    def _take(self, at):
        """Read the coded data at `at` as far as the buffer has them; whether the picture is complete then."""
        sim = self.sim
        if self._headers is None:
            raise ValueError("no headers")
        top, end = read32(sim, LIMIT), at + LONGEST
        if top & LIMITED:
            end = (top & 0x1FFF) << 18 | (read32(sim, LIMIT + 4) & 0xFF) << 10 | at & 0xE0
        looked = max(len(self._coded) - 1, 0)
        self._coded += sim._ram_view[at:end]
        eoi = self._coded.find(b"\xFF\xD9", looked)
        if eoi < 0:
            if top & LIMITED and at < end and len(self._coded) < LONGEST:
                return False
            raise ValueError("no end")
        self._store(planes(self._headers + bytes(self._coded[:eoi + 2])))
        return True

    def _store(self, picture):
        sim = self.sim
        luma, chroma = picture
        luma_at, chroma_at, pitch = frames.buffer(sim, self.BUFFER)
        h, w = luma.shape
        for plane, base in ((luma, luma_at), (chroma, chroma_at)):
            for n, line in enumerate(plane):
                sim._ram_view[base + n * pitch:base + n * pitch + w] = line.tobytes()
        self.decoded.append((self._first, w, h))
