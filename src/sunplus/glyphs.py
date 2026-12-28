"""
The font engine, group 108.  The firmwares' FreeType cuts a glyph's outline into the cells of its
anti-aliasing rasteriser (ftgrays.c: for a pixel an edge goes through, the height the edges cover
and the area left of them) and leaves the rest, a pixel's grey from the cells left of it, to this.

  +1  commands, two words each: a value, then the command in the top byte
        10  the outline's first column (bits 15..8) and row (7..0); bit 16: the even-odd rule
        11  the bitmap's address, a byte a pixel      12  its width (high half) and height
        13  the outline's columns (bits 15..8), the bitmap's rows (7..0)
        14  where in the bitmap: x (high half), y
        20  a cell: its row and column (bits 7..0, 15..8), its cover (high half, signed);
            the command's other 24 bits: its area / 4, signed.  21 the same, the last one
  +6  bit 0 full, bit 1 empty, bit 2 busy             +8  how many bytes of commands fit
"""
import numpy as np

from sunplus import grp, write32, takes_effect

PORT, STATUS, ROOM = grp(108, 1), grp(108, 6), grp(108, 8)
EMPTY = 2
BYTES = 0x800
CELL, LAST_CELL = 0x20, 0x21


class GlyphEngine:
    def __init__(self, sim):
        self.sim = sim
        self.glyphs = 0
        sim._mmio_on('w', self._w_port, PORT, PORT + 3)
        sim._mmio_on('r', self._r_status, STATUS, STATUS + 3)
        sim._mmio_on('r', self._r_room, ROOM, ROOM + 3)
        self.reset()

    def reset(self):
        self.value = None                   # the first word of a command
        self.regs = [0] * 256
        self.cells = []

    def _r_status(self, uc, access, address, size, value, user_data):
        write32(self.sim, STATUS, EMPTY)

    def _r_room(self, uc, access, address, size, value, user_data):
        write32(self.sim, ROOM, BYTES)

    def _w_port(self, uc, access, address, size, value, user_data):
        if not takes_effect(self.sim, uc, 'w', address, value):
            return
        value &= 0xFFFFFFFF
        if self.value is None:
            self.value = value
            return
        first, self.value = self.value, None
        command = value >> 24
        if command in (CELL, LAST_CELL):
            self.cells.append((first & 0xFF, first >> 8 & 0xFF, (first >> 16 ^ 0x8000) - 0x8000,
                               ((value & 0xFFFFFF ^ 0x800000) - 0x800000) * 4))
            if command == LAST_CELL:
                self._render()
                self.cells = []
        else:
            self.regs[command] = first

    def _render(self):
        self.glyphs += 1
        outline, size, extent, where = (self.regs[n] for n in (0x10, 0x12, 0x13, 0x14))
        left, first_row, columns, rows = outline >> 8 & 0xFF, outline & 0xFF, extent >> 8 & 0xFF, extent & 0xFF
        width, height = size >> 16, size & 0xFFFF
        row, column, cover, area = np.array(self.cells, np.int64).T
        column = np.where((column == 0xFF) & (columns < 0xFF), -1, column) + 1     # (0: left of the first)
        covers = np.zeros((row.max() + 1, max(column.max() + 1, columns + 1)), np.int64)
        areas = np.zeros_like(covers)
        np.add.at(covers, (row, column), cover)
        np.add.at(areas, (row, column), area)
        grey = np.abs(covers.cumsum(axis=1) * 512 - areas) >> 9
        if outline & 0x10000:
            grey &= 511
            grey = np.where(grey > 256, 512 - grey, grey)
        grey = np.minimum(grey, 255)[:, 1:columns + 1].astype(np.uint8)
        x = (where >> 16) + left
        y = (where & 0xFFFF) + rows - 1 - first_row             # (the outline's rows go up)
        start = self.regs[0x11] & 0x0FFFFFFF
        if not width or start + width * height > self.sim.ram_size:
            return
        bitmap = np.frombuffer(self.sim._ram_view, np.uint8, width * height, start).reshape(height, width)
        for i, line in enumerate(grey[:, :max(width - x, 0)]):
            if 0 <= y - i < height:
                part = bitmap[y - i, x:x + len(line)]
                np.copyto(part, line, where=line != 0)
