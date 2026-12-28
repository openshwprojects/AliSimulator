"""
The infrared receiver (0xBFED4000; the firmwares' irda_wa.c), which decodes NEC
frames itself:

  +00  the last frame: bits 15..0 the user code (first address byte low), 23..16 the
       command, 31..24 its complement
  +04  bits 15..0 a user code to filter for, bit 23 do so; bits 19..16 the repeat time
  +08  bit 0 the frame was a repeat, bit 1 write 1 to acknowledge
  +0C  control: 5 decodes, 7 leaves that to the program; +10 timing
  +18  7: bits 6..0 the periods waiting in the FIFO, bit 7 it ran over (write 1 to clear)
  +1C  7: the FIFO: 31..16 from one falling edge to the next, 15..0 the mark, in 25 us

A decoded frame interrupts on line 12; the FIFO is polled from a timer.  Frames queued
with ir_send_nec go in one at a time, at a slice boundary, once the program took the one
before and GAP_S has passed.
"""
from collections import deque

from montage import read32, reg, takes_effect, write32

BASE = reg(0xBFED4000)
FRAME, FILTER, STATUS, CONTROL, LEVEL, FIFO = BASE, BASE + 4, BASE + 8, BASE + 0x0C, BASE + 0x18, BASE + 0x1C
RUN, RAW = 5, 2                     # the control register's bits
LEADER, REPEAT, BITS, MARK = (540, 360), (450, 360), (45, 90), 22       # in 25 us
FILTERED = 1 << 23
LINE = 12


class IrReceiver:
    GAP_S = 0.25                    # emulation time between two frames

    def __init__(self, sim, intc):
        self.sim, self.intc = sim, intc
        self.frames = deque()       # (address, address_hi, command, label) waiting to be sent
        self.sent = self.ignored = 0
        self.busy = False           # a frame the program has not acknowledged
        self._last = -1e9
        self.fifo = deque()         # the raw mode's periods still to be read
        sim._mmio_on('w', self._w_status, STATUS, STATUS)
        sim._mmio_on('r', self._r_level, LEVEL, LEVEL + 3)
        sim._mmio_on('w', lambda uc, access, address, size, value, user_data: len(self.fifo) & 0x7F, LEVEL, LEVEL + 3)
        sim._mmio_on('r', self._r_fifo, FIFO, FIFO + 3)
        sim.slice_services.append(self.service)

    def reset(self):
        self.frames.clear()
        self.fifo.clear()
        self.sent = self.ignored = 0
        self.busy, self._last = False, -1e9

    def send(self, address, command, address_hi=None, label=None):
        """Queue a frame: address byte, its complement (or address_hi), command (thread-safe)."""
        hi = ~address & 0xFF if address_hi is None else address_hi
        self.frames.append((address & 0xFF, hi & 0xFF, command & 0xFF, label))

    def service(self):
        if not self.frames or self.busy or self.fifo or self.sim._mmio_view[CONTROL] & RUN != RUN:
            return
        now = self.sim._vtime()
        if now - self._last < self.GAP_S:
            return
        lo, hi, command, label = self.frames.popleft()
        code, wanted = lo | hi << 8, read32(self.sim, FILTER)
        if wanted & FILTERED and wanted & 0xFFFF != code:
            self.ignored += 1
            self.sim.log(f"[IR] {label or f'NEC {code:04X}/{command:02X}'}: not this remote's code ({wanted & 0xFFFF:04X})")
            return
        frame = code | command << 16 | (~command & 0xFF) << 24
        self.sent += 1
        self.sim.ir_keys_sent += 1
        self._last = now
        self.sim.log(f"[IR] {label or f'NEC {code:04X}/{command:02X}'}: key 0x{command:02X}")
        if self.sim._mmio_view[CONTROL] & RAW:
            self.fifo.extend([LEADER] + [(BITS[frame >> i & 1], MARK) for i in range(32)])
            return
        write32(self.sim, FRAME, frame)
        self.sim._mmio_view[STATUS] = 0x02
        self.busy = True
        self.intc.set_level(LINE, True)

    def _r_level(self, uc, access, address, size, value, user_data):
        write32(self.sim, LEVEL, len(self.fifo) & 0x7F)

    def _r_fifo(self, uc, access, address, size, value, user_data):
        if not takes_effect(self.sim, uc, 'irfifo', address, value):
            return
        period, mark = self.fifo.popleft() if self.fifo else (0, 0)
        write32(self.sim, FIFO, period << 16 | mark)

    def _w_status(self, uc, access, address, size, value, user_data):
        if value & 2:
            self.busy = False
            self.intc.set_level(LINE, False)
        return self.sim._mmio_view[STATUS] & 1
