"""
The interrupt controller and the four timers (0xBFE50000; the firmware's
ucos_int_sonata.c and timer_sonata.c).

  +00 / +60  a line's trigger mode, one bit each
  +04        mask (1 = masked)
  +08        the number of the line to serve
  +0C        end of interrupt (the dispatcher writes 4)
  +18 + 4 n  timer n's load value: it counts up from it and interrupts at the overflow
  +24        timer control, a byte per timer: bit 0 runs it, bit 2 reloads at the overflow,
             bit 3 the driver's "in use", bit 4 (timer 3) counts timer 2's overflows
  +30 + 4 n  timer n's count
The controller drives the CPU's IP2; the RTOS tick is the CPU's own timer (IP7).
The timers' clock and lines are the Sonata's; another chip's family gives its own.
"""
from chips.base import word_after_store
from montage import read32, reg, write32

BASE = reg(0xBFE50000)
MASK, CURRENT, EOI = 0x04, 0x08, 0x0C
CONTROL, COUNT = 0x24, 0x30
TIMER_LINES = (3, 5, 6, 7)
TIMER_LOADS = (0x18, 0x1C, 0x28, 0x2C)
RUN, RELOAD, CHAINED = 0x01, 0x04, 0x10
IP2 = 0x0400
M32 = 0xFFFFFFFF


class Intc:
    def __init__(self, sim, base=BASE):
        self.sim = sim
        self.mask, self.current = base + MASK, base + CURRENT
        self.level, self.latched, self.served = 0, 0, None
        self.counts = {}
        sim._mmio_on('w', self._w_mask, self.mask, self.mask + 3)
        sim._mmio_on('r', self._r_current, self.current, self.current + 3)
        sim._mmio_on('w', self._w_eoi, base + EOI, base + EOI + 3)

    def reset(self):
        self.level, self.latched, self.served = 0, 0, None
        self.counts = {}
        write32(self.sim, self.mask, M32)
        self.update()

    def pending(self):
        return (self.level | self.latched) & ~read32(self.sim, self.mask) & M32

    def update(self):
        self.sim.set_ext_ip(IP2 if self.pending() else 0)

    def pulse(self, line):
        self.latched |= 1 << line
        self.update()

    def set_level(self, line, on):
        bit = 1 << line
        self.level = self.level | bit if on else self.level & ~bit
        self.update()

    def _w_mask(self, uc, access, address, size, value, user_data):
        new = word_after_store(read32(self.sim, self.mask), address, self.mask, size, value) & M32
        write32(self.sim, self.mask, new)
        self.update()
        return new if size == 4 else value

    def _r_current(self, uc, access, address, size, value, user_data):
        p = self.pending()
        line = (p & -p).bit_length() - 1 if p else 31
        self.served = line if p else None
        write32(self.sim, self.current, line)

    def _w_eoi(self, uc, access, address, size, value, user_data):
        if self.served is not None:
            self.counts[self.served] = self.counts.get(self.served, 0) + 1
            self.latched &= ~(1 << self.served)
            self.served = None
        self.update()


class Timers:
    HZ = 349_000_000            # the firmware's clock constant: a millisecond is 349,000 counts

    def __init__(self, sim, intc, base=BASE, like=None):
        self.sim, self.intc, self.base = sim, intc, base
        self.hz, self.lines = (like.hz, like.lines) if like else (self.HZ, TIMER_LINES)
        self.t0 = [None] * 4            # when a running timer last held its start value
        self.start = [0] * 4
        self.held = [0] * 4
        self.last_read = 0              # the timer the firmware read last (waits.py)
        self.now = sim._vtime           # (the AV CPU's turn has its own: avcpu.py)
        self.wire(sim)
        sim.slice_services.append(self.service)

    def wire(self, core):
        control, count = self.base + CONTROL, self.base + COUNT
        core._mmio_on('w', self._w_control, control, control + 3)
        core._mmio_on('r', self._r_count, count, count + 15)

    def reset(self):
        self.t0, self.start, self.held = [None] * 4, [0] * 4, [0] * 4
        self.last_read = 0

    def _load(self, n):
        return read32(self.sim, self.base + TIMER_LOADS[n])

    def _control(self, n):
        return self.sim._mmio_view[self.base + CONTROL + n]

    def _hz(self, n):
        if n == 3 and self._control(3) & CHAINED:
            return self.hz / (0x100000000 - self._load(2))
        return self.hz

    def count(self, n, now=None):
        if self.t0[n] is None:
            return self.held[n]
        now = self.now() if now is None else now
        return (self.start[n] + int((now - self.t0[n]) * self._hz(n))) & M32

    def _w_control(self, uc, access, address, size, value, user_data):
        new = word_after_store(read32(self.sim, self.base + CONTROL), address, self.base + CONTROL, size, value) & M32
        now = self.now()
        for n in range(4):
            run = bool(new >> 8 * n & RUN)
            if run and self.t0[n] is None:
                self.start[n], self.t0[n] = self._load(n), now
            elif not run and self.t0[n] is not None:
                self.held[n], self.t0[n] = self.count(n, now), None

    def _r_count(self, uc, access, address, size, value, user_data):
        n = (address & 0xFFFFFF) - self.base - COUNT >> 2
        self.last_read = n
        write32(self.sim, self.base + COUNT + 4 * n, self.count(n))

    def service(self):
        now = None
        for n in range(4):
            if self.t0[n] is None:
                continue
            now = self.sim._vtime() if now is None else now
            left = (0x100000000 - self.start[n]) / self._hz(n)
            if now - self.t0[n] < left:
                continue
            self.t0[n] += left
            if self._control(n) & RELOAD:
                self.start[n] = self._load(n)
                period = max((0x100000000 - self.start[n]) / self._hz(n), 1e-5)
                self.t0[n] += (now - self.t0[n]) // period * period
            else:
                self.start[n] = 0
            self.intc.pulse(self.lines[n])
