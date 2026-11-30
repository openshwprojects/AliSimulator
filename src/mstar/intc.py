"""
The MStar interrupt controller (RIU bank 0x1019, 0xBF203200): 64 IRQ lines to
the MIPS's IP2 and 64 FIQ lines to its IP3 (the Kronus U-Boot's and eCos's
dispatchers both take IP2 as IRQ and IP3 as FIQ).

  0x64..0x67  FIQ mask, lines 0..63 (1 = masked)
  0x6C..0x6F  FIQ status: the unmasked lines that are asserted; writing a 1
              acknowledges an edge (a line still asserted stays set)
  0x74..0x77  IRQ mask
  0x7C..0x7F  IRQ status

Device models drive lines with set_line(kind, n, on) (kind 'irq' or 'fiq');
the controller asserts the CPU's IP2 / IP3 through sim.set_ext_ip, level
triggered, so the C++ core takes the interrupt at the first instruction
Status allows it.  Only the status reads and the mask / status writes come
to Python (an ISR's handful); everything else is plain memory.
"""
from chips.base import word_after_store
from mstar import read16, reg

BANK = 0x1019
REGS = {'fiq': (reg(BANK, 0x64), reg(BANK, 0x6C), 0x0800),      # mask, status, Cause IP bit
        'irq': (reg(BANK, 0x74), reg(BANK, 0x7C), 0x0400)}

# FIQ lines of the Kronus (MStar's E_FIQ_* order)
FIQ_IR = 27                         # the IR receiver's key FIFO (mstar/ir.py)


class Intc:
    def __init__(self, sim):
        self.sim = sim
        self.lines = {'fiq': 0, 'irq': 0}
        self.taken = {'fiq': 0, 'irq': 0}       # edges latched until acknowledged
        for kind, (mask, status, _ip) in REGS.items():
            sim._mmio_on('w', self._w_mask, mask, mask + 15)
            sim._mmio_on('r', self._r_status, status, status + 15)
            sim._mmio_on('w', self._w_status, status, status + 15)

    def reset(self):
        self.lines = {'fiq': 0, 'irq': 0}
        self.taken = {'fiq': 0, 'irq': 0}
        v = self.sim._mmio_view
        for mask, _status, _ip in REGS.values():
            for r in range(4):                   # (all lines masked after reset)
                v[mask + 4 * r:mask + 4 * r + 2] = b'\xff\xff'
        self.update()

    def _word(self, base):
        """The 64-bit value of the four 16-bit registers at base."""
        return sum(read16(self.sim, base + 4 * r) << (16 * r) for r in range(4))

    def mask(self, kind):
        return self._word(REGS[kind][0])

    def pending(self, kind):
        return (self.lines[kind] | self.taken[kind]) & ~self.mask(kind) & ((1 << 64) - 1)

    def set_line(self, kind, n, on):
        bit = 1 << n
        old = self.lines[kind]
        self.lines[kind] = (old | bit) if on else (old & ~bit)
        if on and not old & bit:
            self.taken[kind] |= bit
        self.update()

    def update(self):
        ip = 0
        for kind, (_mask, _status, bit) in REGS.items():
            if self.pending(kind):
                ip |= bit
        self.sim.set_ext_ip(ip)

    @staticmethod
    def _which(off):
        for kind, (mask, status, _ip) in REGS.items():
            if mask <= off < mask + 16:
                return kind, 'mask', (off - mask) >> 2
            if status <= off < status + 16:
                return kind, 'status', (off - status) >> 2
        return None, None, None

    def _w_mask(self, uc, access, address, size, value, user_data):
        off = address & 0xFFFFFF
        kind, _what, _r = self._which(off)
        base = off & ~3
        v = self.sim._mmio_view
        new = word_after_store(read16(self.sim, base), address, base, size, value) & 0xFFFF
        v[base], v[base + 1] = new & 0xFF, new >> 8       # (lands now, so update() sees it)
        self.update()
        return new >> (8 * (off - base)) if size < 4 else new

    def _r_status(self, uc, access, address, size, value, user_data):
        off = address & 0xFFFFFF
        kind, _what, r = self._which(off)
        word = (self.pending(kind) >> (16 * r)) & 0xFFFF
        base = off & ~3
        v = self.sim._mmio_view
        v[base], v[base + 1] = word & 0xFF, word >> 8

    def _w_status(self, uc, access, address, size, value, user_data):
        off = address & 0xFFFFFF
        kind, _what, r = self._which(off)
        base = off & ~3
        acked = (word_after_store(0, address, base, size, value) & 0xFFFF) << (16 * r)
        self.taken[kind] &= ~acked
        self.update()
        word = (self.pending(kind) >> (16 * r)) & 0xFFFF
        return word >> (8 * (off - base)) if size < 4 else word
