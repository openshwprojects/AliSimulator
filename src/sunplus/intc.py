"""
The interrupt controller, register groups 9 and 10: 64 sources in two banks.

  +4, +0     what came in, sources 0..31 and 32..63; writing ones clears
  +7..+11    masks (1 lets a source through): +7, +8, +9 of 32..63, for the CPU's lines
             IP2, IP3, IP4; +10, +11 of 0..31, for IP5, IP6
  +12        source 0, the CPU's own timer, which has IP7
  +19..+23   what came in and its mask lets through, for those five
The CPU takes them through the entries of its vectored interrupts.  The firmwares name the
sources (their "ISRPOOL" tables).
"""
from chips.base import word_after_store
from sunplus import grp, read32, write32

FLAGS = (grp(9, 4), grp(9, 0))              # of the banks
MASKS, SHOWN = grp(9, 7), grp(9, 19)
BANK = (1, 1, 1, 0, 0)                      # of each mask
IP2 = 0x0400

IOP, UART, DEMUX, DEMUX2 = 8, 10, 21, 22
V_PIC_END, M_PIC_END, MJPEG_END, FIELD_START, FIELD_END, USER1, USER2 = 32, 33, 37, 40, 41, 42, 43
HDMI, CB_DMA = 50, 58


class Intc:
    def __init__(self, sim):
        self.sim = sim
        self.flags = [0, 0]
        self.counts = {}                    # source -> how often it came
        for bank, off in enumerate(FLAGS):
            sim._mmio_on('w', self._w_flags, off, off + 3)
        sim._mmio_on('w', self._w_mask, MASKS, MASKS + 4 * len(BANK) - 1)
        sim._mmio_on('r', self._r_shown, SHOWN, SHOWN + 4 * len(BANK) - 1)

    def reset(self):
        self.flags = [0, 0]
        self.counts.clear()
        self.update()

    def shown(self, line):
        return self.flags[BANK[line]] & read32(self.sim, MASKS + 4 * line)

    def update(self):
        self.sim.set_ext_ip(sum(IP2 << line for line in range(len(BANK)) if self.shown(line)))

    def enabled(self, source):
        """Whether an interrupt of the source would reach the CPU."""
        return any(BANK[line] == source >> 5 and read32(self.sim, MASKS + 4 * line) >> (source & 31) & 1
                   for line in range(len(BANK)))

    def pulse(self, *sources):
        for source in sources:
            self.flags[source >> 5] |= 1 << (source & 31)
            self.counts[source] = self.counts.get(source, 0) + 1
        for bank, off in enumerate(FLAGS):
            write32(self.sim, off, self.flags[bank])
        self.update()

    def _w_flags(self, uc, access, address, size, value, user_data):
        bank = FLAGS.index(address & 0x1FFFC)
        self.flags[bank] &= ~(value << 8 * (address & 3))
        self.update()
        return self.flags[bank] >> 8 * (address & 3)

    def _w_mask(self, uc, access, address, size, value, user_data):
        off = address & 0x1FFFC
        write32(self.sim, off, word_after_store(read32(self.sim, off), off | address & 3, off, size, value))
        self.update()

    def _r_shown(self, uc, access, address, size, value, user_data):
        off = address & 0x1FFFC
        write32(self.sim, off, self.shown((off - SHOWN) // 4))
