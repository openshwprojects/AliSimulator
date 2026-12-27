"""
The MStar transport-stream processor (TSP; RIU banks 0x1015 and 0x1016) as far
as the Kronus applications' start-up needs it.  Its PID and section filters are
in a memory of its own, which the CPU reaches 32 bits at a time through an
indirect port of bank 0x1015:

  0x48        control: bit 0 start, bit 1 write (else read), bit 5 wait for the TSP's own CPU
  0x49 / 0x4A address (low, high)      -- PID filters at 0x210000.., section filters at 0x211000..
  0x4B / 0x4C the word to write
  0x4D / 0x4E the word read

The TSP has a small CPU, whose program the driver loads (register 0x7A) and which then takes commands:

  0x7A        bit 0 run, bit 1 out of reset, bit 2 load the program from RAM, bit 3 loaded
  0x40 / 0x41 command (low, high): 0x0100 "are you there", answered with 0x100 in the mailbox,
              bank 0x1016's 0x7C / 0x7D; others are not answered

That program is not run.  The load is done at once, and the CPU is "there" once its program is loaded
and it runs, not before: the driver asks first of all, and if it is answered then, it takes the TSP for
set up and leaves the rest out.  No stream reaches the filters yet.

The drivers change a filter by reading it back and writing it again, so without
this memory every filter read as 0 -- "free" and "enabled for nobody" alike.
"""
from mstar import read16, reg

BANK = 0x1015
IDR_CTRL, IDR_ADDR, IDR_WRITE, IDR_READ = (reg(BANK, r) for r in (0x48, 0x49, 0x4B, 0x4D))
IDR_START, IDR_WR = 0x0001, 0x0002
CTRL = reg(BANK, 0x7A)                  # the TSP's own CPU: bit 0 run, bit 1 out of reset, bit 2 load its program, bit 3 loaded
RUN, LOAD, LOADED = 0x01, 0x04, 0x08
COMMAND = reg(BANK, 0x40)
MAILBOX = reg(BANK + 1, 0x7C)
ALIVE = 0x0100


class Tsp:
    def __init__(self, sim):
        self.sim = sim
        sim._mmio_on('w', self._w_idr, IDR_CTRL, IDR_CTRL)
        sim._mmio_on('w', self._w_ctrl, CTRL, CTRL)
        sim._mmio_on('w', self._w_command, COMMAND, COMMAND)
        self.reset()

    def reset(self):
        self.filters = {}                       # the filter memory: address -> 32-bit word
        self.program = False                    # the CPU's program is loaded
        self.commands = 0

    def _word(self, off):
        return read16(self.sim, off) | read16(self.sim, off + 4) << 16

    def _w_idr(self, uc, access, address, size, value, user_data):
        if not value & IDR_START:
            return value
        at = self._word(IDR_ADDR)
        if value & IDR_WR:
            self.filters[at] = self._word(IDR_WRITE)
        else:
            word, v = self.filters.get(at, 0), self.sim._mmio_view
            v[IDR_READ], v[IDR_READ + 1] = word & 0xFF, word >> 8 & 0xFF
            v[IDR_READ + 4], v[IDR_READ + 5] = word >> 16 & 0xFF, word >> 24 & 0xFF
        return value & ~IDR_START               # (done at once)

    def _w_ctrl(self, uc, access, address, size, value, user_data):
        if value & LOAD:
            self.program = True
            return value | LOADED
        return value & ~LOADED

    def _w_command(self, uc, access, address, size, value, user_data):
        if value and self.program and self.sim._mmio_view[CTRL] & RUN:
            self.commands += 1
            if value == ALIVE:
                v = self.sim._mmio_view
                v[MAILBOX], v[MAILBOX + 1] = value & 0xFF, value >> 8
