"""
The audio processor, as far as the drivers wait for it: its program is not run, nothing is decoded.

  (57, 0)   1 stops it, 0x10 starts its program
  (57, 1)   bit 0: there is a command in (59, 0) and (59, 1)
  (59, 0)   bits 31..24 the command, bit 31 is set when the program has taken it.  Command 0 is
            "bits 18..16 (0 the program itself, 1..3 its decoders) go into the state of bits 15..0"
  (59, 12)  the four states, four bits each; the program itself comes up in state 1
  (59, 13)  a counter that runs with the program: when it stands, the driver loads the program again

The 1506F's has other registers and a program that starts when its reset, GRP(0, 16) bit 3, is let go:

  (198, 4)  the 1506F's mailbox: the driver leaves 0x58000000 there first and waits until the
            program has taken it
"""
from sunplus import grp, read32, takes_effect, write32

CONTROL, REQUEST, COMMAND, STATES, COUNTER = grp(57), grp(57, 1), grp(59), grp(59, 12), grp(59, 13)
START, TAKEN, SET_STATE = 0x10, 0x80000000, 0
RESET, RUNS = grp(0, 16), 0x08
MAILBOX = grp(198, 4)


class AudioProcessor:
    def __init__(self, sim):
        self.sim = sim
        self.running = False
        sim._mmio_on('w', self._w_control, CONTROL, CONTROL + 3)
        sim._mmio_on('w', self._w_request, REQUEST, REQUEST + 3)
        sim._mmio_on('r', self._r_counter, COUNTER, COUNTER + 3)
        sim._mmio_on('r', self._r_mailbox, MAILBOX, MAILBOX + 3)

    def reset(self):
        self.running = False

    def _w_control(self, uc, access, address, size, value, user_data):
        self.running = bool(value & START)
        write32(self.sim, STATES, int(self.running))

    def _w_request(self, uc, access, address, size, value, user_data):
        if not value & 1 or not self.running:
            return None
        if takes_effect(self.sim, uc, 'w', address, value):
            command = read32(self.sim, COMMAND)
            if command >> 24 & 0x7F == SET_STATE:
                shift = 4 * (command >> 16 & 3)
                write32(self.sim, STATES, read32(self.sim, STATES) & ~(0xF << shift) | (command & 0xF) << shift)
            write32(self.sim, COMMAND, command | TAKEN)
        return value & ~1

    def _r_counter(self, uc, access, address, size, value, user_data):
        if self.running:
            write32(self.sim, COUNTER, int(self.sim._vtime() * 1000) & 0xFFFF)

    def _r_mailbox(self, uc, access, address, size, value, user_data):
        if read32(self.sim, RESET) & RUNS:
            write32(self.sim, MAILBOX, 0)
