"""
The mailboxes between the two CPUs (the firmware's ipc_sonata.c): 0xBFD00000
carries the main CPU's messages to the AV CPU, 0xBFE70000 the AV CPU's to the
main one.  Each has

  +00..+0C  the command and three arguments (the receiver adds one to the
            command when it took the message, which is what the sender waits for)
  +10       a scratch word: the AV CPU puts 0x87654321 into 0xBFE70010 once it is up
  +14       the sender's doorbell: reads 1 until the receiver has acknowledged it
  +18       the receiver's acknowledge
  +1C       interrupt enable
and raises a line of its receiver's interrupt controller while it rings.
"""
from montage import read32, reg, write32

TO_AV, TO_MAIN = reg(0xBFD00000), reg(0xBFE70000)
RING, ACK, ENABLE = 0x14, 0x18, 0x1C
AV_LINE, MAIN_LINE = 0, 14


class Mailbox:
    def __init__(self, sim, base, line):
        self.sim, self.base, self.line = sim, base, line
        self.intc = None                # the receiver's interrupt controller
        self.messages = 0

    def wire(self, core):
        core._mmio_on('w', self._w_ring, self.base + RING, self.base + RING + 3)
        core._mmio_on('w', self._w_ack, self.base + ACK, self.base + ACK + 3)
        core._mmio_on('w', self._w_enable, self.base + ENABLE, self.base + ENABLE + 3)

    def reset(self):
        self.messages = 0
        self._update()

    def _update(self, ring=None, enable=None):
        ring = read32(self.sim, self.base + RING) if ring is None else ring
        enable = read32(self.sim, self.base + ENABLE) if enable is None else enable
        if self.intc is not None:
            self.intc.set_level(self.line, bool(ring & 1 and enable & 1))

    def _w_ring(self, uc, access, address, size, value, user_data):
        self.messages += value & 1
        self._update(ring=value)

    def _w_ack(self, uc, access, address, size, value, user_data):
        if value & 1:
            write32(self.sim, self.base + RING, 0)
            self._update()
        return 0

    def _w_enable(self, uc, access, address, size, value, user_data):
        self._update(enable=value)
