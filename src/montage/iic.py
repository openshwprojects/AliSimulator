"""
The two I2C masters (0xBFF20000 and 0xBFF30000; the firmware's hw_i2c_0 and
hw_i2c_1).  Byte registers, one per word:

  +04  result of the last step: bit 7 not acknowledged, bit 5 the step failed
  +08  the byte to send, +0C the byte received
  +10  80 enables the unit
  +14  command: 80 a START first, 20 send a byte, 10 receive one, 04 (with 10) do not
       acknowledge it, 40 STOP; reads 04 once the step is done
  +18 / +1C  the clock divider's high and low byte

The driver polls +14 for 20 ms per step.  Each step is done here at once.  The
slaves are sim.i2c_devices, as on the ALi chips' masters: a written message goes
to device.write(bytes) as a whole, at the STOP or the repeated START that ends
it; received bytes come from device.read(1).  An address nobody has is not
acknowledged.
"""
from ali.i2c_scb import AckAll
from montage import reg, write32

BASES = (0xBFF20000, 0xBFF30000)
RESULT, SEND, RECEIVED, COMMAND = 0x04, 0x08, 0x0C, 0x14
START, STOP, WRITE, READ = 0x80, 0x40, 0x20, 0x10
DONE, REFUSED = 0x04, 0x80


class I2cMaster:
    def __init__(self, sim, base):
        self.sim, self.base = sim, reg(base)
        sim._mmio_on('w', self._w_command, self.base + COMMAND, self.base + COMMAND + 3)
        self.reset()

    def reset(self):
        self.device = None
        self.message = bytearray()
        self.transfers = 0
        self.refused = {}               # 7-bit address -> how often nobody answered to it

    def _finish(self):
        """The end of a message: what was written goes to the slave."""
        if self.device is not None and self.message:
            self.device.write(bytes(self.message))
        self.message = bytearray()

    def _w_command(self, uc, access, address, size, value, user_data):
        result = 0
        if value & START:
            self._finish()
            at = self.sim._mmio_view[self.base + SEND] >> 1
            self.device = self.sim.i2c_devices.get(at) or (AckAll() if self.sim.i2c_ack_all else None)
            self.transfers += 1
            if self.device is None:
                self.refused[at] = self.refused.get(at, 0) + 1
                result = REFUSED
        elif value & WRITE:
            if self.device is None:
                result = REFUSED
            else:
                self.message.append(self.sim._mmio_view[self.base + SEND])
        elif value & READ:
            got = self.device.read(1) if self.device is not None else None
            write32(self.sim, self.base + RECEIVED, got[0] if got else 0xFF)     # (nobody drives the line: ones)
        if value & STOP:
            self._finish()
            self.device = None
        write32(self.sim, self.base + RESULT, result)
        return DONE


class I2cMasters:
    def __init__(self, sim):
        self.ports = [I2cMaster(sim, base) for base in BASES]

    def reset(self):
        for port in self.ports:
            port.reset()
