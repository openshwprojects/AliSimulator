"""
The MStar Kronus's hardware I2C master (RIU bank 0x1034): two ports whose
registers are the 80C552's SIO1 -- one control byte, a status byte with its
codes, one data byte -- as the MSD7816's application drives them
(MHal_IIC, 0x800D8A9C.. in the Samtel ST999's main code):

  0x103400 / 0x103420        bit 0: reset (the driver writes 1, then 0)
  0x10341A / 0x10343A        data: the byte to send, or the one received
  0x10341C / 0x10343C        control: bit 6 enable, bit 5 START, bit 4 STOP, bit 3 SI (a step
                             is done; stays set until the CPU writes it 0, which starts the
                             next step), bit 2 acknowledge received bytes; bits 0, 1, 7 clock
  0x10341D / 0x10343D        status: 08 START sent, 10 repeated START, 18 / 20 address + W
                             acknowledged / not, 28 / 30 data byte acknowledged / not, 40 / 48
                             address + R acknowledged / not, 50 / 58 byte received and
                             acknowledged / not, F8 nothing

The driver polls SI up to 1000 times for every step.  Each step is done here at
once.  The slaves are sim.i2c_devices, as on the ALi chips' masters: a written
message goes to device.write(bytes) as a whole, at the STOP or the repeated START
that ends it; received bytes come from device.read(1).  An address nobody has is
not acknowledged.  Without this unit every byte cost the driver its 1000 polls.
"""
from ali.i2c_scb import AckAll
from mstar import riu_offset

PORTS = (0x103400, 0x103420)            # RIU byte addresses
DATA, CONTROL, STATUS = 0x1A, 0x1C, 0x1D
ENABLE, START, STOP, SI, ACK = 0x40, 0x20, 0x10, 0x08, 0x04
IDLE_STATUS = 0xF8


class IicPort:
    def __init__(self, sim, base):
        self.sim = sim
        self.data, self.control, self.status = (riu_offset(base + r) for r in (DATA, CONTROL, STATUS))
        sim._mmio_on('w', self._w_control, self.control, self.control)
        self.reset()

    def reset(self):
        self.state = 'idle'             # what the next step is: 'idle', 'address', 'send', 'receive'
        self.device = None
        self.address = None
        self.message = bytearray()
        self.transfers = 0
        self.refused = {}               # 7-bit address -> how often nobody answered to it

    def _finish(self):
        """The end of a message: what was written goes to the slave."""
        if self.device is not None and self.message:
            self.device.write(bytes(self.message))
        self.message = bytearray()

    def _w_control(self, uc, access, address, size, value, user_data):
        value &= 0xFF
        if value & SI or not value & ENABLE:
            return value                # (a step's flag left as it is: only bits changed; or the unit is off)
        v = self.sim._mmio_view
        if value & START:
            self._finish()
            v[self.status] = 0x08 if self.state == 'idle' else 0x10
            self.state = 'address'
            return value | SI
        if value & STOP:
            self._finish()
            self.state, self.device = 'idle', None
            v[self.status] = IDLE_STATUS
            return value & ~STOP        # (clears itself once the STOP is on the bus)
        if self.state == 'address':
            byte = v[self.data]
            self.address = byte >> 1
            self.device = self.sim.i2c_devices.get(self.address) or (AckAll() if self.sim.i2c_ack_all else None)
            self.transfers += 1
            if self.device is None:
                self.refused[self.address] = self.refused.get(self.address, 0) + 1
            reading, there = byte & 1, self.device is not None
            v[self.status] = (0x40 if there else 0x48) if reading else (0x18 if there else 0x20)
            self.state = 'receive' if reading else 'send'
            return value | SI
        if self.state == 'send':
            there = self.device is not None
            if there:
                self.message.append(v[self.data])
            v[self.status] = 0x28 if there else 0x30
            return value | SI
        if self.state == 'receive':
            got = self.device.read(1) if self.device is not None else None
            v[self.data] = got[0] if got else 0xFF          # (nobody drives the line: ones)
            v[self.status] = 0x50 if value & ACK else 0x58
            return value | SI
        return value                    # (nothing to do: no START yet)


class Iic:
    """The two ports."""

    def __init__(self, sim):
        self.ports = [IicPort(sim, base) for base in PORTS]

    def reset(self):
        for port in self.ports:
            port.reset()
