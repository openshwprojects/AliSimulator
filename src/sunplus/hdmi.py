"""
The HDMI transmitter, a Silicon Image core behind the port of group 204: +1 the device (0x72 the
transmitter, 0x7A its audio and packets), +2 the register, +3 the data, +4 bit 0 reads, bit 1
writes, both 0 again when it is done.

A TV is there: the state register says that its clock is stable, a cable plugged in and a
receiver on, the second interrupt register always that a vertical sync came and the clock is
stable.  The TV's EDID is not there: the I2C part answers that nobody did.
"""
from sunplus import grp, read32, write32, takes_effect

DEVICE, REGISTER, DATA, GO = (grp(204, n) for n in (1, 2, 3, 4))
READ, WRITE = 1, 2
TRANSMITTER = 0x72
STATE, INTERRUPTS, DDC_STATE = 0x09, (0x71, 0x72, 0x73), 0xF2
TV, PICTURE, NO_ANSWER, FIFO_EMPTY = 0x07, 0x03, 0x20, 0x04
IDENTITY = {0x02: 0x34, 0x03: 0x91, 0x04: 0x00}     # SiI9134


class Hdmi:
    def __init__(self, sim):
        self.sim = sim
        self.registers = {}                 # (device, register) -> value
        sim._mmio_on('w', self._w_go, GO, GO + 3)

    def reset(self):
        self.registers = {(TRANSMITTER, at): value for at, value in IDENTITY.items()}
        self.registers[TRANSMITTER, STATE], self.registers[TRANSMITTER, INTERRUPTS[1]] = TV, PICTURE
        self.registers[TRANSMITTER, DDC_STATE] = NO_ANSWER | FIFO_EMPTY

    def _w_go(self, uc, access, address, size, value, user_data):
        if takes_effect(self.sim, uc, 'w', address, value):
            at = read32(self.sim, DEVICE) & 0xFF, read32(self.sim, REGISTER) & 0xFF
            if value & WRITE and at[1] not in IDENTITY and at not in ((TRANSMITTER, STATE), (TRANSMITTER, DDC_STATE)):
                data = read32(self.sim, DATA) & 0xFF
                if at[0] == TRANSMITTER and at[1] in INTERRUPTS:    # ones clear
                    data = self.registers.get(at, 0) & ~data | (PICTURE if at[1] == INTERRUPTS[1] else 0)
                self.registers[at] = data
            if value & READ:
                write32(self.sim, DATA, self.registers.get(at, 0))
        return value & ~(READ | WRITE)
