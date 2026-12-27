"""
Other chips on a board's I2C bus that its firmware will not start without:
neither the demodulator (demods.py) nor the tuner (tuners.py).  Which ones a
board has, and at which 7-bit addresses, is its dump sidecar's device.i2cChips
(dump_catalog.py); loadFile puts them on the bus (sim.attach_board_chips).

  * Maxim MAX9670 (a dual SCART switch and video driver; the GSR-GN410's, 7-bit
    address 0x4A): registers 0x00..0x10, of which 0x0E and 0x0F are read-only
    status (what is plugged into the SCART sockets, here nothing) and 0x10 is
    the operating mode, 0xC0 for full power.  The GSR-GN410's application opens
    it as its AV switch, and stops with an assertion -- the chip's reset, so
    the box restarts every 31 s -- when it does not acknowledge.
"""
from ali.i2c_scb import RegisterSlave


class MAX9670(RegisterSlave):
    ADDRESS = 0x4A
    STATUS = (0x0E, 0x0F)

    def write(self, data):
        super().write(data)
        for reg in self.STATUS:
            self.regs[reg] = 0
        return True


MODELS = {
    "max9670": MAX9670,
}


def make(chip):
    """A new model of `chip` (a key of MODELS, as in a sidecar's i2cChips)."""
    return MODELS[chip.lower()]()
