"""
The chip's GPIO pads a front panel's buttons can hang on -- the PM GPIO pads
(PM bank 0x0E) and the SAR ADC's four pins used as GPIO (PM bank 0x14) -- as
the Kronus applications' MDrv_GPIO table addresses them: for each pad an
output-disable bit, an output bit and an input bit, each in its own RIU byte
(the table is the chip's, the same in every build seen):

  pads  2..7   0x0E3C (1 = input)  0x0E3A (output)  0x0E3B (input level)  bits 4..7, 0, 2
  pads  8..15  0x0E1E              0x0E20           0x0E22                bits 0..7
  pads 16..17  0x0E1F              0x0E21           0x0E23                bits 0..1
  pads 18..21  0x1423              0x1424           0x1425                bits 0..3 (SAR0..3)

Unmodelled, an input byte read 0: every button held down from the start.
The applications make a button's pad an input and poll it through MDrv_GPIO
once their keypad timer runs, and act on it after a debounce: the WIWA HD80 /
HD80 Mini / HD85 (SAR pins) moved the wizard's highlight or went dark, the
Not Only TV LV6T BOXHD V2 (PM pad 16 / 17) took it for POWER and stopped in
its standby path.  An input byte reads the pads' levels: a driven pad its
output, an input pad 1 -- its pull-up, a released button; no button is ever
pressed.  (U-Boot drives SAR1 / SAR3 as outputs, a bit-banged serial line it
never reads back.)
"""
from mstar import riu_offset

PORTS = (                       # (output disable, output, input) RIU bytes, the pads' bits
    (0x0E3C, 0x0E3A, 0x0E3B, 0xF5),
    (0x0E1E, 0x0E20, 0x0E22, 0xFF),
    (0x0E1F, 0x0E21, 0x0E23, 0x03),
    (0x1423, 0x1424, 0x1425, 0x0F),
)


class PadInputs:
    def __init__(self, sim):
        self.sim = sim
        self.ports = [tuple(riu_offset(a) for a in regs) + (bits,) for *regs, bits in PORTS]
        for port in self.ports:
            # (a read from the 16-bit register's low byte covers the input byte too)
            sim._mmio_on('r', self._read, port[2] & ~1, port[2])

    def reset(self):
        pass

    @staticmethod
    def level(view, port):
        """A port's pad levels (its bits): driven pads their output, inputs high."""
        oen, out, _inp, bits = port
        inputs = view[oen]
        return ((view[out] & ~inputs) | inputs) & bits

    def _read(self, uc, access, address, size, value, user_data):
        v = self.sim._mmio_view
        off = self.sim._mmio_offset(address)
        for port in self.ports:
            if port[2] & ~1 <= off <= port[2]:
                inp, bits = port[2], port[3]
                v[inp] = (v[inp] & ~bits) | self.level(v, port)
