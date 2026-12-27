"""
The chip's GPIO pads a front panel's buttons can hang on, as the applications'
MDrv_GPIO table addresses them: for each pad an output-disable bit, an output
bit and an input bit, each in an RIU byte (the table is the chip's, the same in
every build seen).  The Kronus's are PM GPIO pads (PM bank 0x0E) and the SAR
ADC's four pins used as GPIO (PM bank 0x14):

  pads  2..7   0x0E3C (1 = input)  0x0E3A (output)  0x0E3B (input level)  bits 4..7, 0, 2
  pads  8..15  0x0E1E              0x0E20           0x0E22                bits 0..7
  pads 16..17  0x0E1F              0x0E21           0x0E23                bits 0..1
  pads 18..21  0x1423              0x1424           0x1425                bits 0..3 (SAR0..3)

The Kriti's application (the Stargold SG-3050T2's, table at 0x80427DAC) has 69;
KRITI is its SAR pins and the plain pads, which hold a pad's three bits in one
byte: bit 5 output disable, bit 4 output, bit 0 input.

A front panel on some of the pads (the Newmax NM-771's shift registers, CLK pad
20 and DATA pad 19, with its key line on pad 18: shift_panel.py; the SG-3050T2's
TM1650, SCL pad 41 and SDA pad 40) is a decoder of front_panel.py like an ALi
box's: it follows the pads' levels and answers for the lines it drives
(sim.setGpioHandler), the pads being its GPIO numbers, 32 to a bank.  It is asked
only for the reads of an input byte with one of its `input_pins`: the shift
registers count them to end a key press, and the application reads the output
byte beside it, or other pads, ~30000 times a second.
Without a panel the key line reads high, a key held down for ever.

Unmodelled, an input byte read 0: every button held down from the start.
Some applications make a button's pad an input and poll it through MDrv_GPIO
once their keypad timer runs, and act on it after a debounce: the WIWA HD80 /
HD80 Mini / HD85 (SAR pins) moved the wizard's highlight or went dark, the
Not Only TV LV6T BOXHD V2 (PM pad 16 / 17) took it for POWER and stopped in
its standby path.  An input byte reads the pads' levels: a driven pad its
output, an input pad 1 -- its pull-up, a released button; no button is ever
pressed.  (U-Boot drives SAR1 / SAR3 as outputs, a bit-banged serial line it
never reads back.)
"""
from mstar import riu_offset
from tm1650_decoder import GPIO_DO_OFFSETS


def _pads(first, oen, out, inp, bits):
    """Pads first, first + 1 ... on the given bits of an output-disable, an output and an input byte."""
    return {first + n: ((oen, 1 << bit), (out, 1 << bit), (inp, 1 << bit)) for n, bit in enumerate(bits)}


# pad number -> its (RIU byte, mask) of output disable, output and input
KRONUS = {
    **_pads(2, 0x0E3C, 0x0E3A, 0x0E3B, (4, 5, 6, 7, 0, 2)),
    **_pads(8, 0x0E1E, 0x0E20, 0x0E22, range(8)),
    **_pads(16, 0x0E1F, 0x0E21, 0x0E23, range(2)),
    **_pads(18, 0x1423, 0x1424, 0x1425, range(4)),
}
_KRITI_PLAIN = {
    **{17 + n: 0x102500 + 2 * n for n in range(8)}, 29: 0x10251C, 30: 0x10251E,
    **{31 + n: 0x102524 + 2 * n for n in range(12)}, 43: 0x102540, 44: 0x102542, 45: 0x102544, 46: 0x10253E, 47: 0x10253C,
    **{48 + n: 0x102546 + 2 * n for n in range(5)}, 53: 0x102600, 54: 0x102602,
}
KRITI = {
    **_pads(13, 0x1423, 0x1424, 0x1425, range(4)),
    **{pad: ((a, 0x20), (a, 0x10), (a, 0x01)) for pad, a in _KRITI_PLAIN.items()},
}


class PadInputs:
    def __init__(self, sim):
        self.sim = sim
        self.pads = {}              # pad -> ((offset, mask) of output disable, output, input)
        self._banks = {}            # register byte -> the 32-pad banks with a pad's output or direction in it
        self._inputs = {}           # input byte -> its pads

    def attach(self, table):
        """The chip's pads (its family's install: KRONUS or KRITI)."""
        self.pads = {pad: tuple((riu_offset(a), mask) for a, mask in regs) for pad, regs in table.items()}
        self._banks, self._inputs = {}, {}
        for pad, (oen, out, inp) in self.pads.items():
            for off, _mask in (oen, out):
                self._banks.setdefault(off, set()).add(pad >> 5)
            self._inputs.setdefault(inp[0], []).append(pad)
        for off in self._inputs:
            # (a read from the 16-bit register's low byte covers a high input byte too)
            self.sim._mmio_on('r', self._read, off & ~1, off)
        for register in sorted({off & ~1 for off in self._banks}):
            self.sim._mmio_on('w', self._write, register, register + 1)

    def reset(self):
        pass

    def level(self, view, pad):
        """A pad's level: its output when it is driven, high when it is an input."""
        (oen, oen_mask), (out, out_mask), _inp = self.pads[pad]
        return 1 if view[oen] & oen_mask or view[out] & out_mask else 0

    def levels(self, view, bank=0):
        """The levels of pads 32 * bank .. + 31 as a word (one that is not in the table: high)."""
        word = 0xFFFFFFFF
        for pad in self.pads:
            if pad >> 5 == bank and not self.level(view, pad):
                word &= ~(1 << (pad & 31))
        return word

    def _write(self, uc, access, address, size, value, user_data):
        """A pad's output or direction: the panel's decoder gets the levels after it."""
        panel = self.sim.gpio_callback
        if panel is None:
            return
        off = self.sim._mmio_offset(address)
        view = _After(self.sim._mmio_view, off, size, value)
        for bank in sorted(set().union(*(self._banks.get(off + i, ()) for i in range(size)))):
            panel(GPIO_DO_OFFSETS[bank], 4, self.levels(view, bank))

    def _read(self, uc, access, address, size, value, user_data):
        v = self.sim._mmio_view
        off = self.sim._mmio_offset(address)
        panel = getattr(self.sim.gpio_callback, '__self__', None)
        answer, driven = getattr(panel, 'di_override', None), getattr(panel, 'input_pins', ())
        for inp in range(off, off + size):
            pads = self._inputs.get(inp, ())
            asked = {pad >> 5 for pad in pads if pad in driven} if answer is not None else ()
            words = {bank: answer(GPIO_DO_OFFSETS[bank] - 4, self.levels(v, bank)) for bank in asked}
            for pad in pads:
                level = self.level(v, pad)
                (oen, oen_mask), _out, (_inp, mask) = self.pads[pad]
                if v[oen] & oen_mask and pad >> 5 in words:         # (only an input pad is the chip's to pull low)
                    level = words[pad >> 5] >> (pad & 31) & 1
                v[inp] = v[inp] | mask if level else v[inp] & ~mask & 0xFF


class _After:
    """The device registers as a store leaves them."""
    def __init__(self, view, off, size, value):
        self.view = view
        self.new = {off + i: value >> 8 * i & 0xFF for i in range(size)}

    def __getitem__(self, off):
        new = self.new.get(off)
        return int(self.view[off]) if new is None else new
