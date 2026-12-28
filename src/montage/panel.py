"""
The front panel controller (0xBFED8000; the firmware's frontpanel_mt_warriors.c).
It scans a display of four digits and up to eight keys itself, or shifts bytes to
and from a panel chip (an FD650, tm1650_decoder.py):

  +00  bits 1..0: 2 scans, 0 shifts; bits 2 and 7 on
  +08  status: bit 0 a byte is through, bit 7 a key (both cleared by writing 0)
  +10  shift: bit 1 the byte in +18 out, bit 0 the last of a transfer; 1 alone: a byte into +1C
  +20  bit 3 takes the digits over; +2C the key held (a bit per key, 0 none)
  +30, +34, +38, +3C  the digits' segments
A key interrupts on line 13; the driver then looks at +2C from a timer until it is 0.

SonataPanel is the display and the keys it scans itself, as front_panel.make_panel()
gives them out.
"""
from montage import reg, takes_effect
from tm1650_decoder import PanelDecoder, TM1650Decoder

BASE = reg(0xBFED8000)
MODE, STATUS, SHIFT, BYTE_OUT, BYTE_IN = BASE, BASE + 8, BASE + 0x10, BASE + 0x18, BASE + 0x1C
KEY, DIGITS = BASE + 0x2C, BASE + 0x30
SCAN, THROUGH, KEY_DOWN, OUT, LAST = 2, 0x01, 0x80, 0x02, 0x01
READ_KEY, PRESSED = 0x4F, 0x40      # the FD650's
LINE = 13


class SonataPanel(PanelDecoder):
    TAG = "[PANEL]"

    def __init__(self, digit_order=(3, 2, 1, 0), log_handler=None):
        super().__init__(log_handler)
        self.digit_order = tuple(digit_order)       # the digit registers from the left
        self.raw, self.frame_count = [0] * 4, 0
        self.link = None                            # the controller of the box it is attached to

    @property
    def digits(self):
        return [self.raw[n] for n in self.digit_order]

    def show(self, raw):
        if raw != self.raw:
            self.raw = raw
            self.frame_count += 1
            self.log(f"{self.TAG} Display: [{self.get_display_text()}]")

    def press_key(self, code, hold_s=None):
        """Press the key of bit pattern `code`.  Any thread may call it."""
        if self.link is not None:
            self.link.press(code, hold_s)

    def gpio_watch(self):
        return {}                                   # (no GPIO pins to follow: TM1650Decoder.gpio_watch)

    def on_gpio_write(self, address, size, value):
        pass

    def di_override(self, di_offset, di_value):
        return di_value


class PanelController:
    HOLD_S = 0.1                    # emulation time a key is held down

    def __init__(self, sim, intc):
        self.sim, self.intc = sim, intc
        self._own = SonataPanel(log_handler=sim.log)        # with none attached
        self.keys, self._until = [], None       # keys waiting to be pressed; when the one held is let go
        self._out = []                          # the bytes of the transfer going on
        sim._mmio_on('w', self._w_status, STATUS, STATUS)
        sim._mmio_on('w', self._w_shift, SHIFT, SHIFT)
        sim.slice_services.append(self.service)

    def reset(self):
        self.keys, self._until, self._out = [], None, []

    def _attached(self, kind):
        owner = getattr(self.sim.gpio_callback, "__self__", None)
        return owner if isinstance(owner, kind) else None

    @property
    def panel(self):
        panel = self._attached(SonataPanel) or self._own
        panel.link = self
        return panel

    def press(self, code, hold_s=None):
        self.keys.append((code & 0xFF, self.HOLD_S if hold_s is None else hold_s))

    def chip_key(self):
        """The KI number (1 to 8) of the key that is pressed on the panel chip, 0 for none.  The whole press
        is used up: the program that starts next does not see it."""
        chip = self._attached(TM1650Decoder)
        first = key = chip.master_transaction(READ_KEY) if chip is not None else 0
        for _ in range(chip.hold_reads if key & PRESSED else 0):
            key = chip.master_transaction(READ_KEY)
        return (first >> 3 & 7) + 1 if first & PRESSED else 0

    def service(self):
        v = self.sim._mmio_view
        if v[MODE] & 3 != SCAN:
            return
        self.panel.show([v[DIGITS + 4 * n] for n in range(4)])
        if self._until is not None:
            if self.sim._vtime() >= self._until:
                v[KEY], self._until = 0, None
        elif self.keys:
            code, hold = self.keys.pop(0)
            v[KEY], self._until = code, self.sim._vtime() + hold
            v[STATUS] |= KEY_DOWN
            self.intc.set_level(LINE, True)

    def _w_status(self, uc, access, address, size, value, user_data):
        left = self.sim._mmio_view[STATUS] & value & 0xFF
        self.intc.set_level(LINE, bool(left & KEY_DOWN))
        return left

    def _w_shift(self, uc, access, address, size, value, user_data):
        v = self.sim._mmio_view
        if not takes_effect(self.sim, uc, 'panelshift', address, value):
            return
        v[STATUS] |= THROUGH
        if value & OUT:
            self._out.append(v[BYTE_OUT])
        if value & LAST:
            out, self._out = self._out, []
            chip = self._attached(TM1650Decoder)
            if value & OUT:
                if chip is not None and len(out) == 2:
                    chip.master_transaction(*out)
            else:                       # (no chip there: no key)
                v[BYTE_IN] = chip.master_transaction(out[0]) if chip is not None and out else 0
