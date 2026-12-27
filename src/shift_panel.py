"""
A front panel of two shift registers on two wires, with one line for the keys: the
Newmax NM-771's (board HMS160S7, an MStar Kronus box), whose application refreshes the
digits itself.

A frame is 18 clocks, a bit taken on each rising edge of CLK: eight that select the
digit (one low, 0xEF the leftmost, 0xDF, 0xBF, 0x7F the rightmost; all high: none), two
zeros, and the digit's segments, a first and DP last, high = lit.  DATA then rises while
CLK is high, which puts the frame on the outputs.

The keys sit between the segment outputs and the key line, which is low while none is
pressed: about every fifth frame selects no digit, drives all eight segments high and
reads the line; where it is high the next frames drive one segment after the other to
find the key (the scan at 0x8017466C).  press_key() counts the reads that find it: two
are one press.
"""
from tm1650_decoder import PanelDecoder


class ShiftPanel(PanelDecoder):
    TAG = "[PANEL]"
    FRAME = 18
    DIGIT_SELECT = {0xEF: 0, 0xDF: 1, 0xBF: 2, 0x7F: 3}
    SEG_MAP = (7, 6, 5, 4, 3, 2, 1, 0)

    def __init__(self, clk_gpio, data_gpio, key_gpio, hold_reads=2, log_handler=None):
        super().__init__(log_handler)
        self.clk_offset, self.clk_bit = self._gpio_to_offset_bit(clk_gpio)
        self.data_offset, self.data_bit = self._gpio_to_offset_bit(data_gpio)
        self.key_offset, self.key_bit = self._gpio_to_offset_bit(key_gpio)
        self.input_pins = (key_gpio,)   # the lines the panel drives (mstar/gpio.py)
        self.seg_map = self.SEG_MAP
        self.hold_reads = hold_reads
        self.raw = [0, 0, 0, 0]
        self.segments = 0               # the segment outputs now, whichever digit is selected
        self.frame_count = 0
        self._clk = self._data = 1
        self._bits, self._count = 0, 0
        self._key, self._press_reads_left = 0, 0
        self._last_text = None

    def on_gpio_write(self, address, size, levels):
        offset = address & 0xFFF
        if not self._gpio_changed(offset, levels):
            return
        clk = levels >> self.clk_bit & 1 if offset == self.clk_offset else self._clk
        data = levels >> self.data_bit & 1 if offset == self.data_offset else self._data
        if clk and not self._clk:
            self._bits, self._count = (self._bits << 1 | data) & (1 << self.FRAME) - 1, self._count + 1
        elif clk and data and not self._data:
            if self._count >= self.FRAME:
                self._latch()
            self._count = 0
        self._clk, self._data = clk, data

    def _latch(self):
        self.frame_count += 1
        self.segments = self._bits & 0xFF
        digit = self.DIGIT_SELECT.get(self._bits >> 10)
        if digit is None or self.raw[digit] == self.segments:
            return
        self.raw[digit] = self.segments
        text = self.get_display_text()
        if text != self._last_text:
            self._last_text = text
            self.log(f"{self.TAG} Display: [{text}]")

    @property
    def digits(self):
        """Segment bytes of the 4 display positions, left to right, standard layout."""
        return [self._segments(b) for b in self.raw]

    @staticmethod
    def key_code(output):
        """The key on segment output `output` (0..7, 0 the last bit shifted) as a code for press_key()."""
        return output

    def press_key(self, code, hold_reads=None):
        """Press a front-panel key: the next hold_reads reads of the key line that would find it do (any thread may call it)."""
        self._key = code
        self._press_reads_left = self.hold_reads if hold_reads is None else hold_reads

    def di_override(self, di_offset, di_value):
        """Called for every read of a pin's input: the key line is low but where a pressed key's segment is driven high."""
        if di_offset != self.key_offset - 4:
            return di_value
        if self._press_reads_left > 0 and self.segments >> self._key & 1:
            self._press_reads_left -= 1
            return di_value | 1 << self.key_bit
        return di_value & ~(1 << self.key_bit)
