"""
The microcontroller on the front panel of the Openbox S9 and S10, the Skybox S12
and the Ferguson Ariva T50, which has the box's power switch.  On POWER their
application blanks the display, asks it to take the power away and waits for that
in an endless loop (the first three ask again every 100 ms); without an answer the
box stays as it is, deaf to the remote.

It listens on the three wires of the panel's LED driver (tm1628_decoder.py), whose
frames are those with STB low.  The microcontroller's have STB high: data falls
while the clock is high, then four bytes, LSB first, a bit on each rising edge of
the clock:

  19 hh ll cc   switch the box off, and on again in hhll minutes (0: not at all)
  15 ll hh cc   the same on the T50
  39 / 35 00 00 cc   what switched the box on?  (the firmwares have it, but nothing
                in them sends it; nor 59 hh ll cc.  Of the T50's 25 01 FE DC, just
                before its 15, the purpose is not known)

cc makes the sum 0; the clock held low by the microcontroller is its "understood".

The images do not have its program.  The model switches the box off, and on again
at POWER of its remote (ali/standby.py); the clock on the display meanwhile, the
panel's own buttons and the timed start are missing.
"""
from tm1650_decoder import PanelDecoder


class PanelMcu:
    """The microcontroller on the pins `clk`, `dio` and `stb` (GPIO numbers), one of
    sim.gpio_devices (device.panelMcu in a board's sidecar)."""
    SWITCH_OFF = (0x19, 0x15)

    def __init__(self, sim, clk, dio, stb):
        self.sim = sim
        self.pins = [PanelDecoder._gpio_to_offset_bit(pin) for pin in (clk, dio, stb)]     # (DO register, bit)
        self.clk = self.dio = self.stb = 1
        self.bits = None                    # of the frame it is getting

    def gpio_watch(self):
        """The pins it follows, as {DO register: mask} (see TM1650Decoder.gpio_watch)."""
        watch = {}
        for offset, bit in self.pins:
            watch[offset] = watch.get(offset, 0) | 1 << bit
        return watch

    def di_override(self, di_offset, di_value):
        return di_value                     # (its "understood" comes with the power gone)

    def on_gpio_write(self, address, size, levels):
        offset = address & 0xFFF
        clk, dio, stb = (levels >> bit & 1 if offset == at else was
                         for (at, bit), was in zip(self.pins, (self.clk, self.dio, self.stb)))
        if not stb:
            self.bits = None
        elif self.clk and clk and self.dio and not dio:
            self.bits = []
        elif clk and not self.clk and self.bits is not None:
            self.bits.append(dio)
            if len(self.bits) == 32:
                frame = bytes(sum(bit << i for i, bit in enumerate(self.bits[at:at + 8])) for at in range(0, 32, 8))
                self.bits = None
                self._frame(frame)
        self.clk, self.dio, self.stb = clk, dio, stb

    def _frame(self, frame):
        if frame[0] in self.SWITCH_OFF and sum(frame) & 0xFF == 0 and not self.sim.standby.off:
            from ali import ir_remote
            try:
                keys = [ir_remote.frame_code(*self.sim.key_frame("POWER"))]
            except (KeyError, RuntimeError):            # a remote without POWER, or not known yet
                keys = []
            self.sim.standby.switch_off("the front panel's microcontroller", keys)
