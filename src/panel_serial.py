"""
The microcontroller on the front panel of the StarSat SR-X4000D (the SDK's driver for
it is PAN_SMTM51_0).  It has the display, seven buttons, the receiver of the remote
and the box's power switch, and hangs on the first serial port of the M3329C (0xB8001300,
9600 baud), where other boards of that family have their console.  Without it the box
tries for a minute to give it a new program and then hears no key.

Both sides send [type, length, data ..., the sum of all of these] and answer a message
with the single byte 0x80; the box sends one ten times when that does not come.  From
the box:

  05  33 c c c c          the four characters on the display
  04  01 n                its LED
  09, 0C                  are you there, and which version?  (answers: 02, 10)
  0F  k k k k k k k h l   the remote's codes for the seven buttons, and its address
  01  y m d h m s         the time, 07 that of a timed start
  06  n                   0: switch the box off (again every 100 ms, until it is off);
                          1: it stays on with a dark screen and waits for POWER itself
  1C n, 0B, 0E            for the clock it shows while the box is off

and to the box:

  03  h l k               a key of the remote, or a button: address and code
  02  0 0                 it is there
  10  2 0 1 ...           its version.  At 2.0.0 the application gives it the program
                          in the image, so this one says it has that already

The model has no clock and no timed start.  Only the application asks for keys (0F is
its first message about them): a key of the remote pressed earlier waits until then,
a button does nothing, for it has no code yet.
"""
from collections import deque

from ali import ir_remote
from tm1650_decoder import PanelDecoder


class SerialPanel(PanelDecoder):
    """The panel's display and buttons, as front_panel.make_panel() gives them out."""
    TAG = "[PANEL]"
    BUTTONS = ("PWR", "OK", "▼", "▲", "◀", "▶", "MENU")     # in the order of message 0F
    GLYPHS = {**PanelDecoder.CHAR_TO_7SEG, "b": 0x7C, "c": 0x58, "d": 0x5E, "h": 0x74, "i": 0x10, "n": 0x54,
              "o": 0x5C, "r": 0x50, "t": 0x78, "u": 0x1C}

    def __init__(self, log_handler=None):
        super().__init__(log_handler)
        self.text, self.led, self.frame_count = " " * 4, 0, 0
        self.link = None                    # of the box it is attached to

    @property
    def digits(self):
        return [self.GLYPHS.get(c, self.GLYPHS.get(c.upper(), 0)) for c in self.text]

    def get_display_text(self):
        return self.text

    def show(self, text):
        self.text = text
        self.frame_count += 1
        self.log(f"{self.TAG} Display: [{text}]")

    def press_key(self, code):
        """Press a button: its number in BUTTONS.  Any thread may call it."""
        if self.link is not None:
            self.link.button(code)

    def gpio_watch(self):
        return {}                           # (no GPIO pins to follow: TM1650Decoder.gpio_watch)

    def on_gpio_write(self, address, size, value):
        pass

    def di_override(self, di_offset, di_value):
        return di_value


class PanelLink:
    """The microcontroller's side of the serial port `uart` (chips/m3329.Uart16550).
    Shows on the SerialPanel attached to the simulator (sim.setGpioHandler)."""
    ACK, KEY, THERE, VERSION = 0x80, 0x03, 0x02, 0x10
    BYTE_S = 10 / 9600

    def __init__(self, sim, uart):
        self.sim, self.uart = sim, uart
        self._own = SerialPanel(log_handler=sim.log)        # with none attached
        uart.tx_handler = self._hear
        sim.slice_services.append(self.service)
        self.reset()

    def reset(self):
        self._heard, self._out = bytearray(), deque()       # a message's bytes; (when, byte) for the box
        self.codes = None                                   # what 0F has told it
        self.messages = 0

    def disconnect(self):
        if self.service in self.sim.slice_services:
            self.sim.slice_services.remove(self.service)
        self.uart.tx_handler = None

    @property
    def panel(self):
        owner = getattr(self.sim.gpio_callback, "__self__", None)
        panel = owner if isinstance(owner, SerialPanel) else self._own
        panel.link = self
        return panel

    # ---- to the box ----
    def _send(self, *data):
        """Bytes at the line's speed, the first a byte's time from now: the driver only
        looks for the answer to a message once it has finished sending."""
        at = max(self.sim._vtime(), self._out[-1][0] if self._out else 0) + self.BYTE_S
        for i, byte in enumerate(data):
            self._out.append((at + (i + 1) * self.BYTE_S, byte))

    def _message(self, kind, *data):
        self._send(kind, len(data), *data, (kind + len(data) + sum(data)) & 0xFF)

    def due(self):
        """When service() has something to do next, or None (simulator_cpp._services_due)."""
        times = [self._out[0][0]] if self._out else []
        if self.sim._irc_frames and self.codes:
            times.append(self.sim._irc_last_vt + self.sim.IR_FRAME_GAP_S)
        return min(times, default=None)

    def service(self):
        """Between slices: the bytes that are due, and the remote's next frame."""
        sim, now = self.sim, self.sim._vtime()
        self.panel                          # (one attached since: its buttons are this box's)
        if sim._irc_frames and self.codes and now - sim._irc_last_vt >= sim.IR_FRAME_GAP_S:
            address, command, address_hi, label = sim._irc_frames.popleft()
            code = ir_remote.frame_code(address, command, address_hi)
            self._message(self.KEY, code >> 24, code >> 16 & 0xFF, code & 0xFF)
            sim._irc_last_vt = now
            sim.ir_keys_sent += 1
            sim.log(f"[IR] {label}: received by the front panel's microcontroller")
        while self._out and self._out[0][0] <= now:
            self.uart.receive(self._out.popleft()[1])

    def button(self, number):
        """A button does what the remote's key of its code does."""
        if self.codes:
            address, command, address_hi = self._frame(number)
            self.sim.ir_send_nec(address, command, label=f"panel {SerialPanel.BUTTONS[number]}", address_hi=address_hi)

    def _frame(self, number):
        """(address, command, address_hi) of button `number`'s code (ir_remote.nec_rlc)."""
        high, low = self.codes[7:9]
        return ir_remote.bitrev8(high), ir_remote.bitrev8(~self.codes[number] & 0xFF), ir_remote.bitrev8(low)

    # ---- from the box ----
    def _hear(self, byte):
        heard = self._heard
        if not heard and byte == self.ACK:
            return
        heard.append(byte)
        if len(heard) >= 3 and len(heard) == heard[1] + 3:
            message, self._heard = bytes(heard), bytearray()
            if sum(message[:-1]) & 0xFF == message[-1]:
                self.messages += 1
                self._send(self.ACK)
                self._obey(message[0], message[2:-1])

    def _obey(self, kind, data):
        if kind == 0x05 and len(data) >= 5:
            self.panel.show(data[1:5].decode("latin-1"))
        elif kind == 0x04 and len(data) >= 2:
            self.panel.led = data[1]
        elif kind == 0x09:
            self._message(self.THERE, 0, 0)
        elif kind == 0x0C:
            self._message(self.VERSION, 2, 0, 1, 0, 0, 0, 0)
        elif kind == 0x0F and len(data) == 9:
            self.codes = data
        elif kind == 0x06 and data == b"\0" and not self.sim.standby.off:
            power = [ir_remote.frame_code(*self._frame(0))] if self.codes else []
            self.sim.standby.switch_off("the front panel's microcontroller", power)
