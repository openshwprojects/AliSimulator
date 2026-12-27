"""
The C3503's GPIO pins beside the numbered banks: 8-bit ports in the block at
0xB805C000, each with its input, output and direction (1 = output) in the
bytes +0, +1 and +2.  The S-HN boards (Rosvania S-HN4905, S-HN4907) have their
front panel there: the application's PAN_FD650K driver (S-HN4905: 0x80248AFC..)
moves SCL with bit 0 of 0xB805C055 and SDA with bit 2 of 0xB805C05D, and reads
SDA at 0xB805C05C.  The Neosat SX8888 HD, the Ferguson Ariva 53 and the Amiko Mira
WiFi have theirs on the same two pins.

The chips on GPIO pins (sim.gpio_callback, the front panel's decoder) know a
bank by its DO register in the older layout (tm1650_decoder.py), so they get
the two ports as one: GPIO 192..199 for the first, 200..207 for the second.
These numbers are the simulator's own.
"""
from tm1650_decoder import GPIO_BANK_6

PORTS = (0x5C054, 0x5C05C)
DI, DO, DIR = 0, 1, 2
FIRST_PIN = 192


class PortPins:
    """The ports' registers on `sim`: a store moves the pins of the panel, a
    read of an input pin is the panel's answer."""
    DO_OFFSET = GPIO_BANK_6[0]

    def __init__(self, sim):
        self.sim = sim
        for port in PORTS:
            sim._mmio_on('w', self._write, port, port + DIR)        # (a wider store may start at the input byte)
            sim._mmio_on('r', self._read, port + DI, port + DI)

    def reset(self):
        pass

    def _levels(self, register):
        """The pins as a word; register(offset) -> the byte there.  A pin left as an input is high."""
        word = 0xFFFFFFFF
        for n, port in enumerate(PORTS):
            low = register(port + DIR) & ~register(port + DO) & 0xFF
            word &= ~(low << 8 * n)
        return word

    def _write(self, uc, access, address, size, value, user_data):
        sim = self.sim
        if not sim.gpio_callback:
            return
        off = sim._mmio_offset(address)
        new = {off + i: value >> 8 * i & 0xFF for i in range(size)}
        sim.gpio_callback(self.DO_OFFSET, 4, self._levels(lambda o: new[o] if o in new else int(sim._mmio_view[o])))

    def _read(self, uc, access, address, size, value, user_data):
        """The input byte: an output pin at its DO bit, an input pin as the panel leaves it, else 0."""
        sim = self.sim
        port = sim._mmio_offset(address)
        view = sim._mmio_view
        n = PORTS.index(port)
        direction = int(view[port + DIR])
        driven = int(view[port + DO]) & direction
        answer = getattr(getattr(sim.gpio_callback, '__self__', None), 'di_override', None)
        di = answer(self.DO_OFFSET - 4, driven << 8 * n) >> 8 * n & 0xFF if answer is not None else driven
        view[port + DI] = di & ~direction & 0xFF | driven
