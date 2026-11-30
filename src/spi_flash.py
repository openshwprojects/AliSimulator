"""
A serial NOR flash as its SPI pins see it: chip select, then bytes clocked in
and out one at a time.  Controllers that shift single bytes (the MStar PM ISP
controller, mstar/isp.py) drive the part through this; ALi's controller, which
puts whole commands on the memory-mapped flash window, has its own front end
in simulator.py.  What a command does to the part -- the ID and status reads,
WREN / WRDI, WRSR, erase, page program -- is the simulator's one model of it
(sim._spi_command_response, sim._spi_execute), so both front ends agree.
"""

# commands followed by a 24-bit address
ADDR_CMDS = frozenset((0x03, 0x0B, 0x3B, 0x6B, 0xBB, 0xEB, 0x02, 0x32, 0xAD, 0x20, 0x52, 0xD8, 0x90))
_READS = frozenset((0x03, 0x0B, 0x3B, 0x6B, 0xBB, 0xEB))
_DUMMY = {0x0B: 1, 0x3B: 1, 0x6B: 1, 0xBB: 1, 0xEB: 3}    # dummy bytes after the address
_PROGRAMS = frozenset((0x02, 0x32, 0xAD))
_ERASES = frozenset((0x20, 0x52, 0xD8, 0x60, 0xC7))


class SerialFlash:
    """The simulator's flash image behind a byte-wide SPI port: select(),
    xfer(byte) -> byte, deselect() (where a program / erase / WRSR takes effect)."""

    def __init__(self, sim, log=None):
        self.sim = sim
        self.log = log
        self.commands = 0
        self.deselect()

    def select(self):
        self._cmd = None

    def deselect(self):
        cmd = getattr(self, "_cmd", None)
        if cmd is not None:
            if cmd in _PROGRAMS and self._data:
                self._apply(cmd, self._addr, bytes(self._data))
            elif cmd in _ERASES and (cmd in (0x60, 0xC7) or self._nad == 3):
                self._apply(cmd, self._addr, b"")
            elif cmd == 0x01 and self._data:
                self.sim._spi_execute(cmd, 0, bytes(self._data))
            elif cmd in (0x06, 0x04):
                self.sim._spi_execute(cmd, 0, b"")
        self._cmd = None
        self._addr = 0
        self._nad = 0               # address bytes received
        self._dummy = 0
        self._data = bytearray()
        self._resp = []
        self._ri = 0

    def _apply(self, cmd, off, data):
        sim = self.sim
        sim._spi_execute(cmd, off, data)
        if cmd in _ERASES:
            return                  # (sim._flash_erase updated the mapped flash too)
        n = len(data)
        size = sim.rom_size                 # programmed bytes: the mapped flash shows them at once
        o = off % size
        img = sim.rom_image
        sim._rom_write(o, img[o:o + n] if o + n <= size else img[o:] + img[:o + n - size])
        if self.log:
            self.log(f"[SPI] program 0x{off:06X} +{n}")

    def write(self, data):
        """Clock bytes in, what comes back unread (a controller's write FIFO):
        a page program's data in one piece."""
        for i, byte in enumerate(data):
            if self._cmd in _PROGRAMS and self._nad == 3 and not self._dummy:
                self._data += data[i:]
                return
            self.xfer(byte)

    def xfer(self, byte):
        """Clock one byte in; the byte the part drives meanwhile comes back."""
        byte &= 0xFF
        sim = self.sim
        if self._cmd is None:
            self._cmd = byte
            self.commands += 1
            self._resp = sim._spi_command_response(byte)
            self._ri = 0
            self._dummy = _DUMMY.get(byte, 0)
            return 0xFF
        cmd = self._cmd
        if cmd in ADDR_CMDS and self._nad < 3:
            self._addr = ((self._addr << 8) | byte) & 0xFFFFFF
            self._nad += 1
            if cmd == 0x90 and self._nad == 3:
                self._resp = sim._spi_command_response(0x90)
            return 0xFF
        if self._dummy:
            self._dummy -= 1
            return 0xFF
        if cmd in _READS:
            o = self._addr % sim.rom_size
            self._addr += 1
            return sim.rom_image[o]
        if cmd in _PROGRAMS:
            self._data.append(byte)
            return 0xFF
        if cmd == 0x01:
            self._data.append(byte)
            return 0xFF
        if self._resp:
            v = self._resp[self._ri % len(self._resp)]
            self._ri += 1
            return v & 0xFF
        return 0xFF
