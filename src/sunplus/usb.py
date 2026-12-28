"""
The two USB hosts (EHCI) of groups 143 and 145, with nothing plugged in: they stop, start and
come out of a reset at once.  Their registers are the standard's, the operational ones 0x10 bytes in.
"""
from sunplus import grp, read32, write32

HOSTS = grp(143), grp(145)
CAPABILITIES = 0x01000010, 0x00000001           # version 1.0, 0x10 bytes; one port
COMMAND, STATUS, PORT = 0x10, 0x14, 0x54
RUN, RESET, HALTED = 0x01, 0x02, 0x1000
PORT_CHANGES = 0x2A              # a port's change bits: written 1, they go


class UsbHosts:
    def __init__(self, sim):
        self.sim = sim
        for host in HOSTS:
            sim._mmio_on('w', self._w_command, host + COMMAND, host + COMMAND + 3)
            sim._mmio_on('r', self._r_status, host + STATUS, host + STATUS + 3)
            sim._mmio_on('w', self._w_port, host + PORT, host + PORT + 3)

    def reset(self):
        for host in HOSTS:
            for n, value in enumerate(CAPABILITIES):
                write32(self.sim, host + 4 * n, value)

    def _w_command(self, uc, access, address, size, value, user_data):
        return value & ~RESET if not address & 3 else None

    def _w_port(self, uc, access, address, size, value, user_data):
        return value & ~PORT_CHANGES if not address & 3 else None

    def _r_status(self, uc, access, address, size, value, user_data):
        status = (address & 0x1FFFC)
        running = read32(self.sim, status - STATUS + COMMAND) & RUN
        write32(self.sim, status, read32(self.sim, status) & ~HALTED | (0 if running else HALTED))
