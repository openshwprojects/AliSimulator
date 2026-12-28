"""The console UART, group 18: +0 data, +1 status (bit 0: room to send, bit 1: a byte came, bit 6: all sent)."""
from sunplus import grp, write32

DATA, STATUS = grp(18, 0), grp(18, 1)
TX_ROOM, RX_READY, TX_IDLE = 0x01, 0x02, 0x40


class Uart:
    def __init__(self, sim):
        self.sim = sim
        self.received = []
        sim._mmio_on('w', self._w_data, DATA, DATA + 3)
        sim._mmio_on('r', self._r_data, DATA, DATA + 3)
        sim._mmio_on('r', self._r_status, STATUS, STATUS + 3)

    def reset(self):
        self.received = []
        write32(self.sim, STATUS, TX_ROOM | TX_IDLE)

    def _w_data(self, uc, access, address, size, value, user_data):
        sim = self.sim
        if (address & 0x1FFFF) != DATA:
            return
        sim._device_access(uc)
        if sim._dev_replay_of(uc, 'thr', address, value) is None:
            sim._uart_log(value & 0xFF)
            sim._dev_note(uc, 'thr', address, value)

    def _r_data(self, uc, access, address, size, value, user_data):
        write32(self.sim, DATA, self.received.pop(0) if self.received else 0)

    def _r_status(self, uc, access, address, size, value, user_data):
        write32(self.sim, STATUS, TX_ROOM | TX_IDLE | (RX_READY if self.received else 0))
