"""The console UART (0xBFF00000): +8 data, +C status (bit 6: transmitter idle)."""
from montage import reg, write32

BASE = reg(0xBFF00000)
DATA, STATUS = BASE + 0x08, BASE + 0x0C
TX_IDLE = 0x40


class Uart:
    def __init__(self, sim):
        self.sim = sim
        sim._mmio_on('w', self._w_data, DATA, DATA + 3)
        sim._mmio_on('r', self._r_status, STATUS, STATUS + 3)

    def reset(self):
        write32(self.sim, STATUS, TX_IDLE)

    def _w_data(self, uc, access, address, size, value, user_data):
        sim = self.sim
        if (address & 0xFFFFFF) != DATA:
            return
        sim._device_access(uc)
        if sim._dev_replay_of(uc, 'thr', address, value) is None:
            sim._uart_log(value & 0xFF)
            sim._dev_note(uc, 'thr', address, value)

    def _r_status(self, uc, access, address, size, value, user_data):
        self.sim._mmio_view[STATUS] |= TX_IDLE
