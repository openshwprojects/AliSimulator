"""
The serial flash controller (0xBFE80000; the firmware's charsto_sonata.c),
beside the read-through window at 0x10000000:

  +00  command: the opcode in bits 31..24, the address in 23..0
  +04 / +08  up to eight data bytes, the first in +04's low byte
  +18 / +1C  up to eight bytes sent between the address and the data: a read's dummy bytes
             (written 0), or the first bytes of a page program of more than eight
  +0C  bit 31 starts it; bits 23..16 the number of data bytes, bit 24 set when they go to
       the flash; bits 11..8 the number of +18 / +1C bytes, bit 0 an address phase, the other low bits
       the number of data lines
"""
from montage import read32, reg, write32
from spi_flash import SerialFlash, _DUMMY

BASE = reg(0xBFE80000)
COMMAND, DATA, GO, BETWEEN = BASE, BASE + 0x04, BASE + 0x0C, BASE + 0x18
START, TO_FLASH, ADDRESS = 0x80000000, 0x01000000, 0x01


class SpiController:
    def __init__(self, sim):
        self.sim = sim
        self.flash = SerialFlash(sim)
        sim._mmio_on('w', self._w_go, GO, GO)

    def reset(self):
        self.flash.deselect()

    def _w_go(self, uc, access, address, size, value, user_data):
        sim = self.sim
        if size != 4 or not value & START:
            return
        sim._device_access(uc)
        if sim._dev_replay_of(uc, 'spigo', address, value) is not None:
            return
        sim._dev_note(uc, 'spigo', address, value)
        command, n, flash = read32(sim, COMMAND), min(value >> 16 & 0xFF, 8), self.flash
        op = command >> 24
        flash.select()
        flash.xfer(op)
        if value & ADDRESS:
            for shift in (16, 8, 0):
                flash.xfer(command >> shift & 0xFF)
            if not value & TO_FLASH:
                flash.write(bytes(_DUMMY.get(op, 0)))
        if value & TO_FLASH:
            first = min(value >> 8 & 0xF, 8)
            flash.write(bytes(sim._mmio_view[BETWEEN:BETWEEN + first]) + bytes(sim._mmio_view[DATA:DATA + n]))
        elif n:
            sim._mmio_view[DATA:DATA + 8] = bytes(flash.xfer(0xFF) for _ in range(n)).ljust(8, b"\0")
        flash.deselect()
