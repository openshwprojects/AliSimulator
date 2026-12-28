"""
The serial flash controller, register group 22.  Reading goes through the memory window
(0x18000000); every other command goes through here:

  +2       bits 15..8 the flash's own command, bit 7 starts it and stays set until it is
           done, bit 5 the data goes to the flash, bits 4..2 how many bytes of it the data
           registers hold, bits 1..0 how many address bytes follow the command
  +3/+4    the address: low 16 bits, high 8
  +5/+6    the data, low half word first
  +7       the status byte of the last RDSR
  +17      bit 10: the data goes through the FIFO, bits 8..0 its bytes (0: 512)
  +18      the FIFO, a half word at a time

What a command does to the flash is spi_flash.SerialFlash's business.
"""
from spi_flash import SerialFlash
from sunplus import grp, read32, write32, takes_effect

COMMAND, ADDRESS, DATA, STATUS, COUNT, FIFO = (grp(22, i) for i in (2, 3, 5, 7, 17, 18))
START, TO_FLASH, USE_FIFO, RDSR, READ_ID = 0x80, 0x20, 0x400, 0x05, 0x90


class SpiController:
    def __init__(self, sim):
        self.sim = sim
        self.flash = SerialFlash(sim)
        sim._mmio_on('w', self._w_command, COMMAND, COMMAND + 3)
        sim._mmio_on('w', self._w_fifo, FIFO, FIFO + 3)
        sim._mmio_on('r', self._r_fifo, FIFO, FIFO + 3)
        self.reset()

    def reset(self):
        self.flash.deselect()
        self._missing = 0                   # bytes that the FIFO still waits for
        self._read = b""                    # bytes read that it still holds

    def _w_command(self, uc, access, address, size, value, user_data):
        sim = self.sim
        if not value & START:
            return None
        if not takes_effect(sim, uc, 'w', address, value):
            return value if self._missing else value & ~START
        flash, opcode, length = self.flash, value >> 8 & 0xFF, value >> 2 & 7
        count = read32(sim, COUNT)
        through_fifo = (count & 0x1FF or 0x200) if count & USE_FIFO else 0
        self.reset()
        flash.select()
        flash.xfer(opcode)
        where = read32(sim, ADDRESS) & 0xFFFF | (read32(sim, ADDRESS + 4) & 0xFF) << 16
        for i in reversed(range(value & 3)):
            flash.xfer(where >> 8 * i)
        if value & TO_FLASH:
            data = read32(sim, DATA) & 0xFFFF | read32(sim, DATA + 4) << 16
            for i in range(length):
                flash.xfer(data >> 8 * i)
            self._missing = through_fifo
            if through_fifo:
                return value                # (busy until the FIFO has had them all)
        else:
            if opcode == READ_ID:           # (the maker and the part, one below the JEDEC capacity byte)
                part = (sim._spi_jedec_id[0], sim._spi_jedec_id[2] - 1)
                data = int.from_bytes(bytes(part[i & 1] for i in range(length)), "little")
            else:
                data = int.from_bytes(bytes(flash.xfer(0) for _ in range(length)), "little")
            if length:
                write32(sim, DATA, data & 0xFFFF)
                write32(sim, DATA + 4, data >> 16 & 0xFFFF)
                if opcode == RDSR:
                    write32(sim, STATUS, data & 0xFF)
            self._read = bytes(flash.xfer(0) for _ in range(through_fifo))
        flash.deselect()
        return value & ~START

    def _w_fifo(self, uc, access, address, size, value, user_data):
        if not self._missing or not takes_effect(self.sim, uc, 'w', address, value):
            return
        n = min(self._missing, 2)
        self.flash.write((value & 0xFFFF).to_bytes(2, "little")[:n])
        self._missing -= n
        if not self._missing:
            self.flash.deselect()
            write32(self.sim, COMMAND, read32(self.sim, COMMAND) & ~START)

    def _r_fifo(self, uc, access, address, size, value, user_data):
        if takes_effect(self.sim, uc, 'r', address, 0):
            write32(self.sim, FIFO, int.from_bytes(self._read[:2], "little"))
            self._read = self._read[2:]
