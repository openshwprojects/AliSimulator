"""
The PM ISP controller (RIU bank 0x0008, 0xBF001000): how MStar firmware sends
commands to the serial flash -- its ID, status, write enable, erase and page
program; reads go through the memory-mapped window at 0xBFC00000 (XIU) or the
BDMA instead.  As the Kronus U-Boot's flash driver uses it (registers at 4-byte
strides):

  0x00 PASSWORD   0xAAAA: ISP on, 0x5555: off
  0x01 COMMAND    a command byte: it starts a new chip-select frame (WREN, RDSR,
                  RDID; a command that takes an address -- the page program --
                  is followed by ADDR_H:ADDR_L's 24 bits)
  0x02 / 0x03 ADDR_L / ADDR_H  that address (bits 15..0, 23..16)
  0x04 WDATA      a byte within the frame (trigger mode: the erase / program
                  command, its address, the data)
  0x05 RDATA      the byte RDREQ clocked in
  0x08 CECLR      1: chip select released (the frame ends; erase / program take effect)
  0x0C RDREQ      1: clock one byte in
  0x15 / 0x16 / 0x17  read data / write data / write command ready (bit 0)
  0x2A TRIGGER    0x3333: one frame for the WDATA bytes that follow, 0x5555: done

The part is spi_flash.SerialFlash over the simulator's flash image; the model
is synchronous, so the ready bits always read set (ReadyBits: the C++ core
answers those polls itself), and the C++ core logs WDATA's bytes and hands them
over in bulk (sim.native_byte_log; U-Boot's two environment saves are 650,000
of them).
"""
from chips.base import ReadyBits
from mstar import read16, reg, takes_effect
from spi_flash import ADDR_CMDS, SerialFlash

BANK = 0x0008
COMMAND, ADDR_L, ADDR_H = reg(BANK, 0x01), reg(BANK, 0x02), reg(BANK, 0x03)
WDATA, RDATA = reg(BANK, 0x04), reg(BANK, 0x05)
CECLR, RDREQ, TRIGGER = reg(BANK, 0x08), reg(BANK, 0x0C), reg(BANK, 0x2A)
READY = {reg(BANK, r): 0x01 for r in (0x15, 0x16, 0x17)}


class IspController:
    def __init__(self, sim):
        self.sim = sim
        self.flash = SerialFlash(sim)
        self._selected = False
        sim._mmio_on('w', self._w_command, COMMAND, COMMAND)
        sim._mmio_on('w', self._w_wdata, WDATA, WDATA)
        sim._mmio_on('w', self._w_ceclr, CECLR, CECLR)
        sim._mmio_on('w', self._w_rdreq, RDREQ, RDREQ)
        sim._mmio_on('w', self._w_trigger, TRIGGER, TRIGGER)
        sim.native_byte_log(WDATA, self._wdata_bytes)     # (C++: WDATA's bytes in bulk)
        self.ready = ReadyBits(sim, READY)

    def reset(self):
        self._end()

    def _end(self):
        if self._selected:
            self.flash.deselect()
            self._selected = False

    def _begin(self):
        self.flash.select()
        self._selected = True

    def _w_command(self, uc, access, address, size, value, user_data):
        if not takes_effect(self.sim, uc, 'ispcmd', address, value):
            return
        self._end()
        self._begin()
        cmd = value & 0xFF
        self.flash.xfer(cmd)
        if cmd in ADDR_CMDS:
            addr = ((read16(self.sim, ADDR_H) & 0xFF) << 16) | read16(self.sim, ADDR_L)
            for shift in (16, 8, 0):
                self.flash.xfer((addr >> shift) & 0xFF)

    def _w_wdata(self, uc, access, address, size, value, user_data):
        if not takes_effect(self.sim, uc, 'ispwd', address, value):
            return
        if not self._selected:
            self._begin()
        self.flash.xfer(value & 0xFF)

    def _wdata_bytes(self, data):
        """WDATA's stores logged by the C++ core (sim.native_byte_log): an
        environment save's 64 KB sectors come here a few hundred bytes at a time."""
        if not self._selected:
            self._begin()
        self.flash.write(data)

    def _w_trigger(self, uc, access, address, size, value, user_data):
        if not takes_effect(self.sim, uc, 'isptrig', address, value):
            return
        if (value & 0xFFFF) == 0x3333:
            self._end()                 # (a new frame for the WDATA bytes)

    def _w_rdreq(self, uc, access, address, size, value, user_data):
        if not takes_effect(self.sim, uc, 'isprd', address, value):
            return
        if value & 1:
            byte = self.flash.xfer(0xFF) if self._selected else 0xFF
            self.sim._mmio_view[RDATA] = byte
            self.sim._mmio_view[RDATA + 1] = 0

    def _w_ceclr(self, uc, access, address, size, value, user_data):
        if not takes_effect(self.sim, uc, 'ispce', address, value):
            return
        if value & 1:
            self._end()
