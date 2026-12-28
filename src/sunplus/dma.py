"""
The block mover, group 26 (the firmwares' GL_Dma...): copies or fills memory at once.

  +1  bits 1..0: 0 fills, anything else copies; bit 8 starts it, 0 again when it is done
  +2  how many bytes
  +3  from, +4 to, physical addresses
  +5  why it interrupts: bit 0 done, others for errors; writing ones clears
  +6  which of them do
  +7  what to fill with, the bytes the other way round than in memory
"""
from sunplus import ONCHIP_PHYS, ONCHIP_SIZE, grp, read32, write32, takes_effect
from sunplus.intc import CB_DMA

CONTROL, SIZE, SOURCE, TARGET, STATUS, ENABLE, FILL = (grp(26, n) for n in range(1, 8))
START, KIND = 0x100, 3
DONE = 1


class Dma:
    def __init__(self, sim, intc):
        self.sim, self.intc = sim, intc
        self.moves = 0
        self.failed = []                    # what could not be done: (kind, source, target, size)
        sim._mmio_on('w', self._w_control, CONTROL, CONTROL + 3)
        sim._mmio_on('w', self._w_status, STATUS, STATUS + 3)

    def reset(self):
        self.moves = 0
        self.failed.clear()

    def _memory(self, address, size):
        """The memory at a physical address, or None."""
        address &= 0x1FFFFFFF
        if address + size <= self.sim.ram_size:
            return self.sim._ram_view[address:address + size]
        if ONCHIP_PHYS <= address and address + size <= ONCHIP_PHYS + ONCHIP_SIZE:
            onchip = memoryview(self.sim.chip.onchip).cast('B')
            return onchip[address - ONCHIP_PHYS:address - ONCHIP_PHYS + size]
        return None

    def _w_status(self, uc, access, address, size, value, user_data):
        return read32(self.sim, STATUS) & ~value

    def _w_control(self, uc, access, address, size, value, user_data):
        if not value & START:
            return None
        sim = self.sim
        if takes_effect(sim, uc, 'w', address, value):
            kind, size, source, target = value & KIND, *(read32(sim, at) for at in (SIZE, SOURCE, TARGET))
            to, data = self._memory(target, size), None
            if kind:
                data = self._memory(source, size)
            elif size % 4 == 0:
                data = read32(sim, FILL).to_bytes(4, "big") * (size // 4)
            if to is None or data is None:
                self.failed.append((kind, source, target, size))
            else:
                to[:] = bytes(data)
            self.moves += 1
            write32(sim, STATUS, read32(sim, STATUS) | DONE)
            if read32(sim, ENABLE) & DONE:
                self.intc.pulse(CB_DMA)
        return value & ~START
