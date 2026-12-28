"""
The unit of group 27 that unscrambles a routine in the on-chip RAM, which the firmware then calls:
+17 where the routine is, +18 / +16 start it.

The Senator 9900 asks such a routine whether its chip may have Ethernet.  What it does with the
chip's fuses to answer is the makers' business: it is not run here, the answer is no (0), and the
firmware goes on without a network ("Not Support network!!").
"""
from sunplus import LOADER_RAM, ONCHIP_PHYS, grp, read32, takes_effect

GO, ADDRESS = grp(27, 16), grp(27, 17)
REFUSE = (0x27BD0004, 0x03E00008, 0x00001025)       # addiu sp, sp, 4 (what its caller saved); jr ra; move v0, zero


class Unscrambler:
    def __init__(self, sim):
        self.sim = sim
        self.refused = 0
        sim._mmio_on('w', self._w_go, GO, GO + 3)

    def reset(self):
        self.refused = 0

    def _w_go(self, uc, access, address, size, value, user_data):
        at = read32(self.sim, ADDRESS) & 0x1FFFFFFF
        if ONCHIP_PHYS <= at < ONCHIP_PHYS + LOADER_RAM and takes_effect(self.sim, uc, 'w', address, value):
            self.refused += 1
            self.sim.poke(0xA0000000 | at, b"".join(word.to_bytes(4, "little") for word in REFUSE))
