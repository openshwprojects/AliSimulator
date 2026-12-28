"""
The audio output (0xBFD40000): only its state at power-on.  +90 (bits 12..0) is
the number of channels, which the AV CPU's synchronisation divides by and insists
is two or more; it is written once a stream plays, but looked at before that.
"""
from montage import reg, write32

CHANNELS = reg(0xBFD40090)


class AudioOutput:
    def __init__(self, sim):
        self.sim = sim

    def reset(self):
        write32(self.sim, CHANNELS, 2)
