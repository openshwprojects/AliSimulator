"""
The transport demultiplexer (0xBFEF0000; the firmware's dmx_sonata.c): only
what its driver and the two decoders wait for.  No stream arrives, so the unit
is always idle; what the program itself puts into the decoders' stream buffers
(a still picture, a file from USB) counts.

  +714  bit 31 runs it; written 1: bit 16 a block taken out of the video buffer, bit 17 one put in,
        bit 20 one taken out of the audio buffer, bit 19 one put in (by the pattern: no program was seen to)
  +720  bit 30 the buffers' reset
  +724  their sizes, as in
  +758  their levels: bits 15..0 the video buffer's in 1 KB blocks, 30..16 the audio buffer's in 64 bytes
  +768  status: bits 6..2 busy, bit 1 stopped (the driver clears +714 bit 31 and waits for
        0 and 1 before it changes a channel or a filter)
"""
from chips.base import word_after_store
from montage import read32, reg, takes_effect, write32

CONTROL, RESET, SIZES = reg(0xBFEF0714), reg(0xBFEF0720), reg(0xBFEF0724)
LEVELS, STATUS = reg(0xBFEF0758), reg(0xBFEF0768)
VIDEO_OUT, VIDEO_IN, AUDIO_IN, AUDIO_OUT = 1 << 16, 1 << 17, 1 << 19, 1 << 20
PULSES = VIDEO_OUT | VIDEO_IN | AUDIO_IN | AUDIO_OUT
CLEAR = 1 << 30
STOPPED = 0x02


class Demux:
    def __init__(self, sim):
        self.sim = sim
        self.video = self.audio = 0
        self.wire(sim)

    def wire(self, core):
        core._mmio_on('w', lambda uc, access, address, size, value, user_data: STOPPED, STATUS, STATUS + 3)
        core._mmio_on('w', lambda uc, access, address, size, value, user_data: self._show(), LEVELS, LEVELS + 3)
        core._mmio_on('w', lambda *a: self._w_control(core, *a), CONTROL, CONTROL + 3)
        core._mmio_on('w', self._w_reset, RESET, RESET + 3)

    def reset(self):
        self.video = self.audio = 0
        write32(self.sim, STATUS, STOPPED)
        self._show()

    def _show(self):
        level = self.video | self.audio << 16
        write32(self.sim, LEVELS, level)
        return level

    def _w_control(self, core, uc, access, address, size, value, user_data):
        new = word_after_store(read32(self.sim, CONTROL), address, CONTROL, size, value) & 0xFFFFFFFF
        if new & PULSES and takes_effect(core, uc, 'dmxlevel', address, value):
            sizes = read32(self.sim, SIZES)
            self.video = max(0, min(self.video + bool(new & VIDEO_IN) - bool(new & VIDEO_OUT), sizes & 0xFFFF))
            self.audio = max(0, min(self.audio + bool(new & AUDIO_IN) - bool(new & AUDIO_OUT), sizes >> 16 & 0x7FFF))
            self._show()
        return new & ~PULSES if size == 4 else value

    def _w_reset(self, uc, access, address, size, value, user_data):
        if word_after_store(read32(self.sim, RESET), address, RESET, size, value) & CLEAR:
            self.video = self.audio = 0
            self._show()
