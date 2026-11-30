"""
The MStar audio processor's (MAD) two DSPs, as far as the Kronus application's
start-up needs them: the decoder DSP and the sound-effect DSP each take a
command byte from the host and answer in an acknowledge register, which the
HAL polls 1 ms apart -- for minutes of emulated time when nothing answers
("[HAL_AUDIO_Alg2ReloadCode] DSP Reload timeOut1": 2 s, then 3 s for the
other DSP, 7 to 15 s of the boot).  The registers, at the audio block's RIU
byte addresses (bank 0x112D):

  DSP1 (decoder)       command 0x112D9C bits 15:8, acknowledge 0x112DBE
  DSP2 (sound effects) command 0x112DDC bits 15:8, acknowledge 0x112DFE

The DSPs' firmware is not run; each command is acknowledged at once with
what the HAL waits for after it (ACK): 0x33 after a code-reload start (0xF0 /
0xF4), 0x77 after a reload's end (0xF1 / 0xF5).  Other commands read back.

The HAL loads the DSPs' code word by word through their IDMA ports: it sets
bit 3 (write) or bit 4 (read) of 0x112A00 (DSP1) / 0x112A80 (DSP2) and waits
-- 1 ms per poll, up to 50 / 200 polls a word -- for the bit to clear.  Those
bits clear as they are set (IDMA_BUSY): the transfer is done at once.
"""
from mstar import riu_offset

DSPS = ((riu_offset(0x112D9D), riu_offset(0x112DBE)),     # (command byte, acknowledge byte)
        (riu_offset(0x112DDD), riu_offset(0x112DFE)))
ACK = {0xF0: 0x33, 0xF4: 0x33, 0xF1: 0x77, 0xF5: 0x77}
IDMA = (riu_offset(0x112A00), riu_offset(0x112A80))       # the IDMA control bytes
IDMA_BUSY = 0x18


class AudioDsps:
    def __init__(self, sim):
        self.sim = sim
        self.commands = 0
        for cmd, _ack in DSPS:
            sim._mmio_on('w', self._w_command, cmd - 1, cmd)     # (a halfword store at the word, or the byte)
        for ctl in IDMA:
            sim._mmio_on('w', self._w_idma, ctl, ctl)

    def reset(self):
        self.commands = 0

    def _w_idma(self, uc, access, address, size, value, user_data):
        return value & ~IDMA_BUSY

    def _w_command(self, uc, access, address, size, value, user_data):
        off = address & 0xFFFFFF
        for cmd_off, ack_off in DSPS:
            if off == cmd_off:
                cmd = value & 0xFF
            elif off == cmd_off - 1 and size >= 2:
                cmd = (value >> 8) & 0xFF
            else:
                continue
            self.commands += 1
            self.sim._mmio_view[ack_off] = ACK.get(cmd, cmd)
