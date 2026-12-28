"""
The standby CPU: a small core in the part of the chip that keeps its power (its
registers from 0xBFEDC000).  To switch the box off the firmware tells it the time and
the keys that wake the box, then cuts the power of everything else (gpio / power
registers 0xBFD70014 = 1, 0xBFD70018 = 0) and stops in an endless loop:

  +18  the time of the day: hour, minute, then the minutes of a timed start (hour, minute)
  +1C  byte 0 the command of the first remote's POWER, 1 the front panel's key,
       2 the second remote's POWER; byte 3 flags
  +60  the commands of the next remotes' POWER, a byte each
  +66  the user codes of all those remotes, 16 bits each, 0 for none

What it shows on the front panel meanwhile (the clock) and the timed start are missing.
The interface is that of ali/standby.py.  The firmwares start from there as from the
plug: they never ask for it.
"""
from montage import reg

BLOCK, POWER = reg(0xBFEDC000), reg(0xBFD70018)
PANEL_KEY = BLOCK + 0x1D


class StandbyCpu:
    def __init__(self, sim, ir, panel):
        self.sim, self.ir, self.panel = sim, ir, panel
        self.off = False                # everything else has no power
        self.wake, self.why = False, ""     # ... and what came to switch it on again
        sim._mmio_on('w', self._w_power, POWER, POWER + 3)

    def reset(self):
        self.off, self.wake, self.why = False, False, ""

    def remotes(self):
        """[(user code, command of POWER)] of the remotes that wake the box."""
        v = self.sim._mmio_view
        commands = [v[BLOCK + 0x1C], v[BLOCK + 0x1E], *v[BLOCK + 0x60:BLOCK + 0x66]]
        users = [v[at] | v[at + 1] << 8 for at in range(BLOCK + 0x66, BLOCK + 0x74, 2)]
        return [(user, command) for user, command in zip(users, commands) if user]

    def keys(self):
        """The remotes' codes that wake the box, as ali/ir_remote.py has them."""
        from ali import ir_remote
        return list(dict.fromkeys(ir_remote.frame_code(u & 0xFF, c, u >> 8) for u, c in self.remotes()))

    def kept(self):
        """What a box that is off keeps, for its next loadFile()."""
        return bytes(self.sim.rom_image), {}

    def _w_power(self, uc, access, address, size, value, user_data):
        sim = self.sim
        if value or self.off:
            return
        self.off = True
        sim.log("[standby] the firmware switches the box off: POWER switches it on again")
        if sim._stop_reason is None:
            sim._stop_reason = 'off'
        sim._orig_emu_stop()

    def listen(self):
        """run(), while the box is off: no picture, and only POWER counts."""
        self.sim.montage_display.power_off()
        remotes, label = self.remotes(), None
        while self.ir.frames:
            lo, hi, command, name = self.ir.frames.popleft()
            if (lo | hi << 8, command) in remotes:
                label = name or f"NEC {lo | hi << 8:04X}/{command:02X}"
        while self.panel.keys:
            if self.panel.keys.pop(0)[0] == self.sim._mmio_view[PANEL_KEY]:
                label = "the front panel's POWER"
        if label and not self.wake:
            self.wake, self.why = True, "POWER: on again"
            self.sim.log(f"[standby] {label}: on again")
