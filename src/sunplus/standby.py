"""
The box switched off.  To do that the firmware gives the I/O processor (iop.py) another program,
which keeps its power, and with bit 11 of the mailbox's first word has it take the power of
everything else.  What the program knows stands in its own memory:

  0F47..0F4C  the time: minute, hour, day, month, year (low byte, high byte); 0F54 the second
  0F4D..0F52  when to start by itself, the same without the second
  0F59..0F5E  up to six remotes that wake the box, the second byte of their address (or the first,
              with bit 5 of the mailbox), its first bit on top
  0F5F..0F64  the command of POWER on each of them, the same way

The Senator's has one remote, in the mailbox's bytes 2 (the address) and 3 (the command).

It shows the time and, but for the Senator's, looks at the front panel's keys: the Zipper's and
the StarTrack's take any for POWER, the Telezone's a certain one.  With bit 7 of byte 23 an FD650
is not given the time.

The interface is that of ali/standby.py.
"""
import re
from datetime import datetime, timedelta

SWITCH_OFF = 0x800                                  # in the mailbox's first word
WAITS = bytes((0xAD, 0xC1, 0x7F, 0x29, 0x08, 0xF0, 0xF9))       # the program's loop until that comes
TIME, SECOND, START, USERS, COMMANDS = 0xF47, 0xF54, 0xF4D, 0xF59, 0xF5F
HAS_LIST = bytes((0xDD, 0x59, 0x0F))                # CMP $0F59,X
READS_KEYS = bytes((0xC9, 0xFF, 0xF0, 0x04, 0x29, 0x40))        # an FD650's: not FF, and bit 6
ONE_KEY = re.compile(rb"\xC9(.)\xD0.\xF7", re.S)    # CMP #key, BNE, SMB7: "a key was it"
FIRST_BYTE = 0x20                                   # of the mailbox's byte 0
NO_CLOCK = 0x80
FONT = (0x3F, 0x06, 0x5B, 0x4F, 0x66, 0x6D, 0x7D, 0x07, 0x7F, 0x6F)
POINT = 0x80


def mirrored(byte):
    return int(f"{byte & 0xFF:08b}"[::-1], 2)


class Standby:
    def __init__(self, sim, iop):
        self.sim, self.iop = sim, iop
        self.reset()

    def reset(self):
        self.off = False                    # everything else has no power
        self.wake, self.why = False, ""     # ... and what came to switch it on again
        self.program, self._since, self._shown = b"", 0.0, None
        self.time = self.start = None

    def switch_off(self):
        sim, base = self.sim, self.iop.base()
        self.off, self._since, self._shown = True, sim._vtime(), None
        self.program = bytes(sim._ram_view[base:base + 0x1000])
        self.time, self.start = self._moment(TIME, self.program[SECOND]), self._moment(START)
        sim.log("[standby] the firmware switches the box off: POWER switches it on again")
        if sim._stop_reason is None:
            sim._stop_reason = 'off'
        sim._orig_emu_stop()

    def _moment(self, at, second=0):
        minute, hour, day, month, low, high = self.program[at:at + 6]
        try:
            return datetime(low | high << 8, month, day, hour, minute, second)
        except ValueError:
            return None

    def remotes(self):
        """[(the address byte that counts, command of POWER)] of the remotes that wake the box."""
        if HAS_LIST in self.program:
            pairs = zip(self.program[USERS:USERS + 6], self.program[COMMANDS:COMMANDS + 6])
        else:
            pairs = [(self.iop.byte(2), self.iop.byte(3))]
        return [(mirrored(user), mirrored(command)) for user, command in pairs if user or command]

    def keys(self):
        return []                           # (ali/ir_remote.py's codes: chips/sphe1506.py has the remotes)

    def kept(self):
        """What a box that is off keeps, for its next loadFile()."""
        return bytes(self.sim.rom_image), {}

    def _panel_key(self):
        """Whether the front panel has a key that wakes the box."""
        iop = self.iop
        if iop.scans_itself(self.program):
            pressed = bool(iop.keys)
            iop.keys.clear()
            return pressed
        if READS_KEYS not in self.program:
            return False
        key, only = iop.chip_key(), ONE_KEY.search(self.program)
        return bool(key) and (only is None or key == only.group(1)[0])

    def _show_clock(self, now):
        minute = (now.hour, now.minute)
        if minute == self._shown:
            return
        self._shown = minute
        digits = [FONT[n] for n in (now.hour // 10, now.hour % 10, now.minute // 10, now.minute % 10)]
        digits[1] |= POINT
        self.iop.show(digits, self.program)

    def listen(self):
        """run(), while the box is off: no picture, and only POWER counts, or the time."""
        remotes, frames, label = self.remotes(), self.iop.frames, None
        while frames:
            lo, hi, command, name = frames.popleft()
            user = hi
            if self.iop.byte(0) & FIRST_BYTE:
                user = lo if lo ^ hi == 0xFF else None
            if (user, command) in remotes:
                label = name or f"NEC {lo | hi << 8:04X}/{command:02X}"
        if self._panel_key():
            label = "the front panel's key"
        if self.time is not None:
            now = self.time + timedelta(seconds=self.sim._vtime() - self._since)
            if not self.iop.byte(23) & NO_CLOCK or self.iop.scans_itself(self.program):
                self._show_clock(now)
            if self.start is not None and self.time < self.start <= now:
                label = label or f"its timer, {self.start:%H:%M}"
        if label and not self.wake:
            self.wake, self.why = True, "POWER: on again"
            self.sim.log(f"[standby] {label}: on again")
