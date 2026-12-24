"""
The standby controllers of the ALi chips: a part of the chip that keeps its power
while the box is off, takes the main processor's power away and gives it back when
POWER is pressed on the remote.  The box then starts as after plugging it in, but
for the controller's own part, which had power all the time.  Two generations:

The PMU of the M3606 and its sisters (M3801 family; the SDK's pmu_m36_en()), at
0xB8018D00.  The firmware writes the key when it starts:

  0xB8018D00      bits 6 and 7 set: switch the box off
  0xB8018D34      the key as a frame: the leader, then a byte per bit of the
                  remote's 32-bit code, 0x10 for a one (it starts as 0x60DF708F)
  0xB8018DB0      the time until a timed start

Since the M3503 and S3602F an 8051 core (their messages call it "MCU").  To switch
the box off the application copies the controller's program into its memory (12 to
14 KB), tells it a key of the remote, lets it run and leaves it the power switch.
Besides that key it wakes the box for those its program knows itself (on some boxes
POWER is only there).  A main processor that is still there after 0.2 to 0.8 s says
"MCU boot fail, and it will try once again" and starts over, for ever, deaf to the
remote.  Its registers as the main processor sees them (from 0xB8050000 the
controller's external data memory, its program in the first 16 KB):

  0xB8000084      bit 25: holds the controller in reset
  0xB8053FB0      its answers: the bytes 0 1 2 3 once its program runs, "INIT" at
                  0xB8053FB8 once it has the switch (the Amiko T58 waits for them)
  0xB8053FC0      up to eight keys that wake the box, on the C3503 (GTMedia V9 Prime)
  0xB805D100      bit 0: does not start when its reset ends
  0xB805D200      a key that wakes the box: the remote's 32-bit code (0x40BF708F)
  0xB805D204      the time of the day and of a timed start, up to 0xB805D20F
  0xB805D210      bit 0: the controller has the power switch

The model does not run that program: it gives its answers, and has the box off
until a key comes.  What else the controllers do -- the clock on the front panel,
the panel's own buttons, the timed start -- is missing.  A box that is off is
started again by its owner: a new simulator whose loadFile() is given kept().

A firmware that restarts its box (the SRT 8115 when POWER is to end its standby,
others after a factory reset or an update) sets the chip's watchdog (watchdog.py) to
go off within milliseconds and waits for that in an endless loop.  That is a box
switched off and at once on again.

Some boxes have the switch outside the chip, in a microcontroller on the front panel
(panel_mcu.py, panel_serial.py): it calls switch_off().
"""
import re

# How a controller program has the codes of the keys it wakes the box for: as bytes
# it stores one after the other (MOV A,#x; MOVX @DPTR,A; INC DPTR: Globo HD-XS2), as
# a number in the registers R7 to R4 (R265 Lite), as a table between marks (ESR-250);
# or as a table without any, high byte first (the Edision 1515 builds, 25 remotes)
STORED = re.compile(rb"(?:\x74.\xF0\xA3){3,}\x74.\xF0", re.S)
NUMBER = re.compile(rb"\x7F(.)\x7E(.)\x7D(.)\x7C(.)", re.S)
TABLE = re.compile(rb"\xF0\x0D\xBE\xEF((?:....)+?)\xFE\xED\xBA\xB0", re.S)


def _unmarked_table(program):
    """The codes of a table without marks, low byte first: at least three in a row,
    each with a command and its complement at its end.  Read two bytes further, the
    codes of standard addresses look like some as well: there are fewer of those."""
    import numpy as np
    b = np.frombuffer(program, np.uint8)
    code = b[2:-1] ^ b[3:] == 0xFF
    at = np.flatnonzero(code[:-8] & code[4:-4] & code[8:])
    return [program[i:i + 12][::-1] for i in at[at % 4 == np.bincount(at % 4).argmax()].tolist()] if len(at) else []


class StandbyController:
    # Offsets in the device window.  What keeps its power (at 0x18D00 the C3505 has an I2C master instead):
    PMU, CORE = slice(0x18D00, 0x18F00), slice(0x50000, 0x60000)
    FRAME, PMU_SWITCH = slice(0x18D35, 0x18D55), 0x18D00
    PROGRAM, KEYS = slice(0x50000, 0x53E00), slice(0x53FC0, 0x53FE0)
    RESET, IN_RESET = 0x84, 1 << 25
    RUNS, DONE = 0x53FB0, 0x53FB8
    STOP, KEY, SWITCH = 0x5D100, 0x5D200, 0x5D210
    # The watchdog: its counter (up to an overflow) and control byte, and from where on it is a restart; the
    # boxes' real watchdogs start seconds before the overflow, one that guards new memory settings 0.4 s
    DOG, DOG_RESETS, DOG_RUNS, AT_ONCE = 0x18500, 0x60, 0x04, 0xFFFFF000

    def __init__(self, sim):
        self.sim = sim
        self.off = False                # the main processor has no power
        self.wake = False               # ... and POWER came: switch it on again
        self.why = ""                   # ... or what else did it
        self.told = []                  # the keys of who has switched it off, if that knows them
        self._forgot = False            # ... and its other devices have lost their registers
        sim._mmio_on('w', self._write_pmu, self.PMU_SWITCH, self.PMU_SWITCH)
        sim._mmio_on('w', self._write_reset, self.RESET, self.RESET + 3)
        sim._mmio_on('w', self._write_switch, self.SWITCH, self.SWITCH)
        sim._mmio_on('w', self._write_dog, self.DOG, self.DOG + 7)

    def reset(self):
        """The state of a box just plugged in."""
        self.off = self.wake = self._forgot = False
        self.why, self.told = "", []
        for at, data in self._parts().items():
            self.sim._mmio_view[at:at + len(data)] = bytes(len(data))

    def _parts(self):
        """{offset: contents} of the registers and memory that keep their power."""
        view = self.sim._mmio_view
        return {part.start: bytes(view[part]) for part in ([self.PMU, self.CORE] if self._frame() else [self.CORE])}

    def _frame(self):
        """The code whose bits the PMU has, 0 if it has none."""
        bits = bytes(self.sim._mmio_view[self.FRAME])
        return 0 if bits.strip(b"\x00\x10") else int(bits.hex()[::2], 2)

    def keys(self):
        """The remote's codes that wake the box: those the firmware has named, those in
        the controller's program, those switch_off() was told; [] before any of that."""
        view = self.sim._mmio_view
        program = bytes(view[self.PROGRAM])
        found = [self._frame().to_bytes(4, "little"), bytes(view[self.KEY:self.KEY + 4]), bytes(view[self.KEYS]),
                 *(m[0][1::4] for m in STORED.finditer(program)),
                 *(b"".join(m.groups()) for m in NUMBER.finditer(program)), *(m[1] for m in TABLE.finditer(program)),
                 *_unmarked_table(program)]
        codes = [int.from_bytes(b[i:i + 4], "little") for b in found for i in range(0, len(b) - 3, 4)]
        return [c for c in dict.fromkeys(self.told + codes) if (c ^ c >> 8) & 0xFF == 0xFF]     # a command and its complement

    def kept(self):
        """What a box that is off keeps, for its next loadFile(): the flash as its
        firmware left it, and the controller's part of the chip."""
        return bytes(self.sim.rom_image), self._parts()

    def switch_off(self, by="the standby controller", keys=(), restart=False):
        """The main processor's power is gone, to come back at once (`restart`) or at a key
        of the remote: keys(), with the codes in `keys`."""
        sim = self.sim
        self.off, self.told = True, list(keys)
        if restart:
            self.wake, self.why = True, "the firmware restarted the box"
        sim.log("[standby] " + (self.why or f"{by} switches the box off: POWER switches it on again"))
        if sim._stop_reason is None:
            sim._stop_reason = 'off'
        sim._orig_emu_stop()

    def _write_pmu(self, uc, access, address, size, value, user_data):
        if value & 0xC0 == 0xC0 and not self.off and self._frame():
            self.switch_off()

    def _runs(self, reset):
        view = self.sim._mmio_view
        return not reset & self.IN_RESET and not view[self.STOP] & 1 and any(view[self.PROGRAM][:16])

    def _write_reset(self, uc, access, address, size, value, user_data):
        view, shift = self.sim._mmio_view, 8 * (address - self.RESET & 3)
        old = int.from_bytes(view[self.RESET:self.RESET + 4], "little")
        new = old & ~((1 << 8 * size) - 1 << shift) | value << shift
        if old & self.IN_RESET and self._runs(new):
            view[self.RUNS:self.RUNS + 4], view[self.DONE:self.DONE + 4] = bytes(range(4)), b"INIT"

    def _write_switch(self, uc, access, address, size, value, user_data):
        reset = int.from_bytes(self.sim._mmio_view[self.RESET:self.RESET + 4], "little")
        if value & 1 and not self.off and self._runs(reset):
            self.switch_off()

    def _write_dog(self, uc, access, address, size, value, user_data):
        at = (address & 0xFFFFFF) - self.DOG
        dog = bytearray(self.sim._mmio_view[self.DOG:self.DOG + 12])
        dog[at:at + size] = (value & (1 << 8 * size) - 1).to_bytes(size, "little")
        if dog[4] & self.DOG_RESETS and dog[4] & self.DOG_RUNS and int.from_bytes(dog[:4], "little") >= self.AT_ONCE \
                and not self.off and getattr(self.sim, "watchdog", None) is None:      # (attach_watchdog() only counts)
            self.switch_off(restart=True)

    def listen(self):
        """run(), while the box is off: its other devices have lost their registers
        (no picture), and of the remote's keys only POWER counts."""
        from ali import ir_remote
        view, frames, keys = self.sim._mmio_view, self.sim._irc_frames, self.keys()
        if not self._forgot:
            self._forgot = True
            parts = self._parts()
            view[:] = bytes(len(view))
            for at, data in parts.items():
                view[at:at + len(data)] = data
        while frames:
            address, command, address_hi, label = frames.popleft()
            if ir_remote.frame_code(address, command, address_hi) in keys and not self.wake:
                self.wake, self.why = True, "POWER: on again"
                self.sim.log(f"[standby] {label}: on again")
