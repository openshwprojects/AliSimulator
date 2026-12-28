"""
The I/O processor (IOP): a 65C02 that runs a 4 KB program out of the main memory and
looks after the remote, the front panel, HDMI CEC and a software I2C bus, also while the
rest of the chip has no power.  Register group 8:

  +0       bit 0 stops it
  +8..+19  the mailbox, 12 half words; the IOP has them as the bytes 0 to 23 (at 0x7FC0)
  +20/+21  where its memory is: low half, high half (with 1 in the top digit)

Group 0 +16 bit 4 resets it, the mailbox too.

Not its program is run here but what all of them do with the mailbox (they differ from box
to box, their mailbox hardly does; tests/test_sunplus_iop.py runs the real ones on a 65C02
and compares):

  +8       bits 15..12 a command, cleared when it is done:
             1  the panel's key: 1 in byte 4 and the key in byte 5, once
             2  the panel, byte 2 bits 5..4: 0 a write to its chip (byte 5 which register,
                byte 4 the data), 1 / 2 looks for keys / does not, 3 byte 4 looks in a row
                must agree
             7 / 8  an I2C message to / from the chip at byte 17: byte 20 bit 0 with an
                address in it (byte 18; 19 and 18 with bit 1; 4, 19 and 18 with bit 3); the
                data go through byte 16, one each time byte 21 bit 1 goes from set (the
                IOP's) to clear (the MIPS's); its bits 4 (to) and 5 (from) say that there
                are more, bit 0 that nobody answered
             A  which pins I2C has
             E / F  the keys on pins of the chip: set them up / which are pressed
           bit 9 at the start: add up the bytes from +9 to +10 and give the sum in +9 / +10,
           then bit 10 says that it is done
  bytes 10..13  the remote (NEC): the command, flags, the address's second and first byte,
           each with its first bit on top.  Flags: bit 7 new (the MIPS clears it), 6 a repeat,
           5 the one before was not taken, 3 let go, 4 gives the command's complement
           instead, unchecked, 2..0 how many repeats not to mention
  byte 22  bit 7: stop for good; bit 6 answers
  byte 23  why it interrupts: bit 0 the remote, 1 CEC, 2 a key of the panel, 5 one on a pin

The Zipper's program scans four digits and eight keys itself instead of asking a chip: byte
2 is which digit, 1 is the only key there is.

A second program takes over when the box is switched off (standby.py): after its sum it says
once more, with bit 10 of +8, that it is there, and with bit 11 it takes the power away.
"""
from collections import deque

from ali.i2c_scb import AckAll
from montage.panel import SonataPanel
from sunplus import grp, read32, write32, takes_effect
from sunplus.intc import IOP as SOURCE
from sunplus.standby import SWITCH_OFF, WAITS
from tm1650_decoder import TM1650Decoder

CONTROL, MAILBOX, BASE = grp(8, 0), grp(8, 8), grp(8, 20)
RESETS, RESET = grp(0, 16), 0x10                             # this one's among the chip's module resets
STOP = 1
CHECKSUM, CHECKSUM_DONE = 0x200, 0x400
I2C_STATUS, HALT = MAILBOX + 4 * 10, MAILBOX + 4 * 11
REMOTE_FLAGS, EVENTS = 11, 23                               # mailbox bytes
NEW, REPEAT, MISSED, COMPLEMENT = 0x80, 0x40, 0x20, 0x10
REMOTE_EVENT, PANEL_EVENT = 0x01, 0x04
NO_ANSWER, BYTE_READY, MORE_TO, MORE_FROM = 0x01, 0x02, 0x10, 0x20
READ_KEY, PRESSED = 0x4F, 0x40                              # the FD650's
SCANS_ITSELF = bytes((0xAD, 0xC4, 0x7F, 0x99, 0x72, 0x00))   # a digit from byte 4 into its own table
SCANS_ITSELF_OFF = bytes((0xA9, 0xF7, 0x85, 0x61))           # ... and in standby.py's program which one is lit


def mirrored(byte):
    return int(f"{byte & 0xFF:08b}"[::-1], 2)


class ScannedPanel(SonataPanel):
    """Four digits and eight keys that the IOP's program scans, for front_panel.make_panel()."""


class Iop:
    LOOK_S = 0.0077                 # from one look at the keys to the next
    LATE_S = 0.2                    # older ones are not made up for
    GAP_S = 0.25                    # between two frames of the remote
    HOLD_S = 0.1                    # a key of the scanned panel is held down

    def __init__(self, sim, intc):
        self.sim, self.intc = sim, intc
        self.frames = deque()               # (address, address_hi, command, label) of the remote, waiting
        self.sent = 0
        self.refused = {}                   # 7-bit I2C address -> how often nobody answered
        self.log = []                       # commands nothing is known about
        self._own = ScannedPanel((0, 1, 2, 3), log_handler=sim.log)
        sim._mmio_on('w', self._w_control, CONTROL, CONTROL + 3)
        sim._mmio_on('w', self._w_reset, RESETS, RESETS + 3)
        sim._mmio_on('w', self._w_command, MAILBOX, MAILBOX + 3)
        sim._mmio_on('w', self._w_i2c_status, I2C_STATUS, I2C_STATUS + 3)
        sim._mmio_on('w', self._w_halt, HALT, HALT + 3)
        sim.slice_services.append(self.service)
        self.reset()

    def reset(self):
        self.running = self.halted = self.scans = self.last = False
        self.frames.clear()
        self.sent = 0
        self.refused.clear()
        self.log.clear()
        self._last_frame = -1e9
        self.looks, self.agree, self._next_look = False, 2, 0.0
        self._seen, self._count, self._key = 0, 0, None
        self.keys, self._until = [], None   # the scanned panel's: waiting, and when the one held is let go
        self.raw = [0] * 4
        self.pin_levels = [0] * 16
        self._device, self._message, self._reading = None, None, False

    # the mailbox as the IOP has it
    def byte(self, n):
        return self.sim._mmio_view[MAILBOX + (n >> 1) * 4 + (n & 1)]

    def put(self, n, value):
        self.sim._mmio_view[MAILBOX + (n >> 1) * 4 + (n & 1)] = value & 0xFF

    def base(self):
        """The physical address of the IOP's memory."""
        return (read32(self.sim, BASE + 4) & 0x0FFF) << 16 | read32(self.sim, BASE) & 0xFFFF

    # -- start and stop
    def _w_control(self, uc, access, address, size, value, user_data):
        if not takes_effect(self.sim, uc, 'w', address, value):
            return
        stopped = bool(value & STOP)
        if self.running and stopped:
            self.running = False
        elif not self.running and not stopped:
            self.running, self.halted, self.looks = True, False, False
            self._start()

    def _w_reset(self, uc, access, address, size, value, user_data):
        if address == address & ~3 and value & RESET and takes_effect(self.sim, uc, 'w', address, value):
            self.running = self.looks = False
            self.sim._mmio_view[MAILBOX:BASE] = bytes(BASE - MAILBOX)

    def _start(self):
        base = self.base()
        program = bytes(self.sim._ram_view[base:base + 0x1000])
        self.scans, self.last = self.scans_itself(program), WAITS in program
        command = read32(self.sim, MAILBOX)
        if command & CHECKSUM:
            start, end = read32(self.sim, MAILBOX + 4) & 0xFFFF, read32(self.sim, MAILBOX + 8) & 0xFFFF
            total = sum(self.sim._ram_view[base + start:base + end])
            write32(self.sim, MAILBOX + 4, total & 0xFFFF)
            write32(self.sim, MAILBOX + 8, total >> 16)
            command |= CHECKSUM_DONE
        write32(self.sim, MAILBOX, self._run(command))

    def _w_halt(self, uc, access, address, size, value, user_data):
        if self.running and value & 0x80:
            self.halted, self.looks = True, False
            return value & ~0x80 | 0x40

    def _event(self, bit):
        self.put(EVENTS, self.byte(EVENTS) | bit)
        self.intc.pulse(SOURCE)

    # -- commands
    def _w_command(self, uc, access, address, size, value, user_data):
        if self.last and self.running:
            if value & SWITCH_OFF and takes_effect(self.sim, uc, 'w', address, value):
                self.sim.standby.switch_off()
            return value | CHECKSUM_DONE
        if not self.running or self.halted or not value & 0xF000:
            return None
        if not takes_effect(self.sim, uc, 'w', address, value):
            return value if self._message is not None else value & ~0xF000
        write32(self.sim, MAILBOX, value)
        return self._run(value)

    def _run(self, value):
        """Do the command of +8; what +8 is after it."""
        command, how = value >> 12 & 15, self.byte(2)
        if command == 1:
            if how & 0x0F == 1 if self.scans else how & 0x30 == 0x10:
                self.put(4, 0 if self._key is None else 1)
                self.put(5, self._key or 0)
                self._key = None
        elif command == 2:
            self._panel_command(how)
        elif command in (7, 8):
            if not self._i2c_start(command == 8):
                return value
        elif command == 14:
            if how == 5:
                self.pin_levels[self.byte(4) & 15] = 1 if self.byte(8) else 0
        elif command == 15:
            if how == 0:
                levels = sum(level << n for n, level in enumerate(self.pin_levels))
                self.put(4, 0), self.put(5, 0), self.put(6, levels), self.put(7, levels >> 8)
        elif command not in (0, 6, 9, 10):
            self.log.append(f"{value:04X}")
        return value & ~0xF000

    # -- the front panel
    def _attached(self, kind):
        owner = getattr(self.sim.gpio_callback, "__self__", None)
        return owner if isinstance(owner, kind) else None

    @property
    def panel(self):
        """The panel that the program scans."""
        panel = self._attached(ScannedPanel) or self._own
        panel.link = self
        return panel

    @staticmethod
    def scans_itself(program):
        return SCANS_ITSELF in program or SCANS_ITSELF_OFF in program

    def chip_key(self):
        """The key of the panel's chip that is pressed, 0 for none."""
        chip = self._attached(TM1650Decoder)
        key = chip.master_transaction(READ_KEY) if chip is not None else 0
        return key if key & PRESSED and key != 0xFF else 0

    def show(self, digits, program):
        """The digits from the left, as a program shows them."""
        if self.scans_itself(program):
            self.raw = list(digits)
            self.panel.show(list(digits))
        elif (chip := self._attached(TM1650Decoder)) is not None:
            for n, digit in enumerate(digits):
                chip.master_transaction(0x68 | n << 1, digit)

    def press(self, code, hold_s=None):
        self.keys.append((code & 0xFF, self.HOLD_S if hold_s is None else hold_s))

    def _panel_command(self, how):
        what = how >> 4 & 3
        if what:
            if what == 3:
                self.agree = max(self.byte(4), 1)
            else:
                self.looks = what == 1
        elif self.scans:
            if how & 7 < 4 and self.byte(0) & 7:
                self.raw[how & 3] = self.byte(4)
                self.panel.show(list(self.raw))
        else:
            chip = self._attached(TM1650Decoder)
            if chip is not None:
                chip.master_transaction(0x40 | self.byte(5) << 1 & 0x3E, self.byte(4))

    def _look(self, now):
        """The key that is pressed, 0 for none."""
        if not self.scans:
            return self.chip_key()
        if self._until is None and self.keys:
            self._held, hold = self.keys.pop(0)
            self._until = now + hold
        elif self._until is not None and now >= self._until:
            self._until = None
        return self._held if self._until is not None else 0

    # -- I2C.  A slave gets a message as a whole, when it ends (sim.i2c_devices, as on the other platforms)
    def _i2c_start(self, reading):
        """Begin a message; True if it is over at once."""
        flags, at = self.byte(20), self.byte(17) >> 1
        if not reading and flags & 0x10:
            return True                                     # (only the bus's speed, in byte 16)
        self._device = self.sim.i2c_devices.get(at) or (AckAll() if self.sim.i2c_ack_all else None)
        if self._device is None:
            self.refused[at] = self.refused.get(at, 0) + 1
            self.put(21, self.byte(21) | NO_ANSWER)
            return True
        self._reading, self._message = reading, bytearray()
        if flags & 1:
            self._message += bytes(self.byte(n) for n in ((4, 19, 18) if flags & 8 else (19, 18) if flags & 2 else (18,)))
        if reading and self._message:
            self._device.write(bytes(self._message))
        return self._i2c_byte()

    def _i2c_byte(self):
        """One byte of the message; True if it was the last."""
        if self._reading:
            got = self._device.read(1)
            self.put(16, got[0] if got else 0xFF)
        else:
            self._message.append(self.byte(16))
        status = self.byte(21) | BYTE_READY
        self.put(21, status)
        if status & (MORE_FROM if self._reading else MORE_TO):
            return False
        if not self._reading:
            self._device.write(bytes(self._message))
        self._message = None
        return True

    def _w_i2c_status(self, uc, access, address, size, value, user_data):
        if self._message is None or value >> 8 & BYTE_READY or not takes_effect(self.sim, uc, 'w', address, value):
            return None
        write32(self.sim, I2C_STATUS, value)
        if self._i2c_byte():
            write32(self.sim, MAILBOX, read32(self.sim, MAILBOX) & ~0xF000)
        return read32(self.sim, I2C_STATUS)

    # -- the remote
    def send(self, address, command, address_hi=None, label=None):
        """Queue a frame: address byte, its complement (or address_hi), command (thread-safe)."""
        hi = ~address & 0xFF if address_hi is None else address_hi
        self.frames.append((address & 0xFF, hi & 0xFF, command & 0xFF, label))

    def _frame(self, now):
        lo, hi, command, label = self.frames.popleft()
        flags = self.byte(REMOTE_FLAGS)
        self.put(13, mirrored(lo))
        self.put(12, mirrored(hi))
        self.put(10, mirrored(~command if flags & COMPLEMENT else command))
        self.put(REMOTE_FLAGS, flags & ~(REPEAT | MISSED) | NEW | (MISSED if flags & NEW else 0))
        self._last_frame = now
        self.sent += 1
        self.sim.ir_keys_sent += 1
        self.sim.log(f"[IR] {label or f'NEC {lo | hi << 8:04X}/{command:02X}'}: key 0x{command:02X}")
        self._event(REMOTE_EVENT)

    def service(self):
        if not self.running or self.halted or not (self.frames or self.looks):
            return
        now = self.sim._vtime()
        if self.frames and not self.byte(REMOTE_FLAGS) & NEW and now - self._last_frame >= self.GAP_S:
            self._frame(now)
        while self.looks and now >= self._next_look:        # (one turn of run() can be longer than a look)
            key, before = self._look(self._next_look), self._seen
            self._next_look = max(self._next_look + self.LOOK_S, now - self.LATE_S)
            self._seen = key
            self._count = self._count + 1 if key and key == before else 0
            if self._count >= self.agree:
                self._count, self._key = 0, key
                self._event(PANEL_EVENT)
                break
