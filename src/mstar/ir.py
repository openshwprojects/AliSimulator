"""
The MStar IR receiver (PM bank 0x3D, registers 0x40.., 0xBF007B00) in its
hardware NEC-decode mode, as the Kronus eCos application sets it up: header /
bit timing windows in 0x41..0x4C, the customer code (the frame's two address
bytes, first one low) in 0x52, decoded keys in a FIFO with an interrupt on
FIQ 27.  The application's key reader (on that interrupt) reads

  0x56 status   bit 9: FIFO empty, bit 8: the key at its head is a repeat
  0x54 data     bits 15:8 the key at the FIFO's head (bits 7:0: the clock divider it wrote)
  0x58 bit 0    written 1: pop the FIFO

A remote frame (ir_send_nec) is decoded when its address matches the
customer code; its command byte enters the FIFO one frame at a time, at a
slice boundary, at least GAP_S of emulation time after the previous one and
only after the application has taken the previous key (its repeat logic
ignores keys closer than 140 ms).
"""
from collections import deque

from mstar import reg, takes_effect
from mstar.intc import FIQ_IR

BANK = 0x003D
CTRL, CCODE, DATA, STATUS, POP = reg(BANK, 0x40), reg(BANK, 0x52), reg(BANK, 0x54), reg(BANK, 0x56), reg(BANK, 0x58)


class IrReceiver:
    GAP_S = 0.25                    # emulation time between two frames

    def __init__(self, sim, intc):
        self.sim = sim
        self.intc = intc
        self.frames = deque()       # (address, address_hi, command, label) waiting to be sent
        self.fifo = deque()         # decoded keys (command, repeat)
        self.sent = 0               # frames decoded into the FIFO
        self.ignored = 0            # frames whose address did not match the customer code
        self._last_vt = -1e9
        sim._mmio_on('r', self._r_status, STATUS, STATUS + 1)
        sim._mmio_on('r', self._r_data, DATA + 1, DATA + 1)
        sim._mmio_on('r', self._r_data, DATA, DATA)
        sim._mmio_on('w', self._w_pop, POP, POP)
        sim.slice_services.append(self.service)
        self._sync()

    def reset(self):
        self.frames.clear()
        self.fifo.clear()
        self.sent = self.ignored = 0
        self._last_vt = -1e9
        self._sync()

    def send(self, address, command, address_hi=None, label=None):
        """Queue an NEC frame: address byte, its complement (or address_hi), command (thread-safe)."""
        hi = (~address & 0xFF) if address_hi is None else address_hi
        self.frames.append((address & 0xFF, hi & 0xFF, command & 0xFF, label))

    def enabled(self):
        return bool(self.sim._mmio_view[CTRL] & 0x01)

    def service(self):
        """Between slices: decode the next frame when the FIFO is free and the gap has passed."""
        if not self.frames or self.fifo or not self.enabled():
            return
        now = self.sim._vtime()
        if now - self._last_vt < self.GAP_S:
            return
        a, b, cmd, label = self.frames.popleft()
        v = self.sim._mmio_view
        if (a, b) != (v[CCODE], v[CCODE + 1]):
            self.ignored += 1
            self.sim.log(f"[IR] {label or f'NEC {a:02X}{b:02X}/{cmd:02X}'}: not this remote's code "
                         f"(customer code {v[CCODE + 1]:02X}{v[CCODE]:02X})")
            return
        self.fifo.append((cmd, False))
        self.sent += 1
        self.sim.ir_keys_sent += 1
        self._last_vt = now
        self.sim.log(f"[IR] {label or f'NEC {a:02X}/{cmd:02X}'}: key 0x{cmd:02X}")
        self._sync()

    def _sync(self):
        v = self.sim._mmio_view
        if self.fifo:
            cmd, repeat = self.fifo[0]
            v[STATUS + 1] = 0x01 if repeat else 0x00
            v[DATA + 1] = cmd
        else:
            v[STATUS + 1] = 0x02
            v[DATA + 1] = 0
        self.intc.set_line('fiq', FIQ_IR, bool(self.fifo))

    def _r_status(self, uc, access, address, size, value, user_data):
        self._sync()

    def _r_data(self, uc, access, address, size, value, user_data):
        self._sync()

    def _w_pop(self, uc, access, address, size, value, user_data):
        if not takes_effect(self.sim, uc, 'irpop', address, value):
            return
        if value & 1 and self.fifo:
            self.fifo.popleft()
            self._sync()
