"""
Fast check of the front panel's microcontroller (panel_mcu.py), no firmware boot:

The Openbox S9's application asks it to switch the box off with four bytes on the
wires of the panel's LED driver (CLK GPIO 171, DIO 62, STB 170), the Ariva T50's on
its own (62, 171, 170).  A small program in the emulated CPU writes the frames to
the GPIO registers as the firmwares do, so they take the firmware's way: the
engine's GPIO handling, the pins in the board's sidecar, the model.

1. The request switches the box off, and only POWER of its remote on again.
2. Nothing else does: a wrong sum, the microcontroller's other commands, the same
   bytes as a frame of the LED driver (STB low) or on other wires, a frame broken
   off by the LED driver's next one.
3. A box whose remote is not known yet goes off as well, with no key to wake it.
4. A board without a microcontroller has none.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import numpy as np

from ali import ir_remote
from panel_mcu import PanelMcu
from simulator import AliMipsSimulator, flash_size_for, resolve_dump
from uc_const import UC_MIPS_REG_PC

S9, T50 = "HDS2_S9_by_anonymouSX.abs", "ArivaT50_20111118_V102B214.abs"
S9_PINS, T50_PINS = (171, 62, 170), (62, 171, 170)                  # CLK, DIO, STB
BANK = {62: (0xB80000D4, 30), 170: (0xB80000E8, 10), 171: (0xB80000E8, 11)}     # the output register, its bit; directions 4 on
POWER, OK = (0x01, 0xDD, None), (0x01, 0x1A, None)

# Goes through a table of (address, word) at 0x80020000 and stores each word, up to address 0:
#   lui $t0, 0x8002; 1: lw $t1, 0($t0); beqz $t1, 2f; lw $t2, 4($t0); sw $t2, 0($t1); b 1b; addiu $t0, $t0, 8; 2: b 2b; nop
PROGRAM = (0x3C088002, 0x8D090000, 0x11200004, 0x8D0A0004, 0xAD2A0000, 0x1000FFFB, 0x25080008, 0x1000FFFF, 0x00000000)


class Wires:
    """The stores of a firmware that drives the three pins."""

    def __init__(self, pins):
        self.clk, self.dio, self.stb = pins
        self.registers = {register: 0 for register, _bit in BANK.values()}
        self.stores = [(register + 4, 1 << bit) for register, bit in BANK.values() if register == 0xB80000D4]
        self.stores.append((0xB80000EC, 1 << 10 | 1 << 11))         # outputs, all three
        for pin in pins:
            self.set(pin, 1)

    def set(self, pin, level):
        register, bit = BANK[pin]
        self.registers[register] = self.registers[register] & ~(1 << bit) | level << bit
        self.stores.append((register, self.registers[register]))

    def bits(self, data, count=None):
        for i in range(8 * len(data))[:count]:
            self.set(self.clk, 0)
            self.set(self.dio, data[i >> 3] >> (i & 7) & 1)
            self.set(self.clk, 1)

    def frame(self, *data, count=None):
        """To the microcontroller: a start, the bytes and a stop, or their first `count` bits and no more."""
        self.set(self.clk, 1)
        self.set(self.dio, 1)
        self.set(self.dio, 0)
        self.bits(data, count)
        if count is None:
            self.set(self.clk, 0)
            self.set(self.dio, 0)
            self.set(self.clk, 1)
            self.set(self.dio, 1)
        return self

    def led_frame(self, *data):
        """To the LED driver: the bytes while STB is low."""
        self.set(self.stb, 0)
        self.bits(data)
        self.set(self.stb, 1)
        return self


def main():
    ok = True

    def check(what, got, want):
        nonlocal ok
        print(f"  [{'PASS' if got == want else 'FAIL'}] {what}" + ("" if got == want else f": {got}, expected {want}"))
        ok &= got == want

    def board(dump, remote=lambda key: {"POWER": POWER, "OK": OK}[key]):
        path = resolve_dump(dump)
        sim = AliMipsSimulator(rom_size=flash_size_for(path), log_handler=lambda m: None)
        sim.setGpioHandler(lambda address, size, levels: None)
        sim.loadFile(path)
        if remote:                              # (its key table is in the RAM once the application has started)
            sim.key_frame = remote
        return sim

    def run(sim, wires):
        """The box's program: these stores.  Returns whether it is off."""
        table = np.array([*wires.stores, (0, 0)], dtype="<u4")
        sim.poke(0x80010000, np.array(PROGRAM, dtype="<u4").tobytes())
        sim.poke(0x80020000, table.tobytes())
        sim._stop_reason = None
        sim.mu.reg_write(UC_MIPS_REG_PC, 0x80010000)
        sim.run(max_instructions=sim.instruction_count + 7 * len(table) + 1000)
        return sim.standby.off

    print("=== The front panel's microcontroller ===")
    s9 = board(S9)
    mcu = next(d for d in s9.gpio_devices if isinstance(d, PanelMcu))
    check("the pins it follows on the S9", mcu.gpio_watch(), {0x0D4: 1 << 30, 0x0E8: 1 << 11 | 1 << 10})
    for what, wires in (("a request with a wrong sum", Wires(S9_PINS).frame(0x19, 0, 0, 0xE6)),
                        ("the question what switched it on", Wires(S9_PINS).frame(0x39, 0, 0, 0xC7)),
                        ("its command 59", Wires(S9_PINS).frame(0x59, 0, 0, 0xA7)),
                        ("the same bytes for the LED driver", Wires(S9_PINS).led_frame(0x19, 0, 0, 0xE7)),
                        ("a request on the T50's wires", Wires(T50_PINS).frame(0x19, 0, 0, 0xE7)),
                        ("a frame of 31 bits", Wires(S9_PINS).frame(0x19, 0, 0, 0xE7, count=31)),
                        ("one the LED driver's completes", Wires(S9_PINS).frame(0x19, 0, count=16).led_frame(0, 0xE7))):
        check(f"S9: on after {what}", run(s9, wires), False)
    check("S9: off after its request", (run(s9, Wires(S9_PINS).led_frame(0x80).frame(0x19, 0, 0, 0xE7)), s9._stop_reason), (True, "off"))
    check("the keys that wake it", s9.standby.keys(), [ir_remote.frame_code(*POWER)])
    for key, wake in ((OK, False), (POWER, True)):
        s9.ir_send_nec(key[0], key[1], address_hi=key[2])
        s9.run(max_instructions=s9.instruction_count + 10**9, max_vtime=s9._vtime() + 0.5)
        check(f"woken by {'POWER' if wake else 'OK'}", (s9.standby.off, s9.standby.wake), (True, wake))

    s9 = board(S9, remote=None)
    check("S9: off, to be on again in 30 minutes, before its remote is known", (run(s9, Wires(S9_PINS).frame(0x19, 0, 30, 0xC9)), s9.standby.keys()), (True, []))

    t50 = board(T50)
    check("T50: on after what it sends first", run(t50, Wires(T50_PINS).frame(0x25, 0x01, 0xFE, 0xDC)), False)
    check("T50: off after its request", (run(t50, Wires(T50_PINS).frame(0x15, 0, 0, 0xEB)), t50.standby.keys()), (True, [ir_remote.frame_code(*POWER)]))

    other = board("dump.bin")
    check("a board without one", [d for d in other.gpio_devices if isinstance(d, PanelMcu)], [])
    check("... stays on", run(other, Wires(S9_PINS).frame(0x19, 0, 0, 0xE7)), False)

    print("\n[PASS] the front panel's microcontroller" if ok else "\n[FAIL] the front panel's microcontroller")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()