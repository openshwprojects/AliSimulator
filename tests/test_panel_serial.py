"""
Fast check of the front panel's microcontroller on a serial port (panel_serial.py), no
firmware boot: a small program in the emulated CPU writes messages to the StarSat
SR-X4000D's first serial port as its firmware does, so they take the firmware's way --
the engine's handling of the port, the port's model (chips/m3329.Uart16550) --, and
the test looks at what the port receives.

1. A message is acknowledged, the two questions are answered, the display and the LED
   show what they are told; one with a wrong sum does nothing, whatever it says.
2. The answers come at the line's speed.
3. A key of the remote and a button of the panel come as the same message, once the
   box has told the codes: a key pressed before waits, a button does nothing.
4. "Stay on" leaves the box on, "switch off" takes its power, and POWER alone gives it back.
5. With another image of the same family in the simulator the port is the console again,
   with the StarSat's the panel's, and an image of another family leaves nothing of it.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import numpy as np

from front_panel import make_panel
from simulator import AliMipsSimulator, flash_size_for
from uc_const import UC_MIPS_REG_PC

STARSAT = "STARSAT SR-X4000D/ali_dvbs_v4_rock_3329c_v1.1.7_starsat_20080222.bin"
X80, MACIEJ = "OPTICUM X80 PREMIUM/dump opticum x80 premium.bin", "dump.bin"
PORT = 0xB8001300
CODES = bytes.fromhex("fd1d87adbd470700ff")         # what the StarSat's application tells: seven buttons, the address
OK, POWER = (0x00, 0x47, 0xFF), (0x00, 0x40, 0xFF)  # (address, command, address_hi) of the remote's keys with the codes 1D, FD
ACK, BYTE_S = b"\x80", 10 / 9600

# Goes through a table of (address, byte) at 0x80020000 and stores each byte, up to address 0:
#   lui $t0, 0x8002; 1: lw $t1, 0($t0); beqz $t1, 2f; lw $t2, 4($t0); sb $t2, 0($t1); b 1b; addiu $t0, $t0, 8; 2: b 2b; nop
PROGRAM = (0x3C088002, 0x8D090000, 0x11200004, 0x8D0A0004, 0xA12A0000, 0x1000FFFB, 0x25080008, 0x1000FFFF, 0x00000000)

ok = True


def check(what, got, want=True):
    global ok
    print(f"  [{'PASS' if got == want else 'FAIL'}] {what}" + ("" if got == want else f": {got}, expected {want}"))
    ok &= got == want


def message(*data):
    """[type, length, data ...] with its sum."""
    body = bytes([data[0], len(data) - 1, *data[1:]])
    return body + bytes([sum(body) & 0xFF])


print("=== The front panel's microcontroller on a serial port ===")
sim = AliMipsSimulator(rom_size=max(flash_size_for(d) for d in (STARSAT, X80, MACIEJ)), log_handler=lambda m: None)
sim.setSPIDump(False)
console = []
sim.setUartHandler(lambda c: console.append(c if isinstance(c, str) else chr(c)))
panel, buttons, _description = make_panel(STARSAT, log_handler=lambda m: None)
buttons = dict(buttons)
sim.setGpioHandler(panel.on_gpio_write)
sim.loadFile(STARSAT)
port = sim.chip.panel_link.uart


def write(data):
    """The box's program writes `data` to the first serial port."""
    table = np.array([*(w for byte in data for w in (PORT, byte)), 0, 0], dtype="<u4")
    sim.poke(0x80010000, np.array(PROGRAM, dtype="<u4").tobytes())
    sim.poke(0x80020000, table.tobytes())
    sim._stop_reason = None
    sim.mu.reg_write(UC_MIPS_REG_PC, 0x80010000)


def talk(data=b"", seconds=0.03):
    """... and waits: what the port receives in that time after the last byte, and when each byte came."""
    if data:
        write(data)
    came, times, start, all_sent, until = bytearray(), [], sim._vtime(), len(port.tx_bytes) + len(data), None
    while (until is None or sim._vtime() < until) and not sim.standby.off:
        sim.run(max_instructions=sim.instruction_count + 10**7, max_vtime=sim._vtime() + BYTE_S / 4)
        if until is None and len(port.tx_bytes) >= all_sent:
            until = sim._vtime() + seconds
        while port.rx_queue:
            came.append(port.rx_queue.popleft())
            times.append(sim._vtime() - start)
    return bytes(came), times


check("the display's text is acknowledged", talk(message(0x05, 0x33, *b" on "))[0], ACK)
check("... and shown", (panel.get_display_text(), panel.digits), (" on ", [0, 0x5C, 0x54, 0]))
check("so is the LED", (talk(message(0x04, 0x01, 1))[0], panel.led), (ACK, 1))
check("a text with a wrong sum: no answer", talk(message(0x05, 0x33, *b"run ")[:-1] + b"\0")[0], b"")
check("... and not shown", panel.get_display_text(), " on ")
check("the next message is heard as ever", (talk(message(0x05, 0x33, *b"run "))[0], panel.get_display_text()), (ACK, "run "))
check("the box's acknowledgement is no message", talk(ACK)[0], b"")
check("are you there?", talk(message(0x09))[0], ACK + message(0x02, 0, 0))
answer, times = talk(message(0x0C))
check("which version?", answer, ACK + message(0x10, 2, 0, 1, 0, 0, 0, 0))
check(f"... its {len(answer)} bytes take their time on the line ({1000 * times[0]:.1f} to {1000 * times[-1]:.1f} ms)",
      times[0] >= BYTE_S and times[-1] - times[0] >= (len(answer) - 2) * BYTE_S)

sim.ir_send_nec(OK[0], OK[1], address_hi=OK[2])
panel.press_key(buttons["OK"])
check("a key of the remote waits while the box has told no codes", talk(seconds=0.6)[0], b"")
key = message(0x03, 0x00, 0xFF, 0x1D)
check("... and comes when it has, the button pressed before does not", talk(message(0x0F, *CODES), 0.6)[0], ACK + key)
panel.press_key(buttons["OK"])
check("the button OK is the remote's OK", talk(seconds=0.6)[0], key)
panel.press_key(buttons["PWR"])
panel.press_key(buttons["MENU"])
check("two at once come one after the other", talk(seconds=0.9)[0], message(0x03, 0x00, 0xFF, 0xFD) + message(0x03, 0x00, 0xFF, 0x07))

check("told to stay on, it does", (talk(message(0x06, 0x01))[0], sim.standby.off), (ACK, False))
talk(message(0x06, 0x00))
check("told to switch the box off, it does that", (sim.standby.off, sim._stop_reason), (True, "off"))
for name, frame in (("OK", OK), ("POWER", POWER)):
    sim.ir_send_nec(frame[0], frame[1], address_hi=frame[2])
    sim.run(max_instructions=sim.instruction_count + 10**7, max_vtime=sim._vtime() + 0.3)
    check(f"{name} {'switches it on again' if name == 'POWER' else 'does not wake it'}", (sim.standby.off, sim.standby.wake), (True, name == "POWER"))

check("nothing of all this came on the console", "".join(console), "")


def left():
    """What of the panel's serial line the simulator still has: handlers of its registers, a service between slices."""
    handlers = [h for table in (sim._mmio_rd, sim._mmio_wr) for hs in table.values() for h in hs]
    return [h for h in [*handlers, *sim.slice_services] if getattr(h, "__self__", None) in (link, link.uart)]


link = sim.chip.panel_link
sim.loadFile(X80)
check("the Opticum X80 after it has no such panel", (sim.chip.panel_link, left(), len(sim.chip.uarts)), (None, [], 1))
write(b"console")
sim.run(max_instructions=sim.instruction_count + 1000)
check("... but a console", "".join(console), "console")
sim.loadFile(STARSAT)
link, port = sim.chip.panel_link, sim.chip.panel_link.uart
check("the StarSat after it: the panel's again", (talk(message(0x05, 0x33, *b"----"))[0], panel.get_display_text(), "".join(console)),
      (ACK, "----", "console"))
sim.loadFile(MACIEJ)
check("dump.bin, another family: nothing is left of it", (type(sim.chip).__name__, left()), ("M3801", []))

print(f"\n[{'PASS' if ok else 'FAIL'}] the front panel's microcontroller on a serial port")
sys.exit(0 if ok else 1)
