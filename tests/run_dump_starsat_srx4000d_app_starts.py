#!/usr/bin/env python3
"""
The StarSat SR-X4000D's 2 MB SPI flash dump (firmware 1.1.7, ALi M3329C on Moresat's
"SMT03" board, chips/m3329.py) starts its application.  The bootloader SMT03---3.0.4
has the drivers of both kinds of flash, so its code tells which one the board has
(M3329._uses_spi_flash); it unpacks the LZMA main code to 0x80000200.  The first
serial port, the other boards' console, is the line to the front panel's
microcontroller here (panel_serial.py): the box writes " on " -> "run " -> "----" on
its display, asks for its version, and the application gives it the remote's codes
for the seven buttons.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from front_panel import make_panel
from simulator import AliMipsSimulator, flash_size_for

DUMP = "STARSAT SR-X4000D/ali_dvbs_v4_rock_3329c_v1.1.7_starsat_20080222.bin"
LIMIT_S = 60            # the firmware's time; it is there after 24 s
BUTTONS = ("POWER", "OK", "DOWN", "UP", "LEFT", "RIGHT", "MENU")    # the remote's keys the panel's buttons are

failures = []


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


print("=== Regression Test: StarSat SR-X4000D 1.1.7 (M3329C) boots into its application ===")
console, texts, messages = [], [], []
sim = AliMipsSimulator(rom_size=flash_size_for(DUMP), log_handler=lambda m: None)
sim.setSPIDump(False)
sim.setI2CDump(False)
sim.setUartHandler(console.append)
panel, _keys, panel_desc = make_panel(DUMP, log_handler=lambda m: None)
sim.setGpioHandler(panel.on_gpio_write)
sim.loadFile(DUMP)
chip_id = int.from_bytes(sim.peek(0xB8000002, 2), "little")
link = sim.chip.panel_link
check(type(sim.chip).__name__ == "M3329" and chip_id == 0x3101,
      f"detected as M3329 with M3329C/M3101C chip ID 0x3101 (got {type(sim.chip).__name__}, 0x{chip_id:04X})")
check(sim.flash_device is None, f"its flash is a serial one (flash_device={sim.flash_device})")
check(link is not None, f"front panel: {panel_desc}")
if link is None:
    print("\n[FAIL] no front panel to talk to")
    sys.exit(1)

obey = link._obey


def heard(kind, data):
    messages.append((kind, data))
    obey(kind, data)


link._obey = heard
until = LIMIT_S
while sim._vtime() < until:
    before = sim._vtime()
    sim.run(max_instructions=sim.instruction_count + 5_000_000, max_vtime=min(before + 0.5, until))
    if panel.text.strip() and texts[-1:] != [panel.text]:
        texts.append(panel.text)
    if panel.text == "----" and link.codes and until == LIMIT_S:
        until = sim._vtime() + 1
    if sim._vtime() <= before:
        break
print(f"stopped after {sim._vtime():.1f} s of the firmware's time ({sim.instruction_count / 1e6:.1f} M instructions); "
      f"the box said {'; '.join(f'{kind:02X} {data.hex()}' for kind, data in messages)}")

check(any(target == 0x80000200 for _pc, _source, target, _size in sim.lzma_decodes),
      f"the main code is unpacked to 0x80000200 ({len(sim.lzma_decodes)} LZMA streams)")
check(texts == [" on ", "run ", "----"], f"the panel shows ' on ' -> 'run ' -> '----' (got {texts})")
check((link.uart.dll, link.uart.lcr, link.uart.ier & 1) == (12, 3, 1),
      f"the first serial port runs at 9600 8N1 and interrupts for a received byte "
      f"(dll={link.uart.dll}, lcr=0x{link.uart.lcr:02X}, ier=0x{link.uart.ier:02X})")
kinds = [kind for kind, _data in messages]
check(all(kind in kinds for kind in (0x09, 0x0C, 0x0F)), "it asks whether the microcontroller is there, for its version, and tells it the codes")
# It sends a message again after 31 ms without an answer, ten times in all.  The answer comes between
# two slices: after 10 ms on the C++ core, but on Unicorn after up to 100 while the bootloader runs
most = max(map(messages.count, messages), default=0)
check(1 <= most < 10, f"it hears an answer to each of its {len(messages)} messages (it sent none more than {most} time(s), and gives up after ten)")
check(0x12 not in kinds, "it does not give the microcontroller a new program")
check(not console, f"nothing is printed on a console (got {len(console)} characters)")
remote = {key: sim.chip.remote_frame(key) for key in BUTTONS}
check(link.codes is not None and [link._frame(i) for i in range(7)] == list(remote.values()),
      f"the codes are those of the remote's keys in the application's table: {remote}")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] StarSat SR-X4000D 1.1.7 (M3329C) boots into its application")
