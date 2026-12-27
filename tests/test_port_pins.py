#!/usr/bin/env python3
"""
Fast checks, no firmware run, of the C3503's port pins (ali/gpio_c3503.py), where the
S-HN4905 and S-HN4907 have their front panel, and of the RAM ranges that family's code
runs in: the panel's FD650K follows the two pins and answers a key read on SDA, an output
pin reads its own level, a store of 32 bits counts as its bytes do, and the "cboot"
boards' loader at 48 MB is among code_ranges(), the other boards' lists stay as they were.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

from front_panel import make_panel
from simulator import AliMipsSimulator, flash_size_for

SCL, SDA = 0x1805C054, 0x1805C05C       # the ports, physical: +0 input, +1 output, +2 direction
SCL_BIT, SDA_BIT = 1 << 0, 1 << 2
failures = []


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


def boot(dump):
    sim = AliMipsSimulator(rom_size=flash_size_for(dump), log_handler=lambda m: None)
    sim.setSPIDump(False)
    sim.setUartHandler(lambda c: None)
    panel, buttons, _description = make_panel(dump, log_handler=lambda m: None)
    panel.dump_enabled = False
    sim.setGpioHandler(panel.on_gpio_write)
    sim.loadFile(dump)
    return sim, panel, dict(buttons)


print("=== Test: the C3503's port pins and code ranges ===")
for dump in ("ROSVANIA S-HN4905/ROSVANIA S-HN4905-V3.0.bin", "S-HN4907/S-HN4907-V1.0.abs"):
    sim, panel, keys = boot(dump)
    name = dump.split("/")[0]
    put = lambda address, value: sim.mu.mem_write(address, bytes([value]))      # noqa: E731
    get = lambda: bytes(sim.mu.mem_read(SDA, 1))[0] & SDA_BIT                   # noqa: E731
    scl = lambda level: put(SCL + 1, SCL_BIT if level else 0)                   # noqa: E731
    sda = lambda level: put(SDA + 1, SDA_BIT if level else 0)                   # noqa: E731

    def send(byte):
        """One byte and the acknowledge clock, as the driver sends it; returns SDA in that clock."""
        for bit in range(7, -1, -1):
            sda(byte >> bit & 1)
            scl(1)
            scl(0)
        put(SDA + 2, 0)
        scl(1)
        acknowledge = get()
        scl(0)
        put(SDA + 2, SDA_BIT)
        return acknowledge

    def start():
        sda(1)
        scl(1)
        sda(0)
        scl(0)

    def stop():
        sda(0)
        scl(1)
        sda(1)

    put(SCL + 2, SCL_BIT)
    put(SDA + 2, SDA_BIT)
    acknowledged = []
    for address, value in ((0x48, 0x01), (0x68, 0x3F), (0x6A, 0x06), (0x6C, 0x5B), (0x6E, 0x4F)):
        start()
        acknowledged += [send(address), send(value)]
        stop()
    check(panel.get_display_text() == "O123" and not any(acknowledged),
          f"{name}: the digits follow the port pins ({panel.get_display_text()!r}), every byte is acknowledged")

    def read_key():
        start()
        send(0x4F)
        put(SDA + 2, 0)
        byte = 0
        for _ in range(8):
            scl(1)
            byte = byte << 1 | bool(get())
            scl(0)
        put(SDA + 2, SDA_BIT)
        stop()
        return byte

    released = read_key()
    panel.press_key(keys["MENU"])
    pressed = read_key()
    check(pressed == keys["MENU"] | 0x40 and not released & 0x40,
          f"{name}: a key read gives MENU's byte with the \"pressed\" bit 6 (0x{pressed:02X}), before the press 0x{released:02X}")
    sda(0)
    low = get()
    sda(1)
    check(not low and get(), f"{name}: an output pin reads its own level")

    before = panel.gpio_event_count
    sim.mu.mem_write(SCL, bytes([0, 0, SCL_BIT, 0]))
    check(panel.gpio_event_count > before, f"{name}: a 32-bit store moves the pin too")
    ranges = sim.chip.code_ranges()
    check((0x83000000, 0x100000) in ranges, f"{name}: the loader at 48 MB is among the code ranges")

sim, panel, _keys = boot("NEOSAT SX8888 HD/NEOSAT SX8888 HD ALI 3510C S15073.abs")
check((0x83000000, 0x100000) not in sim.chip.code_ranges(), "Neosat SX8888 HD, the same family: no loader there")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] port pins")
