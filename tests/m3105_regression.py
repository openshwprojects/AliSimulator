"""
Shared body of the M3105 boxes' boot checks (run_dump_*_app_starts.py of the
Echolink EL-9119 and EL-9119 HDMI and the Samtel 7000 Galaxy): MPEG-4 boxes of
2013 whose chip the M3329 family runs as an M3101 of revision 6 (chips/m3329.py).

It boots the image and checks what that takes: the chip word and the serial
flash, the main code unpacked to 0x80000200 and its versions on the console, the
front panel on both of its ways -- two GPIO pins for the bootloader, the second
I2C master for the application --, the tuner and the demodulator found on the first
master, a first screen out of regions with 64-byte headers, the kernel's
millisecond against Count's rate, and the remote: its keys' frames by the
application's own table and conversion, and the codes that wake the box from
standby.  The keys are pressed in the screen tests (run_dump_*_capture_screen.py).
"""
import os
import re
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import numpy as np

from ali import gma_capture, ir_remote
from front_panel import make_panel
from screen_regression import count_colours
from simulator import AliMipsSimulator, flash_size_for

LIMIT = 40_000_000          # instructions; the channel's banner is on the screen after 10 M
SLICE = 500_000
CHIP_WORD = 0x31010006
APPLICATION = "Application version 1.0.0@SDK4.0ab.6.10_GLS_T_20120723"
LIBCORE = "Libcore version 6.10.0@SDK4.0ab.6.10_20120801"
# the remote with the customer code 0x11BF: MENU, OK and POWER are 0x11FD, 0x114F and 0x11AF in the key table
FRAMES = {"MENU": (0x88, 0x40, 0xFD), "OK": (0x88, 0x0D, 0xFD), "POWER": (0x88, 0x0A, 0xFD)}
# the panel's codes in that table and their virtual keys: up, right, OK, one no box has, down, left, MENU, POWER
PANEL_KEYS = {0xFF01: 0x0C, 0xFF02: 0x0B, 0xFF04: 0x0E, 0xFF08: 0x1E, 0xFF10: 0x0D, 0xFF20: 0x0A, 0xFF40: 0x0F, 0xFF80: 0x13}


def run(dump, title, panel_texts, key_table, remotes, wake_codes, tick_at, channel, tuned):
    """Exits the process with the test's result.  panel_texts: what the panel shows, in
    this order; key_table: the address of the application's key table; remotes: the high
    bytes of the codes in it, 45 keys each; wake_codes: the received codes in the flash
    header that wake the box; tick_at: where the kernel keeps the Count cycles of its
    millisecond; channel: "pmt:303, sid:1", the PMT PID and the service of the last
    channel, which the application prints; tuned: the frequency it writes to the tuner
    for that channel, as sim.tuner_info() has it."""
    failures = []

    def check(ok, text):
        print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
        if not ok:
            failures.append(text)

    print(f"=== Regression Test: {title} boots into its application ===")
    uart, texts, gpio_transactions = [], [], []
    sim = AliMipsSimulator(rom_size=flash_size_for(dump), log_handler=lambda m: None)
    sim.setSPIDump(False)
    sim.setI2CDump(False)
    sim.setUartHandler(lambda c: uart.append(c if isinstance(c, str) else chr(c)))
    panel, _buttons, panel_desc = make_panel(dump, log_handler=lambda m: None)
    panel.dump_enabled = False
    sim.setGpioHandler(panel.on_gpio_write)
    sim.loadFile(dump)
    sim.attach_tuner()
    word = lambda a: int.from_bytes(sim.peek(a, 4), "little")   # noqa: E731
    got_word = word(0xB8000000)

    colours = 0
    while sim.instruction_count < LIMIT:
        before = sim.instruction_count
        sim.run(max_instructions=sim.instruction_count + SLICE)
        text = panel.get_display_text()
        if text.strip() and texts[-1:] != [text]:
            texts.append(text)
            gpio_transactions.append(panel.i2c_transaction_count)
        colours = max(colours, count_colours(sim.capture_screen()))
        asked = re.search(r"PMTSection\(.*\)", "".join(uart))       # (all of it: a run() may end within a print)
        if texts[-1:] == panel_texts[-1:] and asked and colours >= 40 and sim.tuner_info():
            break
        if sim.instruction_count <= before:
            break
    console = "".join(uart)
    print(f"stopped after {sim.instruction_count / 1e6:.1f} M instructions ({sim._vtime():.1f} s of the firmware's time)")
    for line in console.splitlines():
        print(f"  console: {line}")

    check(type(sim.chip).__name__ == "M3329" and got_word == CHIP_WORD,
          f"an M3329-family image whose chip word reads 0x{CHIP_WORD:08X} (got {type(sim.chip).__name__}, 0x{got_word:08X})")
    check(sim.chip.flash is None, "its flash is a serial one")
    targets = [target for _pc, _source, target, _size in sim.lzma_decodes]
    check(0x80000200 in targets, f"the bootloader unpacks the main code to 0x80000200 ({', '.join(f'0x{t:08X}' for t in targets)})")
    for want in ("MC: APP  init ok", LIBCORE, APPLICATION, f"Plus_RequestPMTSection({channel})"):
        check(want in console, f"the console says {want!r}")
    check(texts == panel_texts, f"the front panel ({panel_desc}) shows {' -> '.join(map(repr, panel_texts))} (got {texts})")
    check(gpio_transactions[:1] > [0] and len(set(gpio_transactions[1:])) == 1 and panel.master_writes > 0 and panel.master_key_reads > 10,
          f"the bootloader drives it over GPIO ({gpio_transactions[-1:]} transactions, none after {texts[1:2]}), the application "
          f"through the I2C master ({panel.master_writes} writes, {panel.master_key_reads} key reads)")
    info = sim.tuner_info()
    check(tuned in str(info), f"the application tunes the tuner behind the demodulator: {info} (expected {tuned})")

    # the picture: regions with the M3105's own headers
    dev = sim._mmio_view
    ram = np.frombuffer(sim.ram_buffer, dtype=np.uint8, count=sim.ram_size)
    regions = [r for _layer, r in gma_capture.m3327_regions(ram, dev)]
    check(gma_capture.m3327_wide_headers(dev) and regions and all("shown" in r and r["bpp"] == 8 for r in regions),
          f"its OSD regions have 64-byte headers: {[(r['x0'], r['y0'], r['width'], r['height'], r['bpp']) for r in regions]}")
    check(colours >= 40, f"the channel's banner is drawn ({colours} colours)")
    check(word(tick_at) * 1000 == sim.count_hz, f"the kernel's millisecond (0x{tick_at:08X}) is {word(tick_at)} Count cycles and "
                                                f"Count runs at {sim.count_hz} Hz")

    # the remote
    frames = {key: sim.key_frame(key) for key in FRAMES}
    check(frames == FRAMES, f"the remote's frames: {frames}")
    check(sim.ir_coding == "necfirst", f"in the coding the application itself converts: {sim.ir_coding}")
    table = np.frombuffer(sim.peek(key_table, 8 * (45 * len(remotes) + 8)), "<u2").reshape(-1, 4).tolist()
    counts = {high: sum(kind == 0x11 and code >> 8 == high for kind, code, _vkey, _zero in table) for high in remotes}
    check(table[0] == [0x11, 0x11AF, 0x13, 0] and counts == dict.fromkeys(remotes, 45),
          f"its key table is at 0x{key_table:08X}, POWER first, with 45 keys per remote "
          f"({', '.join(f'0x{high:02X}xx: {n}' for high, n in counts.items())})")
    panel_keys = {code: vkey for kind, code, vkey, _zero in table if kind == 0x12}
    check(panel_keys == PANEL_KEYS, f"and the panel's keys after them: {', '.join(f'0x{c:04X} -> {v}' for c, v in panel_keys.items())}")
    codes = ir_remote.wake_codes(sim.rom_image)
    check(codes == wake_codes, f"the codes that wake it from standby: {', '.join(f'0x{c:08X}' for c in codes)}")

    if failures:
        print(f"\n[FAIL] {len(failures)} check(s) failed")
        sys.exit(1)
    print(f"\n[PASS] {title} boots into its application")
    sys.exit(0)
