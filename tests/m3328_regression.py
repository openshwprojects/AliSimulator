"""
Shared body of the M3328 boxes' boot checks (run_dump_*_app_starts.py of the
Startrack SR-140 plus, the Startrack M3328F, the Skystar 1500 super plus and the
Neosat NEO 2015 FTA): the 2005 M3329 board's bootloader with a 2008 to 2010 build
of its application, on 512 KB or 1 MB of parallel flash (chips/m3329.py).

It boots the image and checks what the family's code has to get right for these
boxes: the chip word the bootloader goes on with, the flash's size on the strap
pins, the main code unpacked to 0x80000200 and started ("M3328C: <build>" on the
console), the front panel's texts, the application's panel / remote configuration
(found by a search: every build has it elsewhere) with the remote's codes, and
that the names front_panel.py gives the panel's buttons are those of the
application's own key table.  The buttons are pressed in the screen tests
(run_dump_*_capture_screen.py).
"""
import os
import re
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

from chips.m3329 import REMOTE_KEYS
from front_panel import make_panel, panel_spec
from hc164_decoder import HC164Decoder
from screen_regression import BUTTONS, count_colours
from simulator import AliMipsSimulator, flash_size_for

LIMIT = 60_000_000          # instructions; the channel number is on the panel after 5 M
SLICE = 1_000_000
STRAPS = 0xB8000070         # the configuration word: bits 12..13 the flash's size, 512 KB << n
PANEL_CODES = 0xFFFF0000    # a panel key's code: this and one bit of the low byte


def run(dump, title, chip_word, flash_id, build, tuner_index, panel_texts, key_config, customer, frames,
        key_words=None, pan_bin=False):
    """Exits the process with the test's result.  chip_word: what 0xB8000000 reads;
    flash_id: the device ID the flash model answers with (0xBA: 512 KB, 0x5B: 1 MB);
    build: the application's name for itself; panel_texts: what the panel shows, in
    this order; key_config, customer: where the application has its panel / remote
    configuration, and the remote's customer code there; frames: {key: (address,
    command, the address's second byte)} of the remote; key_words: where a TM1628
    board's driver has its table of {key word, panel code}; pan_bin: the panel's
    driver is a chunk of its own, unpacked to 0xA01FA000."""
    failures = []

    def check(ok, text):
        print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
        if not ok:
            failures.append(text)

    print(f"=== Regression Test: {title} boots into its application ===")
    uart, texts = [], []
    sim = AliMipsSimulator(rom_size=flash_size_for(dump), log_handler=lambda m: None)
    sim.setSPIDump(False)
    sim.setI2CDump(False)
    sim.setUartHandler(lambda c: uart.append(c if isinstance(c, str) else chr(c)))
    panel, _buttons, panel_desc = make_panel(dump, log_handler=lambda m: None)
    panel.dump_enabled = False
    sim.setGpioHandler(panel.on_gpio_write)
    sim.loadFile(dump)
    word = lambda a: int.from_bytes(sim.peek(a, 4), "little")   # noqa: E731
    got_word = word(0xB8000000)

    while sim.instruction_count < LIMIT:
        before = sim.instruction_count
        sim.run(max_instructions=sim.instruction_count + SLICE)
        text = panel.get_display_text()
        if text.strip() and texts[-1:] != [text]:
            texts.append(text)
        named = re.search(r"tuner index.*\n", "".join(uart))         # (all of the line: a run() may end within a print)
        if texts[-1:] == panel_texts[-1:] and named and count_colours(sim.capture_screen()) >= 6:
            break
        if sim.instruction_count <= before:
            break
    console = "".join(uart)
    print(f"stopped after {sim.instruction_count / 1e6:.0f} M instructions ({sim._vtime():.1f} s of the firmware's time); "
          f"console: {console!r}")

    check(type(sim.chip).__name__ == "M3329" and got_word == chip_word,
          f"an M3329-family image whose chip word reads 0x{chip_word:08X} (got {type(sim.chip).__name__}, 0x{got_word:08X})")
    flash = sim.chip.flash
    size = os.path.getsize(sim.dump_path)
    check(flash is not None and sim.flash_device is flash and flash.ids[1] == flash_id,
          f"its flash is a parallel one, device ID 0x{flash_id:02X} for its {size // 1024} KB "
          f"(commands: {flash.commands if flash else None})")
    bits = (word(STRAPS) >> 12) & 3
    check(0x80000 << bits == size, f"the strap pins say {(0x80000 << bits) // 1024} KB of flash (bits 12..13 of 0x{STRAPS:08X}: {bits})")
    targets = [target for _pc, _source, target, _size in sim.lzma_decodes]
    check(0x80000200 in targets and (0xA01FA000 in targets) == pan_bin,
          f"the bootloader unpacks the main code to 0x80000200{' and the panel driver to 0xA01FA000' if pan_bin else ''} "
          f"({', '.join(f'0x{t:08X}' for t in targets)})")
    check("APP  init ok" in console and f"M3328C: {build}\r\n" in console,
          f"the application starts and names itself 'M3328C: {build}'")
    check(f"tuner index = {tuner_index}\r\n" in console, f"it prints 'tuner index = {tuner_index}'")
    check(texts == panel_texts, f"the front panel ({panel_desc}) shows {' -> '.join(map(repr, panel_texts))} (got {texts})")
    check(count_colours(sim.capture_screen()) >= 6, f"its OSD is drawn ({count_colours(sim.capture_screen())} colours)")

    # the panel / remote configuration: found, and the remote's codes from it
    config = sim.chip._find_key_config()
    check(config == key_config, f"its panel / remote configuration is found at 0x{key_config:08X} "
                                f"(got {'none' if config is None else f'0x{config:08X}'})")
    if config is not None:
        table, count = word(config), int.from_bytes(sim.peek(config + 0xE, 2), "little")
        entries = [sim.peek(a, 4) for a in range(table, table + 4 * count, 4)]
        check(word(config + 4) >> 16 == customer, f"the remote's customer code there is 0x{customer:04X} "
                                                  f"(table 0x{table:08X}, {count} entries)")
        got = {key: sim.chip.remote_frame(key) for key in frames}
        check(got == frames, f"the remote's frames come from that table: {got}")
        # what each panel code is, by the same table: {code, 0, key, 1}
        names = {number: name for name, number in reversed(list(REMOTE_KEYS.items()))}
        codes = {e[0]: names.get(e[2]) for e in entries if e[3] == 1 and e[1] == 0}
        spec = panel_spec(dump)
        want = {name: label for name, label in BUTTONS.items()}        # a remote key's name: the button's label
        labels = {}                                                     # (position on the panel): the key's name
        if spec["chip"] == "hc164":
            for digit in range(1, len(spec["digits"]) + 1):
                for pin in range(1, len(spec["scan"]) + 1):
                    labels[digit, pin] = codes.get(1 << HC164Decoder.key_code(digit, pin))
        else:                                   # the driver's own table: the first four key bytes as a word, and its code
            words = {}
            for at in range(key_words, key_words + 8 * 16, 8):
                if word(at + 4) & 0xFFFFFF00 != PANEL_CODES:
                    break
                words[word(at)] = word(at + 4) & 0xFF
            for ks in range(1, 11):
                for k in (1, 2):
                    bit = 8 * ((ks - 1) // 2) + 3 * ((ks - 1) % 2) + (k - 1)        # (two KS lines to a byte: bits 0..1, 3..4)
                    if bit < 32 and 1 << bit in words:
                        labels[ks, k] = codes.get(words[1 << bit])
            check(len(words) == len(spec["labels"]), f"the panel driver's table at 0x{key_words:08X} has {len(spec['labels'])} keys "
                                                     f"({', '.join(f'0x{w:08X}: 0x{c:02X}' for w, c in words.items())})")
        named = {at: want.get(name, name) for at, name in labels.items() if name}
        check(named == spec["labels"], f"front_panel.py's names for the buttons are the key table's: {named}")

    if failures:
        print(f"\n[FAIL] {len(failures)} check(s) failed")
        sys.exit(1)
    print(f"\n[PASS] {title} boots into its application")
    sys.exit(0)
