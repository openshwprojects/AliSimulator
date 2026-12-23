"""
Shared body of the S3922 regressions (run_dump_hd9265_*_app_starts.py,
run_dump_mini_4k_*_app_starts.py, run_dump_v8_uhd_app_starts.py): the flash
image's layout -- the NCRC chunk chain, the ARM core's boot code at 0x800 and
the HEAD record that names the MIPS bootloader --, then a boot
(chips/s3922.py) until the application has drawn, with the checks on what it
did on the way.  Exits the process with the test's result.
"""
import os
import struct
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import time

import report_artifacts
from ali import gma_capture
from chips.base import chunk_chain, maincode
from chips.s3922 import RAM_SIZE, head_record
from front_panel import make_panel
from screen_regression import count_colours
from simulator import AliMipsSimulator, default_engine, flash_size_for, resolve_dump

STEP = 1_000_000                        # instructions between the run's checks of its targets
SETTLE_S = 3                            # emulation time given to the drawing after the last target
KEY_S = 10                              # and to the application to take a panel key


def run(dump, title, bootloader, load_address, main_chunk, names, panel, min_ge_ops, uart=(), limit=400_000_000,
        retries=1, panel_keys=None):
    """bootloader: the first chunk's version, whose code the HEAD record sends
    to load_address; main_chunk: (offset, name, version) of the main code,
    which names each of `names`; panel: the texts the front panel shows, in
    this order; min_ge_ops: the graphics-engine commands the application's
    screen takes; uart: texts of the UART output; panel_keys: (address of the
    word where the application keeps the last panel key, {label in
    front_panel.py: panel code}), each of which is pressed on that screen.
    `retries` boots again on the Unicorn engine (its slice-stop race, README
    "Things learned")."""
    print(f"=== Regression Test: {title} ===")
    path = resolve_dump(dump)
    with open(path, "rb") as f:
        data = f.read()
    ok = True

    def check(good, text):
        nonlocal ok
        print(f"  [{'PASS' if good else 'FAIL'}] {text}")
        ok &= bool(good)

    chunks = list(chunk_chain(data))
    mc = maincode(data) or b""
    head = head_record(data) or (0, 0, 0)
    check(chunks[:1] == [(0, "bootloader", bootloader)] and main_chunk in chunks,
          f"{len(chunks)} NCRC chunks: bootloader {bootloader!r}, {main_chunk[1]} {main_chunk[2]!r} at 0x{main_chunk[0]:06X}")
    check(struct.unpack_from("<2I", data, 0x800) == (0xEA000006, 0xEAFFFFFE),
          "0x800 holds the ARM core's boot code (its exception vectors)")
    check(head[1] == load_address,
          f"the HEAD record sends the MIPS bootloader at 0x{head[0]:06X} to 0x{head[1]:08X} (expected 0x{load_address:08X})")
    check(all(n.encode() in mc for n in names), f"the {len(mc):,} bytes of main code name {', '.join(names)}")

    if default_engine() == "cpp":
        retries = 0     # (the C++ core is deterministic)
    for attempt in range(retries + 1):
        out, texts, error, done_vt = [], [], None, None
        sim = AliMipsSimulator(rom_size=flash_size_for(path), log_handler=lambda m: None)
        sim.lzma_insns_per_byte = 0     # the bootloader's decoder takes no emulation time
        sim.setSPIDump(False)
        sim.setI2CDump(False)
        sim.setUartHandler(lambda c, out=out: out.append(c if isinstance(c, str) else chr(c)))
        decoder, keys, desc = make_panel(path, log_handler=lambda m: None)
        decoder.dump_enabled = False
        sim.setGpioHandler(decoder.on_gpio_write)
        sim.loadFile(path)
        t0 = time.time()

        def shown():
            """Whether the panel showed the wanted texts, in this order."""
            it = iter(texts)
            return all(t in it for t in panel)

        try:
            while sim.instruction_count < limit and (done_vt is None or sim._vtime() < done_vt + SETTLE_S):
                sim.run(max_instructions=sim.instruction_count + STEP)
                text = decoder.get_display_text()
                if not texts or texts[-1] != text:
                    texts.append(text)
                    print(f"[{time.time() - t0:6.1f}s] front panel shows [{text}]", flush=True)
                if done_vt is None and shown() and sim.ge_ops >= min_ge_ops:
                    done_vt = sim._vtime()
        except Exception as e:
            error = e
        print(f"{time.time() - t0:.1f}s, {sim.instruction_count:,} instructions, {sim._vtime():.1f}s of emulation time"
              + (f", stopped: {error!r}" if error else ""))
        if (error is None and done_vt is not None) or attempt == retries:
            break
        print(f"[WARN] simulator stalled/crashed ({error or 'target not reached'}); booting again")

    text = "".join(out)
    rgb = sim.capture_screen()
    if os.environ.get("ALISIM_REPORT_DIR"):
        shot = report_artifacts.path("screen.png")
        gma_capture.save_png(shot, rgb)
        report_artifacts.image(shot, "the application's screen", panel=decoder.digits,
                               panel_text=decoder.get_display_text())
    colours = count_colours(rgb)
    check(type(sim.chip).__name__ == "S3922" and sim.chip.chip_id == 0x3922,
          f"the image is run as the S3922 family ({type(sim.chip).__name__}, 0x{sim.chip.chip_id:04X})")
    check(sim.ram_size == RAM_SIZE, f"with {sim.ram_size >> 20} MB of DDR")
    for s in uart:
        check(s in text, f"the UART shows {s!r}")
    check(sim.cp0_ebase == 0x800A2000, f"the application moved its exception vectors: EBase 0x{sim.cp0_ebase:08X}")
    check(shown(), f"front panel ({desc}): {' -> '.join(f'[{t}]' for t in panel)} (seen: {texts})")
    check(sim.ge_ops >= min_ge_ops, f"{sim.ge_ops} graphics-engine commands ({min_ge_ops} wanted)")
    check(colours >= 10, f"the display engine's layers show the application's screen ({colours} colours)")
    if panel_keys and error is None:
        address, codes = panel_keys
        got = {}
        for label, code in keys:
            if label in codes:
                decoder.press_key(code)         # as long as a click in the GUI
                end = sim._vtime() + KEY_S
                while got.get(label) != codes[label] and sim._vtime() < end:
                    sim.run(max_instructions=sim.instruction_count + STEP // 5)
                    got[label] = int.from_bytes(sim.peek(address, 4), "little")
        check(got == codes, f"each panel key arrives as its code: {', '.join(f'{k} 0x{v:08X}' for k, v in got.items())}")
    check(error is None, "the simulator runs on without an error")
    print(f"\n[{'PASS' if ok else 'FAIL'}] {title}")
    sys.exit(0 if ok else 1)
