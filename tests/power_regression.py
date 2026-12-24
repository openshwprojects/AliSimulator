"""
Shared body of the POWER regressions (run_dump_*_power.py): boot a firmware dump
to its application's first screen, switch the box off with POWER on the remote,
press another key, which must not wake it, and switch it on with POWER again: the
same screen has to come back.

A box goes off in one of three ways (docs/development_notes.md).  Its bootloader
waits for the key in a loop, with the receiver on a slower clock and all 32 bits
of the code compared ("bootloader"); the chip's standby controller, or another
chip with the power switch, takes the main processor's power (ali/standby.py;
"controller"); or the application itself waits, with a dark screen, and then
restarts the box ("application"): it has the watchdog do it, or -- the M3328
boxes, `in_place` -- resets the chip's devices and jumps to the start of the
flash.  After a controller or the watchdog the box starts again in a new
simulator with what it kept, its flash and the controller's memory, as in
tv_gui.py's window; a jump to the flash is run by the simulator the box was
switched off in.  A test says which way its box has.

Every wait is in the firmware's own time (sim._vtime()).  The screen before, the
dark one and the screen after go to the test report with the front panel's
display of that moment.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import time

import report_artifacts
from ali import gma_capture
from front_panel import make_panel
from screen_regression import SimulatorCrash, compare, count_colours
from simulator import AliMipsSimulator, default_engine, flash_size_for

BOOT_S = 200            # the firmware's time to its first screen, at most
OFF_S = 60              # ... from POWER to a dark screen, and from there to the standby


def run(dump, title, way, settle_s=20, max_diff_pct=0.0, min_colours=8, in_place=False, down_s=0):
    """Exits the process with the test's result.  way: how this box goes off,
    "bootloader", "controller" or "application" (see above).  settle_s: how long
    after its first drawing the application takes the key (some save their settings
    first), and how long its second start gets before the comparison.  min_colours:
    what counts as a screen, more than a bootloader's bar.  in_place: the
    application's restart is a jump to the start of the flash, not the watchdog.
    down_s: how long after the dark screen the application takes no key yet."""
    print(f"=== {title}: POWER switches it off and on again ===")
    for left in range(1 if default_engine() == "cpp" else 2)[::-1]:     # (Unicorn's slice-stop race, see screen_regression.py)
        try:
            ok = _run(dump, way, settle_s, max_diff_pct, min_colours, in_place, down_s)
            break
        except SimulatorCrash as e:
            print(f"[{'WARN' if left else 'FAIL'}] {e}" + ("; booting again" if left else ""))
            ok = False
    print(f"\n[{'PASS' if ok else 'FAIL'}] {title}: POWER")
    sys.exit(0 if ok else 1)


def _run(dump, way, settle_s, max_diff_pct, min_colours, in_place, down_s):
    name = os.path.splitext(os.path.basename(sys.argv[0]))[0].replace("run_dump_", "")
    start, ok, sim = time.time(), True, None
    panel, _buttons, _description = make_panel(dump, log_handler=lambda m: None)
    panel.dump_enabled = False

    def check(cond, msg):
        nonlocal ok
        print(f"  [{'PASS' if cond else 'FAIL'}] {msg}")
        ok &= bool(cond)

    def switch_on(kept=None):
        """A box that gets its power: new, or after standby with what its controller kept."""
        nonlocal sim
        sim = AliMipsSimulator(rom_size=flash_size_for(dump), log_handler=lambda m: None)
        sim.setSPIDump(False)
        sim.setI2CDump(False)
        sim.setUartHandler(lambda c: None)
        sim.setGpioHandler(panel.on_gpio_write)
        sim.loadFile(dump, kept=kept)
        sim.attach_tuner()

    def run_for(seconds, until=lambda: False):
        """The time it took (firmware seconds) until `until`, or None after `seconds`."""
        t0 = sim._vtime()
        end = t0 + seconds
        while sim._vtime() < end:
            before = sim._vtime()
            try:
                sim.run(max_instructions=sim.instruction_count + 5_000_000, max_vtime=min(before + 0.5, end))
            except Exception as e:
                raise SimulatorCrash(f"{type(e).__name__}: {e} at {time.time() - start:.0f} s") from e
            if sim._vtime() <= before:
                raise SimulatorCrash(f"the firmware stopped ({sim._stop_reason}) at {time.time() - start:.0f} s")
            if until():
                return sim._vtime() - t0
        return None

    def shot(what):
        path = report_artifacts.path(f"{name}_{what.replace(' ', '_')}.png")
        rgb = sim.capture_screen(path)
        shown = panel.get_display_text() if getattr(panel, "has_display", True) else None
        report_artifacts.image(path, what, panel=panel.digits if shown is not None else None, panel_text=shown)
        print(f"[{time.time() - start:6.1f}s] {what}: {count_colours(rgb)} colours, front panel [{shown}]; {sim.platform.ir_state(sim)}")
        return rgb

    def first_screen():
        took = run_for(BOOT_S, lambda: count_colours(sim.capture_screen()) >= min_colours)
        if took is None:
            raise SimulatorCrash(f"no screen within {BOOT_S} s of the firmware's time")
        run_for(settle_s)
        return took

    def dark():
        return not sim.capture_screen().any()

    def off():
        return dark() if way == "application" else sim.platform.in_standby(sim)

    def restarts():
        """It gets, or has, its power back."""
        return sim.standby is not None and sim.standby.wake

    switch_on()
    first_screen()
    before = shot("the box is on")
    sim.press_key("POWER")
    took = run_for(OFF_S, dark)
    check(took is not None, f"POWER makes the screen dark ({took or OFF_S:.1f} s of the firmware's time)")
    check(off() or run_for(OFF_S, off) is not None, "the box is in standby")
    does = "controller" if sim.standby is not None and sim.standby.off else "bootloader" if sim.platform.in_standby(sim) else "application"
    check(does == way, {"controller": "the main processor has no power", "bootloader": "the bootloader waits for the key",
                        "application": "the application waits for the key"}[does])
    run_for(down_s)
    shot("the box is off")
    sim.press_key("OK")
    run_for(3)
    check(off() and dark() and not restarts(), "OK does not switch it on")
    unpacked = len(sim.lzma_decodes)
    sim.press_key("POWER")
    if in_place:                    # (the bootloader runs again in this simulator: it unpacks the main code anew)
        run_for(10, lambda: len(sim.lzma_decodes) > unpacked or restarts())
        check(len(sim.lzma_decodes) > unpacked and not restarts(),
              "POWER does (the application jumps to the start of the flash, and the bootloader unpacks the main code again)")
    elif way == "bootloader":
        run_for(3, lambda: not off())
        check(not off(), "the bootloader has seen POWER")
    else:
        run_for(3, restarts)
        check(restarts(), f"POWER does ({sim.standby.why})")
        switch_on(sim.standby.kept())
    took = first_screen()
    differ, percent, _most, mask = compare(shot("the box is on again"), before)
    check(percent <= max_diff_pct, f"the same screen is back after {took:.0f} s: {differ} pixels differ "
                                   f"({percent:.2f}%, allowed {max_diff_pct:.2f}%)")
    if percent > max_diff_pct:
        path = report_artifacts.path(f"{name}_diff.png")
        gma_capture.save_png(path, mask.astype("uint8")[..., None].repeat(3, axis=2) * 255)
        report_artifacts.image(path, f"the pixels that differ ({differ})")
    print(f"[{time.time() - start:6.1f}s] done")
    return ok
