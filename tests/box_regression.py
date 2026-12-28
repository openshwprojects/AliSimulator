"""
Boots boxes of the catalog until their first full screen, then presses a key or two: the part
the run_dump_new_boxes_*.py tests share.
"""
import numpy as np

from front_panel import make_panel
from screen_regression import count_colours
from simulator import AliMipsSimulator, flash_size_for


def run_until(sim, seconds, condition=lambda: False):
    until = sim._vtime() + seconds
    while sim._vtime() < until:
        sim.run(max_instructions=sim.instruction_count + 1_000_000)
        if condition():
            return True
    return False


def drawn_when(colours):
    """The condition "the first full screen is there": so many colours, or a function of the simulator."""
    return colours if callable(colours) else lambda sim: count_colours(sim.capture_screen()) >= colours


def check_boxes(boxes):
    """boxes: (image, family, colours of its first full screen or a function that says it is there,
    limit in s of the firmware's time, keys -- "MENU, DOWN": one after the other, "panel ...": a
    front-panel button; None: the screen only has to stay on).
    Prints every check and returns the failed ones."""
    failures = []

    def check(ok, text):
        print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
        if not ok:
            failures.append(text)

    for dump, family, colours, limit, keys in boxes:
        name = dump.split("/")[0]
        sim = AliMipsSimulator(rom_size=flash_size_for(dump), log_handler=lambda m: None)
        sim.setSPIDump(False)
        sim.setUartHandler(lambda c: None)
        panel, buttons, _description = make_panel(dump, log_handler=lambda m: None)
        panel.dump_enabled = False
        sim.setGpioHandler(panel.on_gpio_write)
        sim.loadFile(dump)
        sim.attach_tuner()
        full = drawn_when(colours)
        drawn = run_until(sim, limit, lambda: full(sim))
        check(type(sim.chip).__name__ == family and drawn,
              f"{name}: {type(sim.chip).__name__}, drawn after {sim._vtime():.0f} s of the firmware's time")
        if not drawn:
            continue
        run_until(sim, 14)
        before = sim.capture_screen().copy()
        if keys is None:
            check(full(sim), f"{name}: the screen stays on")
            continue
        for key in keys.split(", "):
            if key.startswith("panel "):
                panel.press_key(dict(buttons)[key.split()[1]])
            else:
                sim.press_key(key)
            # (15 s: the Newmax NM-771 asks its tuner, which nothing answers for, before its menu opens)
            moved = run_until(sim, 15, lambda: np.count_nonzero((sim.capture_screen() != before).any(-1)) > 5000)
            check(moved, f"{name}: {key} changes the screen")
            run_until(sim, 3)
            before = sim.capture_screen().copy()
    return failures
