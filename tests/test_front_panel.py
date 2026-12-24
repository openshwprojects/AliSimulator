"""
Fast check of front_panel.py's table, without a firmware: every entry is the one
its own name finds (none hides behind an earlier one), its decoder can be made,
its buttons' names and codes are unique and every name it gives has a button --
a click in tv_gui.py's window and the screen tests' ("panel", name) steps go by
them --, and the decoder holds a clicked key for as many key reads as the entry
says.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import front_panel

ok = True


def check(bad, msg):
    global ok
    print(f"  [{'FAIL' if bad else 'PASS'}] {msg}" + (f": {', '.join(bad)}" if bad else ""))
    ok &= not bad


hidden, twice, nameless, holds = [], [], [], []
for pattern, spec in front_panel.PANELS:
    if front_panel.panel_spec(pattern) is not spec:
        hidden.append(pattern)
        continue
    dec, buttons, _desc = front_panel.make_panel(pattern, log_handler=lambda m: None)
    names, codes = [n for n, _c in buttons], [c for _n, c in buttons]
    if len(set(names)) != len(names) or len(set(codes)) != len(codes):
        twice.append(pattern)
    if not set(spec.get("labels", {}).values()) <= set(names):
        nameless.append(pattern)
    if ("hold_reads" in spec or spec["chip"] in ("tm1650", "tm1628")) and dec.hold_reads != spec.get("hold_reads", 1):
        holds.append(f"{pattern} ({dec.hold_reads})")

print(f"{len(front_panel.PANELS)} entries, {sum(bool(s.get('labels')) for _p, s in front_panel.PANELS)} with named buttons")
check(hidden, "every entry is found by its own name")
check(twice, "no button name and no key code twice on a panel")
check(nameless, "every name has its button")
check(holds, "a click is held as long as the entry says")
print("[PASS] front-panel table" if ok else "[FAIL] front-panel table")
sys.exit(0 if ok else 1)
