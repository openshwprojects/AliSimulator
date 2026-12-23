"""
Remote survey: does the on-screen remote work on every firmware image?  Boots
the images under dumps/ whose sidecar says they draw -- or those whose path
contains one of the given words --, each in its own Python process, presses
DOWN and UP (or RIGHT and LEFT) and looks whether the picture goes there, back,
and there again: "OK".  Where it does not, the firmware's own code decides: the
function that makes a key table code of a received one is found in RAM and run by
itself on the frames of every key (ir_remote.own_codings).  "CODE": they come out
right, and the remote is one the firmware takes keys from; "WRONG ... takes
necfirst, not nec": IR_CODINGS (ali/ir_remote.py) sends this firmware the wrong
ones.  Without that function the other codings are tried on the screen.

  python tools/remote_survey.py --jobs 3             every image (about an hour)
  python tools/remote_survey.py S16 "OPENBOX S9"     these only, one at a time
  python tools/remote_survey.py --out shots          also save the screen it ended on
  python tools/remote_survey.py --keys T90           then press every other key: is one the box's last?
  python tools/remote_survey.py --power T90          then switch it off and on again with POWER

The keys come right after the first drawing, and once more half a minute of box
time later: some first-install wizards start a channel search by themselves
(Ferguson Ariva T65), some boxes restart (Openbox S16), others still show their
logo then.  Many Amiko and Edision updates stop at their maker's hardware check,
a message box in the middle of a black screen ("IDENT Error", "SW is not
designed for this HW"), and read no keys there: "CODE" as well, or "CHECK" where
the function was not found.  Some go on to their first-install wizard after it.

With --keys, "STUCK": after the key it names no key moves the picture any more, as
after MENU on the Opticum 7300 PVR, whose firmware waits for a security chip.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))   # the simulator's modules
os.environ.setdefault("ALISIM_ENGINE", "cpp")   # (as run_all_tests.py; Unicorn takes several times as long)

CODINGS = ("nec", "necfirst", "ext00", "cmd")
MIN_COLOURS = 4             # a first drawing (tools/screen_survey.py)
MOVED = 900                 # pixels a key must change; less may be a clock
REMOTE = ("MENU INFO EPG FAV TVRADIO TVRADIO RECALL OK RED GREEN YELLOW BLUE TEXT SUBTITLE AUDIO 1 0 "
          "CH+ VOL+ PAGE+ MUTE MUTE MENU").split()         # --keys: the window's (tv_gui.py), EXIT after each
CHECK_TEXTS = ("not designed for this HW", "IDENT Error")


def survey_one(path, budget_s, out_dir, keys, power):
    """Boot one image (in this process) and print its result as one JSON line."""
    import numpy as np
    from ali import gma_capture, ir_remote
    from front_panel import make_panel
    from simulator import AliMipsSimulator, flash_size_for

    panel, _keys, _desc = make_panel(path, log_handler=lambda m: None)
    panel.dump_enabled = False
    start, stops = time.time(), []
    result = {"path": path, "verdict": "NONE", "what": "", "coding": None}
    sim = None

    def switch_on(kept=None):
        """A box that has just got power (kept: after standby, see ali/standby.py)."""
        nonlocal sim
        sim = AliMipsSimulator(rom_size=flash_size_for(path), log_handler=lambda m: stops.append(m) if m[:3] == "[!]" else None)
        sim.setSPIDump(False)
        sim.setI2CDump(False)
        sim.setUartHandler(lambda c: None)
        sim.setGpioHandler(panel.on_gpio_write)
        sim.loadFile(path, kept=kept)
        result["coding"] = sim.ir_coding
        try:
            sim.attach_tuner()
        except Exception:
            pass                                    # no tuner model for this dump

    def now():
        return sim._vtime()                         # (the box's own time, in seconds)

    def run_for(seconds):
        end = now() + seconds
        while now() < end:
            t = now()
            sim.run(max_instructions=sim.instruction_count + 1_000_000, max_vtime=end)
            if now() == t:
                raise RuntimeError(f"the firmware stopped at {t:.0f} s of box time: {stops[-1] if stops else 'no reason given'}")

    def moved(a, b):
        return int((a != b).any(axis=2).sum()) if a.shape == b.shape else a.size

    def settled(least=2):
        """The screen once nothing has been drawn for 1.2 s, 8 s after a key at most."""
        t0 = last = now()
        ops = sim.ge_ops
        while now() - t0 < 8 and (now() - last < 1.2 or now() - t0 < least):
            run_for(0.25)
            if sim.ge_ops != ops:
                ops, last = sim.ge_ops, now()
        return sim.capture_screen()

    def press(key, least=2):
        try:
            sim.press_key(key)
        except KeyError:                            # not on this firmware's remote
            pass
        return settled(least)

    def there_and_back(ways):
        """(what moved, there and back and there again, or None; the most a key changed)"""
        most = 0
        for way in ways:
            for key in way:
                before = sim.capture_screen()
                most = max(most, moved(before, press(key, 5)))      # (the Opticum T90's menu comes after 4 s)
            for forth, back in (("DOWN", "UP"), ("RIGHT", "LEFT")):
                s0 = sim.capture_screen()
                s1 = press(forth)
                there, home = moved(s0, s1), moved(s0, press(back))
                most = max(most, there)
                small = min(MOVED, there // 3)
                if there >= MOVED and home < small and moved(s1, press(forth)) < small:
                    return f"{'+'.join([*way, forth])} {there} pixels, {back} back", most
        return None, most

    def message_box():
        """Black but for one box in the middle, and the maker's hardware check among the firmware's texts."""
        lit = sim.capture_screen().max(axis=2) > 24
        y, x = np.flatnonzero(lit.any(axis=1)), np.flatnonzero(lit.any(axis=0))
        if not len(y) or y[-1] - y[0] > lit.shape[0] * 0.3 or x[-1] - x[0] > lit.shape[1] * 0.5:
            return False
        ram = bytes(memoryview(sim.ram_buffer)[:min(sim.ram_size, 0x4000000)])
        return any(t.encode(e) in ram for t in CHECK_TEXTS for e in ("ascii", "utf-16-le", "utf-16-be"))

    def drawn():
        """Whether there is a picture, and not one of a few colours only (a bootloader's bar)."""
        rgb = sim.capture_screen()
        if not rgb.any():
            return False
        px = rgb.reshape(-1, 3).astype(np.uint32)
        return len(np.unique((px[:, 0] << 16) | (px[:, 1] << 8) | px[:, 2])) >= MIN_COLOURS

    def whole_remote():
        """The key after which no key moves the picture any more, or None."""
        last, quiet = "DOWN", 0
        for key in REMOTE:
            for k in (key, "EXIT"):
                before = sim.capture_screen()
                last, quiet = (k, 0) if moved(before, press(k, 1)) >= 300 else (last, quiet + 1)
            if quiet >= 6:                          # (or nothing to do for these keys: a box without channels)
                for pause, k in ((0, "MENU"), (0, "OK"), (0, "EXIT"), (20, "MENU"), (0, "DOWN"), (0, "EXIT"), (0, "MENU")):
                    run_for(pause)
                    before = sim.capture_screen()
                    if moved(before, press(k, 5)) >= 300:
                        quiet = 0
                        break
                else:
                    return last
        return None

    def off_and_on():
        """What POWER does: a box in standby shows nothing, and starts anew, bootloader and all, when woken."""
        t = now()
        try:
            sim.press_key("POWER")
        except KeyError:
            return "its remote has no POWER"
        while sim.capture_screen().any():
            if now() - t > 60:
                return "POWER does not switch it off"
            run_for(1)
        off = now() - t
        for _ in range(2):
            run_for(15)                             # (it may be busy saving its settings)
            t = now()
            sim.press_key("POWER")
            while now() - t < 120:
                run_for(1)
                if sim.standby is not None and sim.standby.wake:    # (POWER came, or its firmware restarts the box)
                    switch_on(sim.standby.kept())
                    t = now()
                elif drawn():
                    return f"POWER: off after {off:.0f} s, its screen back {now() - t:.0f} s after the next"
        return f"POWER: off after {off:.0f} s and not on again ({sim.platform.ir_state(sim)})"

    def survey():
        switch_on()
        asleep = True
        while now() < budget_s:
            run_for(1)
            if asleep and now() > budget_s / 2:
                asleep = False
                try:
                    sim.press_key("POWER")          # (a dump taken in standby: the Opticum 4000A)
                except (KeyError, RuntimeError):
                    pass
            if drawn():
                break
        else:
            return "NONE", f"no screen within {budget_s:.0f} s of box time"
        most, blocked = 0, False
        for ways, pause in ((([], ["MENU"]), 0), (([], ["MENU"], ["OK"], ["EXIT", "MENU"]), 30)):
            run_for(pause)
            if blocked and message_box():
                ways = ways[:1]                     # (still there)
            try:
                sim.press_key("DOWN")               # (raises while the key table is not in RAM yet)
            except RuntimeError as e:
                if pause:
                    return "NONE", str(e)
                continue
            result["coding"] = own = sim.ir_coding  # (a file no table knows: press_key has asked the firmware)
            settled()
            found, changed = there_and_back(ways)
            if found:
                return "OK", found
            most = max(most, changed)
            blocked = most < 300 and message_box()
        what = ("stops at the maker's hardware check" if blocked else f"no key does anything ({most} pixels at most)"
                if most < MOVED else f"the keys change the picture ({most} pixels), but not there and back")
        ram, table = np.frombuffer(sim.ram_buffer, np.uint8, sim.ram_size), sim._ir_key_table or {}
        remotes, address = ir_remote.accepted_addresses(ram), max(table.values(), default=0) >> 8
        if remotes and address not in remotes:
            return "WRONG", f"{what}; it takes keys from the remotes {', '.join(f'{r:02X}xx' for r in remotes)}, not {address:02X}xx"
        takes = ir_remote.own_codings(ram, table)
        if takes:
            if own not in takes:
                return "WRONG", f"{what}; its own key conversion takes {' and '.join(takes)}, not {own}"
            return "CODE" if blocked or most >= MOVED else "DEAD", f"{what}; its own key conversion takes {own}"
        for coding in CODINGS:
            if coding != own and not blocked:
                sim.ir_coding = coding
                found, _changed = there_and_back(([], ["MENU"]))
                if found:
                    return "WRONG", f"takes {coding}, not {own}: {found}"
        return "CHECK" if blocked else "SEE" if most >= MOVED else "DEAD", what
    try:
        result["verdict"], result["what"] = survey()
        if keys and result["verdict"] in ("OK", "SEE", "WRONG"):
            last = whole_remote()
            result["what"] += "; every key pressed" if last is None else f"; after {last} no key does anything"
            result["verdict"] = result["verdict"] if last is None else "STUCK"
        if power and result["verdict"] != "NONE" and not (result["verdict"] in ("CODE", "CHECK") and message_box()):
            result["what"] += "; " + off_and_on()
        if out_dir:
            name = os.path.splitext(os.path.basename(path))[0] + ".png"
            gma_capture.save_png(os.path.join(out_dir, name), sim.capture_screen())
    except Exception as e:                          # a crash is a result too
        result["what"] = f"{type(e).__name__}: {e}"[:200]
    result.update(seconds=round(time.time() - start), box=round(now()))
    print("RESULT " + json.dumps(result))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("words", nargs="*", help="only images whose path contains one of these (case-insensitive)")
    ap.add_argument("--jobs", type=int, default=1, help="images booted at a time")
    ap.add_argument("--budget", type=float, default=300, help="box time to the first drawing, seconds")
    ap.add_argument("--out", help="directory for the screen each image ended on")
    ap.add_argument("--keys", action="store_true", help="also press every other key, and see that the box goes on")
    ap.add_argument("--power", action="store_true", help="also switch each box off and on again with POWER")
    ap.add_argument("--one", help=argparse.SUPPRESS)        # the child process: survey this image
    args = ap.parse_args()
    if args.out:
        os.makedirs(args.out, exist_ok=True)
    if args.one:
        survey_one(args.one, args.budget, args.out, args.keys, args.power)
        return

    import dump_catalog
    paths = [p for p, d in dump_catalog.catalog() if d and d.get("simulator", {}).get("display")
             and (not args.words or any(w.lower() in p.replace(os.sep, "/").lower() for w in args.words))]
    print(f"{len(paths)} image(s), {args.jobs} at a time")

    def run_child(path):
        cmd = [sys.executable, os.path.abspath(__file__), "--one", path, "--budget", str(args.budget)]
        if args.out:
            cmd += ["--out", args.out]
        cmd += ["--keys"] * args.keys + ["--power"] * args.power
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=600).stdout
        except subprocess.TimeoutExpired:
            out = ""
        line = next((l for l in out.splitlines() if l.startswith("RESULT ")), None)
        r = json.loads(line[7:]) if line else {"verdict": "NONE", "what": "no result (crashed, or over 600 s)"}
        print(f"{r['verdict']:5} {os.path.relpath(path, dump_catalog.DUMPS_DIR)} [{r.get('coding')}]: {r['what']}, "
              f"{r.get('seconds', '?')} s", flush=True)
        return r["verdict"]

    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        verdicts = list(pool.map(run_child, paths))
    print("\n" + ", ".join(f"{verdicts.count(v)} {v}" for v in ("OK", "CODE", "CHECK", "WRONG", "STUCK", "SEE", "DEAD", "NONE") if v in verdicts))


if __name__ == "__main__":
    main()
