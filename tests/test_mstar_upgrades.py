#!/usr/bin/env python3
"""
Every MStar image in the catalog (dump_catalog.py: device.family MSD7818 or
MSD7T01) as the simulator takes it, without running it: the flash it stands
for (platforms.flash_from_file: a USB upgrade file's spi_wrc writes on an
erased part, mstar/upgrade.py; a flash dump as it is) is detected as its
sidecar's family, holds the eCos application's header (MSD7818.app_header, at
0x80000 or 0x90000, the MSD7T01's at 0x70000) with the whole application inside what the upgrade writes, and
leaves U-Boot's environment sectors erased; the unpacked application has the
eCos idle loop the C++ core skips (MSD7818.find_idle_loop: the 12- and the
6-instruction builds) and the remote's key table press_key reads
(MSD7818.find_key_table), which is the remote of the box's maker -- nine
remotes across the catalog's boxes, the MSD7816's (Samtel ST999) among them.
"""
import lzma
import os
import sys
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import numpy as np

import chips
import dump_catalog
import platforms
from chips.msd7818 import KEY_CODES, MSD7818
from mstar import upgrade

FLASH = 0x400000
ENV = (0x3E0000, 0x3F0000)          # U-Boot's environment and its copy
REMOTES = {                         # (UP, DOWN, OK, MENU) commands -> the remote
    (0x02, 0x0A, 0x06, 0x04): "Comsat",
    (0x16, 0x1A, 0x13, 0x54): "WIWA / KORR",
    (0x17, 0x1A, 0x15, 0x16): "Ferguson",
    (0x06, 0x16, 0x1A, 0x05): "Manta / Overmax / Maximum / jTab",
    (0x44, 0x48, 0x06, 0x03): "Elpio",
    (0x13, 0x11, 0x19, 0x0D): "Not Only TV",
    (0x11, 0x14, 0x15, 0x0D): "Samtel",       # (a satellite application: its 0x0D is EXIT)
    (0x00, 0x01, 0x1F, 0x1C): "Newmax",       # (the first of its application's eight, in no order)
    (0x44, 0x48, 0x06, 0x07): "Stargold",     # (its 0x0D is EXIT too)
}
MAKERS = {"COMSAT": "Comsat", "WIWA": "WIWA / KORR", "KORR": "WIWA / KORR", "FERGUSON": "Ferguson",
          "MANTA": "Manta / Overmax / Maximum / jTab", "OVERMAX": "Manta / Overmax / Maximum / jTab",
          "MAXIMUM": "Manta / Overmax / Maximum / jTab", "JTAB": "Manta / Overmax / Maximum / jTab",
          "ELPIO": "Elpio", "NOT ONLY TV": "Not Only TV", "SAMTEL": "Samtel", "GETMECOM": "Samtel", "NEWMAX": "Newmax",
          "STARGOLD": "Stargold"}
failures = []


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


def survey(path):
    """What the simulator would see of one image: a dict of facts (or of the error)."""
    with open(path, "rb") as f:
        data = f.read()
    flash = platforms.flash_from_file(data, FLASH)
    out = {"upgrade": upgrade.script(data) is not None, "family": chips.detect(flash).__name__}
    header = MSD7818.app_header(flash)
    if header is None:
        return out
    load, entry, offset, size = header
    out["header"] = header
    out["written"] = max(o + len(p) for o, p in upgrade.writes(data)) if out["upgrade"] else len(data)
    out["env_erased"] = all(bytes(flash[s:s + 0x10000]) == b"\xFF" * 0x10000 for s in ENV) if out["upgrade"] else None
    app = lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(bytes(flash[offset:]))
    ram = np.zeros(0x00800000, np.uint8)
    ram[load - 0x80000000:load - 0x80000000 + len(app)] = np.frombuffer(app, np.uint8)
    out["unpacked"] = len(app)
    out["idle"] = MSD7818.find_idle_loop(ram)
    keys = MSD7818.find_key_table(ram)
    out["remote"] = REMOTES.get(tuple(keys.get(KEY_CODES[k]) for k in ("UP", "DOWN", "OK", "MENU")))
    out["all_keys"] = all(KEY_CODES[k] in keys for k in ("UP", "DOWN", "LEFT", "RIGHT", "OK", "MENU", "EXIT"))
    return out


print("=== Test: the MStar images: flash, application, idle loop, remote ===")
images = [(path, data) for path, data in dump_catalog.catalog()
          if data and (data["device"].get("family") or "").startswith(("MSD7818", "MSD7T01"))]
with ThreadPoolExecutor(max_workers=8) as pool:
    results = list(pool.map(lambda item: survey(item[0]), images))
for (path, data), r in zip(images, results):
    rel = os.path.relpath(path, dump_catalog.DUMPS_DIR).replace("\\", "/")
    maker = next(v for k, v in MAKERS.items() if rel.upper().startswith(k))
    load, entry, offset, size = r.get("header") or (0, 0, 0, 0)
    ok = (data["device"]["family"].startswith(r["family"] + " ") and "header" in r and (load, entry) == (0x80000180, 0x80000224)
          and offset + size <= r["written"] and r["env_erased"] is not False and r["unpacked"] > 0x600000
          and r["idle"] is not None and r["remote"] == maker and r["all_keys"])
    check(ok, f"{rel}: {'upgrade' if r['upgrade'] else 'flash'}, {r['family']}, application at 0x{offset - 0x1C:X} "
              f"({r.get('unpacked', 0)} bytes), idle loop 0x{r.get('idle') or 0:08X}, the {r.get('remote')} remote")
check(len(images) >= 26, f"{len(images)} MStar images in the catalog")
if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] MStar images")
