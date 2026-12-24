"""
Every firmware image under dumps/ has a sidecar (dump_catalog.py: <image>.json)
whose facts agree with the file (name, size, SHA-1 when given), which says
where the image came from (a source URL, or a note that the source is not
recorded), has a description, whose front-panel pins and IR coding agree
with the code's own tables (front_panel.PANELS, ir_remote.IR_CODINGS) -- so
the sidecars stay the one place these facts are stated -- and whose
tunerModel, if any, names a model tuners.py has at a valid 7-bit address.  dumps/README.md,
rendered from the sidecars by tools/dump_table.py, must be up to date.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))

from concurrent.futures import ThreadPoolExecutor
import chips
import dump_catalog
import dump_table
import front_panel
from ali import ir_remote
import tuners

print("=== Test: every firmware image has a correct sidecar (dump_catalog.py) ===")
failures = []
entries = dump_catalog.catalog()
rows = []


def _read_and_check(item):
    path, data = item
    if data is None:
        return dump_catalog.problems(path, data), None
    with open(path, "rb") as f:
        image_bytes = f.read()
    return (
        dump_catalog.problems(path, data, image_bytes=image_bytes),
        chips.detect(image_bytes).__name__,
    )


with ThreadPoolExecutor(max_workers=8) as _ex:
    _checked = list(_ex.map(_read_and_check, entries))

for (path, data), (entry_probs, fam) in zip(entries, _checked):
    if data is None:
        failures += entry_probs
        continue
    failures += entry_probs
    rel = os.path.relpath(path, dump_catalog.DUMPS_DIR)
    # the panel pins the decoders use must be the sidecar's
    spec = front_panel.panel_spec(path)
    panel = data["device"].get("panel")
    if spec is front_panel.DEFAULT:         # no entry of its own in PANELS
        spec = None
        if data["simulator"].get("display") and any((panel or {}).get(pin, front_panel.DEFAULT.get(pin)) != front_panel.DEFAULT.get(pin)
                                                    for pin in ("scl", "sda", "clk", "dio", "stb", "data")):
            failures.append(f"{rel}: no entry of front_panel.PANELS matches it, so its panel is looked for on GPIO "
                            f"{front_panel.DEFAULT['scl']} / {front_panel.DEFAULT['sda']}, not on the sidecar's pins")
    if spec and not panel:
        failures.append(f"{rel}: front_panel.PANELS has a panel for it, the sidecar none")
    elif spec:
        for pin in ("scl", "sda", "clk", "dio", "stb", "data"):
            if pin in spec and spec[pin] != panel.get(pin):
                failures.append(f"{rel}: panel {pin} is {panel.get(pin)} in the sidecar, {spec[pin]} in front_panel.PANELS")
        for seq_key in ("keys", "digits", "scan"):
            if seq_key in spec and list(spec[seq_key]) != list(panel.get(seq_key) or []):
                failures.append(f"{rel}: panel {seq_key} are {panel.get(seq_key)} in the sidecar, "
                                f"{list(spec[seq_key])} in front_panel.PANELS")
    model = data["device"].get("tunerModel")
    if model is not None:
        if model.get("chip") not in tuners.MODELS:
            failures.append(f"{rel}: tunerModel chip {model.get('chip')!r} is not one of tuners.MODELS")
        if not isinstance(model.get("address"), int) or not 0x08 <= model["address"] <= 0x77:
            failures.append(f"{rel}: tunerModel address {model.get('address')!r} is not a 7-bit I2C address")
    coding = ir_remote.coding_for(path)
    if data["device"].get("irCoding") != coding:
        failures.append(f"{rel}: irCoding {data['device'].get('irCoding')!r} in the sidecar, "
                        f"ir_remote.coding_for gives {coding!r}")

    dev, sim_info = data["device"], data["simulator"]
    sidecar_fam = (dev.get("family") or "").split()[0]
    if sidecar_fam != fam:
        failures.append(f"{rel}: device.family starts with {sidecar_fam!r}, chips.detect gives {fam!r}")
    plat = f"{fam} ({dev['chipId']})" if dev.get("chipId") else fam
    if sim_info.get("boots") and sim_info.get("application") and sim_info.get("display"):
        st = "boots+app+OSD"
    elif sim_info.get("boots") and sim_info.get("application"):
        st = "boots+app"
    elif sim_info.get("boots"):
        st = "boots only"
    else:
        st = "no"
    tmod = dev.get("tunerModel")
    dmod = dev.get("demodModel")
    if tmod:
        rf = f"{tmod['chip']}@0x{tmod['address']:02X}"
    elif dmod:
        rf = f"{dmod['chip']}@0x{dmod['address']:02X}"
    elif dev.get("demod"):
        rf = dev["demod"].split("(")[0].split(",")[0].strip()[:22]
    else:
        rf = "-"
    disp_parts = ["OSD" if sim_info.get("display") else "-"]
    if panel:
        disp_parts.append(panel.get("chip", "?").split()[0])
    if coding:
        disp_parts.append(f"ir:{coding}")
    rows.append((rel.replace("\\", "/"), plat, st, rf, " / ".join(disp_parts)))

readme = os.path.join(dump_catalog.DUMPS_DIR, "README.md")
try:
    with open(readme, encoding="utf-8") as f:
        current = f.read()
except OSError:
    current = ""
if current != dump_table.render(entries):
    failures.append("dumps/README.md is not what tools/dump_table.py renders from the sidecars (run it)")

if rows:
    w_file = max(len(r[0]) for r in rows + [("file", "", "", "", "")])
    w_plat = max(len(r[1]) for r in rows + [("", "platform", "", "", "")])
    w_stat = max(len(r[2]) for r in rows + [("", "", "status", "", "")])
    w_rf = max(len(r[3]) for r in rows + [("", "", "", "rf", "")])
    hdr = f"  {'file':<{w_file}} | {'platform':<{w_plat}} | {'status':<{w_stat}} | {'rf':<{w_rf}} | display"
    print("\n" + hdr)
    print("  " + "-" * (len(hdr) - 2))
    for r in rows:
        print(f"  {r[0]:<{w_file}} | {r[1]:<{w_plat}} | {r[2]:<{w_stat}} | {r[3]:<{w_rf}} | {r[4]}")
    print()

n_osd = sum(1 for _p, d in entries if d and d["simulator"].get("display"))
print(f"{len(entries)} images, {sum(1 for _p, d in entries if d)} sidecars ({n_osd} booting to OSD)")
for f in failures:
    print(f"  [FAIL] {f}")
if failures:
    print(f"\n[FAIL] {len(failures)} problem(s) in the dump sidecars")
    sys.exit(1)
print("  [PASS] every image has a sidecar that agrees with the file, the code's tables and dumps/README.md")
print("\n[PASS] dump sidecars")
