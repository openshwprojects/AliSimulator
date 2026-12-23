#!/usr/bin/env python3
"""Build the small RAM test applications (app.c: the v1-v3 releases; hello.c:
the flash survey's) with a MIPS little-endian GCC cross toolchain, for the
emulator's bootloader tests.

The v4 demo (command line, TV picture, USB, the players) is its own repository
now, AliApp (W:/GIT/AliApp locally); its released images stay in bin/ here
for the tests that boot them."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def find_prefix(explicit=None):
    if explicit:
        return explicit.replace("\\", "/")
    if os.environ.get("MIPS_CROSS_COMPILE"):
        return os.environ["MIPS_CROSS_COMPILE"].replace("\\", "/")
    for prefix in ("mipsel-none-elf-", "mipsel-linux-gnu-", "mipsel-unknown-elf-"):
        compiler = shutil.which(prefix + "gcc")
        if compiler:
            p = compiler[:-7] if compiler.lower().endswith("gcc.exe") else compiler[:-3]
            return p.replace("\\", "/")
    raise SystemExit("MIPS GCC not found. Set MIPS_CROSS_COMPILE or pass --cross-prefix /path/bin/mipsel-none-elf-")


DEFAULT_LOAD_ADDRESS = 0x80000200


def _tree_digest(paths):
    h = hashlib.sha256()
    for p in paths:
        h.update(str(p.name).encode("utf-8") + b"\0")
        h.update(p.read_bytes() + b"\0")
    return h.hexdigest()


def build(output, version="v1", cross_prefix=None, *, sources=("app.c",),
          load_address=DEFAULT_LOAD_ADDRESS, defines=None, start="start.S", disasm=True):
    """Compile `start` (start.S; the flash survey's test application uses the
    self-relocating survey_start.S) + `sources` (files in this folder) into
    OUTPUT/app.bin, linked to run at `load_address` (the main code chunk's
    load and entry address; link.ld's own is 0x80000200).  `defines`:
    {name: value} for -D."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", version):
        raise ValueError("version must contain only letters, digits, dot, underscore or dash")
    if load_address & 3 or not 0x80000000 <= load_address < 0xA0000000:
        raise ValueError(f"load address {load_address:#x} must be a word-aligned KSEG0 address")
    prefix = find_prefix(cross_prefix)
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    elf, binary = output / "app.elf", output / "app.bin"
    linker_script = HERE / "link.ld"
    if load_address != DEFAULT_LOAD_ADDRESS:
        # the same script with the RAM region (and so _start) moved
        text = linker_script.read_text(encoding="utf-8")
        moved = text.replace("ORIGIN = 0x80000200, LENGTH = 0x007ffe00",
                             f"ORIGIN = {load_address:#010x}, LENGTH = 0x007ffe00")
        if moved == text:
            raise RuntimeError("link.ld no longer has the expected MEMORY line")
        linker_script = output / "link.ld"
        linker_script.write_text(moved, encoding="utf-8")
    arch_flags = ["-EL", "-march=mips32", "-mabi=32", "-msoft-float", "-mno-mips16",
                  "-mno-abicalls", "-fno-pic", "-fno-pie", "-G0", "-Os", "-ffreestanding",
                  "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables",
                  "-fno-asynchronous-unwind-tables"]
    flags = [*arch_flags, "-nostdlib", "-nostartfiles",
             # Linux cross GCC may default to PIE even with -fno-pie on the
             # compile step. The bootloader supplies no dynamic ELF loader.
             "-static", "-no-pie",
             "-Wall", "-Wextra", "-Werror", f'-DAPP_VERSION="{version}"']
    for name, value in (defines or {}).items():
        if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", name):
            raise ValueError(f"invalid define name {name!r}")
        flags.append(f"-D{name}" if value is None else f"-D{name}={value}")
    all_sources = [start, *sources]
    obj_dir = output / "objs"
    obj_dir.mkdir(parents=True, exist_ok=True)
    shared_deps = sorted(HERE.glob("*.h"), key=lambda p: p.relative_to(HERE).as_posix())
    asm_deps_hash = _tree_digest(shared_deps)
    inc_re = re.compile(r'^\s*#\s*include\s*"([^"]+)"', re.MULTILINE)
    search_dirs = (HERE,)

    def unit_deps_digest(src_path: Path) -> str:
        if src_path.suffix.lower() != ".c":
            return asm_deps_hash
        seen = {}
        stack = [src_path]
        while stack:
            cur = stack.pop()
            try:
                txt = cur.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for inc in inc_re.findall(txt):
                for base in (cur.parent, *search_dirs):
                    cand = (base / inc).resolve()
                    if cand.is_file() and cand not in seen:
                        seen[cand] = True
                        stack.append(cand)
                        break
        ordered = sorted(seen.keys(), key=lambda p: p.as_posix())
        return _tree_digest(ordered)

    def compile_unit(item):
        idx, rel = item
        src_path = HERE / rel
        obj_path = obj_dir / f"{idx:03d}_{src_path.stem}.o"
        stamp_path = obj_dir / f"{idx:03d}_{src_path.stem}.stamp"
        unit_flags = flags
        u_deps = unit_deps_digest(src_path)
        unit_key = hashlib.sha256((prefix + "\0" + "\0".join(unit_flags) + "\0" + u_deps + "\0" +
                                   rel + "\0").encode("utf-8") + src_path.read_bytes()).hexdigest()
        if obj_path.exists() and stamp_path.exists() and stamp_path.read_text(encoding="utf-8").strip() == unit_key:
            return str(obj_path)
        print(f"  [cc] {rel}", flush=True)
        subprocess.run([prefix + "gcc", *unit_flags, "-c", str(src_path), "-o", str(obj_path)], check=True)
        stamp_path.write_text(unit_key + "\n", encoding="utf-8")
        return str(obj_path)

    workers = min(8, max(2, os.cpu_count() or 4))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        obj_files = list(pool.map(compile_unit, enumerate(all_sources)))

    command = [prefix + "gcc", *flags, *obj_files,
               "-Wl,--build-id=none", "-Wl,-T," + str(linker_script),
               "-Wl,-Map," + str(output / "app.map"), "-o", str(elf)]
    subprocess.run(command, check=True)
    subprocess.run([prefix + "objcopy", "-O", "binary", str(elf), str(binary)], check=True)
    if disasm:
        disassembly = subprocess.check_output([prefix + "objdump", "-d", str(elf)], text=True)
        (output / "app.disasm").write_text(disassembly, encoding="utf-8")
    compiler_version = subprocess.check_output([prefix + "gcc", "--version"], text=True).splitlines()[0]
    manifest = {"version": version, "load_address": f"{load_address:#010x}",
                "entry_address": f"{load_address:#010x}", "sources": list(sources),
                "defines": defines or {},
                "binary_size": binary.stat().st_size, "compiler": compiler_version,
                "command": command}
    (output / "build.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Built {binary} ({binary.stat().st_size} bytes), entry {load_address:#010x}, {version}")
    return binary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cross-prefix", help="compiler prefix, including the final dash")
    parser.add_argument("--version", default="v1")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--no-disasm", action="store_true",
                        help="skip writing app.disasm for faster iterative builds")
    args = parser.parse_args()
    build(args.output or ROOT / "build" / "maciej_app" / args.version, args.version, args.cross_prefix,
          disasm=not args.no_disasm)


if __name__ == "__main__":
    main()
