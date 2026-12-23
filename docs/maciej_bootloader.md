# Applications for the original Opticum N2 bootloader

This workflow targets `dumps/dump_maciej.bin`, the Opticum STB HD N2 / ALi
M3801 dump supplied by maciej_333. It builds a small independent C application
and updates the application through the existing UART bootloader. The original
dump is never overwritten. The demonstration uses the DRAM and clock setup
already performed by the original loader; it is not a replacement reset ROM.

## Ready-to-use binaries

The latest application is the v4 demo (below): a command line, a TV picture,
the front panel, the remote control and the USB port. v3 is the small
application of the first software-restart tests; v2 files remain available
for reproducing the first hardware validation. The v4 files here are the
images this repository's tests boot; newer builds, and the same image as a
USB upgrade file (`.abs`) for the box's original menu, come from AliApp.

- [v4 UART payload](../firmware/maciej_app/bin/elektroda_ali_m3801_maciej_v4.maincode.bin):
  64 KiB application chunk for upload at `0x50000`.
- [v4 full flash image](../firmware/maciej_app/bin/elektroda_ali_m3801_maciej_v4.bin):
  complete 4 MiB image for the simulator or an external programmer.
- [v4 manifest](../firmware/maciej_app/bin/elektroda_ali_m3801_maciej_v4.json):
  sizes, addresses, commands, and SHA-256 checksums.
- [Portable v4 UART ZIP](../firmware/maciej_app/bin/maciej_uart_v4.zip):
  standalone `maciej_uart.py`, payload, and plain-ASCII English instructions
  ([README_UART_v4.txt](../firmware/maciej_app/bin/README_UART_v4.txt)).
- The same four files exist for v3 (`..._v3.*`, `maciej_uart_v3.zip`).

```powershell
python tools/maciej_uart.py --port COM3 --capture-boot 60 flash firmware/maciej_app/bin/elektroda_ali_m3801_maciej_v4.maincode.bin --backup before-maciej-v4.bin
```

Replace `COM3` with the tuner adapter. For stock firmware or v1/v2, power the
tuner on after capture starts. When v3 is already running, leave it powered:
the first capture `c` requests a restart and subsequent `c` bytes interrupt
the original loader. A single `c` without continuing capture need not leave
the receiver in the loader. The unchanged Python and C# capture protocols
support this path. A new backup filename is required for every update.

From the extracted ZIP, install `pyserial` and use the same command with
`maciej_uart.py` and the payload filename in the current directory.
The image uses LZMA and CRC checks; no encryption or signing step is needed.
The updater preserves the loader and all bytes outside the maincode payload.

## UART restart in v3

The application accepts individual characters without Enter at 115200 8E1:

- `v`: print the banner and version.
- `p`: reply `pong v3`.
- `r`: restart through the original loader and boot the application again.
- `c`: restart for the updater's repeated-`c` bootloader capture.

The shipped v3's `platform_restart` follows the M3801/S3811 branch of this
dump's own `sys_watchdog_reboot` / `sys_ic_reboot`: set the warm-boot
marker, restore SPI controller mode, mask CPU interrupts, pulse the same
peripheral reset registers, and jump to `0xBFC00000`. The original loader
then reinitializes DRAM and caches and loads the application. The app waits
for UART transmit completion before restarting. It neither writes flash nor
replaces the bootloader. These register values apply to the exact supported
loader and board profile, not arbitrary ALi devices. Since the v4 demo
`start.S` resets the chip through the watchdog first and keeps this path
as the fallback (see the v4 demo below): the jump hung on a real box once
the display engine and VCAP were running.

`tests/run_dump_maciej_app_restart.py` builds the source. On C++ it exercises
two updates with different application bytes in one continuously running
simulator using the production Python CLI. It checks full backups/readbacks,
`r`, repeated-`c` capture, the original loader's verification, application
replies, and flash preservation. On Unicorn it checks native restarts,
software capture, and reboot without the long full-flash transfers. It is
included in the GitHub `--slow` suite; artifacts are under
`build/maciej_app/selftest/ENGINE/restart/`.

`tests/run_dump_maciej_ready_v3.py` also tests the exact shipped v3 binary and
ZIP on both engines: archive contents and hashes, native cold boot, three
`r` restarts, software capture, loader handshake/reboot, and unchanged flash.
This shorter regression runs in the default suite, with artifacts under
`build/maciej_app/selftest/ENGINE/ready_v3/`.

## The v4 demo

The v4 demo -- a command line, the TV picture, the front panel, the remote
control, USB devices, the network and the players -- is its own repository
now, AliApp (checked out beside this one), with its source, its build, its
release files and an online build that turns out the full flash image and
the USB upgrade file. Its description, formerly here, is AliApp's
`docs/demo.md`.

This repository keeps the released v4 images in `firmware/maciej_app/bin/`
and the emulator tests that boot them: `tests/run_dump_maciej_demo_v4.py`
(the Opticum board) and `tests/run_dump_maciej_demo_v4_comsat.py` (the
Comsat TE 1050 HD board), with the two of the demo's headers they read
pinned in `tests/data/maciej_v4/`. With `ALIAPP_DIR` set to an AliApp
checkout, the first also rebuilds the demo from it and compares the result
with the shipped application byte for byte -- equal only for the source of
that release: AliApp's own releases (`AliApp_M3801.*`, its tools renamed
`aliapp_*.py`, the banner `ELEKTRODA ALI M3801 TEST`) differ from it.

## The flash procedure on every image

`tools/bootloader_flash_survey.py` runs the procedure of this page (capture,
handshake, backup dump, transfer + burn of a test application packed for
each image's own main code format, readback dump, reboot, cold boot) on
every firmware image in `dumps/` in the emulator and writes
[bootloader_flash_survey.md](bootloader_flash_survey.md).

Loaders built with the SDK's `TRANSFER_FORMAT3_ONLY` answer the classic
handshake bytes with 0xFF - byte: they speak only ALi's packet ("format 3")
protocol. `tools/ali_packet.py`, written from the SDK's own loader sources
(`refs/BootLoader/SRC/lib/libapplet/libbootupg3`), speaks it -- every
command, data block and status in a CRC-checked `HEAD` packet -- and the
survey runs the same procedure through it on those loaders
(`tests/test_ali_packet.py`, `tests/run_packet_protocol_amiko.py`).
`tools/maciej_uart.py` itself stays the classic client for dump_maciej.bin.

## Build the application

Use a little-endian MIPS GCC cross-compiler with its matching `objcopy` and
`objdump`. No vendor SDK, libc, or operating system is required. The sources
of the small applications are in `firmware/maciej_app/` (the v4 demo builds
in AliApp: `python build.py --version v4 --demo` there).

From the repository root, with the compiler installed on this workstation:

```powershell
$env:MIPS_CROSS_COMPILE = 'W:\TOOLS\g++-mipsel-none-elf-15.2.0\bin\mipsel-none-elf-'
python firmware/maciej_app/build.py --version v1
python firmware/maciej_app/build.py --version v2
python firmware/maciej_app/build.py --version v3
```

On other machines, set `MIPS_CROSS_COMPILE` to the local prefix, pass
`--cross-prefix`, or put `mipsel-none-elf-gcc` / `mipsel-linux-gnu-gcc` and the
matching binutils on PATH. The build script uses argument arrays, so compiler
and output paths may contain spaces.

The result for each version is `build/maciej_app/VERSION/app.bin` plus an ELF,
link map, disassembly, and build manifest. The v3 application compiles
to 892 bytes with GCC 15.2.0; the archived v2 binary is 624 bytes. Each build
prints the exact UART banner `ELEKTRODA ALI M3801 TEST FOR MACIEJ`, followed by
its configured version on a separate line. Sending `p` returns `pong VERSION`,
and `v` prints the banner and version again. The application uses 115200 baud, 8 data bits,
even parity, 1 stop bit.

The essential build settings are MIPS32 (not MIPS32r2), little endian, o32 ABI,
soft float, no PIC/abicalls, and `-G0`. Linking explicitly uses `-static -no-pie`
so a Linux cross-compiler cannot introduce a dynamic loader. `link.ld` places `_start` at
`0x80000200`. `start.S` masks CPU interrupts, supplies its own stack, initializes
`$gp`, clears BSS, and calls C. It does not repeat the board's DRAM startup.

## Package for the loader

```powershell
python tools/maciej_image.py inspect dumps/dump_maciej.bin
python tools/maciej_image.py pack --app build/maciej_app/v1/app.bin --output build/maciej_app/v1/flash.bin
python tools/maciej_image.py pack --app build/maciej_app/v2/app.bin --output build/maciej_app/v2/flash.bin
```

Each packaging command writes:

- `flash.bin`: a complete 4 MiB flash image for a simulator or programmer.
- `flash.maincode.bin`: the application chunk to send through the bootloader.
- `flash.json`: addresses, lengths, checksums, and preservation hashes.

The UART payload begins at flash offset `0x50000`. It includes the ALi chunk
header and compressed application, rounded to a 64 KiB boundary using the
original bytes as padding. It is 64 KiB for this demo. The chunk's existing
`0x240000` allocation remains unchanged, so subsequent chunks stay at their
original addresses. Bytes beyond the new compressed stream are retained.

| Item | Value in this dump |
| --- | --- |
| Flash contents | `0x400000` bytes |
| UART dump trailer | 4-byte big-endian CRC, excluded from flash |
| Bootloader | Starts at `0x000000`; next chunk at `0x04FE00` |
| HDCP key chunk | `0x04FE00` |
| Maincode header | `0x050000`, chunk ID `0x01FE0101` |
| Maincode allocation | `0x240000` bytes; next chunk at `0x290000` |
| Header size | 128 bytes |
| Load and entry | `0x80000200` (original header uses default values) |
| Compression | LZMA-alone, `lc=0`, `lp=2`, `pb=2`, 8 MiB dictionary |
| LZMA decoded size | Explicit little-endian 64-bit size at stream bytes 5..12 |
| Chunk CRC | CRC-32/MPEG-2 over bytes `[header+16, header+16+length)` |

Chunk words are big endian, despite the CPU running little endian. The chunk
`length` is **128-byte header plus compressed stream minus 16**; it excludes
sector padding and the unused part of the allocation. The 128-byte header's
other fields, including its next-chunk span, are preserved. The old decoder
stops at the declared uncompressed size, so the packager writes that size
instead of Python's default unknown-size LZMA header.

Python's compressor also emits an end-of-stream marker, which the original
loader does not need after decoding the declared size. Python's generic
`lzma.decompress(..., format=lzma.FORMAT_ALONE)` rejects this generated
known-size/marker combination. To extract a packaged application, use
`tools.maciej_image.extract_application(flash_bytes)` with the complete flash
image: it validates the image and decodes the raw LZMA stream to the declared
size, matching the bootloader.

## Test repeated flashing in the simulator

The self-test builds both versions from source before running the update
checks. With the compiler selected as above:

```powershell
python tests/run_dump_maciej_custom_app.py --require-toolchain --engine cpp
```

This test is included in the repository's `--slow` suite and GitHub Actions.
GitHub installs `gcc-mipsel-linux-gnu` and its binutils, treats a missing
compiler as a failure, includes the test in its HTML report, and uploads the
builds, flash snapshots, and UART transcripts as `maciej-app-selftest-cpp`
(or the corresponding Unicorn artifact). Locally, a missing compiler is
reported as not applicable unless `--require-toolchain` is given. An explicitly
configured but incomplete toolchain always fails.

To run only this regression through the suite and generate its HTML report:

```powershell
python run_all_tests.py --slow -k maciej_custom_app --engine cpp
```

The distributed ZIP has a separate regression:

```powershell
python run_all_tests.py --slow -k maciej_uart_bundle --engine cpp
```

It checks the archive against the canonical files, extracts it, and runs the
updater's CLI against the original bootloader through an emulated pyserial
device. It installs the same v2 payload twice, checks both full backups and
UART readbacks, refuses reused backup filenames, and checks native reboot,
cold boot, and `p`/`v` responses after each installation. No physical serial
port is used. This complete CLI regression runs on C++ and keeps the updater's
hardware timeouts unchanged; the slower Unicorn engine reports it as not
applicable. Results are saved under `build/maciej_app/selftest/cpp/bundle/`
and included in the existing GitHub self-test artifact upload.

Validated locally on 2026-11-11: the packaged CLI completed both installations
in 941.536 seconds (943 seconds including the suite wrapper), with four full
UART dumps, preserved backups, native reboot/cold boot, and `p`/`v` checks.
The second backup exactly matched the flash produced by the first cycle.
The separate fresh-build original-to-v1-to-v2 test passed in 181.539 seconds,
and the distributed v2 image also passed a native Unicorn cold boot. These
are simulator results; the updated GitHub workflow still requires its own run.
Physical-board results are recorded below.

To test already-built applications directly:

```powershell
python tests/run_maciej_bootloader_update.py --engine cpp
```

The integration test starts from the original dump and sends UART bytes to
the running firmware. It interrupts boot, enters the bootloader protocol,
transfers and burns v1, compares the resulting flash, requests a bootloader
reboot, checks the application banner and ping, and checks a fresh cold boot.
It then starts from the persisted v1 image and repeats the sequence for v2.
The loader's own LZMA decoder runs with `lzma_hle=False` for both new
applications, including their cold boots. Entering recovery on the original
image uses the simulator's existing decompression shortcut for its large
stock application; the shortcut is disabled before testing the new apps.
The harness does not patch guest PC, RAM, or flash to perform an update.

The self-test writes results, UART transcripts, and flash contents actually
written by the guest under `build/maciej_app/selftest/cpp/integration/`.
The direct harness uses `build/maciej_app/integration/`. The test asserts the
bootloader and every byte outside the transferred region remain unchanged.
`--engine unicorn` selects the alternative emulator; it is slower.

Validated on 2026-11-11 after the banner update: the complete C++ self-test
built both versions from source and passed in 200.849 seconds of simulation checks,
including both updates, reboot and cold boot of each version, UART pings,
and the final 4 MiB UART dump with CRC verification. Separate Unicorn cold
boots of both versions also passed with native LZMA decoding. The five image
tests and thirteen protocol tests passed. An independent simulated bad-CRC
packet was rejected and successfully retried before programming and reboot.
No simulator core changes were needed. The complete UART update test was run
locally on C++; GitHub execution will occur when the workflow is triggered.

The test transport delivers 16-byte bursts paced for 115200 8E1. Injecting a
whole 1028-byte packet instantaneously overflowed the firmware's receive
buffer; baud pacing made the same protocol complete successfully.

For a graphical run of a packaged image:

```powershell
python src/gui_simulator.py build/maciej_app/v1/flash.bin
```

The v1..v3 applications use the UART only and draw no TV picture. The v4
demo is best tried in the interactive TV, which shows its screen live, has
a virtual remote (it finds the codes in the key table the demo carries)
and a UART console on F5 for the command line:

```powershell
python src/tv_gui.py firmware/maciej_app/bin/elektroda_ali_m3801_maciej_v4.bin
```

## Flash a board through its existing loader

`tools/maciej_uart.py` uses the same protocol client as the simulator test.
The serial adapter requires pyserial. Select the actual COM port explicitly;
the examples below use `COM3` only as a placeholder. Connect UART TX/RX and
ground with appropriate signal levels, and configure **115200 8E1**. Maciej's
post reports 3.3 V UART levels on this board.

```powershell
python tools/maciej_uart.py --port COM3 --capture-boot 60 probe
```

Power-cycle the box when the command prints its capture message. It sends
`c` during startup to hold the bootloader. It does not manipulate RTS/DTR to
reset the board. A successful `comtest` handshake confirms communication.

To install v1, run this and power-cycle when prompted:

```powershell
python tools/maciej_uart.py --port COM3 --capture-boot 60 flash build/maciej_app/v1/flash.maincode.bin --backup build/maciej_app/before-v1.bin
```

The command reads a full CRC-checked backup, checks the bootloader identity,
updates only the maincode, reads back the complete flash, compares it against
the expected result, and reboots. Full backups/readback take several minutes
at 115200 baud. An existing backup filename is refused so earlier recovery
copies remain available. `--stay` keeps the box in the loader after verifying.

Repeat with the second version and a fresh backup filename:

```powershell
python tools/maciej_uart.py --port COM3 --capture-boot 60 flash build/maciej_app/v2/flash.maincode.bin --backup build/maciej_app/before-v2.bin
```

Power-cycling re-enters the unchanged factory bootloader on every version.
The v3 application also supports software capture without cycling power. Use `flash.maincode.bin` as the UART
payload; `app.bin` lacks its chunk header and `flash.bin` is a full flash image.

## Wire protocol and the original investigation

The relevant public observations are Maciej's
[UART setup, post 7](https://www.elektroda.pl/rtvforum/topic4156384.html#21788762),
[update commands and dump, post 15](https://www.elektroda.pl/rtvforum/topic4156384.html#21794256),
[corrected packet length, post 21](https://www.elektroda.pl/rtvforum/topic4156384.html#21794965),
and [bootloader-preserving application question, post 32](https://www.elektroda.pl/rtvforum/topic4156384-30.html#21803726).
Local reference SDK code supplies the protocol structure; simulator execution
against this exact dump checks which variant it actually implements.

1. Send `c` during startup.
2. Send `comtest 2\r`, then two test bytes. The client uses `XX`; Maciej used
   two additional carriage returns. The command and test bytes are echoed.
3. Send `address 327680\r`. The reply after its echo is `O`.
4. Send `transfer LENGTH\r` using the decimal payload length. Wait for `O`.
5. Send blocks of 1024 data bytes plus a 4-byte big-endian CRC. Wait for `O`
   after each block; `E` requests a retry. CRC polynomial is `0x04C11DB7`,
   initial value `0xFFFFFFFF`, no reflection and no final XOR.
6. After a complete transfer, send `burn\r`. Read `O`, progress records,
   and final `F`. An acknowledged transfer alone has not programmed flash.
7. Read back with `dump\r`: BE32 flash size, host `O`, flash bytes, BE32 CRC.
8. Send `reboot\r`, receive `O`, and let the loader verify/decompress the app.

The numeric parser takes **decimal**. In particular, `address 0x50000` is
parsed as zero, which points at the bootloader. The supplied client fixes the
only writable start at `327680` and checks the chunk span before transmission.
This loader does not need a `go` command: a valid maincode chunk plus reboot
uses its normal application-loading path.

Physical validation on 2026-11-11 used a 3.3 V CH340 UART on COM46 at 115200
8E1. A complete CRC-checked backup matched the original dump byte for byte
(raw flash SHA-256 `fac12fb68bdd76a86c5f7ba0b8c1325ed9ee1e401daafb14529a35df6729dc44`).
The bootloader accepted the distributed 64 KiB v2 payload, reported `B0320K`
and completion, and returned a complete CRC-checked readback matching the
distributed v2 image (SHA-256
`0088537d657984b6e50d603d51cc08e64304b5c278a5d46191a7d3dbce827b15`).
Every byte outside the payload remained unchanged. A bootloader-requested
reboot printed the exact banner and v2 version; `p`, `v`, and three further
pings over 30 seconds passed. The original backup and UART logs are kept locally under ignored
`hardware_backups/`.

A second physical update on the same tuner used BK7231GUIFlashTool's shared
C# backend through its CLI to install v3. Its full backup matched the
previously verified v2 image. Complete readback matched the distributed v3
image (SHA-256
`3564d45b5354989f90f704c7bbf4ce1869182675a91bc3f158c6303da40c46c6`),
with every byte outside the payload unchanged. The v3 banner, version,
ping, and three further pings over 30 seconds passed.

The application's `r` command restarted through the original loader and
returned to v3. The Python client's existing repeated-`c` capture then
entered the bootloader without a power cycle; handshake, loader reboot,
and final v3 version/ping checks passed.

These results establish two physical updates and working software restart
and bootloader entry. A complete further update initiated from running v3,
and a power-off cold boot of v3, remain simulator validations.
