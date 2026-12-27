#!/usr/bin/env python3
"""
Fast checks, no firmware run, of what some boards add around the chip:

  * the Newmax NM-771's front panel, two shift registers (shift_panel.py): frames of 18
    clocks light the digits; the key line answers only for a pressed key whose segment is
    driven, for as many reads as the press lasts; on the MStar chip's pads
    (mstar/gpio.py) only a read of the key line's own input byte counts, not one of the
    output byte beside it;
  * the chips on the I2C bus a sidecar names in device.i2cChips (board_chips.py): the
    GSR-GN410's MAX9670 answers at 0x4A, its status registers read 0, and it leaves with
    the board; the sidecar's list is checked;
  * the C3503 / C3505 loader's CRC: the main code's field becomes 'NCRC' (no check), but
    not with a "cboot" bootloader, which does not know that marker (the S-HN4907).
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import board_chips
import dump_catalog
from chips.base import chunk_chain
from front_panel import make_panel
from mstar import riu_offset
from shift_panel import ShiftPanel
from simulator import AliMipsSimulator, flash_size_for
from tm1650_decoder import GPIO_DO_OFFSETS

DO, DI = GPIO_DO_OFFSETS[0], GPIO_DO_OFFSETS[0] - 4
CLK, DATA, KEY = 20, 19, 18
RIU = 0x1F000000
failures = []


def check(ok, text):
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")
    if not ok:
        failures.append(text)


def frame(write, select, segments):
    """One frame as the application shifts it: 18 bits on CLK's rising edges, then DATA rises while CLK is high."""
    for bit in range(17, -1, -1):
        level = (select << 10 | segments) >> bit & 1
        write(0, level)
        write(1, level)
    write(1, 0)
    write(1, 1)


print("=== Test: board parts: the shift-register panel, i2cChips, the cboot loader's CRC ===")
panel = ShiftPanel(clk_gpio=CLK, data_gpio=DATA, key_gpio=KEY)
panel.dump_enabled = False
pins = lambda clk, data: panel.on_gpio_write(DO, 4, clk << CLK | data << DATA)      # noqa: E731
for select, segments in ((0xEF, 0xFC), (0xDF, 0x60), (0xBF, 0xDA), (0x7F, 0xBE)):
    frame(pins, select, segments)
check(panel.get_display_text().replace("O", "0").replace("S", "6") == "0126" and panel.frame_count == 4,
      f"shift panel: four frames light the digits ({panel.get_display_text()!r})")
key = lambda: panel.di_override(DI, 0xFFFFFFFF) >> KEY & 1                          # noqa: E731
frame(pins, 0xFF, 0xFF)
check(key() == 0, "shift panel: no key pressed, the key line is low")
panel.press_key(ShiftPanel.key_code(5))
frame(pins, 0xFF, 0x10)
other = key()
frame(pins, 0xFF, 0x20)
check((other, key(), key(), key()) == (0, 1, 1, 0),
      "shift panel: the key on output 5 answers only while its segment is driven, for two reads")
check(panel.di_override(DI + 4, 0x1234) == 0x1234, "shift panel: other registers are left alone")

NEWMAX = "NEWMAX NM-771/NEWMAX NM-771 HD USB PVR HMS160S7.bin"
sim = AliMipsSimulator(rom_size=flash_size_for(NEWMAX), log_handler=lambda m: None)
sim.setSPIDump(False)
sim.setUartHandler(lambda c: None)
panel, buttons, _description = make_panel(NEWMAX, log_handler=lambda m: None)
panel.dump_enabled = False
sim.setGpioHandler(panel.on_gpio_write)
sim.loadFile(NEWMAX)
OEN, OUT, IN = (RIU + riu_offset(a) for a in (0x1423, 0x1424, 0x1425))              # pads 18..21, bits 0..3
sim.mu.mem_write(OEN, bytes([1 << KEY - 18]))
pads = lambda clk, data: sim.mu.mem_write(OUT, bytes([clk << CLK - 18 | data << DATA - 18]))     # noqa: E731
frame(pads, 0xFF, 0xFF)
line = lambda: bytes(sim.mu.mem_read(IN, 1))[0] & 1                                 # noqa: E731
check(isinstance(panel, ShiftPanel) and panel.segments == 0xFF and line() == 0,
      "MStar pads: the panel follows CLK / DATA and holds the key line low")
panel.press_key(dict(buttons)["MENU"])
for _ in range(20):
    sim.mu.mem_read(OUT, 1)
check((line(), line(), line()) == (1, 1, 0), "MStar pads: a press lasts two reads of the key line's byte, whatever else is read")

chip = board_chips.make("max9670")
chip.write([0x0E, 0x55, 0x66, 0xC0])
chip.write([0x0E])
check(list(chip.read(3)) == [0, 0, 0xC0], "MAX9670: the status registers read 0, the operating mode what was written")
GN410 = "GSR-GN410/GSR-GN410-V1.4.bin"
sim = AliMipsSimulator(rom_size=flash_size_for(GN410), log_handler=lambda m: None)
sim.setSPIDump(False)
sim.loadFile(GN410)
check(dump_catalog.i2c_chips(GN410) == [("max9670", 0x4A)] and isinstance(sim.i2c_devices.get(0x4A), board_chips.MAX9670)
      and sim.chip.chip_id == 0x3603, "GSR-GN410: loadFile puts its MAX9670 on the bus; the chip ID is 0x3603")

HN4907 = "S-HN4907/S-HN4907-V1.0.abs"


def crc_fields(dump):
    """(the first chunk's name, the main code's CRC field as the loader finds it, the file's)"""
    with open(dump_catalog.resolve_dump(dump), "rb") as f:
        own = f.read()
    sim = AliMipsSimulator(rom_size=flash_size_for(dump), log_handler=lambda m: None)
    sim.setSPIDump(False)
    sim.setUartHandler(lambda c: None)
    sim.loadFile(dump)
    sim.run(max_instructions=1000)
    chain = chunk_chain(own)
    offset = next(o for o, name, _v in chain if name.lower().startswith(("maincode", "app")))
    return chain[0][1], bytes(sim.rom_image[offset + 12:offset + 16]), own[offset + 12:offset + 16]


first, now, own = crc_fields(HN4907)
check(first == "cboot" and now == own != b"NCRC", "S-HN4907: its cboot loader finds the main code's own CRC")
first, now, own = crc_fields("NEOSAT SX8888 HD/NEOSAT SX8888 HD ALI 3510C S15073.abs")
check(first != "cboot" and now == b"NCRC" != own, "Neosat SX8888 HD, the same family: the CRC field becomes 'NCRC'")
sim.loadFile(HN4907)
check(0x4A not in sim.i2c_devices, "the MAX9670 leaves the bus with its board")

if failures:
    print(f"\n[FAIL] {len(failures)} check(s) failed")
    sys.exit(1)
print("\n[PASS] board parts")
