#!/usr/bin/env python3
"""
The S3922's display-engine layers (gma_capture.de_layers' second register
layout), without firmware: register lists in RAM, handed to the display engine
at 0xB8006080, set them as the Amiko HD9265+'s and the GTMedia V8 UHD's drivers
do.

  full screen - a 1280 x 720 ARGB1555 bitmap in a 1920 x 1080 window comes out
                1:1 on the 1280 x 720 capture, also under a register list that
                gives its bitmap by a KSEG0 or a 0x40000000 address
  window      - a 4 x 4 ARGB8888 bitmap, 6 pixels apart from line to line, in
                the lower right quarter of the output fills that quarter of the
                capture and nothing else; on a 720p output the window is the
                capture's own
  alpha       - the layer's alpha mixes it with the video behind it, on top of
                the pixels' own
  two layers  - the second one lies over the first
  not a layer - a pixel format the firmwares do not use is reported but not
                drawn; without its bitmap head there is no layer; a layer in
                the older layout (its head at +E0) is still read in that one
"""
import os
import struct
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import numpy as np

from ali import gma_capture

LIST, HEAD, HEAD2, BITMAP, BITMAP2 = 0x100000, 0x101000, 0x101100, 0x200000, 0x102000
ARGB1555, ARGB8888 = 1 << 12 | 1 << 4, 3 << 12          # +4: the format in bits 12..15, its variant in bits 4..5
RED, GREEN, BLUE, WHITE = (255, 0, 0), (0, 255, 0), (0, 0, 255), (255, 255, 255)
failures = 0


def check(ok, text):
    global failures
    failures += not ok
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")


def layer(base, control, size, pitch, window, head, alpha=0xFF):
    """A layer's registers: size (w, h), window (first column, first line, last column, last line)."""
    x0, y0, x1, y1 = window
    return [(base + 0x04, control), (base + 0x20, pitch), (base + 0x2C, size[0] << 16 | size[1]),
            (base + 0x90, x0 << 16 | x1), (base + 0x94, y0 << 16 | y1), (base + 0x98, alpha), (base + 0xA0, head)]


def machine(registers, heads, output=(1920, 1080)):
    """(RAM, device window) with one register list, the layers' heads ({address: bitmap address}: its
    word +10) and the output's size."""
    ram = np.zeros(0x400000, np.uint8)
    struct.pack_into("<4I", ram, LIST, 0, 0, len(registers), 0xC0)
    for i, (reg, value) in enumerate(registers):
        struct.pack_into("<2I", ram, LIST + 0x20 + 8 * i, 0x18000000 | reg, value)
    for address, bitmap in heads.items():
        struct.pack_into("<I", ram, address + 0x10, bitmap)
    dev = bytearray(0x10000)
    struct.pack_into("<2I", dev, 0x6080, LIST, 1)
    struct.pack_into("<I", dev, 0x6204, output[1] << 16 | output[0])
    return ram, dev


def shot(ram, dev, **kw):
    return gma_capture.capture(ram, bytes(dev), **kw)[0]


def at(rgb, x, y):
    return tuple(int(c) for c in rgb[y, x])


print("=== Test: the S3922's display-engine layers (gma_capture) ===")
# -- a full-screen ARGB1555 menu
full = layer(0x6900, ARGB1555, (1280, 720), 1280, (0, 0, 1919, 1079), HEAD)
for bitmap, how in ((BITMAP, "a physical"), (0x80000000 | BITMAP, "a KSEG0"), (0x40000000 | BITMAP, "a 0x40000000")):
    ram, dev = machine(full, {HEAD: bitmap})
    px = ram[BITMAP:BITMAP + 2 * 1280 * 720].view("<u2").reshape(720, 1280)
    px[:] = 0x8000                                              # opaque black
    px[0, 0], px[0, 1279], px[719, 0], px[719, 1279], px[360, 641] = 0xFC00, 0x83E0, 0x801F, 0xFFFF, 0xFC00
    layers = gma_capture.de_layers(ram, bytes(dev))
    one = layers[0] if layers else {}
    rgb = shot(ram, dev)
    ok = (len(layers) == 1 and one["enabled"] and one["format"] == 0x05 and one["bitmap"] == BITMAP
          and (one["width"], one["height"], one["pitch"]) == (1280, 720, 1280)
          and one["window"] == (1920, 1080) and one["output"] == (1920, 1080))
    corners = [at(rgb, *p) for p in ((0, 0), (1279, 0), (0, 719), (1279, 719), (641, 360))]
    check(ok and corners == [RED, GREEN, BLUE, WHITE, RED] and np.count_nonzero(rgb.any(axis=2)) == 5,
          f"1280 x 720 ARGB1555 by {how} address, window 1920 x 1080: 1:1 on the capture {corners}")

# -- a window: 4 x 4 ARGB8888, pitch 6, on the output's lower right quarter
colours = [(40 + 50 * x, 60 * y + 20, 200 - 40 * x) for y in range(4) for x in range(4)]


def draw(ram, address, alpha=0xFF):
    px = ram[address:address + 4 * 6 * 4].view("<u4").reshape(4, 6)
    px[:] = 0xFFFFFFFF                                          # (the two pixels past each line: not to be seen)
    for i, (r, g, b) in enumerate(colours):
        px[i // 4, i % 4] = alpha << 24 | r << 16 | g << 8 | b


for output, window in (((1920, 1080), (960, 540, 1919, 1079)), ((1280, 720), (640, 360, 1279, 719))):
    ram, dev = machine(layer(0x6A00, ARGB8888, (4, 4), 6, window, HEAD), {HEAD: BITMAP2}, output)
    draw(ram, BITMAP2)
    rgb = shot(ram, dev)
    centres = [at(rgb, 640 + 160 * x + 80, 360 + 90 * y + 45) for y in range(4) for x in range(4)]
    edges = [at(rgb, 640, 360), at(rgb, 1279, 719), at(rgb, 799, 449), at(rgb, 800, 450)]
    check(centres == colours and edges == [colours[0], colours[15], colours[0], colours[5]],
          f"4 x 4 ARGB8888 in the lower right quarter of a {output[0]} x {output[1]} output: its 16 pixels fill it")
    check(not rgb[:360].any() and not rgb[:, :640].any(), "and nothing else is drawn")

# -- the layer's alpha
video = np.full((720, 1280, 3), 100, np.uint8)
for layer_alpha, pixel_alpha, share in ((0xFF, 0xFF, 1.0), (0x80, 0xFF, 128 / 255), (0x80, 0x80, (128 / 255) ** 2), (0, 0xFF, 0.0)):
    ram, dev = machine(layer(0x6900, ARGB8888, (4, 4), 6, (0, 0, 1919, 1079), HEAD, layer_alpha), {HEAD: BITMAP2})
    draw(ram, BITMAP2, pixel_alpha)
    got = at(shot(ram, dev, video_rgb=video), 160, 90)
    want = tuple(share * c + (1 - share) * 100 for c in colours[0])
    check(all(abs(a - b) <= 2 for a, b in zip(got, want)),
          f"layer alpha 0x{layer_alpha:02X}, pixel alpha 0x{pixel_alpha:02X} over the video: {got}, "
          f"{share:.0%} of the layer")

# -- two layers
ram, dev = machine(full + layer(0x6A00, ARGB8888, (4, 4), 6, (960, 540, 1919, 1079), HEAD2), {HEAD: BITMAP, HEAD2: BITMAP2})
ram[BITMAP:BITMAP + 2 * 1280 * 720].view("<u2")[:] = 0x801F     # all blue
draw(ram, BITMAP2)
rgb = shot(ram, dev)
check(at(rgb, 100, 100) == BLUE and at(rgb, 720, 405) == colours[0] and at(rgb, 1279, 719) == colours[15],
      "0xB8006A00's window over 0xB8006900's full screen")

# -- what is no layer to draw
ram, dev = machine(layer(0x6900, 5 << 12, (4, 4), 6, (0, 0, 1919, 1079), HEAD), {HEAD: BITMAP2})
draw(ram, BITMAP2)
layers = gma_capture.de_layers(ram, bytes(dev))
check(len(layers) == 1 and not layers[0]["enabled"] and layers[0]["format"] is None and not shot(ram, dev).any(),
      "a pixel format the firmwares do not use: reported, not drawn")
ram, dev = machine([r for r in full if r[0] != 0x69A0], {HEAD: BITMAP})
check(gma_capture.de_layers(ram, bytes(dev)) == [], "no bitmap head: no layer")
ram, dev = machine(full, {HEAD: BITMAP})
struct.pack_into("<I", dev, 0x6084, 0)
check(gma_capture.de_layers(ram, bytes(dev)) == [], "a list whose load-enable bit is clear sets none")
old = [(0x6900, 0x06), (0x6910, 16), (0x6914, 8), (0x6918, 2 << 16), (0x691C, 2 << 16), (0x6934, 2), (0x69A4, 1),
       (0x69E0, HEAD2)]
ram, dev = machine(full + old, {HEAD: BITMAP})
struct.pack_into("<2I", ram, HEAD2, 0, BITMAP2)
layers = gma_capture.de_layers(ram, bytes(dev))
check(len(layers) == 1 and "window" not in layers[0] and layers[0]["bitmap"] == BITMAP2
      and (layers[0]["x"], layers[0]["y"], layers[0]["width"]) == (16, 8, 2),
      "a head at +E0: read in the T750i's layout, whatever the other registers hold")

print(f"\n[{'PASS' if not failures else 'FAIL'}] the S3922's display-engine layers")
sys.exit(1 if failures else 0)
