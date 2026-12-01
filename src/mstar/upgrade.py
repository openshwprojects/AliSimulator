"""
MStar's USB upgrade files: what an MStar set-top box's U-Boot ("MBoot")
runs from a USB stick to rewrite its flash.  The file is loaded to RAM at
0x80000000 and starts with a U-Boot command script in plain text, ended by
a NUL, the payload from 0x1000 on:

    cusid 169b 1 1                      the customer ID the box's U-Boot must have
    spi_wrc 0x80001000 0 2fe2b8         RAM 0x80001000 -> flash offset 0, 0x2FE2B8 bytes
    setenv usb_complete 1
    setenv usb_upgrade 0
    setenv bootcmd ' spi_rdc 0x80b00000 0x8001c 0x27e29b; LzmaDec ...; go 0x80000224;
    saveenv
    reset

The MSD7818 boxes' files (dumps/WIWA ..., dumps/FERGUSON ARIVA T65, ...)
write the flash from offset 0: the boot block, the PM51 code, U-Boot, the boot
logo and the eCos application -- everything but the settings, the channel
database and U-Boot's environment at the top of the part, which the upgrade
leaves alone.  flash_image() is that flash as a freshly upgraded box would
have it with those sectors erased: the `spi_wrc` writes applied to an erased
part.  The script's setenv / saveenv are not: with its environment erased,
U-Boot starts from its built-in one (whose bootcmd reads the application's
header for its size) and saves that, as on a box whose environment was lost.
"""
import re

RAM_BASE = 0x80000000           # where U-Boot loads the file
SCRIPT_MAX = 0x1000             # the script's room before the payload
_WRITE = re.compile(rb"^\s*spi_wrc\s+(0x[0-9a-fA-F]+|\d+)\s+(0x[0-9a-fA-F]+|[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+|[0-9a-fA-F]+)\s*$")


def script(data):
    """The upgrade script's command lines, or None if `data` is not an MStar USB
    upgrade file: plain text up to a NUL in its first 4 KB with a `spi_wrc`
    line (the `cusid` line is optional: the jTab FS-815T's file has none)."""
    head = bytes(data[:SCRIPT_MAX]).split(b"\0", 1)[0]
    if len(head) == SCRIPT_MAX or not re.fullmatch(rb"[\x20-\x7e\r\n\t]*", head):
        return None
    lines = [line.strip() for line in head.replace(b"\r", b"\n").split(b"\n") if line.strip()]
    if not any(_WRITE.match(line) for line in lines):
        return None
    return lines


def writes(data):
    """The script's flash writes: (flash offset, payload bytes) for each
    `spi_wrc <RAM address> <flash offset> <length>` (offset and length in hex,
    as U-Boot's spi_wrc takes them)."""
    out = []
    for line in script(data) or ():
        m = _WRITE.match(line)
        if m:
            ram = int(m.group(1), 0)
            flash, length = (int(g, 16) for g in (m.group(2), m.group(3)))
            start = ram - RAM_BASE
            if not SCRIPT_MAX <= start <= start + length <= len(data):
                raise ValueError(f"upgrade script line {line.decode()!r}: the payload is outside the file")
            out.append((flash, bytes(data[start:start + length])))
    return out


def flash_image(data, size):
    """The flash an upgrade leaves (see the module's description), `size` bytes,
    or None if `data` is not an MStar USB upgrade file."""
    if script(data) is None:
        return None
    image = bytearray(b"\xFF" * size)
    for flash, payload in writes(data):
        if flash + len(payload) > size:
            raise ValueError(f"upgrade writes 0x{flash:X} + 0x{len(payload):X}: beyond a {size >> 20} MB flash")
        image[flash:flash + len(payload)] = payload
    return image
