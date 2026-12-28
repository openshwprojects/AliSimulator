"""
Sunplus satellite set-top-box SoCs (the SPHE1506 of the Echolink Zipper 2000, chips/sphe1506.py):
the device models of the Sunplus platform (platforms.SUNPLUS).

The MIPS core sees DDR at physical 0, the serial flash read through at 0x18000000 (its first
part at the reset vector 0x1FC00000 as well), on-chip RAM from 0x1FFC0000 (8 KB for the loaders;
a coprocessor's at 0x1FFD7F00) and the chip's registers from 0x1FFE0000 up, the device window: groups of 32 registers of 32 bits, which the
firmware's own messages call GRP(group, register).  0xBFFE0900 is GRP(18, 0), offset 0x900.
"""

from mstar import takes_effect      # noqa: F401  (a side effect once, also when Unicorn replays the access)

DEV_PHYS, DEV_SIZE = 0x1FFE0000, 0x20000
ONCHIP_PHYS, ONCHIP_SIZE, LOADER_RAM = 0x1FFC0000, 0x20000, 0x2000
FLASH_PHYS = 0x18000000
BOOT_PHYS = 0x1FC00000


def grp(group, register=0):
    """Device-window offset of a register."""
    return group * 0x80 + register * 4


def reg(address):
    """Device-window offset of an address in the window (kseg0 / kseg1 / physical)."""
    return address & (DEV_SIZE - 1)


def read32(sim, off):
    return int.from_bytes(sim._mmio_view[off:off + 4], "little")


def write32(sim, off, value):
    sim._mmio_view[off:off + 4] = (value & 0xFFFFFFFF).to_bytes(4, "little")
