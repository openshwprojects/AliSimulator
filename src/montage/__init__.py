"""
Montage satellite set-top-box SoCs (the "Sonata" generation: the firmwares'
drivers are uart_sonata, disp_sonata, gpe_sonata, demux_sonata): the device
models of the Montage platform (platforms.MONTAGE).

The MIPS core sees DDR at physical 0, the serial flash read through at
0x10000000 and the chip's registers -- 32 bits each -- from 0x1FD00000 up,
with 64 KB of on-chip RAM at 0x1FC00000.  The device window starts at
0x1F000000, so a register at 0xBFF00008 is offset 0xF00008 in it.
"""

from mstar import takes_effect      # (a side effect once, also when Unicorn replays the access)

DEV_PHYS = 0x1F000000
FLASH_PHYS = 0x10000000


def reg(address):
    """Device-window offset of a register's kseg1 address."""
    return address & 0xFFFFFF


def read32(sim, off):
    return int.from_bytes(sim._mmio_view[off:off + 4], "little")


def write32(sim, off, value):
    sim._mmio_view[off:off + 4] = (value & 0xFFFFFFFF).to_bytes(4, "little")
