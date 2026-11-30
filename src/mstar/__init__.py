"""
MStar set-top-box SoCs (the MSD7818 "Kronus" of the Comsat TE 2040, chips/
msd7818.py): the device models of the MStar platform (platforms.MSTAR).

Every MStar register sits on the RIU ("register interface unit") bus: banks
of 128 16-bit registers, bank numbers below 0x1000 the PM (power management,
always on) domain, from 0x1000 the main chip.  The MIPS core sees the RIU at
physical 0x1F000000 with each 16-bit register in its own 32-bit word: bank B,
register R is at 0x1F000000 + B * 0x200 + R * 4 (the UART's bank 0x1009,
register 0x40: 0xBF201300), its low byte at +0 and its high byte at +1.  The
firmware's own register tables (the boot code's, MDrv_*'s) name a register by
its RIU byte address B * 0x100 + R * 2 (+1 for the high byte), which is
offset >> 1 here (riu_offset converts).  The device handlers take offsets in
the simulator's device window, which starts at 0x1F000000.
"""

RIU_PHYS = 0x1F000000       # the RIU, physical (kseg1 0xBF000000)
RIU_SIZE = 0x00C00000       # up to the serial flash at 0x1FC00000
FLASH_PHYS = 0x1FC00000     # the serial flash, read through (XIU); the MIPS reset vector


def reg(bank, r):
    """Device-window offset of 16-bit register r of RIU bank `bank`."""
    return (bank << 9) | (r << 2)


def read16(sim, off):
    """A 16-bit register's value (at device-window offset off), as the buffer holds it."""
    v = sim._mmio_view
    return v[off] | (v[off + 1] << 8)


def riu_offset(byte_address):
    """Device-window offset of an RIU byte address (bank * 0x100 + reg * 2 + hi)."""
    return ((byte_address & ~1) << 1) | (byte_address & 1)


def takes_effect(sim, uc, kind, address, value):
    """For a device write with a side effect (a GE command, a byte shifted to
    the flash, a FIFO pop): True when it is to take effect, False when it is
    the replay of one that already did -- the Unicorn engine re-executes an
    access its slice stopped on (simulator._dev_replay_of); the C++ core
    never replays.  The access is noted for that check."""
    sim._device_access(uc)
    if sim._dev_replay_of(uc, kind, address, value) is not None:
        return False
    sim._dev_note(uc, kind, address, value)
    return True
