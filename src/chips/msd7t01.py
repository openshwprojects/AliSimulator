"""
MStar MSD7T01 "Kriti": the DVB-T2 successor of the Kronus (chips/msd7818.py)
with the same MIPS core, memory map and RIU banks, in the Stargold SG-3050T2
(board MS8373-V2.0 of 2014-12-18; the chip's marking is on the board's photos,
its code name in the firmware's: U-Boot's "Board: MSTAR KRITI", source paths of
"kriti_nos_mips_mboot").

The boot block starts with a jump over its date, like the Newmax NM-771's, and
unpacks U-Boot from an LZMA image at flash offset 0x10100.  What differs from
the Kronus for the programs seen:
  * U-Boot copies the application's compressed image out of the flash with the
    BDMA (mstar/bdma.py)
  * the USB PHY's second port has its calibration-done bit too (UTMI, bank
    0x103A, register 0x5E bit 1), and the USB start resets the host controller
    (bank 0x1024, register 0x08 bit 1 -- by its place an EHCI's USBCMD with
    HCRESET) and waits for the bit to clear
  * the GOP counts frame-buffer addresses and widths in 16-byte units
  * the pads' registers (mstar/gpio.py KRITI)
Not modelled: the DVB-T2 demodulator inside the chip (its mailbox: "HAL_SYS_DMD_
VD_MBX_DVB_WaitHandShake Timeout" on the console), so no channel locks.
"""
import lzma

from mstar import gpio, reg
from .msd7818 import KEY_CODES, MSD7818, READY, is_mstar_image

# Its application's names for the key codes, each pressed on the SG-3050T2: 0x0F opens the main menu and
# 0x0D leaves it, as in the satellite sources, and 0x11 is LEFT, 0x13 RIGHT
KRITI_KEY_CODES = {**KEY_CODES, 'MENU': 0x0F, 'EXIT': 0x0D, 'LEFT': 0x11, 'RIGHT': 0x13}

UBOOT = 0x10100                     # the LZMA image's place in the flash
BOARD = b"MSTAR KRITI"
USB_COMMAND, USB_RESET = reg(0x1024, 0x08), 0x02


def uboot(image):
    """U-Boot unpacked, b"" when there is no LZMA image in its place."""
    packed = bytes(image[UBOOT:UBOOT + 0x60000])
    if packed[:1] != b"\x5D":
        return b""
    try:
        return lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(packed)
    except lzma.LZMAError:
        return b""


class MSD7T01(MSD7818):
    name = "MSD7T01"
    codename = "Kriti"
    ready_bits = {**READY, reg(0x103A, 0x5E): 0x02}
    pads = gpio.KRITI
    gop_unit = 16

    @classmethod
    def matches(cls, image):
        return is_mstar_image(image) and BOARD in uboot(image)

    def install(self):
        from mstar.bdma import Bdma
        super().install()
        self.bdma = Bdma(self.sim)
        self.sim._mmio_on('r', self._usb_command, USB_COMMAND, USB_COMMAND)

    def application_key_codes(self, ram):
        return KRITI_KEY_CODES

    def _usb_command(self, uc, access, address, size, value, user_data):
        self.sim._mmio_view[USB_COMMAND] &= ~USB_RESET & 0xFF
