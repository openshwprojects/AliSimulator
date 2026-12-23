"""
ALi S3922 (M3922, M2661A, M2662A; the M3759A too): H.265 receiver chips with an
ARM core that boots them and a MIPS 74Kf main CPU that runs everything the
receiver does (the Amiko HD9265+ and Mini 4K boxes, the GTMedia V8 UHD).
The flash has the NCRC chunk chain of the other families, but what follows
the bootloader's chunk header at 0x800 is ARM code: an exception vector table
(0xEA000006, 0xEAFFFFFE, ...) and a loader, byte for byte the same in every
image seen.  The ARM core runs it at 0x00200000 + flash offset, sees the MIPS
CPU's physical address 0 at 0x01000000, and

  * reads the HEAD record at flash offset 0x250 (little-endian words: "HEAD"
    at +0x08, the flash offset of the MIPS bootloader at +0x10, the address
    it runs at at +0x14, the end of the bootloader's area at +0x34),
  * brings up the DDR, copies the MIPS bootloader (flash 0x5C00..) there,
  * writes the MIPS CPU's reset vector -- that address in KSEG0 -- to its
    register 0x00887030, releases the CPU through bit 0 of 0x00882440 and
    waits for interrupts from then on.

start() does the same without the ARM core: the bootloader into the RAM at
the HEAD record's address, the CPU's PC there.  From then on it is a chip of
the C3507's generation (c3503.py), with these differences the firmwares show:

  * the chip ID word reads 0x3922, also on the M3759A boards ("C3702" in some
    of their strings): the SDK's chip-code function (0x800A32A0 in the Amiko
    HD9265+'s main code) knows 0x3922 (chip code 0x60004) and not 0x3702, and
    the bootloader's TV encoder driver fills in its functions for 0x60003 and
    0x60004 only -- with 0x3702 it jumped through an empty one.
  * the CPU has the fixed memory mapping (no TLB instruction in any image).
    Its 512 MB of DDR show, cached, in kuseg at 0x40000000, where the main
    code keeps its heap (0x51200000..0x5FFFFFFF): KSEG0 and KSEG1 have the
    devices from 0x18000000 on.
  * the interrupt controller's status words are at 0xB8081180, its enable
    words at 0xB8081140, six of each (an OS interrupt number is its line + 8).
  * the Ethernet MAC is at 0xB802D000, not 0xB802C000, and the GPIO banks
    are at 0xB808D000 (ali/gpio_s3922.py).
  * the display engine's heads have the video outputs' interrupt registers at
    +88 and +8C (ali/video_m36.VideoOutputS3922), and its layers another
    register layout (ali/gma_capture.py).
"""
import struct

from uc_const import UC_MIPS_REG_PC

from .c3505 import C3505

ARM_VECTORS = struct.pack("<2I", 0xEA000006, 0xEAFFFFFE)    # b reset; b . -- the ARM boot code's vector table
BOOT_CODE = 0x800                   # flash offset of the ARM boot code
HEAD = 0x250                        # flash offset of the HEAD record
HEAD_MAGIC, HEAD_OFFSET, HEAD_ADDRESS, HEAD_END = 0x08, 0x10, 0x14, 0x34
# The interrupt controller (the bootloader clears another bank too, at 0x81040 / 0x81080)
IC_STATUS, IC_ENABLE = 0x81180, 0x81140
I2C_LINES = {0x18200: 20, 0x18700: 21, 0x18B00: 22}     # i2c_scb_attach's OS interrupts 0x1C..0x1E
IRC_LINE, VPO_LINE, VE_LINE, GE_LINE = 12, 68, 72, 76    # OS interrupts 0x14, 0x4C, 0x50, 0x54
EMAC = 0x2D000                      # the Ethernet MAC (the other families' is at 0x2C000)
RAM_SIZE, RAM_WINDOW = 0x20000000, 0x40000000           # the DDR and its cached kuseg view


def head_record(image):
    """(flash offset, load address, size) of the MIPS bootloader an ARM-booted
    image's HEAD record names, None when the image is not one."""
    if len(image) < BOOT_CODE + 8 or bytes(image[BOOT_CODE:BOOT_CODE + 8]) != ARM_VECTORS \
            or bytes(image[HEAD + HEAD_MAGIC:HEAD + HEAD_MAGIC + 4]) != b"HEAD":
        return None
    offset, address = struct.unpack_from("<2I", image, HEAD + HEAD_OFFSET)
    end = struct.unpack_from("<I", image, HEAD + HEAD_END)[0]
    if not BOOT_CODE < offset < end <= len(image) or address & 0x1FFFFFFF >= 0x0F000000:
        return None
    return offset, address, end - offset


class S3922(C3505):
    name = "S3922"
    chip_id = 0x3922
    chip_variant = 0x0000

    @classmethod
    def matches(cls, image):
        return head_record(image) is not None

    def default_chip_id(self):
        return self.chip_id

    def variant(self):
        return self.chip_variant

    def _configure_boot_mode(self):
        self.xip = False

    def _configure_memory(self):
        """512 MB of DDR.  0x0F000000..0x0FFFFFFF is the flash window in KSEG0
        and KSEG1 (nothing remaps it as on the 256 MB C3505 boards)."""
        self._ram_256m = False
        self.sim.set_ram_size(RAM_SIZE)
        self.sim.set_ram_window(RAM_WINDOW)

    def install(self):
        from ali.gpio_s3922 import Gpio
        from ali.video_m36 import VideoOutputS3922
        super().install()
        sim, old = self.sim, self.video_output
        sim.set_ic_layout(IC_STATUS, IC_ENABLE)
        sim._IC_GE = GE_LINE
        sim.irc_line = IRC_LINE
        for m in sim.i2c_masters:
            m.ic_line = I2C_LINES.get(m.base)
        self.video_engine.line = VE_LINE
        # the C3505's video output registers are other ones here
        sim.slice_services.remove(old.service)
        for handler, reg in zip((old._write0, old._write1), old.REGS):
            sim._mmio_off('w', handler, reg & 0xFFFFFF, (reg & 0xFFFFFF) + 3)
        self.video_output = VideoOutputS3922(sim, VPO_LINE)
        self.core_devices = tuple(d for d in self.core_devices if d is not old) + (self.video_output,)
        self.gpio = Gpio(sim)
        sim._mmio_on('r', sim._hook_mac_reset_read, EMAC, EMAC)
        sim._mmio_on('r', sim._hook_mac_mdio_read, EMAC + 0x7C, EMAC + 0x7F)

    def start(self):
        """What the ARM boot code does: the MIPS bootloader into RAM, enter it."""
        sim = self.sim
        self._configure_memory()
        offset, address, size = head_record(sim.rom_image)
        sim.mu.mem_write(address, bytes(sim.rom_image[offset:offset + size]))
        sim._rescan_cp0_sites([(address, size)])
        sim.mu.reg_write(UC_MIPS_REG_PC, address)

    def code_ranges(self):
        return []

    def uninstall(self):
        self.sim._IC_GE = 4
        self.sim.irc_line = self.sim._IC_IRC
        for m in self.sim.i2c_masters:
            m.ic_line = m.IC_LINES.get(m.base)
        self.sim.set_ic_layout(0x30, 0x38)
        self.sim.set_ram_window(None)
        super().uninstall()
