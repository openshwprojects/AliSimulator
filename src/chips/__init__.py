"""
The chip families the simulator knows: the ALi ones, and the MStar MSD7818
and MSD7T01 (msd7818.py, msd7t01.py), which run on another vendor's platform (platforms.py: its
memory map and base devices; loadFile switches to the image's).  A family
(one module each) holds what differs between SoC generations: the chip ID
the firmware reads, how the CPU gets from reset to the flash's bootloader (a
boot ROM, or none), which
memory the chip has besides RAM and flash, and the devices of that generation.
The simulator picks the family of the image it loads (detect()), so the common
parts -- the MIPS core, the device window, the UART, the flash model, the
timers -- stay in simulator.py and the family modules add only the deltas.
A simulator starts as the M3801; switching to another family drops the
previous one's devices (simulator._switch_family: the register handlers go
back to the common ones, and ChipFamily.uninstall gives back memory, hooks
and simulator attributes the family changed).
"""
from .c3503 import C3503
from .c3505 import C3505
from .s3922 import S3922
from .sonata import Sonata
from .sphe1506 import SPHE1506
from .warriors import Warriors
from .m3329 import M3329
from .m3503 import M3503
from .m3602 import M3602
from .m3801 import M3801
from .m3821 import M3821
from .msd7818 import MSD7818
from .msd7t01 import MSD7T01

# the other vendors' chips first, told apart by their boot blocks: Montage's (platforms.MONTAGE) and MStar's
# (platforms.MSTAR), the MSD7T01 by its U-Boot's board name; M3801 last: it is the default
FAMILIES = (Sonata, Warriors, SPHE1506, MSD7T01, MSD7818, S3922, M3821, C3505, C3503, M3503, M3602, M3329, M3801)
FAMILY_CHOICES = ("Auto",) + tuple(cls.__name__ for cls in FAMILIES)


def detect(image):
    """The family of a flash image (its bootloader chunk header says), M3801 by default."""
    for family in FAMILIES:
        if family.matches(image):
            return family
    return M3801
