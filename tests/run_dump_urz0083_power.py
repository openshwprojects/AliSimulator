"""
The Cabletech URZ0083 (firmware V1.0.12, ALi M3602) goes off and on again with
POWER on its remote.  Its application restarts the box, and the bootloader waits
in a loop for a key whose code is in the flash's header (0x00FD9A65 at 0x180),
the receiver on its 72 us clock.  The firmware's key table has two remotes: the
SDK's own, the longer one, whose POWER does not wake the box, and the box's.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import power_regression
power_regression.run(dump="CABLETECH URZ0083/J1100056_URZ0083_V1.0.12_20110228.abs", title="Cabletech URZ0083 V1.0.12",
                     way="bootloader", settle_s=30)
