"""
The S3922's GPIO banks (chips/s3922.py), as its SDK's driver addresses them
(the Amiko HD9265+'s tables at 0x80EDB474 and 0x80BE34C0): seven banks of 32
pins from 0xB808D000, each with the interrupt registers in +0..+C, the
direction in +10 (1 = output), the output in +14 and the input in +18.  The
other families' banks have them as DI, DO, DIR (simulator._hook_gpio_write);
what a store and a read do is the same.

The boards' chips on GPIO pins (sim.gpio_callback, the front panel's decoder,
and sim.gpio_devices) know a bank by its DO register in the older layout, so
they get this chip's as those: DO_OFFSETS[bank], GPIO 32 * bank + bit.
"""
from tm1650_decoder import ALL_GPIO_DO_OFFSETS as DO_OFFSETS

BANKS = (0x8D000, 0x8D020, 0x8D040, 0x8D060, 0x8D200, 0x8D220, 0x8D300)
DIR, DO, DI = 0x10, 0x14, 0x18


class Gpio:
    """The banks' registers on `sim`.  The C++ core runs both handlers itself
    (simulator_cpp.py, Core::gpio_regs)."""
    DO = DO

    def __init__(self, sim):
        self.sim = sim
        for base in BANKS:
            sim._mmio_on('w', self._write, base + DIR, base + DO + 3)
            sim._mmio_on('r', self._read, base + DI, base + DI + 3)

    def _write(self, uc, access, address, size, value, user_data):
        """The bank's pin levels after this store, to the chips on its pins."""
        sim = self.sim
        sim._device_access(uc)
        if not sim.gpio_callback and not sim.gpio_devices:
            return
        off = address & 0xFFFFFF
        base = off & ~0x1F
        shift = (address & 3) * 8
        mask = ((1 << (size * 8)) - 1) << shift
        words = {r: sim._mmio_word(0xB8000000 + base + r) for r in (DIR, DO)}
        reg = off & 0x1C
        words[reg] = words[reg] & ~mask | ((value << shift) & mask)
        levels = (words[DO] | ~words[DIR]) & 0xFFFFFFFF
        do_addr = 0xB8000000 + DO_OFFSETS[BANKS.index(base)]
        if sim.gpio_callback:
            sim.gpio_callback(do_addr, 4, levels)
        for device in sim.gpio_devices:
            device.on_gpio_write(do_addr, 4, levels)

    def _read(self, uc, access, address, size, value, user_data):
        """The input register: an output pin at its DO bit, an input pin as the
        chip on it answers, else 0 (simulator._hook_gpio_di_read)."""
        sim = self.sim
        sim._device_access(uc)
        base = address & 0xFFFFE0
        direction = sim._mmio_word(0xB8000000 + base + DIR)
        driven = sim._mmio_word(0xB8000000 + base + DO) & direction
        di_offset = DO_OFFSETS[BANKS.index(base)] - 4
        di = driven
        override = getattr(getattr(sim.gpio_callback, '__self__', None), 'di_override', None)
        if override is not None:
            di = override(di_offset, di)
        for device in sim.gpio_devices:
            di = device.di_override(di_offset, di)
        sim._mmio_write_word(0xB8000000 + base + DI, di & ~direction | driven)
