"""
The GPIO pins, register group 5: eight words of 32 pins for each of

  +0   1: the pin is a GPIO          +16  the output
  +8   1: it is driven               +24  the input

A pin that is not driven is pulled up.  The board's chips on GPIO pins (sim.gpio_callback, the front
panel's decoder, and sim.gpio_devices) know a bank by its DO register in ALi's layout, so they get
this chip's as those: DO_OFFSETS[bank], GPIO 32 * bank + bit.
"""
from sunplus import grp, read32, write32, takes_effect
from tm1650_decoder import ALL_GPIO_DO_OFFSETS as DO_OFFSETS

BANKS = len(DO_OFFSETS)                     # (nothing hangs on the eighth word's pins)
DRIVEN, OUTPUT, INPUT = grp(5, 8), grp(5, 16), grp(5, 24)


class Gpio:
    def __init__(self, sim):
        self.sim = sim
        for first in (DRIVEN, OUTPUT):
            sim._mmio_on('w', self._write, first, first + 4 * BANKS - 1)
        sim._mmio_on('r', self._read, INPUT, INPUT + 4 * BANKS - 1)

    def reset(self):
        pass

    def _write(self, uc, access, address, size, value, user_data):
        sim = self.sim
        if not sim.gpio_callback and not sim.gpio_devices or not takes_effect(sim, uc, 'w', address, value):
            return
        off = address & 0x1FFFC
        bank = (off - DRIVEN) // 4 % 8
        words = {at: read32(sim, at + 4 * bank) for at in (DRIVEN, OUTPUT)}
        words[off - 4 * bank] = value & 0xFFFFFFFF
        levels = (words[OUTPUT] | ~words[DRIVEN]) & 0xFFFFFFFF
        if sim.gpio_callback:
            sim.gpio_callback(DO_OFFSETS[bank], 4, levels)
        for device in sim.gpio_devices:
            device.on_gpio_write(DO_OFFSETS[bank], 4, levels)

    def _read(self, uc, access, address, size, value, user_data):
        sim = self.sim
        bank = ((address & 0x1FFFC) - INPUT) // 4
        driven, output = read32(sim, DRIVEN + 4 * bank), read32(sim, OUTPUT + 4 * bank)
        levels = 0xFFFFFFFF
        answer = getattr(getattr(sim.gpio_callback, '__self__', None), 'di_override', None)
        if answer is not None:
            levels = answer(DO_OFFSETS[bank] - 4, levels)
        for device in sim.gpio_devices:
            levels = device.di_override(DO_OFFSETS[bank] - 4, levels)
        write32(sim, INPUT + 4 * bank, levels & ~driven | output & driven)
