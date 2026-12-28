"""
The SoC platforms the simulator runs: what differs between chip vendors below
the chip families (chips/) -- where the device registers and the flash sit in
the physical address space, where the CPU starts, which devices every chip of
the vendor has (the base devices, installed before a family's own) and how
loadFile() puts them back to their power-on state.  Everything else -- the MIPS
cores (Unicorn, the C++ core), the time model, the idle / poll / delay skips,
the slices, interrupt delivery, breakpoints, stepping, the GUIs -- is the same
for all of them.

  ALi (chips/m3801.py ... c3505.py): the device registers at 0x18000000
      (16 MB), the flash mirrored in the 16 MB windows 0x0F000000 and
      0x1F000000 (with ALi's memory-mapped SPI command protocol on them), the
      CPU starting at SYS_FLASH_BASE_ADDR 0xAFC00000.
  MStar (mstar/, chips/msd7818.py): the RIU register bus at 0x1F000000 (the
      PM banks, then the non-PM banks at 0x1F200000), the serial flash read
      through at 0x1FC00000 (the MIPS reset vector), flash commands through
      the PM ISP controller instead.
  Montage (montage/, chips/sonata.py): 32-bit registers from 0x1FD00000 up, the
      serial flash read through at 0x10000000, two MIPS cores.
  Sunplus (sunplus/, chips/sphe1506.py): groups of 32 registers of 32 bits from
      0x1FFE0000 up, the serial flash read through at 0x18000000 and, its first
      part, at the MIPS reset vector.

A simulator starts on the ALi platform; loadFile() switches to the platform
of the image's family (simulator._switch_platform) before that family is
installed.  The device-register buffer is the same 16 MB buffer on every
platform; only where the guest sees it (dev_phys) and its size change, and
the device handlers (_mmio_on) take offsets into it.
"""


class Platform:
    """A vendor's memory map and base devices (override what differs)."""
    name = ""
    dev_phys = 0x18000000           # the device register window, physical
    dev_size = 0x01000000
    native_gpio = True              # the C++ core may run the panel decoders and the GPIO I2C bus itself
    reset_pc = 0xAFC00000           # where a family's start() puts the PC by default (sim.base_addr)
    ali_spi = False                 # ALi's memory-mapped SPI command protocol on the flash windows
    guest_breaks = False            # a `break` goes to the firmware's exception handler (False: it ends run() with an error)

    @property
    def dev_view(self):
        """The window's side-effect-free kseg1 view (Python's peek / poke of it,
        and the `address` a device handler is given)."""
        return 0xA0000000 | self.dev_phys

    def flash_maps(self, sim):
        """[(base, size)] or [(base, size, flash offset)]: the flash mirrors to
        map, in any segment (physical ones read-only; the kseg0 / kseg1 views
        for Python); without an offset each lies inside one 4 MB slot of an
        ALi flash window, so that sim._map_flash_mirror shows the right one."""
        return []

    def flash_windows(self, sim):
        """The 16 MB physical windows the ALi SPI command protocol covers
        (stores there are flash commands), [] without it."""
        return []

    def ignored_store(self, sim, address):
        """The flash offset of a store that the chip ignores, at a physical address: a
        flash window that is only read through.  None anywhere else (ALi's take
        flash commands, simulator._hook_flash_write_prot)."""
        return None

    def flash_from_file(self, data, size):
        """loadFile, before the family is detected: the `size`-byte flash a file
        of this platform's update format leaves, or None for any other file
        (a flash image is loaded as it is)."""
        return None

    def install(self, sim):
        """The base devices: register handlers every chip of the platform has."""

    def reset_flash_controller(self, sim):
        """loadFile, before the family: the flash controller's power-on state."""

    def attach_board(self, sim):
        """loadFile, after the family: the loaded board's own chips (from its sidecar)."""

    def reset_devices(self, sim):
        """loadFile: the base devices' power-on state."""

    def capture_screen(self, sim, screen=None, include_video=False):
        """What the TV would show of the OSD: an RGB uint8 array (height, width, 3)."""
        raise NotImplementedError(f"no screen capture on the {self.name} platform")

    def ir_send_nec(self, sim, address, command, label=None, address_hi=None):
        """Queue a remote-control NEC frame for the platform's IR receiver (thread-safe)."""
        raise NotImplementedError(f"no IR receiver on the {self.name} platform")

    def describe_output(self, sim):
        """One line on what the display hardware is set up to show (test logs)."""
        return f"{self.name} display"

    def ir_state(self, sim):
        """The IR receiver's state in a few words (test logs)."""
        return f"IR frames delivered {sim.ir_keys_sent}"

    def ir_queued(self, sim):
        """Remote frames waiting for the IR receiver."""
        return 0

    def in_standby(self, sim):
        """Whether the box waits for the remote's POWER to switch it on."""
        return False


class AliPlatform(Platform):
    name = "ALi"
    ali_spi = True

    def flash_maps(self, sim):
        # 0x0F000000 is the ALi flash window (KSEG0 0x8F..., KSEG1 0xAF...);
        # 0x1F000000 (KSEG1 0xBF...) holds the MIPS reset / BEV exception
        # vectors (0xBFC00000 / 0xBFC00380), which the chip also decodes to the
        # flash.  A flash larger than 4 MB shows its 4 MB segments below the
        # 0x..C00000 slot (sim._flash_offset), so each slot maps its segment;
        # one larger than 4 MB also continues linearly above the window's top
        # (sim._map_flash_linear_tail).  With the upper 16 MB of a 256 MB DDR
        # mapped (set_upper_ram_mapped) only the 0x1F000000 window is flash.
        slot = min(sim.rom_size, 0x400000)
        out = []
        for offset in range(0, 0x01000000, slot):
            for phys in self.flash_windows(sim):
                for seg in (0x00000000, 0x80000000, 0xA0000000):
                    out.append((seg + phys + offset, slot))
        return out

    def flash_windows(self, sim):
        return [0x1F000000] if sim._upper_ram_mapped else [0x0F000000, 0x1F000000]

    def install(self, sim):
        sim._uart_shift = 0                 # (the main UART's registers are bytes)
        sim.count_eq_match = False
        # TX is synchronous: both the holding and shift registers are empty.
        if sim._shared is None:
            sim.poke(0xB8018305, b'\x60')
        # UART: THR writes (TX), LSR / URBR / UIIR / URFC reads (RX simulation)
        sim._mmio_on('w', sim._hook_uart_write, 0x18300, 0x18305)
        sim._mmio_on('r', sim._hook_uart_read, 0x18300, 0x18312)
        # GPIO DO and DIR writes for I2C / panel decoding, DI reads loop DO back
        for gpio_off in sim._GPIO_DO_OFFSETS:  # 0x054, 0x0D4, 0x0F4, 0x354, 0x454 and 0x0E8
            sim._mmio_on('w', sim._hook_gpio_write, gpio_off, gpio_off + 7)
        for di_off in sim._GPIO_DI_TO_DO:      # DO - 4
            sim._mmio_on('r', sim._hook_gpio_di_read, di_off, di_off + 3)
        # Device operations the applications start and then poll for completion
        # (see _hook_selfcomplete_read): PMU 0x18018D02, VCAP 0x1800F04B
        for reg in sim._SELF_COMPLETING:
            sim._mmio_on('r', sim._hook_selfcomplete_read, reg & ~3, reg)
        # Video engine status words the decoder driver checks after a VE reset
        for reg in sim._VE_STATUS_REGS:
            sim._mmio_on('r', sim._hook_ve_status_read, reg, reg + 3)
        # The chip ID word (0xB8000000, ChipFamily.write_chip_id) is read-only
        sim._mmio_on('w', sim._hook_chip_id_store, 0x0000, 0x0003)
        # Graphics engine command / interrupt status (_hook_ge_write) and the
        # interrupt controller status the modelled lines show up in
        sim._mmio_on('w', sim._hook_ge_write, 0xA004, 0xA00B)
        sim._mmio_on('r', sim._hook_ge_read, 0xA008, 0xA00B)
        sim._mmio_on('r', sim._hook_ic_status_read, sim.ic_base, sim.ic_base + 7)
        # Ethernet MAC ("ETHERNET_MAC_0", 0xB802C000; the Ferguson Ariva T650i's
        # network driver): bit 3 of +0 is a software reset the driver sets and
        # polls until the MAC clears it (_hook_mac_reset_read); +0x7C starts an
        # MDIO (PHY management) access and +0x82 returns its data
        # (_hook_mac_mdio_read)
        sim._mmio_on('r', sim._hook_mac_reset_read, 0x2C000, 0x2C000)
        sim._mmio_on('r', sim._hook_mac_mdio_read, 0x2C07C, 0x2C07F)
        # IR receiver controller: FIFO count +1, interrupt status +7, RLC data +8
        sim._mmio_on('r', sim._hook_irc_read, 0x18101, 0x18101)
        sim._mmio_on('r', sim._hook_irc_read, 0x18107, 0x18108)
        sim._mmio_on('w', sim._hook_irc_write, 0x18107, 0x18107)
        # SPI flash controller: both register bases, 0xB8000098 (default) and
        # 0xB802E098 (M3329E rev>=5), each SF_INS(+0x98), SF_FMT(+0x99),
        # SF_DUM(+0x9A), SF_CFG(+0x9B)
        for base in (0x00098, 0x2E098):
            sim._install_spi_controller(base)
        # The hardware I2C masters the tuner / EEPROM drivers use (ali/i2c_scb.py):
        # the slaves are sim.i2c_devices, none answers unless sim.i2c_ack_all
        # (a second core's are the first one's: one bus, the board's chips on it)
        from ali import i2c_scb
        from ali import smc_m36
        from ali import standby
        sim.i2c_devices = sim._shared.i2c_devices if sim._shared else {}
        sim.i2c_ack_all = False
        sim._demod_address = None          # where attach_demod put the loaded board's demodulator
        sim._demod_device = None
        sim._board_chips = {}              # what attach_board_chips put there
        sim.i2c_masters = [i2c_scb.I2cMaster(sim, base, f"SCB{i}") for i, base in enumerate(sim.I2C_SCB_BASES)]
        sim.smc = smc_m36.SmartCard(sim)
        # The later chips' standby controller, which switches the box off and on
        sim.standby = standby.StandbyController(sim) if sim._shared is None else None

    def reset_flash_controller(self, sim):
        # SPI flash controller back to its power-on state (normal read mode)
        sim._spi_ins, sim._spi_fmt, sim._spi_dum, sim._spi_cfg = 0x03, 0x0D, 0x00, 0x00
        sim._mmio_view[0x00098:0x0009C] = b'\x03\x0d\x00\x00'
        sim._mmio_view[0x2E098:0x2E09C] = b'\x03\x0d\x00\x00'
        sim._spi_status, sim._spi_wel = 0x00, False
        sim._spi_response, sim._spi_resp_idx, sim._last_flash_read_page = [], 0, -1

    def attach_board(self, sim):
        sim.attach_demod()                 # (the board's external demodulator, when its sidecar names one)
        sim.attach_board_chips()           # (its other I2C chips)
        sim.attach_gpio_devices()          # (its bit-banged I2C bus, pulled-up inputs)

    def capture_screen(self, sim, screen=None, include_video=False):
        """The enabled GMA display layers (registers 0xB8006300 / 0xB8006304:
        enable, first region head in RAM) composited over black (or over the
        last decoded video frame when include_video=True; see ali/gma_capture.py
        and ali/video_m36.py) at `screen` (default 1280x720), drawn into RAM by
        the GE model."""
        from ali import gma_capture
        import numpy as np
        ram = np.frombuffer(sim.ram_buffer, dtype=np.uint8, count=sim.ram_size)
        osd = getattr(sim.chip, "osd", None)          # (the M3329's OSD layers: their palettes)
        ve = getattr(sim.chip, "video_engine", None)
        video_rgb = ve.decode_last_frame() if (include_video and ve is not None) else None
        rgb, _ = gma_capture.capture(ram, sim._mmio_view[0:0x10000], screen or (1280, 720),
                                     m3327_palettes=osd.palettes if osd is not None else None,
                                     video_rgb=video_rgb,
                                     ycbcr_bit=getattr(sim.chip, "gma_ycbcr_bit", 0),
                                     head_matrix=getattr(sim.chip, "gma_head_matrix", False))
        return rgb

    def reset_devices(self, sim):
        while sim._ic_lines:                   # (also clears their 0xB8000030 / 34 bits)
            sim._ic_set_line((sim._ic_lines & -sim._ic_lines).bit_length() - 1, False)
        sim._ge_status = 0
        sim._irc_fifo.clear()
        sim._irc_status = 0
        sim._irc_frames.clear()
        sim._irc_last_vt = -1e9
        sim._ir_key_table = None
        sim._ir_wake_codes, sim._ir_checked = [], False
        for master in sim.i2c_masters:
            master.reset()
        sim.smc.reset()
        if sim.standby is not None:
            sim.standby.reset()

    def describe_output(self, sim):
        from ali import gma_capture
        lines, size = gma_capture.output_mode(bytes(sim.mmio_buffer[0:0x10000]))
        mode = f"{size[0]}x{size[1]} ({lines} lines)" if size else f"{lines} lines"
        return f"display engine output: {mode}; the capture shows the OSD at its own 1280x720"

    def ir_state(self, sim):
        if sim.standby is not None and sim.standby.off:
            return "off, wakes for the remote's " + " ".join(f"{code:08X}" for code in sim.standby.keys())
        return (f"IR frames delivered {sim.ir_keys_sent}, queued {len(sim._irc_frames)}, FIFO {len(sim._irc_fifo)} "
                f"bytes, status 0x{sim._irc_status:02X}, IRCCFG 0x{sim._mmio_view[sim.irc_base]:02X}")

    def ir_queued(self, sim):
        return len(sim._irc_frames)

    def in_standby(self, sim):
        # its standby controller has the power, or its bootloader's loop, in the flash itself, listens (with the receiver's
        # slow clock; what the loop starts goes on with that for a while, but in RAM)
        from ali import ir_remote
        from uc_const import UC_MIPS_REG_PC
        irccfg = sim._mmio_view[sim.irc_base]
        return (sim.standby is not None and sim.standby.off or
                bool(irccfg & 0x80) and ir_remote.tick_us(irccfg) == ir_remote.STANDBY_TICK_US and
                sim.mu.reg_read(UC_MIPS_REG_PC) >> 24 & 0x1F in (0x0F, 0x1F))

    def ir_send_nec(self, sim, address, command, label=None, address_hi=None):
        # the M6303 IRC's run-length FIFO, received at a slice boundary (sim._irc_service)
        sim._irc_frames.append((address, command, address_hi, label or f"NEC 0x{address:02X}/0x{command:02X}"))


class MStarPlatform(Platform):
    name = "MStar"
    dev_phys = 0x1F000000           # the RIU (mstar/__init__.py), up to the flash
    dev_size = 0x00C00000
    reset_pc = 0xBFC00000

    UART = 0x201300                 # UART0: RIU bank 0x1009, register 0x40; 16550 registers 8 bytes apart
    native_gpio = False             # (the C++ core's own panel decoders know ALi's GPIO registers)

    def flash_from_file(self, data, size):
        from mstar import upgrade
        return upgrade.flash_image(data, size)     # (a USB upgrade file: its spi_wrc writes)

    def flash_maps(self, sim):
        # the boot window at the reset vector (its first 4 MB), and the whole
        # part read through the XIU at 0x14000000 (U-Boot reads its environment there)
        boot = min(sim.rom_size, 0x400000)
        return ([(seg + 0x1FC00000, boot, 0) for seg in (0x00000000, 0x80000000, 0xA0000000)] +
                [(seg + 0x14000000, sim.rom_size, 0) for seg in (0x00000000, 0x80000000, 0xA0000000)])

    def install(self, sim):
        from mstar import ge, gop, gpio, iic, intc, ir, isp, tsp
        sim.count_eq_match = True                   # (U-Boot starts its tick with Compare = Count = 0)
        # UART0, the console: the simulator's main UART (TX to the UART handler,
        # RX from setUartReceiveData) with its registers every 8 bytes
        sim._uart_shift = 3
        u = self.UART
        sim.poke(sim._dev_view | (u + (5 << 3)), b'\x60')
        sim._mmio_on('w', sim._hook_uart_write, u, u)
        for r in (0, 2, 5):                         # RBR, IIR, LSR
            sim._mmio_on('r', sim._hook_uart_read, u + (r << 3), u + (r << 3))
        sim.i2c_devices = sim._shared.i2c_devices if sim._shared else {}
        sim.i2c_masters, sim.smc, sim.standby = [], None, None
        sim._demod_address = sim._demod_device = None       # (attach_demod, below)
        sim._board_chips = {}
        sim.mstar_intc = intc.Intc(sim)             # IRQ -> IP2, FIQ -> IP3
        sim.mstar_isp = isp.IspController(sim)      # the serial flash's command port
        sim.mstar_ge = ge.Ge(sim)                   # the 2D engine the OSD is drawn with
        sim.mstar_gop = gop.Gop(sim)                # the OSD planes that show its buffers
        sim.mstar_ir = ir.IrReceiver(sim, sim.mstar_intc)   # the remote control
        sim.mstar_pads = gpio.PadInputs(sim)        # the front-panel buttons' pads: released
        sim.mstar_iic = iic.Iic(sim)                # the hardware I2C master's two ports
        sim.mstar_tsp = tsp.Tsp(sim)                # the transport-stream processor's filter memory
        sim.mstar_devices = (sim.mstar_intc, sim.mstar_isp, sim.mstar_ge, sim.mstar_gop, sim.mstar_ir, sim.mstar_pads,
                             sim.mstar_iic, sim.mstar_tsp)

    def attach_board(self, sim):
        sim.attach_demod()                 # (the board's external demodulator, when its sidecar names one)
        sim.attach_board_chips()           # (its other I2C chips)

    def reset_devices(self, sim):
        for device in sim.mstar_devices:
            device.reset()

    def ir_send_nec(self, sim, address, command, label=None, address_hi=None):
        sim.mstar_ir.send(address, command, address_hi=address_hi, label=label)

    def describe_output(self, sim):
        wins = sim.mstar_gop.windows()
        if not wins:
            return "GOP: no window enabled"
        return "GOP: " + "; ".join(
            f"GOP{w['gop']} window {w['gwin']}: {w['he'] - w['hs']}x{w['ve'] - w['vs']} at 0x{w['addr']:08X} "
            f"-> {'x'.join(map(str, sim.mstar_gop.output_size(w['gop'])))}" for w in wins)

    def ir_queued(self, sim):
        return len(sim.mstar_ir.frames)

    def ir_state(self, sim):
        ir = sim.mstar_ir
        return f"IR frames delivered {sim.ir_keys_sent}, queued {len(ir.frames)}, FIFO {len(ir.fifo)} keys"

    def capture_screen(self, sim, screen=None, include_video=False):
        # the HD output (GOP0) as the firmware set it up; black before it has
        import numpy as np
        rgb = sim.mstar_gop.capture(0)
        if rgb is None:
            w, h = screen or (1280, 720)
            rgb = np.zeros((h, w, 3), np.uint8)
        return rgb


class MontagePlatform(Platform):
    name = "Montage"
    guest_breaks = True             # an assertion: the handler prints a report and stays there, the picture kept
    dev_phys = 0x1F000000           # on-chip RAM at 0x1FC00000, the registers from 0x1FD00000 (montage/__init__.py)
    dev_size = 0x01000000
    reset_pc = 0x90000000           # the flash; the boot block's copy starts at 0x80008080 (chips/sonata.py), but the
                                    # flash's size on from here is where Unicorn is told to stop: no address of a program
    native_gpio = False             # (the C++ core's own panel decoders know ALi's GPIO registers)

    def flash_maps(self, sim):
        return [(seg + 0x10000000, sim.rom_size, 0) for seg in (0x00000000, 0x80000000, 0xA0000000)]

    def ignored_store(self, sim, address):          # (the Warriors' U-Boot, while it runs in the flash, clears a variable)
        return address - 0x10000000 if 0 <= address - 0x10000000 < sim.rom_size else None

    def install(self, sim):
        from montage import audio, avcpu, demod, display, dmx, gpe, ids, iic, intc, ir, mailbox, panel, spi, standby, uart, waits
        sim.count_eq_match = False
        sim.i2c_devices = sim._shared.i2c_devices if sim._shared else {}
        sim.i2c_masters, sim.smc, sim.standby = [], None, None
        sim._demod_address = sim._demod_device = None       # (attach_demod: the demodulator is the chip's own)
        sim._board_chips = {}
        sim.montage_uart = uart.Uart(sim)
        if sim._shared is not None:                         # the AV CPU: its own interrupt controller and timers,
            main = sim._shared                              # and the main one's devices that it uses as well
            sim.montage_intc = intc.Intc(sim, avcpu.reg(avcpu.INTC))
            sim.montage_intc.reset()
            sim.montage_timers = intc.Timers(sim, sim.montage_intc, avcpu.reg(avcpu.INTC), like=main.montage_timers)
            for device in (main.montage_timers, main.montage_to_av, main.montage_to_main, main.montage_dmx):
                device.wire(sim)
            sim.montage_waits = waits.Waits(sim, main.montage_timers)
            return
        sim.montage_intc = intc.Intc(sim)
        sim.montage_timers = intc.Timers(sim, sim.montage_intc)
        sim.montage_spi = spi.SpiController(sim)            # the serial flash's command port
        sim.montage_i2c = iic.I2cMasters(sim)
        sim.montage_to_av = mailbox.Mailbox(sim, mailbox.TO_AV, mailbox.AV_LINE)
        sim.montage_to_main = mailbox.Mailbox(sim, mailbox.TO_MAIN, mailbox.MAIN_LINE)
        sim.montage_to_main.intc = sim.montage_intc
        for box in (sim.montage_to_av, sim.montage_to_main):
            box.wire(sim)
        sim.montage_av = avcpu.AvCpu(sim)                   # the second core
        sim.montage_gpe = gpe.Gpe(sim)                      # the 2D engine the OSD is drawn with
        sim.montage_display = display.Display(sim)          # its planes, and the vertical sync
        sim.montage_dmx = dmx.Demux(sim)
        sim.montage_ir = ir.IrReceiver(sim, sim.montage_intc)           # the remote control
        sim.montage_panel = panel.PanelController(sim, sim.montage_intc)
        sim.standby = standby.StandbyCpu(sim, sim.montage_ir, sim.montage_panel)
        sim.montage_waits = waits.Waits(sim, sim.montage_timers)        # the programs' waiting, skipped
        sim.montage_devices = (sim.montage_uart, sim.montage_intc, sim.montage_timers, sim.montage_spi, sim.montage_i2c, ids.ChipId(sim),
                               sim.montage_to_av, sim.montage_to_main, sim.montage_av, demod.Demod(sim), sim.montage_dmx,
                               audio.AudioOutput(sim), sim.montage_gpe, sim.montage_display, sim.montage_ir,
                               sim.montage_panel, sim.standby, sim.montage_waits)

    def reset_devices(self, sim):
        # The registers of the last run would let the AV CPU's program meet its old state
        # (a second start then ended at a jump to 0)
        sim._mmio_view[:] = bytes(len(sim._mmio_view))
        for device in sim.montage_devices:
            device.reset()

    def capture_screen(self, sim, screen=None, include_video=False):
        import numpy as np
        rgb = sim.montage_display.capture()
        if rgb is None:                     # no plane is on
            w, h = screen or (1280, 720)
            rgb = np.zeros((h, w, 3), np.uint8)
        return rgb

    def describe_output(self, sim):
        from montage import display
        shown = [f"{r['w']}x{r['h']} at {r['x']},{r['y']}" for layer in display.LAYERS
                 for r in sim.montage_display.regions(layer)]
        return f"display {'x'.join(map(str, sim.montage_display.size()))}: {'; '.join(shown) or 'no region'}"

    def ir_send_nec(self, sim, address, command, label=None, address_hi=None):
        sim.montage_ir.send(address, command, address_hi=address_hi, label=label)

    def ir_state(self, sim):
        if sim.standby.off:
            return "off, wakes for the remotes' " + " ".join(("any" if user is None else f"{user:04X}") + f"/{command:02X}"
                                                             for user, command in sim.standby.remotes())
        return f"IR frames delivered {sim.ir_keys_sent}, queued {len(sim.montage_ir.frames)}, ignored {sim.montage_ir.ignored}"

    def ir_queued(self, sim):
        return len(sim.montage_ir.frames)

    def in_standby(self, sim):
        return sim.standby.off


class SunplusPlatform(Platform):
    name = "Sunplus"
    dev_phys = 0x1FFE0000           # (sunplus/__init__.py)
    dev_size = 0x00020000
    reset_pc = 0xBFC00000
    native_gpio = False             # (the C++ core's own panel decoders know ALi's GPIO registers)

    def flash_from_file(self, data, size):
        """A dump that was cut short: the rest of the part is empty."""
        from chips.sphe1506 import SPHE1506
        whole = 1 << (len(data) - 1).bit_length() if data else 0
        return data + b"\xFF" * (whole - len(data)) if len(data) != whole and SPHE1506.matches(data) else None

    def flash_maps(self, sim):
        boot = min(sim.rom_size, 0x300000)          # the reset vector's window, up to the devices
        return ([(seg + 0x1FC00000, boot, 0) for seg in (0x00000000, 0x80000000, 0xA0000000)] +
                [(seg + 0x18000000, sim.rom_size, 0) for seg in (0x00000000, 0x80000000, 0xA0000000)])

    def ignored_store(self, sim, address):
        return address - 0x18000000 if 0 <= address - 0x18000000 < sim.rom_size else None

    def install(self, sim):
        from sunplus import audio, ddr, demod, display, dma, glyphs, gpio, gpu, hdmi, inflate, intc, iop, jpeg, otp, ready, scrambled, spi, standby, stc, uart, usb
        sim.count_eq_match = False
        sim.i2c_devices = sim._shared.i2c_devices if sim._shared else {}
        sim.i2c_masters, sim.smc, sim.standby = [], None, None
        sim._demod_address = sim._demod_device = None
        sim._board_chips = {}
        sim.sunplus_uart = uart.Uart(sim)
        sim.sunplus_stc = stc.Stc(sim)
        sim.sunplus_otp = otp.Otp(sim)
        sim.sunplus_intc = intc.Intc(sim)
        sim.sunplus_iop = iop.Iop(sim, sim.sunplus_intc)
        sim.standby = standby.Standby(sim, sim.sunplus_iop)
        sim.sunplus_display = display.Display(sim, sim.sunplus_intc)
        sim.sunplus_devices = (sim.sunplus_intc, sim.sunplus_uart, sim.sunplus_stc, sim.sunplus_otp, sim.sunplus_iop, sim.standby,
                               ddr.DdrController(sim), inflate.Inflate(sim), ready.ReadyBits(sim),
                               spi.SpiController(sim), hdmi.Hdmi(sim), usb.UsbHosts(sim),
                               scrambled.Unscrambler(sim), jpeg.JpegDecoder(sim),
                               dma.Dma(sim, sim.sunplus_intc), sim.sunplus_display,
                               gpu.Gpu(sim), gpio.Gpio(sim), audio.AudioProcessor(sim),
                               glyphs.GlyphEngine(sim), demod.AvailinkCore(sim))

    def reset_devices(self, sim):
        sim._mmio_view[:] = bytes(len(sim._mmio_view))
        for device in sim.sunplus_devices:
            device.reset()

    def capture_screen(self, sim, screen=None, include_video=False):
        import numpy as np
        rgb = None if sim.standby.off else sim.sunplus_display.capture()
        if rgb is None:                     # no plane is on
            w, h = screen or (1280, 720)
            rgb = np.zeros((h, w, 3), np.uint8)
        return rgb

    def describe_output(self, sim):
        from sunplus import display
        picture = sim.sunplus_display.video()
        shown = [f"a picture of {picture[2]}x{picture[3]}"] if picture else []
        shown += [f"{r['w']}x{r['h']} at {r['x']},{r['y']}" for plane in display.PLANES for r in sim.sunplus_display.regions(plane)]
        return f"display: {'; '.join(shown) or 'no region'}"

    def ir_send_nec(self, sim, address, command, label=None, address_hi=None):
        sim.sunplus_iop.send(address, command, address_hi, label)

    def ir_state(self, sim):
        if sim.standby.off:
            return "off, wakes for the remotes' " + " ".join(f"{user:02X}/{command:02X}" for user, command in sim.standby.remotes())
        return f"IR frames delivered {sim.ir_keys_sent}, queued {len(sim.sunplus_iop.frames)}"

    def ir_queued(self, sim):
        return len(sim.sunplus_iop.frames)

    def in_standby(self, sim):
        return sim.standby.off


ALI = AliPlatform()
MSTAR = MStarPlatform()
MONTAGE = MontagePlatform()
SUNPLUS = SunplusPlatform()
PLATFORMS = (ALI, MSTAR, MONTAGE, SUNPLUS)


def flash_from_file(data, size):
    """The flash a file stands for: what its platform's update format writes
    (Platform.flash_from_file), else the file itself."""
    for platform in PLATFORMS:
        image = platform.flash_from_file(data, size)
        if image is not None:
            return image
    return data
