"""
The second CPU (the firmware's "AV CPU"): another MIPS core on the same
memory, flash and registers, with its own interrupt controller at 0xBFD10000.
The main program copies its start-up code to the top of the memory, puts that
address into 0xBFD0002C and sets 0xBFD00028 to 1, which lets the core go; its
operating system and the audio / video decoders are part of the main program's
own image.  The two CPUs tell each other apart by the CPU number in EBase: the
main one is 1, the AV one 0.

It runs as a slice service of the main core, like the SEE of ALi's dual-CPU
chips (chips/see.py): after each of that core's slices until its emulation
time has caught up.
"""
from uc_const import UC_MIPS_REG_PC
from montage import read32, reg

RUN, VECTOR = reg(0xBFD00028), reg(0xBFD0002C)
INTC = 0xBFD10000
CPU_NUM = 0


class AvCpu:
    def __init__(self, sim):
        self.sim, self.core, self._t0 = sim, None, None
        self.starts = 0
        sim._mmio_on('w', self._w_run, RUN, RUN + 3)
        sim.slice_services.append(self.service)
        self._pending = None

    def reset(self):
        self.stop()
        self.starts = 0

    def stop(self):
        self.core = self._pending = None
        self.sim.montage_to_av.intc = None

    def _w_run(self, uc, access, address, size, value, user_data):
        if not value & 1:
            self.stop()
        elif self.core is None:
            self._pending = read32(self.sim, VECTOR)

    def _start(self, address):
        from simulator import AliMipsSimulator          # (simulator imports the platforms)
        sim = self.sim
        self.core = core = AliMipsSimulator(share_memory_with=sim, cpu_num=CPU_NUM, log_handler=self._log)
        core.setSPIDump(False)
        core.setUartHandler(lambda ch: sim._uart_log(ord(ch)))
        core.idle_skip = True
        core.count_hz = sim.count_hz
        core.chip.ranges = list(sim.chip.code_ranges())
        core._rescan_all()
        core.mu.reg_write(UC_MIPS_REG_PC, address)
        core.max_instructions = 0
        sim.montage_to_av.intc = core.montage_intc
        self._t0 = (sim._vtime(), core._vtime())
        self.starts += 1
        sim.log(f"[AV CPU] started at 0x{address:08X}")

    def _log(self, msg):
        if not msg.startswith("Starting emulation"):
            self.sim.log(f"[AV CPU] {msg}")

    def now(self):
        """The main core's time at this point of the AV core's turn."""
        return self._t0[0] + self.core._vtime() - self._t0[1]

    def service(self):
        if self._pending is not None:
            address, self._pending = self._pending, None
            self._start(address)
        if self.core is None:
            return
        target = self._t0[1] + self.sim._vtime() - self._t0[0]
        if self.core._vtime() < target:
            timers = self.sim.montage_timers
            timers.now = self.now
            try:
                self.core.run(max_vtime=target)
            finally:
                timers.now = self.sim._vtime
