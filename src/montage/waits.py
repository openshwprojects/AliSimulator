"""
Waiting skipped in Montage's programs.  Three loops take most of the host's time
once a box has started, and none is an idle loop to the simulator
(simulator.idle_skip), as all call functions and one reads a device:

- the drivers' delay: the tasks wait in it for milliseconds, reading the main
  CPU's timer 0 over and over --
      do { now = get_count(); } while (now - start <= ticks);
- a task of the lowest priority, which looks for another to run --
      for (;;) { schedule(); schedule(); }
- the operating system's idle task (uC/OS-II's) --
      for (;;) { s = irq_disable(); idle_count++; irq_restore(s); idle_hook(); }

A hook on each loop's first instruction moves the emulation time on instead:
to the end of the wait, or to the end of the running slice, where interrupts
and the other CPU get their turn.  The loops are found by their shape, once
the program runs; every application seen has one of the first, two of the
second (one per CPU) and one of the third.
"""
from uc_const import UC_HOOK_CODE, UC_MIPS_REG_PC, UC_MIPS_REG_ZERO

CODE = range(0x80008000, 0x81000000)    # where the programs run
LOOK_EVERY = 0.1                        # seconds of emulation time between two looks at the program
M32 = 0xFFFFFFFF


def find_loops(words, base=CODE.start):
    """The delay loops as {address: (register with the ticks, register with the
    start)} and the idle loops' addresses, in the program `words` (a numpy
    uint32 array) that lies at `base`."""
    import numpy as np
    call = (words[:-5] & 0xFC1FFFFF) == 0x0000F809                      # jalr rX; nop
    call &= words[1:-4] == 0
    delays, idles = {}, []
    for i in np.flatnonzero(call & (words[4:-1] == 0x1040FFFB)).tolist():   # ... beqz v0, back
        subu, sltu = int(words[i + 2]), int(words[i + 3])
        if subu & 0xFFE0FFFF == 0x00401023 and sltu & 0xFC1FFFFF == 0x0002102B:
            delays[base + 4 * i] = (sltu >> 21, subu >> 16 & 31)        # subu v0, v0, start; sltu v0, ticks, v0
    again = (words[2:-3] == words[:-5]) & (words[3:-2] == 0) & (words[5:] == 0)
    for i in np.flatnonzero(call & again & (words[4:-1] >> 26 == 2)).tolist():      # ... jalr rX; nop; j back; nop
        if (int(words[i + 4]) & 0x03FFFFFF) << 2 == (base + 4 * i) & 0x0FFFFFFF:
            idles.append(base + 4 * i)
    if len(words) >= 12:                                                # jal irq_disable; nop; lw r; move; addiu r, r, 1;
        word = [words[k:len(words) - 11 + k] for k in range(12)]        # sw r; jal irq_restore; nop; jal idle_hook; nop; j back; nop
        counts = (word[4] >> 26 == 9) & (word[4] & 0xFFFF == 1)
        counts &= (word[2] >> 26 == 35) & (word[5] >> 26 == 43) & ((word[2] ^ word[5]) & 0x03FFFFFF == 0)
        for k in (0, 6, 8):
            counts &= (word[k] >> 26 == 3) & (word[k + 1] == 0)
        for i in np.flatnonzero(counts & (word[10] >> 26 == 2) & (word[11] == 0)).tolist():
            if (int(words[i + 10]) & 0x03FFFFFF) << 2 == (base + 4 * i) & 0x0FFFFFFF:
                idles.append(base + 4 * i)
    return delays, idles


class Waits:
    """One CPU's hooks.  `timers`: the main CPU's, which both CPUs' delays read."""
    skip = True

    def __init__(self, sim, timers):
        self.sim, self.timers = sim, timers
        self.hooks, self.delays, self.code = [], {}, {}
        self.look_at = 0.0
        self.skipped = 0.0
        self.stopped = False            # a slice ended at an idle loop: its next round runs
        sim.slice_services.append(self.service)

    def reset(self):
        for handle in self.hooks:
            self.sim.mu.hook_del(handle)
        self.hooks, self.delays, self.code = [], {}, {}
        self.look_at = 0.0

    def _words(self, address, count):
        at = address & 0x1FFFFFFF
        return bytes(self.sim.ram_buffer[at:at + 4 * count])

    def service(self):
        """A new program is looked through once it runs."""
        now = self.sim._vtime()
        if now < self.look_at or not self.skip:
            return
        self.look_at = now + LOOK_EVERY
        if self.code and all(self._words(a, 6) == code for a, code in self.code.items()):
            return
        if self.sim.mu.reg_read(UC_MIPS_REG_PC) & M32 not in CODE:
            return
        import numpy as np
        self.reset()
        self.look_at = now + LOOK_EVERY
        words = np.frombuffer(self.sim.ram_buffer, "<u4", count=len(CODE) >> 2, offset=CODE.start & 0x1FFFFFFF)
        self.delays, idles = find_loops(words)
        self.code = {a: self._words(a, 6) for a in [*self.delays, *idles]}
        for a in self.delays:
            self.hooks.append(self.sim.mu.hook_add(UC_HOOK_CODE, self._hook_delay, begin=a, end=a))
        for a in idles:
            if self.sim.engine == "cpp":
                self.hooks.append(self.sim.mu.add_idle_head(a))
            else:
                self.hooks.append(self.sim.mu.hook_add(UC_HOOK_CODE, self._hook_idle, begin=a, end=a))
        if self.hooks:
            self.sim._tb_flush_needed = True

    def _allowed(self, address):
        sim = self.sim
        return (sim._slice_armed_end is not None and sim._slice_cap_end is not None and sim._code_hook_h is None
                and not sim.is_stepping and not sim.breakpoints and sim._stop_instr is None
                and self._words(address, 6) == self.code.get(address))

    def _hook_delay(self, uc, address, size, user_data):
        if not self._allowed(address):
            return
        ticks, start = (uc.reg_read(UC_MIPS_REG_ZERO + r) & M32 for r in self.delays[address])
        n = self.timers.last_read
        waited = self.timers.count(n) - start & M32
        if waited <= ticks:
            self._jump((ticks - waited + 2) / self.timers._hz(n))

    def _hook_idle(self, uc, address, size, user_data):
        # (The stopped slice did not run the hooked instruction: the next one starts
        # with it, and has to look for a task once before the time moves on again.)
        if self.stopped:
            self.stopped = False
        elif self._allowed(address) and self.sim.cp0_status & 7 == 1:
            self.stopped = True
            self._jump(float("inf"))

    def _jump(self, wait):
        """The time moved on by `wait`, or to the end of the slice, which ends there."""
        sim = self.sim
        room = max(0.0, sim._slice_armed_end - sim._vtime())
        self.skipped += min(wait, room)
        sim._delay_jump(min(wait, room))
        if wait > room and sim.engine != "cpp":
            if sim._stop_reason is None:
                sim._stop_reason = 'deadline'
            sim._orig_emu_stop()
