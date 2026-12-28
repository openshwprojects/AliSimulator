"""
The satellite demodulator inside the 1506F, an Availink core ("AVL1506F booting....."; its driver
calls it Eiger) with a processor of its own.  The MIPS core talks to it through a FIFO:

  group 512  +0  the first word of a request     +1  its other words, one after the other
             +0 ...  the answer's words

Bytes go in from bits 31..24 down.  A request: its length, 0 to write / 1 to read, how many bytes,
an I2C address (2 bytes), the bytes.  The answer: its length, how many bytes were done, the bytes read.

What is written starts with an address (3 bytes) in the core's memory, numbers in it big-endian:
  0000A0  5AA57FF7 once its program runs      000200  the command (16 bits), 0 when it was done
  040000  which chip                          110840  1 holds the processor in reset

Nothing is received: the core never says that it has locked.
"""
from sunplus import grp, takes_effect, write32

PORT = grp(512)
SIZE = 0x120000
RUNNING, COMMAND, CHIP, RESET = 0x0000A0, 0x000200, 0x040000, 0x110840
RUNS, AVL1506F = 0x5AA57FF7, 0x20160510


class AvailinkCore:
    def __init__(self, sim):
        self.sim = sim
        sim._mmio_on('w', self._w_first, PORT, PORT + 3)
        sim._mmio_on('w', self._w_next, PORT + 4, PORT + 7)
        self.reset()

    def reset(self):
        self.memory = bytearray(SIZE)
        self._put(CHIP, AVL1506F)
        self.at = 0
        self.request, self.answer = b"", [0, 0]
        self.commands = {}                  # how often each command came

    def _put(self, address, value):
        self.memory[address:address + 4] = value.to_bytes(4, "big")

    def _w_first(self, uc, access, address, size, value, user_data):
        if takes_effect(self.sim, uc, 'w', address, value):
            self.request = (value & 0xFFFFFFFF).to_bytes(4, "big")
        return 0                            # (no answer yet)

    def _w_next(self, uc, access, address, size, value, user_data):
        if self.request and takes_effect(self.sim, uc, 'w', address, value):
            self._word(value)
        return self.answer[1]

    def _word(self, value):
        self.request += (value & 0xFFFFFFFF).to_bytes(4, "big")
        length = self.request[0]
        if len(self.request) < length:
            return
        read, count, data = self.request[1], self.request[2], self.request[5:length]
        self.request = b""
        reply = b""
        if read:
            reply = bytes(self.memory[self.at:self.at + count]).ljust(count, b"\0")
            self.at += count
        elif len(data) >= 3:
            self.at = int.from_bytes(data[:3], "big")
            self._store(data[3:])
        reply = bytes((2 + len(reply), count)) + reply
        reply = reply.ljust(8, b"\0") + bytes(-len(reply) % 4)
        self.answer = [int.from_bytes(reply[i:i + 4], "big") for i in range(0, len(reply), 4)]
        for i, word in enumerate(self.answer):
            write32(self.sim, PORT + 4 * i, word)

    def _store(self, data):
        at = self.at
        if not data or at + len(data) > SIZE:
            return
        self.memory[at:at + len(data)] = data
        self.at += len(data)
        if at <= COMMAND < self.at:
            command = int.from_bytes(self.memory[COMMAND:COMMAND + 2], "big")
            self.commands[command] = self.commands.get(command, 0) + 1
            self.memory[COMMAND:COMMAND + 2] = b"\0\0"
        elif at == RESET:
            self._put(RUNNING, 0 if any(data) else RUNS)
