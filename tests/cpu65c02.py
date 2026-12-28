"""
A 65C02 with the bit instructions (RMB, SMB, BBR, BBS), enough of it to run the programs of the
Sunplus chips' I/O processor (test_sunplus_iop.py).  No decimal mode, no cycle counts.
"""
OPS = {}


def _op(name, **codes):
    for mode, code in codes.items():
        OPS[code] = (name, mode)


for _name, _b in (("ORA", 0x01), ("AND", 0x21), ("EOR", 0x41), ("ADC", 0x61), ("STA", 0x81), ("LDA", 0xA1), ("CMP", 0xC1), ("SBC", 0xE1)):
    _op(_name, izx=_b, zp=_b + 4, abs=_b + 12, izy=_b + 16, izp=_b + 17, zpx=_b + 20, aby=_b + 24, abx=_b + 28)
    if _name != "STA":
        _op(_name, imm=_b + 8)
for _name, _b in (("ASL", 0x06), ("ROL", 0x26), ("LSR", 0x46), ("ROR", 0x66)):
    _op(_name, zp=_b, acc=_b + 4, abs=_b + 8, zpx=_b + 16, abx=_b + 24)
_op("INC", zp=0xE6, abs=0xEE, zpx=0xF6, abx=0xFE, acc=0x1A)
_op("DEC", zp=0xC6, abs=0xCE, zpx=0xD6, abx=0xDE, acc=0x3A)
_op("BIT", zp=0x24, abs=0x2C, zpx=0x34, abx=0x3C, imm=0x89)
_op("JMP", abs=0x4C, ind=0x6C, iax=0x7C)
_op("JSR", abs=0x20)
_op("LDX", imm=0xA2, zp=0xA6, abs=0xAE, zpy=0xB6, aby=0xBE)
_op("LDY", imm=0xA0, zp=0xA4, abs=0xAC, zpx=0xB4, abx=0xBC)
_op("STX", zp=0x86, abs=0x8E, zpy=0x96)
_op("STY", zp=0x84, abs=0x8C, zpx=0x94)
_op("STZ", zp=0x64, abs=0x9C, zpx=0x74, abx=0x9E)
_op("CPX", imm=0xE0, zp=0xE4, abs=0xEC)
_op("CPY", imm=0xC0, zp=0xC4, abs=0xCC)
_op("TSB", zp=0x04, abs=0x0C)
_op("TRB", zp=0x14, abs=0x1C)
for _name, _b in dict(BPL=0x10, BMI=0x30, BVC=0x50, BVS=0x70, BCC=0x90, BCS=0xB0, BNE=0xD0, BEQ=0xF0, BRA=0x80).items():
    _op(_name, rel=_b)
for _name, _b in dict(RTI=0x40, RTS=0x60, PHP=0x08, PLP=0x28, PHA=0x48, PLA=0x68, PHX=0xDA, PLX=0xFA, PHY=0x5A, PLY=0x7A, CLC=0x18,
                      SEC=0x38, CLI=0x58, SEI=0x78, TYA=0x98, CLV=0xB8, CLD=0xD8, TXA=0x8A, TXS=0x9A, TAX=0xAA, TSX=0xBA, DEX=0xCA,
                      NOP=0xEA, TAY=0xA8, INY=0xC8, INX=0xE8, DEY=0x88).items():
    _op(_name, imp=_b)
for _n in range(8):
    _op(f"RMB{_n}", zp=0x07 + _n * 16)
    _op(f"SMB{_n}", zp=0x87 + _n * 16)
    _op(f"BBR{_n}", zpr=0x0F + _n * 16)
    _op(f"BBS{_n}", zpr=0x8F + _n * 16)

BRANCHES = {"BPL": ("n", 0), "BMI": ("n", 1), "BVC": ("v", 0), "BVS": ("v", 1), "BCC": ("c", 0), "BCS": ("c", 1), "BNE": ("z", 0),
            "BEQ": ("z", 1)}
FLAGS = {"CLC": ("c", 0), "SEC": ("c", 1), "CLI": ("i", 0), "SEI": ("i", 1), "CLV": ("v", 0), "CLD": ("d", 0)}
MOVES = {"TYA": ("y", "a"), "TXA": ("x", "a"), "TAX": ("a", "x"), "TSX": ("s", "x"), "TAY": ("a", "y")}
STEPS = {"DEX": ("x", -1), "DEY": ("y", -1), "INX": ("x", 1), "INY": ("y", 1)}
LOADS, STORES = {"LDA": "a", "LDX": "x", "LDY": "y"}, {"STA": "a", "STX": "x", "STY": "y"}
COMPARES = {"CMP": "a", "CPX": "x", "CPY": "y"}


class Cpu65C02:
    def __init__(self, written=None):
        """`written(address, value)`, if given, is told of every store."""
        self.memory, self.written = bytearray(0x10000), written
        self.a = self.x = self.y = self.pc = 0
        self.s = 0xFF
        self.n = self.v = self.d = self.i = self.z = self.c = 0

    def store(self, address, value):
        self.memory[address] = value & 0xFF
        if self.written is not None:
            self.written(address, value & 0xFF)

    def word(self, address):
        return self.memory[address] | self.memory[address + 1] << 8

    def push(self, value):
        self.memory[0x100 + self.s] = value & 0xFF
        self.s = self.s - 1 & 0xFF

    def pull(self):
        self.s = self.s + 1 & 0xFF
        return self.memory[0x100 + self.s]

    def _status(self):
        return self.n << 7 | self.v << 6 | 0x30 | self.d << 3 | self.i << 2 | self.z << 1 | self.c

    def _set_status(self, p):
        self.n, self.v, self.d, self.i, self.z, self.c = (p >> bit & 1 for bit in (7, 6, 3, 2, 1, 0))

    def _nz(self, value):
        value &= 0xFF
        self.n, self.z = value >> 7, int(not value)
        return value

    def interrupt(self, handler):
        """Take an interrupt, unless they are off."""
        if self.i:
            return False
        self.push(self.pc >> 8), self.push(self.pc), self.push(self._status() & ~0x10)
        self.i, self.pc = 1, handler
        return True

    def _address(self, mode):
        m, pc = self.memory, self.pc
        if mode == "imm":
            self.pc += 1
            return pc
        if mode in ("zp", "zpx", "zpy", "izx", "izy", "izp"):
            self.pc += 1
            at = m[pc] + (self.x if mode in ("zpx", "izx") else self.y if mode == "zpy" else 0) & 0xFF
            if mode in ("izx", "izy", "izp"):
                at = m[at] | m[at + 1 & 0xFF] << 8
                if mode == "izy":
                    at = at + self.y & 0xFFFF
            return at
        self.pc += 2
        at = m[pc] | m[pc + 1] << 8
        if mode in ("abx", "iax"):
            at = at + self.x & 0xFFFF
        elif mode == "aby":
            at = at + self.y & 0xFFFF
        return self.word(at) if mode in ("ind", "iax") else at

    def _jump(self, taken):
        offset = self.memory[self.pc]
        self.pc += 1
        if taken:
            self.pc = self.pc + (offset ^ 0x80) - 0x80 & 0xFFFF

    def step(self):
        m, at = self.memory, self.pc
        try:
            name, mode = OPS[m[at]]
        except KeyError:
            raise RuntimeError(f"unknown instruction {m[at]:02X} at {at:04X}") from None
        self.pc += 1
        if mode == "rel":
            flag = BRANCHES.get(name)
            self._jump(flag is None or getattr(self, flag[0]) == flag[1])
        elif mode == "zpr":
            value = m[m[self.pc]]
            self.pc += 1
            self._jump((value >> int(name[3]) & 1) == (name[2] == "S"))
        elif mode == "imp":
            self._implied(name)
        elif mode == "acc":
            self.a = self._modify(name, self.a)
        else:
            self._memory(name, mode, self._address(mode))

    def _implied(self, name):
        if name in FLAGS:
            setattr(self, *FLAGS[name])
        elif name in MOVES:
            source, target = MOVES[name]
            setattr(self, target, self._nz(getattr(self, source)))
        elif name in STEPS:
            register, by = STEPS[name]
            setattr(self, register, self._nz(getattr(self, register) + by))
        elif name == "TXS":
            self.s = self.x
        elif name == "PHP":
            self.push(self._status())
        elif name == "PLP":
            self._set_status(self.pull())
        elif name[:2] == "PH":
            self.push(getattr(self, name[2].lower()))
        elif name[:2] == "PL":
            setattr(self, name[2].lower(), self._nz(self.pull()))
        elif name == "RTI":
            self._set_status(self.pull())
            self.pc = self.pull() | self.pull() << 8
        elif name == "RTS":
            self.pc = (self.pull() | self.pull() << 8) + 1 & 0xFFFF

    def _modify(self, name, value):
        if name in ("INC", "DEC"):
            return self._nz(value + (1 if name == "INC" else -1))
        carry = self.c if name in ("ROL", "ROR") else 0
        if name in ("ASL", "ROL"):
            self.c = value >> 7
            return self._nz(value << 1 | carry)
        self.c = value & 1
        return self._nz(value >> 1 | carry << 7)

    def _memory(self, name, mode, at):
        m = self.memory
        if name in LOADS:
            setattr(self, LOADS[name], self._nz(m[at]))
        elif name in STORES:
            self.store(at, getattr(self, STORES[name]))
        elif name == "STZ":
            self.store(at, 0)
        elif name in COMPARES:
            value = getattr(self, COMPARES[name]) - m[at]
            self.c = int(value >= 0)
            self._nz(value)
        elif name in ("ORA", "AND", "EOR"):
            self.a = self._nz(self.a | m[at] if name == "ORA" else self.a & m[at] if name == "AND" else self.a ^ m[at])
        elif name in ("ADC", "SBC"):
            value = m[at] if name == "ADC" else m[at] ^ 0xFF
            total = self.a + value + self.c
            self.v = int(bool(~(self.a ^ value) & (self.a ^ total) & 0x80))
            self.c, self.a = total >> 8, self._nz(total)
        elif name == "JMP":
            self.pc = at
        elif name == "JSR":
            self.push(self.pc - 1 >> 8), self.push(self.pc - 1)
            self.pc = at
        elif name == "BIT":
            self.z = int(not self.a & m[at])
            if mode != "imm":
                self.n, self.v = m[at] >> 7, m[at] >> 6 & 1
        elif name in ("TSB", "TRB"):
            self.z = int(not self.a & m[at])
            self.store(at, m[at] | self.a if name == "TSB" else m[at] & ~self.a)
        elif name[:3] in ("SMB", "RMB"):
            bit = 1 << int(name[3])
            self.store(at, m[at] | bit if name[0] == "S" else m[at] & ~bit)
        else:
            self.store(at, self._modify(name, m[at]))
