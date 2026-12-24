"""
Fast checks of the IR remote support (ali/ir_remote.py), no firmware boot:

1. nec_rlc() frames decode to the right key code with a Python copy of the
   firmware's receive path: generate_code() run-length grouping (8 us ticks,
   runs of one level summed) and irc_NEC_pulse_to_code() (ALi S3602 build,
   530 us unit, precision 280 us, as disassembled from dump_maciej), then
   scan_code_to_msg_code()'s 16-bit ir_code -- and under the "necfirst"
   coding the 2015 SDK's, which keeps the code's top byte instead, and under
   "cmd" the Ferguson T50's, which keeps the command half only.  With the 72 us
   ticks of a bootloader's standby loop (IRCCFG = 0x84, 0x80 on the M3329) its
   pulse table fits, and the simulator picks the tick from that register.
2. find_key_table() finds a g_itou_key_tab-style table in a synthetic RAM
   image -- and the T50's, whose codes have no address byte in common, and
   those with entries for the release of a key among the others --, and
   press-key codes round-trip through ir16_to_nec().
3. press_key() finds a key under each way the SDK generations number them
   (PAGE+ is 36 on the Amikos, 38 on the T90, 39 on the T760i, 34 on the
   X80 Premium, 33 on the BigSat 7035), sends the arrows for the channel and
   volume keys a remote lacks, and rejects a key it does not have.
4. own_codings() tells the coding from the firmware's scan_code_to_msg_code(),
   compiled with and without INS, whichever address byte it keeps, and
   press_key() uses it for a file no table knows.
5. find_key_table() takes the table of a remote the firmware's key_get_key()
   lets through, where that names some, and not the longest one.
6. wake_codes() reads the codes a bootloader waits for in standby from its loop
   or from the flash's header, whole_address() both address bytes of the remote
   from the one that is its POWER, and press_key() sends them.
7. Of several remotes in a table find_key_table() takes the one whose POWER
   wakes the box, if the firmware lets it through.
8. The M3329 family's own key tables (chips/m3329.py) and their three ways to
   number the keys: the first remote there is the box's, a key it lacks an error.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import numpy as np

from ali import ir_remote

UNIT, PREC = 530, 280
INVALID = 0xFFFFFFFF


class NecDecoder:
    """irc_NEC_pulse_to_code() of the firmware (state machine, first/second half)."""

    def __init__(self):
        self.state = 0
        self.code = 0
        self.first_half = 1
        self.last_width = 0

    def pulse(self, w):
        self.last_width += w
        if w < PREC:
            return INVALID
        lead = PREC << 2
        if self.state == 0:
            if 16 * UNIT - lead < w < 16 * UNIT + lead:
                self.first_half = 0
                return INVALID
        elif self.first_half == 1 and w < 2 * UNIT - PREC:
            self.first_half = 0
            return INVALID
        w, self.last_width, self.first_half = self.last_width, 0, 1
        if self.state == 0:
            if 24 * UNIT - lead < w < 24 * UNIT + lead:
                self.state = 1
            elif w < 20 * UNIT:
                self.state = 0
            return INVALID
        if UNIT < w < 5 * UNIT:
            self.code = ((self.code << 1) | (w > 3 * UNIT)) & 0xFFFFFFFF
            if self.state == 32:
                self.state = 0
                return self.code
            self.state += 1
            return INVALID
        self.state = 0
        return INVALID


def pulses(rlc):
    """generate_code(): sum runs of one level (bit 7), in ticks."""
    widths, acc = [], 0
    for i, b in enumerate(rlc):
        acc += b & 0x7F
        if i + 1 == len(rlc) or (rlc[i + 1] ^ b) & 0x80:
            widths.append(acc)
            acc = 0
    return widths


def receive(rlc, tick=8):
    dec = NecDecoder()
    dec.pulse(1_000_000)                          # the idle time before the frame
    return [c for c in (dec.pulse(w * tick) for w in pulses(rlc)) if c != INVALID]


def ir16_of(code):
    """scan_code_to_msg_code(): the 16-bit ir_code of a key code."""
    return (((code >> 16) & 0xFF) << 8) | (code & 0xFF)


def main():
    ok = True
    # 1. every 16-bit table code survives NEC encoding and the firmware decoder
    for ir16 in (0x378F, 0x372F, 0x374F, 0x37FD, 0x377D, 0x377F, 0x028F, 0x0000, 0xFFFF, 0x1234):
        a, c = ir_remote.ir16_to_nec(ir16)
        rlc = ir_remote.nec_rlc(a, c)
        codes = receive(rlc)
        got = [hex(ir16_of(x)) for x in codes]
        if len(codes) != 1 or ir16_of(codes[0]) != ir16 or len(rlc) > 255:
            print(f"[FAIL] ir16 0x{ir16:04X}: NEC 0x{a:02X}/0x{c:02X}, {len(rlc)} RLC bytes -> {got}")
            ok = False
        # the 2015 SDK's conversion (the ESR-250's 0x8009C058) keeps the first address byte
        a, c, a_hi = ir_remote.frame_from_ir16(ir16, "necfirst")
        codes = receive(ir_remote.nec_rlc(a, c, a_hi))
        if len(codes) != 1 or (((codes[0] >> 24) << 8) | (codes[0] & 0xFF)) != ir16:
            print(f"[FAIL] necfirst ir16 0x{ir16:04X}: NEC 0x{a:02X}/0x{c:02X} -> {[hex(x) for x in codes]}")
            ok = False
        if (ir16 >> 8) == 0x02 and (codes[0] >> 16) != 0x0237:
            print(f"[FAIL] necfirst 0x{ir16:04X} must decode with high half 0x0237, got 0x{codes[0] >> 16:04X}")
            ok = False
    # a bootloader's standby loop: its ticks, and the pulse table dump_maciej's (0x8FC0229E) compares them with
    widths = pulses(ir_remote.nec_rlc(0x40, 0x0A, 0xEC, tick=ir_remote.tick_us(0x84)))
    bits = list(zip(widths[2:66:2], widths[3:66:2]))
    if [ir_remote.tick_us(irccfg) for irccfg in (0x83, 0x84, 0x80)] != [8, 72, 72] or len(widths) != 67 or \
            abs(widths[0] - 123) >= 15 or abs(widths[1] - 61) >= 15 or \
            any(abs(mark - 8) >= 4 or (abs(space - 8) >= 4) == (abs(space - 23) >= 7) for mark, space in bits) or \
            int("".join("01"[abs(space - 23) < 7] for _mark, space in bits), 2) != 0x023750AF:
        print(f"[FAIL] a frame in the standby loop's ticks: {widths}")
        ok = False
    # the T50's table code is the received code's low half, rev8(command) << 8 | rev8(~command),
    # and its control task keeps only codes whose high half is its remote's address, 0x803F
    for ir16 in (0xDA25, 0x807F, 0x6897, 0xA857):
        a, c, a_hi = ir_remote.frame_from_ir16(ir16, "cmd")
        codes = receive(ir_remote.nec_rlc(a, c, a_hi))
        if len(codes) != 1 or codes[0] != (0x803F << 16 | ir16):
            print(f"[FAIL] cmd ir16 0x{ir16:04X}: NEC 0x{a:02X}/0x{c:02X} -> {[hex(x) for x in codes]}")
            ok = False
    # 2. key table search
    ram = np.zeros(1 << 20, np.uint8)
    rng = np.random.default_rng(1)
    ram[:] = rng.integers(0, 256, ram.size, dtype=np.uint8)
    table = {v: 0x3700 | ((0x7F - 3 * v) & 0xFF) for v in range(20)}
    base = 0x4321C
    for i, (vkey, ir16) in enumerate(table.items()):
        ram[base + 8 * i: base + 8 * i + 8] = np.frombuffer(
            np.array([0x11 | (ir16 << 16), vkey], '<u4').tobytes(), np.uint8)
    found = ir_remote.find_key_table(ram)
    if found != table:
        print(f"[FAIL] find_key_table: {found}")
        ok = False
    # ... and a T50-style one, whose codes share no address byte, only the command / ~command form
    ram[:] = rng.integers(0, 256, ram.size, dtype=np.uint8)
    rev = ir_remote._rev8
    table = {v: rev(0x10 + 7 * v) << 8 | rev(~(0x10 + 7 * v) & 0xFF) for v in range(20)}
    for i, (vkey, ir16) in enumerate(table.items()):
        ram[base + 8 * i: base + 8 * i + 8] = np.frombuffer(
            np.array([0x11 | (ir16 << 16), vkey], '<u4').tobytes(), np.uint8)
    found = ir_remote.find_key_table(ram)
    if found != table:
        print(f"[FAIL] find_key_table, T50 layout: {found}")
        ok = False
    # ... and a M3602-style table (URZ0083/URZ0086 v1.0.x) where a few secondary-remote
    # entries (address byte 0x60) are interleaved inside a larger 0x00xx table
    ram[:] = rng.integers(0, 256, ram.size, dtype=np.uint8)
    main_table = {v: 0x0000 | ((0xFF - 3 * v) & 0xFF) for v in range(30)}
    mixed_entries = []
    for idx, (vkey, ir16) in enumerate(main_table.items()):
        mixed_entries.append((vkey, ir16))
        if idx in (5, 11, 17, 23):
            mixed_entries.append((100 + idx, 0x6000 | idx))
    for i, (vkey, ir16) in enumerate(mixed_entries):
        ram[base + 8 * i: base + 8 * i + 8] = np.frombuffer(
            np.array([0x11 | (ir16 << 16), vkey], '<u4').tobytes(), np.uint8)
    found = ir_remote.find_key_table(ram)
    if found != main_table:
        print(f"[FAIL] find_key_table, interleaved secondary-remote layout: {found}")
        ok = False
    # ... and a Ferguson-style table where dummy 0x80FF placeholder entries sit at
    # unshifted vkey numbers > 9 (32=CH+, 52=GREEN, 53=YELLOW) while digit '1' (vkey=1)
    # legitimately uses 0x80FF and the real keys sit at the M3821 +3 shifted vkeys (35=CH+, 55=GREEN)
    ram[:] = rng.integers(0, 256, ram.size, dtype=np.uint8)
    ferg_entries = [(v, 0x8000 | ((0xE0 - 5 * v) & 0xFF)) for v in range(17)]
    ferg_entries[1] = (1, 0x80FF)                               # real digit '1'
    ferg_entries += [(32, 0x80FF), (34, 0x80FF), (52, 0x80FF), (53, 0x80FF), (35, 0x809D), (55, 0x80B7)]
    for i, (vkey, ir16) in enumerate(ferg_entries):
        ram[base + 8 * i: base + 8 * i + 8] = np.frombuffer(
            np.array([0x11 | (ir16 << 16), vkey], '<u4').tobytes(), np.uint8)
    found = ir_remote.find_key_table(ram)
    if found.get(1) != 0x80FF or 32 in found or 52 in found or found.get(35) != 0x809D or found.get(55) != 0x80B7:
        print(f"[FAIL] find_key_table, Ferguson dummy-0x..FF filtering: {found}")
        ok = False
    # ... and one with entries for the release of some keys (state 0) between the others, in both layouts: the old one's
    # are the Opticum 7300 PVR's and 7000CR's, whose digits, LEFT and RIGHT they cut off
    keys = {v: 0x3700 | (0xFF - 3 * v) for v in range(24)}
    for old in (False, True):
        ram[:] = 0
        words = [[(0x0100 | state) << 16 | code if old else code << 16 | state << 4 | 1, vkey] for v, code in keys.items()
                 for state, vkey in ((1, v), (0, 0x70 + v))[:2 if v in (3, 9, 10, 17) else 1]]
        ram[base: base + 8 * len(words)] = np.array(words, '<u4').ravel().view(np.uint8)
        found = ir_remote.find_key_table(ram)
        if found != keys:
            print(f"[FAIL] find_key_table, {'old' if old else 'new'} layout with release entries: {found}")
            ok = False
    # 3. the numbers behind EXIT = 16 differ between SDK generations: the remotes of six images (all their numbers above
    # 16), and what the keys of the window are among them.  Every key of a table gets a code of its own
    from simulator import AliMipsSimulator
    sim = AliMipsSimulator(log_handler=lambda m: None)
    for irccfg, tick in ((0x83, 8), (0x84, 72), (0x80, 72), (0x83, 8)):     # (the application's, the standby loops', awake again)
        sim.poke(0xB8018100, bytes([irccfg]))
        sim.ir_send_nec(0x40, 0x0A, address_hi=0xEC)
        sim._irc_last_vt = -1e9
        sim._irc_service()
        if bytes(sim._irc_fifo) != ir_remote.nec_rlc(0x40, 0x0A, 0xEC, tick=tick):
            print(f"[FAIL] a frame received at IRCCFG 0x{irccfg:02X}: {bytes(sim._irc_fifo).hex(' ')}")
            ok = False
        sim._irc_fifo.clear()
        sim._irc_status = 0
    sent = []
    sim.ir_send_nec = lambda a, c, label=None, address_hi=None: sent.append((a, c, address_hi))
    names = ('POWER', 'MUTE', 'TVRADIO', 'RECALL', 'AUDIO', 'INFO', 'CH+', 'CH-', 'VOL+', 'VOL-', 'PAGE+', 'PAGE-', 'EPG', 'TEXT',
             'SUBTITLE', 'FAV', 'RED', 'GREEN', 'YELLOW', 'BLUE')
    for box, numbers, want in (
            ("AMIKO_CHD8270_2.3.40_emu.abs",            # no channel and volume keys: the arrows, 12, 13, 11 and 10
             (17, 18, 19, 20, 21, 22, 27, 30, 36, 37, 40, 41, 42, 43, 44, 45, 48, 49, 51, 52, 53, 54, 55, 58, 59, 61, 65, 66, 67,
              69, 72, 73, 110),
             (17, 18, 20, 21, 22, 27, 12, 13, 11, 10, 36, 37, 40, 41, 42, 43, 51, 52, 53, 54)),
            ("STB_HD_T90_N2-3_1.3.2PVR_2014-01-05.abs",
             (19, 20, 21, 22, 23, 24, 29, 38, 39, 42, 43, 44, 45, 50, 51, 53, 54, 55, 56, 60, 61, 63, 65, 66, 67, 68, 71, 73, 75, 77,
              86, 106),
             (19, 20, 22, 23, 24, 29, 12, 13, 11, 10, 38, 39, 42, 43, 44, 45, 53, 54, 55, 56)),
            ("Ferguson_T760i_V1.4B8_28072020.abs",
             (19, 20, 21, 22, 23, 24, 29, 35, 36, 37, 38, 39, 40, 43, 44, 45, 46, 51, 54, 55, 56, 57, 58, 61, 62, 64, 68, 69, 76, 77,
              88, 105),
             (19, 20, 22, 23, 24, 29, 35, 36, 37, 38, 39, 40, 43, 44, 45, 46, 54, 55, 56, 57)),
            ("ArivaT50_20111118_V102B214.abs",          # INFO is its PRO_INFOR
             (17, 18, 19, 20, 21, 22, 28, 29, 32, 33, 34, 35, 36, 37, 40, 41, 42, 43, 48, 49, 50, 51, 53, 54, 55, 56, 60, 61, 63, 65,
              66, 67, 68, 69, 71, 73, 75, 97),
             (17, 18, 20, 21, 22, 28, 32, 33, 34, 35, 36, 37, 40, 41, 42, 43, 53, 54, 55, 56)),
            ("dump opticum x80 premium.bin",
             (17, 18, 20, 21, 22, 27, 34, 35, 38, 39, 40, 41, 46, 49, 50, 51, 52, 69, 70, 71, 73),
             (17, 18, 20, 21, 22, 27, 12, 13, 11, 10, 34, 35, 38, 39, 40, 41, 49, 50, 51, 52)),
            ("bigsat 7035 plus _m29w160et_ok.bin",      # neither subtitles nor colours; named by the Openbox S16's codes
             (17, 18, 19, 20, 21, 22, 23, 26, 33, 34, 37, 38, 40, 41, 42, 44, 45, 47),
             (17, 18, 20, 21, 22, 26, 12, 13, 11, 10, 33, 34, 37, 38, None, 40, None, None, None, None))):
        sim._ir_key_table = {v: 0x3700 | v for v in (*range(17), *numbers)}
        for name, number in zip(names, want):
            try:
                got = sim.press_key(name)
            except KeyError:
                got = None
            if got != (None if number is None else ir_remote.ir16_to_nec(0x3700 | number)):
                print(f"[FAIL] {name} of {box}: sent {got}, not key {number}")
                ok = False
    sim._ir_key_table = {v: 0x3700 | v for v in (*range(17), 19, 20, 105)}
    if [sim.press_key(k) for k in (19, 'STOCK', 'OK')] != [ir_remote.ir16_to_nec(0x3700 | v) for v in (19, 105, 14)]:
        print("[FAIL] press_key with a number, a number above F1 or OK")
        ok = False
    # 4. the coding of a file no table knows: scan_code_to_msg_code() as the Openbox S9 has it (INS), as the Ferguson
    # A54 has it (AND / OR), each keeping the first or the second address byte, and the T50's, which keeps the low half
    with_ins = [0x27BDFFF8, 0x90830000, 0x8FA20000, 0x7C621804, 0x90830001, 0x7C623904, 0xAFA20000]
    without = [0x27BDFFF8, 0x90850000, 0x8FA20000, 0x30A5000F, 0x2403FFF0, 0x00431024, 0x00451025, 0xAFA20000, 0x90820001,
               0x8FA30000, 0x3042000F, 0x00021100, 0x2405FF0F, 0x00651824, 0x00621825, 0xAFA30000]
    count_and_code = [0x94820002, 0xA3A20001, 0x8C830004]       # lhu $v0,2($a0); sb $v0,1($sp); lw $v1,4($a0)
    first, second = ([srl, 0x00021200, 0x306300FF, 0x00431025, 0xA7A20002] for srl in (0x00031602, 0x00031402))     # by 24, 16
    leave = [0x8FA20000, 0x03E00008, 0x27BD0008]
    plain = {v: 0x3700 | ((0x7F - 3 * v) & 0xFF) for v in range(20)}
    for what, head, keep, keys, want in (("INS, first byte", with_ins, first, plain, ["necfirst", "ext00"]),
                                         ("INS, second byte", with_ins, second, plain, ["nec", "ext00"]),
                                         ("AND / OR, first byte", without, first, plain, ["necfirst", "ext00"]),
                                         ("AND / OR, second byte", without, second, plain, ["nec", "ext00"]),
                                         ("low half", with_ins, [0xA7A30002], table, ["cmd", "nec", "necfirst", "ext00"]),
                                         ("a jump in it", with_ins, [0x10000001, *first], plain, [])):
        ram[:] = 0
        code = np.array([*head, *count_and_code, *keep, *leave], '<u4').view(np.uint8)
        ram[0x8000:0x8000 + len(code)] = code
        got = ir_remote.own_codings(ram, keys)
        if got != want:
            print(f"[FAIL] own_codings, {what}: {got}, expected {want}")
            ok = False
    # ... and the M3105 boxes', which takes the key apart byte by byte: the Echolink EL-9119's, then one that keeps the other byte
    bytewise = [0x27BDFFE8, 0x90850000, 0x30A5000F, 0x8FA20010, 0x2403FFF0, 0x00431024, 0x00451025, 0xAFA20010, 0x90830001,
                0x3063000F, 0x00031900, 0x2405FF0F, 0x00451024, 0x00431025, 0xAFA20010, 0x27A50010, 0x90820002, 0xA0A20001,
                0x90820007, 0x00021200, 0x90830004, 0x00431025, 0xA4A20002, 0x8FA20010, 0x27BD0018, 0x03E00008, 0x00000000]
    for what, words, want in (("first", bytewise, "necfirst"), ("second", [w - (w == 0x90820007) for w in bytewise], "nec")):
        ram[:] = 0
        code = np.array(words, '<u4').view(np.uint8)
        ram[0x8000:0x8000 + len(code)] = code
        got = ir_remote.own_codings(ram, plain)
        if got != [want, "ext00"]:
            print(f"[FAIL] own_codings, byte by byte, {what} byte: {got}, expected {[want, 'ext00']}")
            ok = False
    code = np.array([*with_ins, *count_and_code, *first, *leave], '<u4').tobytes()
    sim.poke(0x80008000, code)
    sim.poke(0x80043218, np.array([[0x11 | (c << 16), v] for v, c in plain.items()], '<u4').tobytes())
    for known, want in ((True, "nec"), (False, "necfirst")):
        sim._ir_key_table, sim.ir_coding, sim._ir_coding_known = None, "nec", known
        if sim.press_key('UP') != ir_remote.frame_from_ir16(plain[12], want)[:2] or sim.ir_coding != want:
            print(f"[FAIL] press_key, coding {'given' if known else 'unknown'}: sent as {sim.ir_coding}, expected {want}")
            ok = False
    # a firmware that takes 0x807F only gets that, whatever address a word of its standby controller has with the same command
    # (the Edision 1515 builds' pin mask, 0x80FF00FF)
    sim.poke(0x80008000, bytes(0x400))
    sim.poke(0xB8053FC0, (0x80FF00FF).to_bytes(4, "little"))
    codes = {v: 0x8000 | (0xFF - 5 * v) for v in range(17)} | {17: 0x80FF}
    sim.poke(0x80043218, np.array([[0x11 | (c << 16), v] for v, c in codes.items()], '<u4').tobytes())
    for check, want in (([0x96230006, 0x3402807F, 0x14620003], None), ([0], 0xFF)):         # lhu $v1, 6($s1); ori; bne
        sim.poke(0x80009000, np.array(check, '<u4').tobytes().ljust(12, b"\0"))
        sim._ir_key_table, sim.ir_coding, sim._ir_coding_known = None, "necfirst", True
        sent.clear()
        sim.press_key('POWER')
        if sent != [(0x01, 0x00, want)]:
            print(f"[FAIL] POWER where the firmware {'checks' if want is None else 'does not check'} the address: sent {sent}")
            ok = False
    sim.poke(0xB8053FC0, bytes(4))
    if ir_remote.coding_for("no_such_box_1.0.abs", None) is not None or ir_remote.coding_for("no_such_box_1.0.abs") != "nec":
        print("[FAIL] coding_for a file no table knows")
        ok = False
    # 5. several remotes' tables: the SDK's own, the longest, with another 0x80xx remote among its entries, and those the
    # firmware lets through, with entries for the release of some keys (state 0) among theirs; its 0x80xx is the shorter one
    # in a table of its own.  The check: the Amiko HD8150's, the Edisions' with XORI; then a mere mask
    def remote(address, count, released=()):
        keys = {v: address << 8 | (0xFF - 5 * v) for v in range(count)}
        return keys, [[code << 16 | state, vkey] for v, code in keys.items()
                      for state, vkey in ((0x11, v), (0x01, 0x70 + v)) if state == 0x11 or v in released]
    (sdk, e60), (r44, e44), (r80, e80) = remote(0x60, 40), remote(0x44, 30, (1, 10, 12)), remote(0x80, 20, (1, 10, 11))
    e60 = [e for v, entry in enumerate(e60) for e in (entry, [(0x8003 + 5 * v) << 16 | 0x11, v])[:2 if v < 34 else 1]]
    hd8150 = [0x96230006, 0x3402807F, 0x14620003, 0x240244BB, 0x1000001E, 0xAF80DB2C, 0x14620004]     # lhu $v1, 6($s1); ori; bne
    edision = [0x96220006, 0x384344BB, 0x2C630001, 0x3842A05F, 0x2C420001, 0x00621825]                # lhu $v0, 6($s1); xori; sltiu
    for what, code, want, table in (("0x807F, 0x44BB", hd8150, [0x80, 0x44], r80), ("0x44BB, 0xA05F", edision, [0x44, 0xA0], r44),
                                    ("0x00FF alone", [0x96230006, 0x240200FF, 0x14620003], [], sdk), ("no check", [0], [], sdk)):
        ram[:] = 0
        for at, words in ((0x8000, code), (0x40000, e60 + [[0, 0]] + e44 + e80)):
            data = np.array(words, '<u4').ravel().view(np.uint8)
            ram[at:at + len(data)] = data
        got, found = ir_remote.accepted_addresses(ram), ir_remote.find_key_table(ram)
        if got != want or found != table:
            print(f"[FAIL] a firmware that names {what}: remotes {got}, expected {want}; table {found}")
            ok = False
    # 6. a remote's whole address: the POWER a bootloader compares received codes with (dump_maciej's, the Openbox S16's), or
    # that it reads from the flash's header (the URZ0083's; the X80 Premium's, an M3329; the EL-9119's, an M3105) -- not a
    # number in its code that merely looks alike (an address of the Amiko HD9265+'s), nor what the header has behind its last code
    maciej = [0x3C090237, 0x352950AF, 0x10490004, 0x3C0960DF, 0x3529708F, 0x14490005]       # lui $t1; ori; beq $v0, $t1
    s16 = [0x3C0900FF, 0x352910EF, 0x1049000A, 0x3C0901FC, 0x352922DD, 0x10490007, 0x3C09C03F]
    hd9265 = [0x3C028000, 0x344200FF, 0x00621824]                                           # lui $v0; ori; and
    urz0083 = {0x180: 0x00FD9A65, 0x184: 0x60DF708F, 0x188: 0x807F00FF}, {0x141: 0x31}      # (the last code's number is 1)
    x80 = {0x140: 0x023750AF, 0x14C: 0x020250AF, 0x150: 0x01FE40BF}, {0x12D: 1}
    el9119 = {0x160: 0x11BF50AF, 0x164: 0x020250AF, 0x168: 0x01FE40BF}, {0x141: 1}
    for what, coding, power, loop, (words, lasts), want, wakes in (
            ("dump_maciej", "nec", 0x37AF, maciej, ({}, {}), 0x0237, [0x023750AF, 0x60DF708F]),
            ("the S16", "necfirst", 0x01DD, s16, ({}, {}), 0x01FC, [0x00FF10EF, 0x01FC22DD]),
            ("the URZ0083", "ext00", 0x0065, [0x8D090180], urz0083, 0x00FD, [0x00FD9A65, 0x60DF708F]),     # lw $t1, 0x180($t0)
            ("the X80 Premium", "nec", 0x37AF, [0x8D090140], x80, 0x0237, [0x023750AF, 0x020250AF]),
            ("the EL-9119", "necfirst", 0x11AF, [0x8D090160], el9119, 0x11BF, [0x11BF50AF, 0x020250AF]),
            ("the HD9265+", "necfirst", 0x80FF, hd9265, ({}, {}), None, []),
            ("another remote", "nec", 0x12AF, maciej, ({}, {}), None, [0x023750AF, 0x60DF708F])):
        sim.rom_image[:] = bytes(len(sim.rom_image))
        for at, data in ((0x35D4, [*loop, 0x3C1EDEAD, 0x37DEBEAD]), *((a, [x]) for a, x in words.items())):    # lui $fp; ori
            sim.rom_image[at:at + 4 * len(data)] = np.array(data, '<u4').tobytes()
        for at, last in lasts.items():
            sim.rom_image[at] = last
        keys = {v: power & 0xFF00 | (0x40 + v) for v in range(17)} | {17: power, 18: 0x5511}       # (18: another remote's)
        codes = ir_remote.wake_codes(sim.rom_image)
        if codes != wakes:
            print(f"[FAIL] the codes that wake {what}: {[f'{c:08X}' for c in codes]}, expected {[f'{c:08X}' for c in wakes]}")
            ok = False
        sim._ir_key_table, sim._ir_wake_codes, sim.ir_coding = keys, codes, coding
        got = ir_remote.whole_address(codes, keys, coding)
        sent.clear()
        for name in ("OK", "MUTE"):
            sim.press_key(name)
        codes = [int.from_bytes(bytes(rev(b & 0xFF) for b in (a, ~a if hi is None else hi, c, ~c)), "big") for a, c, hi in sent]
        plain_codes = [ir_remote.received_code(keys[v], coding) for v in (14, 18)]
        if got != want or codes != [plain_codes[0] & 0xFFFF | want << 16 if want else plain_codes[0], plain_codes[1]]:
            print(f"[FAIL] the whole address of {what}: {got}, sent {[f'{c:08X}' for c in codes]}")
            ok = False
    # 7. two remotes in one table, the older URZ0083 firmware's: the SDK's 0x807F, the longer one, and the box's own 0x00FD, of
    # which the bootloader knows POWER; a firmware that lets only 0x80xx through keeps that
    box = {v: 0x0000 | (0xFF - 5 * v) for v in range(17)} | {17: 0x0065}
    longer = {v: 0x8000 | (0xFF - 5 * v) for v in range(30)}
    only_80 = [0x96230006, 0x3402807F, 0x14620003]              # lhu $v1, 6($s1); ori $v0, $zero, 0x807F; bne
    for what, code, codes, want in (("no code known", [0], [], longer), ("0x00FD wakes it", [0], [0x00FD9A65, 0x60DF708F], box),
                                    ("0x807F wakes it", [0], [0x00FD9A65, 0x807F0000 | (~longer[17] & 0xFF) << 8 | longer[17]], longer),
                                    ("a third one", [0], [0x01FE40BF], longer),
                                    ("0x00FD is not let through", only_80, [0x00FD9A65], longer)):
        ram[:] = 0
        for at, words in ((0x8000, code), (0x40000, [[c << 16 | 0x11, v] for keys in (longer, box) for v, c in keys.items()])):
            data = np.array(words, '<u4').ravel().view(np.uint8)
            ram[at:at + len(data)] = data
        found = ir_remote.find_key_table(ram, codes=codes)
        if found != want:
            print(f"[FAIL] two remotes, {what}: {found}")
            ok = False
    # 8. M3329 remote_frame() maps all REMOTE_KEYS names through its key table
    from chips.m3329 import KEY_CONFIG, REMOTE_KEYS, M3329
    m3329 = M3329(sim)
    table_va = 0x8003E0AC
    customer = 0x205D
    unique_codes = sorted(set(REMOTE_KEYS.values()))
    sim.poke(KEY_CONFIG, int(table_va).to_bytes(4, 'little'))
    sim.poke(KEY_CONFIG + 4, int(customer << 16).to_bytes(4, 'little'))
    sim.poke(KEY_CONFIG + 0xE, int(len(unique_codes)).to_bytes(2, 'little'))
    for idx, code in enumerate(unique_codes):
        cmd_byte = (0x40 + idx) & 0xFF
        sim.poke(table_va + 4 * idx, bytes([cmd_byte ^ 0xFF, cmd_byte, code, 0]))
    for name, code in REMOTE_KEYS.items():
        frame = m3329.remote_frame(name)
        if frame is None or frame[0] != 0x04 or frame[2] != 0xBA:
            print(f"[FAIL] M3329 remote_frame({name!r}) -> {frame}")
            ok = False
    # 9. M3329 8-byte {uint32 nec32, uint32 vkey} Globo/Opticum remote table & VideoOutput reset
    sim.poke(KEY_CONFIG, b"\x00" * 16)
    sim._ir_key_table = {}
    m3329._nec32_key_table = None
    nec_base = 0x80140000
    globo_entries = [(0x807F00FF, 0x18), (0x807F08F7, 0x0E), (0x807F6897, 0x0D), (0x807F48B7, 0x0F)]
    globo_entries += [(0x807F0000 | ((0x80 + i) << 8) | ((0x7F - i) & 0xFF), i) for i in range(14)]
    for i, (nec32, vk) in enumerate(globo_entries):
        sim.poke(nec_base + 8 * i, np.array([nec32, vk], '<u4').tobytes())
    if (m3329.remote_frame('POWER') != (0x01, 0x00, 0xFE) or
            m3329.remote_frame('MENU') != (0x01, 0x10, 0xFE) or
            m3329.remote_frame('DOWN') != (0x01, 0x16, 0xFE) or
            m3329.remote_frame('OK') != (0x01, 0x12, 0xFE)):
        print("[FAIL] M3329 8-byte {nec32, vkey} remote_frame mapping")
        ok = False
    # ... with the StarSat's numbers (no key 0: the digit 0 is 0x0A) and a second remote, which has an INFO, after the box's
    star = {'1': 1, '9': 9, '0': 0x0A, 'LEFT': 0x0C, 'RIGHT': 0x0D, 'UP': 0x0E, 'DOWN': 0x0F, 'MENU': 0x10, 'OK': 0x11, 'EXIT': 0x12, 'POWER': 0x18}
    remotes = [(address << 16 | (0x20 + v) << 8 | (0x20 + v) ^ 0xFF, v)
               for address, last in ((0x00FF, 0x18), (0x40BF, 0x26)) for v in (*range(1, 0x13), last)]
    sim.poke(nec_base, np.array(remotes, '<u4').tobytes())
    m3329._nec32_key_table = None
    for name, v in star.items():
        frame = m3329.remote_frame(name)
        if frame != (0x00, ir_remote.bitrev8(0x20 + v), 0xFF):
            print(f"[FAIL] M3329 the StarSat's {name}: {frame}")
            ok = False
    try:
        print(f"[FAIL] M3329 a key the box's remote lacks: {m3329.remote_frame('INFO')}")
        ok = False
    except KeyError:
        pass
    from ali.video_m36 import VideoOutput
    vpo = VideoOutput(sim, register=0xB8004004, line=9, field_bit=0, reset=(0x60, 0x08))
    sim.poke(sim._ic_en, (1 << 9).to_bytes(4, 'little'))
    sim._mmio_write(sim.mu, 0x4004, 4, 0x14, None)
    vpo._post(0x14)
    if vpo.status != 0x14 or not (sim._ic_lines & (1 << 9)):
        print("[FAIL] VideoOutput did not assert line 9 on enabled status")
        ok = False
    sim._mmio_write(sim.mu, 0x0060, 4, 0x08, None)
    if vpo.status != 0 or (sim._ic_lines & (1 << 9)) or int.from_bytes(sim.peek(0xB8004004, 4), 'little') != 0:
        print("[FAIL] VideoOutput reset=(0x60, 0x08) did not clear status/register/line")
        ok = False
    for dump_name, want_coding in (
        ("S16_CHN_2.8.abs", "necfirst"),
        ("ALI3606_0A010A00_gui_edision_1.6.89.abs", "necfirst"),
        ("AMIKO 8155 Edision_v.1453.abs", "necfirst"),
        ("AMIKO 8265+ Edision_v.1529.abs", "necfirst"),
        ("Amiko_HD8275_1.2.02_emu.abs", "necfirst"),
        ("Amiko_HD8140C_SE_1.1.04_emu.abs", "necfirst"),
        ("Amiko_HD8142_Twin-C_1.1.11_conax.abs", "necfirst"),
        ("8260_Edision_Piccollo_ v.2468.abs", "necfirst"),
        ("AMIKO_HD8150_2.3.40_Synaps_2.3.40_by Dekolte.abs", "necfirst"),
        ("OPTICUM_HD_X4_220_ps_lemontree_1.3.37.abs", "necfirst"),
        ("amstar_yumatu_1.5.25_x4_newoldremote.abs", "necfirst"),
        ("OPTIMUSS_underline_official_hd_1.5.87.abs", "necfirst"),
        ("miniplus_highspeed_official_hd_1.5.87.abs", "necfirst"),
        ("A204_20190903_V1.3B1.abs", "ext00"),
        ("Ferguson_A204_V1.3B3.abs", "ext00"),
        ("A154Combo_10102018_V1.29B8.abs", "ext00"),
        ("A254Combo_09102018_V1.29B7.abs", "ext00"),
        ("254Combo_20200423_V1.32B3.abs", "ext00"),
        ("Ferguson_A255_V1.32B4.abs", "ext00"),
        ("Ferguson_A255 Slim_V1.30B4_20231103_EU.abs", "ext00"),
        ("Ferguson_255comboS_V1.29B6_27122021.abs", "ext00"),
        ("GTMedia_V9Super_MP_20201020_v400.bin", "ext00"),
        ("Freesat_V9Super_v373.bin", "ext00"),
        ("OPENBOX-S16-PATCH_AZ_2.6.abs", "necfirst"),
        ("HDS2_S9_by_anonymouSX.abs", "necfirst"),
        ("C2HS2-12-06-18_05E3CMT.ABS", "necfirst"),
        ("skybox s12.abs", "necfirst"),
        ("product_sabbat_dual.abs", "necfirst"),
        ("iltv_1.5.21_hd_x4_newoldremote.abs", "necfirst"),
        ("ILTV_SD_1.5.08_X4_newoldremote.abs", "necfirst"),
    ):
        if ir_remote.coding_for(dump_name) != want_coding:
            print(f"[FAIL] coding_for({dump_name!r}) -> {ir_remote.coding_for(dump_name)!r}, expected {want_coding!r}")
            ok = False
    print("[PASS] IR remote: NEC frames decode, key table found" if ok else "[FAIL] IR remote")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
