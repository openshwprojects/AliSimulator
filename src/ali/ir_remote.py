"""
Infrared remote control for the simulated receiver.

The ALi M36xx firmware reads its remote through the M6303 IR controller
(IRC, registers at 0xB8018100, interrupt-controller line 19 = OS IRQ 27):
the controller samples the IR receiver output and pushes run-length codes
into a FIFO -- one byte per run, bit 7 = line level, bits 6..0 = duration in
work-clock ticks (tick_us: 8 us at IRCCFG = 0x80 | 3).  Its interrupt service routine
(irc_m6303irc_lsr) drains the FIFO on a FIFO-threshold (ISR bit 0) or
idle-timeout (bit 1) interrupt; on the timeout it schedules generate_code,
which feeds the pulse widths to the NEC decoder (irc_nec_std.c).  The decoded
32-bit code becomes a pan_key that the UI maps to a virtual key through its
key table (g_itou_key_tab in control.c).

This module builds those RLC bytes for an NEC frame and finds the firmware's
own key table in RAM, so a key can be pressed by name ('UP', 'OK', ...).
The simulator side (FIFO, status, interrupt) is AliMipsSimulator.ir_send_nec /
press_key.
"""

TICK_US = 8                 # IRC work clock (IRCCFG = 0x83 in the firmware)
STANDBY_TICK_US = 72        # and in a bootloader's standby loop (0x84; M3329: 0x80)

# NEC timings, microseconds
NEC_LEAD_MARK, NEC_LEAD_SPACE = 9000, 4500
NEC_BIT_MARK, NEC_ZERO_SPACE, NEC_ONE_SPACE = 560, 560, 1690

# Virtual keys (OSD_VKEY_t, inc/api/libosd/osd_vkey.h); the first 17 are the
# ones every UI needs.  Aliases map to the same value.
VKEYS = {
    '0': 0, '1': 1, '2': 2, '3': 3, '4': 4, '5': 5, '6': 6, '7': 7, '8': 8, '9': 9,
    'LEFT': 10, 'RIGHT': 11, 'UP': 12, 'DOWN': 13, 'ENTER': 14, 'OK': 14,
    'MENU': 15, 'EXIT': 16, 'BACK': 16, 'POWER': 17, 'MUTE': 18, 'PAUSE': 19,
    'TVRADIO': 20, 'RECALL': 21, 'AUDIO': 22, 'AUDIOCH': 23, 'ZOOM': 24, 'HELP': 25,
    'SIGNAL': 26, 'INFO': 27, 'PRO_INFOR': 28, 'DVR_INFOR': 29, 'TIMER': 30, 'LANGUAGE': 31,
    'CH+': 32, 'CH-': 33, 'VOL+': 34, 'VOL-': 35, 'PAGE+': 36, 'PAGE-': 37,
    'FAV+': 38, 'FAV-': 39, 'EPG': 40, 'TEXT': 41, 'SUBTITLE': 42, 'FAV': 43, 'SAT': 44,
    'TVSAT': 45, 'RGBCVBS': 46, 'SLEEP': 47, 'FIND': 48, 'LIST': 49, 'MP': 50,
    'RED': 51, 'GREEN': 52, 'YELLOW': 53, 'BLUE': 54, 'WHITE': 55,
    'CONAX': 56, 'CAS': 56, 'BMLIST': 57,
    'RECORD': 58, 'STOP': 59, 'TSHIFT': 60, 'PLAY': 61, 'REC_STOP': 62,
    'FB': 63, 'REW': 63, 'PREV': 64, 'FF': 65, 'NEXT': 66, 'STEP': 67,
    'BOOKMARK': 68, 'SLOW': 69, 'REPEAT': 70, 'PVR_INFO': 71, 'DVD_MENU': 72,
    'VFORMAT': 73, 'HDMI': 74, 'ASPECT': 75, 'PIP': 76, 'SWAP': 77, 'MOVE': 78,
    'PIP_LIST': 79, 'TIMESHIFT': 80, 'RECORD_LIST': 81, 'PVR_CFG': 82, 'USB_REMOVE': 83,
    'FILELIST': 84, 'USB': 84, 'DVR_CFG': 85, 'MEDIA': 85,
    'ALBUM': 86, 'GAME': 87, 'NET': 88,
    'F1': 96, 'F2': 97, 'F3': 98, 'F4': 99,
    'YOUTUBE': 101, 'WEATH': 102, 'RSS': 103, 'MAP': 104,
    'STOCK': 105, 'YAHOO': 106, 'MAIL': 107, 'IPTV': 108, 'OPT': 122,
}

# Other SDK generations have more or fewer keys in between, which moves the
# numbers behind EXIT = 16 (F1 = 96 and up stay put).  What each adds to those
# from POWER, from INFO, from CH+ and from RED on:
VKEY_SHIFTS = ((0, 0, 0, 0),        # VKEYS' own: the Amikos, Edisions, HD X4 / X7, older URZ0083 / 86 and X110p
               (2, 2, 2, 2),        # two keys before POWER, which is 19: the Arivas, T90, XS65, S16, V8 UHD, V9 ...
               (2, 2, 3, 3),        # Ariva T750i and T760i: a third before CH+
               (0, 0, 0, 2),        # Ariva T50: the two come before RED only
               (0, 0, -2, -2),      # M3329: the X80 Premium, 7300 PVR and 7000CR
               (0, -1, -3, -3))     # M3329: the BigSat DSR 7035 (its remote is the Openbox S16's)
USUAL_KEYS = ('POWER', 'MUTE', 'TVRADIO', 'RECALL', 'AUDIO', 'INFO', 'PAGE+', 'PAGE-', 'EPG', 'TEXT',
              'SUBTITLE', 'FAV', 'RED', 'GREEN', 'YELLOW', 'BLUE')

# What does the work of a key that a remote lacks: channel and volume are on
# the arrows of many, as long as no menu is open.
INSTEAD = {'CH+': 'UP', 'CH-': 'DOWN', 'VOL+': 'RIGHT', 'VOL-': 'LEFT', 'INFO': 'PRO_INFOR'}


def vkey_in(table, name):
    """The virtual key number of a key (a name of VKEYS) in a firmware's key
    table (find_key_table's), None if its remote has no such key.  The table
    itself tells its SDK generation: the one of VKEY_SHIFTS under which it has
    most of the keys a remote usually has.  Whether a number is in the table
    does not: 53 is YELLOW in VKEYS, but RED on a Libcore 8.x box."""
    def number(key, shift):
        v = VKEYS[key]
        return v + shift[sum(v >= VKEYS[k] for k in ('INFO', 'CH+', 'RED'))] if VKEYS['EXIT'] < v < VKEYS['F1'] else v
    shift = max(VKEY_SHIFTS, key=lambda s: sum(number(k, s) in table for k in USUAL_KEYS))
    return next((number(k, shift) for k in (name, INSTEAD.get(name, name)) if number(k, shift) in table), None)


PAN_KEY_TYPE_REMOTE = 1
PAN_KEY_PRESSED = 1


def tick_us(irccfg):
    """The tick of the receiver's work clock, which IRCCFG bits 2..0 choose.
    The applications use 0x83; the loop in which a bootloader waits for POWER
    in standby uses 0x84 and counts 72 us a tick (its NEC leader is 123 and 61
    ticks): with the frames of the other clock no box could be woken.  The
    M3329's uses 0x80 (a leader of 178 +- 40 ticks, mark and space)."""
    return STANDBY_TICK_US if irccfg & 7 in (0, 4) else TICK_US


def _runs(level, us, tick):
    """RLC bytes for one line level held for `us` microseconds (a run longer
    than 127 ticks takes several bytes of the same level)."""
    ticks = max(1, round(us / tick))
    out = []
    while ticks > 0:
        n = min(ticks, 0x7F)
        out.append((0x80 if level else 0) | n)
        ticks -= n
    return out


def nec_rlc(address, command, address_hi=None, tick=TICK_US):
    """IRC FIFO bytes of an NEC frame: leader, address, ~address (or the
    high address byte of extended NEC), command, ~command -- each byte LSB
    first -- and the stop mark.  Marks are level 0 (the receiver output is
    active low), spaces level 1; the idle after the frame ends it through
    the controller's timeout."""
    a2 = (~address & 0xFF) if address_hi is None else address_hi & 0xFF
    data = [address & 0xFF, a2, command & 0xFF, ~command & 0xFF]
    out = _runs(0, NEC_LEAD_MARK, tick) + _runs(1, NEC_LEAD_SPACE, tick)
    for byte in data:
        for bit in range(8):
            out += _runs(0, NEC_BIT_MARK, tick)
            out += _runs(1, NEC_ONE_SPACE if (byte >> bit) & 1 else NEC_ZERO_SPACE, tick)
    out += _runs(0, NEC_BIT_MARK, tick)
    return bytes(out)


BITREV8 = bytes(int(f"{b:08b}"[::-1], 2) for b in range(256))


def bitrev8(b):
    return BITREV8[b & 0xFF]


_rev8 = bitrev8


def ir16_to_nec(ir16):
    """(address, command) of a key-table code.  The NEC decoder shifts the
    32 bits in as received (MSB first), so its code is rev8(address) << 24 |
    rev8(~address) << 16 | rev8(command) << 8 | rev8(~command) (NEC sends
    each byte LSB first).  This firmware's key_get_key() passes it on
    unchanged (the SDK sample's reverse_bit_order() is not there) and
    scan_code_to_msg_code() keeps (code >> 16 & 0xFF) << 8 | (code & 0xFF)
    as the 16-bit ir_code the key table holds: the high byte is
    rev8(~address), the low byte rev8(~command)."""
    return (~_rev8(ir16 >> 8)) & 0xFF, (~_rev8(ir16)) & 0xFF


# How a firmware's key table relates to the NEC frame bytes differs between
# SDK generations (found by sending a table's MENU code in every plausible
# form and watching the OSD, 2026-10-06):
#   nec    dump_maciej / Globo (Libcore 8.9 / 8.13): see ir16_to_nec above --
#          standard NEC, address = ~rev8(hi), command = ~rev8(lo)
#   ext00  Strong SRT 8115 (Libcore 8.7j), Strong Prima VIII (Libcore 8.32;
#          the flash dump and the update image "SRT_Prima_VIII_V1.0.6"), both
#          Cabletech URZ0195 firmwares (Libcore 8.1.0 and 8.1c: on the 2013
#          one, which had fallen to the default "nec", OK did nothing and DOWN
#          neither -- 2026-10-14), the Ferguson Ariva T650i, T750i and T760i
#          (the last two, on the default "nec", ignored DOWN on their
#          first-install wizards, whose countdown then started the channel
#          search; under "necfirst" too their DOWN moves the highlight), the Ariva
#          255 Combo S and the GTMedia V9 Super (the same, 2026-12-23) and the Comsat
#          TE 1050 HD (dump.bin; both Libcore 8.1c): extended NEC whose two
#          address bytes are both rev8(hi) (0x00 on the Strongs' remotes, 0x01
#          on the Cabletech's and the Ferguson's, 0xDF on the Comsat's),
#          command = ~rev8(lo) -- these decoders keep the frame's first address
#          byte as the table code's high byte (the Comsat looked a standard
#          NEC frame of its MENU, 0xFBDD, up as 0x04DD: ~0xFB); also the
#          M3601E firmwares (Libcore 5.0) of the Cabletech URZ0083, the
#          Kruger&Matz KM0183 and the Thomson THT501 (found on their
#          first-install wizards: DOWN moved the highlight only this way)
#   necfirst  the Echosonic ESR-250's 2015 firmware (an M3510A): standard NEC,
#          but its key conversion (0x8009C058) keeps (code >> 24) << 8 |
#          (code & 0xFF) -- the frame's first address byte where the older
#          SDKs keep the second (~address): address = rev8(hi), command =
#          ~rev8(lo).  Under "nec" its frames came out 0xFFxx and under
#          "ext00" (both address bytes the same) not at all.  Also the
#          Cabletech URZ0083Q (Libcore 8.1h) and URZ0194S (8.1j), whose NEC
#          decoder (the URZ0083Q's 0x80245734) checks no complement byte:
#          the MENU search of 2026-10-06 had settled on "address = hi,
#          command = lo", but their MENU, 0x0017, is the same frame both ways
#          (rev8(~0x17) = 0x17), and every other key's code came out wrong --
#          DOWN, 0x0037, as 0x0013 -- so only MENU (and OK, 0x000F) worked.
#          The Openbox S9 and S10, the Skybox S12 and one Openbox S16 image
#          ("S16-PATCH", 2026-12-23) had fallen to the default "nec", under which
#          no key did anything; they take "ext00" too, looking at the first
#          address byte only.  So does every Amiko, Edision, Globo and Opticum
#          X4 / X7 image below: many stop at their maker's hardware check and
#          read no keys there, but the conversion is in their code
#   cmd    the Ferguson Ariva T50 (Libcore 1.1.6): its table code is the low
#          half of the received code, rev8(command) << 8 | rev8(~command), with
#          no address byte; command = rev8(hi).  Its control task keeps a key
#          only when the code's high half is 0x803F (0x8000AD0C): extended NEC
#          with the address bytes 0x01, 0xFC -- with 0x00 every key was dropped
# A file that no row here and no sidecar names gets the coding its own code
# takes (own_codings); tools/remote_survey.py checks every image of dumps/.
IR_CODINGS = [("dump_maciej", "nec"), ("Ali_3801_Globo", "nec"), ("T90", "nec"),
              ("srt8115", "ext00"), ("urz0195", "ext00"), ("PRIMA VIII", "ext00"), ("Prima_VIII", "ext00"),
              ("T650i", "ext00"), ("T750i", "ext00"), ("T760i", "ext00"), ("A104_", "ext00"),
              ("A204_", "ext00"), ("A154", "ext00"), ("A254", "ext00"), ("254Combo", "ext00"),
              ("A255", "ext00"), ("255combo", "ext00"), ("A53_", "ext00"), ("A54_", "ext00"), ("V9Super", "ext00"), ("V9_Super", "ext00"),
              ("dump.bin", "ext00"), ("URZ0083_", "ext00"), ("KM00183", "ext00"), ("THT501", "ext00"),
              ("ESR-250", "necfirst"), ("_S60_", "necfirst"), ("S16_", "necfirst"), ("S16-PATCH", "necfirst"), ("Software_S50", "necfirst"), ("HDS2_S9", "necfirst"), ("C2HS2", "necfirst"), ("skybox s12", "necfirst"), ("product_sabbat_dual", "necfirst"),
              ("ALI3606_", "necfirst"), ("amiko_0A0", "necfirst"), ("OPTIMUSS_underline", "necfirst"), ("optimuss.underline", "necfirst"), ("OPTIMUSS-underline", "necfirst"), ("underline.3in1", "necfirst"), ("underline_3in1", "necfirst"), ("Edision.vip3", "necfirst"), ("miniplus_highspeed", "necfirst"), ("miniplus.highspeed", "necfirst"),
              ("8155", "necfirst"), ("Amiko_Mini_HD265", "necfirst"), ("MINI HD265", "necfirst"), ("mini265", "necfirst"), ("Mini_Combo_Extra", "necfirst"), ("MINI COMBO EXTRA", "necfirst"), ("_combo_EXTRA", "necfirst"), ("piccollino_S2+T2C", "necfirst"), ("Impluse_H265", "necfirst"), ("AMIKO 8265", "necfirst"), ("8265", "necfirst"),
              ("HD8275_", "necfirst"), ("HD8140C_SE", "necfirst"), ("HD8142_Twin-C", "necfirst"),
              ("AMIKO_T58", "necfirst"), ("AMIKO_ECO_TC-200", "necfirst"), ("AMIKO_Impulse_T2C", "necfirst"), ("AMIKO_Impluse_T2C", "necfirst"), ("AMIKO_Impulse_SAT", "necfirst"), ("8260_Edision", "necfirst"), ("AMIKO_HD8260", "necfirst"), ("8260", "necfirst"), ("piccollo_3in1_PLUS_CI", "necfirst"), ("14000A00", "necfirst"), ("AMIKO_HD8150", "necfirst"), ("MicroHD SE", "necfirst"), ("MicroHD_SE", "necfirst"), ("MICRO HD SE", "necfirst"),
              ("PICCO_S2", "necfirst"), ("AMIKO_Mira2_wifi", "necfirst"), ("MIRA WIFI 2", "necfirst"), ("AMIKO_Mira_", "necfirst"), ("AMIKO_HD8100", "necfirst"),
              ("AMIKO_HD8140_", "necfirst"), ("STC3220", "necfirst"), ("Piccollino_v.", "necfirst"),
              ("AMIKO_SHD-8360", "necfirst"), ("AMIKO_MiniComboHD_SE", "necfirst"), ("iltv_", "necfirst"),
              ("AMIKO_MiniHD_", "necfirst"), ("piccollo_S2+T2C", "necfirst"), ("AMIKO_HD8270", "necfirst"),
              ("AMIKO_STHD-8800", "necfirst"), ("AMIKO_CHD8270", "necfirst"), ("Piccollino_S2_v.", "necfirst"),
              ("AMIKO_HD8840", "necfirst"), ("AMIKO_SHD-7900-8000", "necfirst"), ("amiko_220_", "necfirst"), ("amiko_300_", "necfirst"), ("Amiko_HD8255", "necfirst"),
              ("AMIKO_HD8200", "necfirst"), ("AMIKO_HD8300", "necfirst"), ("AMIKO_MicroHD_", "necfirst"),
              ("AMIKO_MiniHD_Combo", "necfirst"), ("AMIKO_MiniHD_RE", "necfirst"), ("AMIKO_MiniHD_T2C", "necfirst"),
              ("AMIKO_SHD-8110", "necfirst"), ("AMIKO_SHD-8140", "necfirst"), ("AMIKO_STHD-8820", "necfirst"),
              ("AMIKO_XFinder_Plus", "necfirst"),
              ("OPTICUM_HD_X4", "necfirst"),
              ("Opticum HD X402p-403p", "necfirst"),
              ("Opticum_HD-X402p-403p", "necfirst"),
              ("opticum_x4", "necfirst"),
              ("ALI3602_060", "necfirst"),
              ("ALI3602_globo", "necfirst"),
              ("amstar_yumatu", "necfirst"),
              ("globo_x4", "necfirst"),
              ("globo_x7", "necfirst"),
              ("synaps_galaxy_1.5", "necfirst"),
              ("xwindow_gm", "necfirst"),
              ("synaps_dynavision", "necfirst"),
              ("lemontree_proton", "necfirst"),
              ("Opticum_HD_x7", "necfirst"),
              ("Optixum_HD_X7", "necfirst"),
              ("X110p_M3606_MCAS", "necfirst"), ("_x110p_1.2", "necfirst"), ("X110p_special", "necfirst"),
              ("URZ0083Q", "necfirst"), ("urz0194", "necfirst"), ("ArivaT50", "cmd")]


def coding_for(dump, default="nec"):
    """The IR coding of a dump (file name or path), `default` when unknown
    (loadFile passes None: press_key then asks the firmware, own_codings)."""
    import os
    try:
        import dump_catalog
        if dump_catalog.has_override(dump):
            overridden = dump_catalog.ir_coding(dump)
            if overridden:
                return overridden
    except Exception:
        pass
    name = os.path.normpath(dump).lower()
    for pattern, coding in IR_CODINGS:
        if pattern.lower() in name:
            return coding
    try:
        import dump_catalog
        return dump_catalog.ir_coding(dump) or default
    except Exception:
        return default


def frame_from_ir16(ir16, coding="nec", address_half=None):
    """(address, command, address_hi) of the NEC frame for a key-table code
    under `coding` (address_hi None = standard NEC, the second byte is ~address).
    A 24-bit code (_scan_wide_key_table) has both address bytes and needs no coding.
    `address_half`: both of the remote's address bytes (whole_address), for
    the one the table's codes leave out."""
    if ir16 > 0xFFFF:
        return _rev8(ir16 >> 16), (~_rev8(ir16)) & 0xFF, _rev8(ir16 >> 8)
    hi, lo = ir16 >> 8, ir16 & 0xFF
    if address_half is not None and _kept_byte(address_half, coding) == hi:
        return _rev8(address_half >> 8), (~_rev8(lo)) & 0xFF, _rev8(address_half)
    if coding == "ext00":
        return _rev8(hi), (~_rev8(lo)) & 0xFF, _rev8(hi)
    if coding == "necfirst":
        # Opticum X110p 1.0.11C (table 0x02xx) checks (code & 0xFFFF0000) == 0x02370000 in key_get_key (0x8001C360)
        return _rev8(hi), (~_rev8(lo)) & 0xFF, (0xEC if hi == 0x02 else None)
    if coding == "cmd":
        return 0x01, _rev8(hi), 0xFC
    address, command = ir16_to_nec(ir16)
    return address, command, None


def frame_code(address, command, address_hi=None):
    """The 32 bits a firmware's NEC decoder makes of a frame (nec_rlc's arguments)."""
    frame = (address, ~address if address_hi is None else address_hi, command, ~command)
    return int.from_bytes(bytes(_rev8(b) for b in frame), "big")


def received_code(ir16, coding="nec"):
    """... and of the frame a key table's code stands for."""
    return frame_code(*frame_from_ir16(ir16, coding))


def _kept_byte(address_half, coding):
    """The byte of a received code's high half that a key table's codes keep."""
    return address_half & 0xFF if coding == "nec" else address_half >> 8


def wake_codes(image):
    """The received codes, all 32 bits, that start the box again from the loop
    in which its bootloader waits in standby, 0xDEADBEAD in $fp: constants (LUI
    rt, 0x0237; ORI rt, rt, 0x50AF), or the first of the four words at 0x180 of
    the flash image, up to the one byte 0x141 names (the URZ0083's, URZ0086's);
    on the M3105 those at 0x160; on the M3329 those at 0x140, 0x14C, 0x150 and
    0x154, up to byte 0x12D's."""
    import numpy as np
    w = np.frombuffer(image, dtype="<u4", count=len(image) // 4)
    tables = {0x180: ([0x180, 0x184, 0x188, 0x18C], 0x141), 0x160: ([0x160, 0x164, 0x168, 0x16C], 0x141),
              0x140: ([0x140, 0x14C, 0x150, 0x154], 0x12D)}
    codes = []
    for i in np.flatnonzero((w[:-1] == 0x3C1EDEAD) & (w[1:] == 0x37DEBEAD)).tolist():
        upper = {}
        code = w[max(0, i - 90):i + 1].tolist()
        for x, following in zip(code, code[1:]):
            if x >> 21 == 0x3C000000 >> 21:                                     # lui rt, imm
                upper[x >> 16 & 31] = (x & 0xFFFF) << 16
            elif x >> 26 == 0x0D and x >> 21 & 31 in upper:                     # ori rt, rs, imm; beq or bne of rt
                if following >> 27 == 0x02 and x >> 16 & 31 in (following >> 21 & 31, following >> 16 & 31):
                    codes.append(upper[x >> 21 & 31] | x & 0xFFFF)
            elif x >> 26 == 0x23 and x & 0xFFFF in tables:                      # lw rt, 0x180(rs)
                words, last = tables[x & 0xFFFF]
                codes += [int(w[a // 4]) for a in words[:(image[last] & 15) + 1]]
    return [c for c in dict.fromkeys(codes) if (c ^ c >> 8) & 0xFF == 0xFF]     # a command and its complement


def _wakes(table, codes):
    """Whether one of the received codes is POWER on a key table's remote."""
    power = table.get(vkey_in(table, 'POWER'), 0)
    return any(c & 0xFF == power & 0xFF and power >> 8 in (c >> 24, c >> 16 & 0xFF) for c in codes)


def whole_address(codes, table, coding):
    """Both address bytes of the remote as its receiver has them (0x0237), of
    which the codes of its key table (find_key_table's) have but one: from the
    received code of its POWER key, if it is one of `codes` (wake_codes, or the
    one the chip's standby controller was told, standby.py); else None."""
    power = table.get(vkey_in(table, 'POWER'))
    if power is None or power > 0xFFFF or coding == "cmd":
        return None
    low = received_code(power, coding) & 0xFFFF
    return next((c >> 16 for c in codes if c & 0xFFFF == low and _kept_byte(c >> 16, coding) == power >> 8), None)


def _message_code(words, received):
    """What a firmware's scan_code_to_msg_code() (its MIPS32 `words`, which
    have no jumps) returns for a `struct pan_key {UINT8 type, state; UINT16
    count; UINT32 code}` at $a0; None where it does anything else."""
    r, mem = [0] * 32, bytearray(0x100)
    r[4], r[29] = 0x40, 0x80                        # $a0, $sp
    mem[0x40:0x48] = bytes([PAN_KEY_TYPE_REMOTE, PAN_KEY_PRESSED, 0, 0]) + received.to_bytes(4, "little")
    for w in words:
        op, rs, rt, rd, sa, fn = w >> 26, w >> 21 & 31, w >> 16 & 31, w >> 11 & 31, w >> 6 & 31, w & 63
        imm = (w & 0xFFFF) - ((w & 0x8000) << 1)
        size = {0x24: 1, 0x25: 2, 0x23: 4, 0x28: 1, 0x29: 2, 0x2B: 4}.get(op)      # LBU, LHU, LW, SB, SH, SW
        if size:
            at = r[rs] + imm & 0xFFFFFFFF
            if at + size > len(mem):
                return None
            if op & 8:
                mem[at:at + size] = (r[rt] & (1 << 8 * size) - 1).to_bytes(size, "little")
                continue
            v = int.from_bytes(mem[at:at + size], "little")
        elif op == 0 and fn in (0x00, 0x02, 0x21, 0x24, 0x25):     # SLL, SRL, ADDU, AND, OR
            v = {0x00: r[rt] << sa, 0x02: r[rt] >> sa, 0x21: r[rs] + r[rt], 0x24: r[rs] & r[rt], 0x25: r[rs] | r[rt]}[fn]
            rt = rd
        elif op == 0x1F and fn == 4 and rd >= sa:   # INS: bits sa..rd
            mask = (2 << rd) - (1 << sa)
            v = r[rt] & ~mask | r[rs] << sa & mask
        elif op == 0x1F and fn == 0:                # EXT: rd + 1 bits from sa
            v = r[rs] >> sa & (2 << rd) - 1
        elif op in (0x09, 0x0C, 0x0D, 0x0F):        # ADDIU, ANDI, ORI, LUI
            v = {0x09: r[rs] + imm, 0x0C: r[rs] & w & 0xFFFF, 0x0D: r[rs] | w & 0xFFFF, 0x0F: w << 16}[op]
        else:
            return None
        if rt:
            r[rt] = v & 0xFFFFFFFF
    return r[2]


def own_codings(ram, table):
    """The codings whose frames the firmware itself turns into the codes of
    its key table (find_key_table's), the one to use first; [] when it cannot
    be told.  The function that does it, the SDK's scan_code_to_msg_code(),
    takes one or the other address byte of a received code; it is found in a
    RAM image (numpy uint8 array) by its reads of the key's count and code,
    2($a0) and 4($a0), and run on every key.  (The M3105's compiler reads
    bytes there: the count's low one, the code's first and last.)"""
    import numpy as np
    codes = [c for c in table.values() if c <= 0xFFFF]
    w = ram[:min(len(ram), 0x2000000) & ~3].view("<u4")
    for i in np.flatnonzero((w & 0xFBE0FFFF) == 0x90800002).tolist() if codes else ():     # lhu or lbu rt, 2($a0)
        load = w[i + 1:i + 5] & 0xFFE0FFFF
        if i < 24 or not ((load == 0x8C800004) | (load & 0xFFFFFFFC == 0x90800004)).any():  # lw rt, 4($a0), or lbu of 4..7
            continue
        end = np.flatnonzero(w[i:i + 24] == 0x03E00008)                                    # jr $ra
        start = np.flatnonzero((w[i - 24:i] & 0xFFFF8000) == 0x27BD8000)                   # addiu $sp, $sp, -n
        if len(end) and len(start):
            body = w[i - 24 + int(start[-1]):i + int(end[0])].tolist() + [int(w[i + int(end[0]) + 1])]
            takes = [c for c in ("cmd", "nec", "necfirst", "ext00")
                     if all(_message_code(body, received_code(x, c)) == (x << 16 | 0x0011) for x in codes)]
            if takes:
                return takes
    return []


def _scan_key_table(ram, min_entries, old_layout=False):
    """Scan `ram` for the longest run of 8-byte `struct ir_key_map_t` entries.
    Modern Libcore packs `hdr = 0x0011` in bits 0..15 and `ir_code` in 16..31;
    older M3327/M3329 Libcore (`old_layout=True`) packs `ir_code` in bits 0..15
    and `hdr = 0x0101` (`PAN_KEY_PRESSED | (PAN_KEY_TYPE_REMOTE << 8)`) in 16..31.
    Entries for the release of a key (state 0), which some remotes have among
    the others, belong to a run but not to its table."""
    import numpy as np
    if len(ram) > 0x2000000 and not ram[0x2000000:].any():
        ram = ram[:0x2000000]
    n = len(ram) // 8 * 8
    if n < 8:
        return {}
    rev = np.frombuffer(BITREV8, dtype=np.uint8)
    pair_lo = rev[(~rev) & 0xFF]
    best = {}
    hdr = np.uint32(
        (PAN_KEY_PRESSED | (PAN_KEY_TYPE_REMOTE << 8)) if old_layout else (PAN_KEY_TYPE_REMOTE | (PAN_KEY_PRESSED << 4))
    )
    pressed = np.uint32(PAN_KEY_PRESSED << (16 if old_layout else 4))       # in an entry's first word
    code = np.uint32(0xFFFF if old_layout else 0xFFFF0000)
    for phase in (0, 4):
        w = ram[phase:phase + n - 8].view('<u4')
        k, v = w[0::2], w[1::2]
        m = min(len(k), len(v))
        k, v = k[:m], v[:m]
        ok = ((k | pressed) >> 16 == hdr if old_layout else (k | pressed) & np.uint32(0xFFFF) == hdr) & (v < 0x100)
        ok &= (k & pressed != 0) | (k & code != 0)
        idx = np.flatnonzero(ok)
        if len(idx) < min_entries:
            continue
        splits = np.flatnonzero(np.diff(idx) != 1) + 1
        bounds = [0, *splits.tolist(), len(idx)]
        runs = [(int(idx[a]), int(idx[b - 1]) + 1)
                for a, b in zip(bounds[:-1], bounds[1:]) if b - a >= min_entries]
        if not runs:
            continue
        for r0, r1 in runs:
            if r1 - r0 < max(min_entries, len(best), 2):
                continue
            rk = k[r0:r1]
            rv = v[r0:r1]
            ir = (rk & np.uint32(0xFFFF)) if old_layout else (rk >> 16)
            ir_hi = (ir >> 8) & 0xFF
            pair = (ir & 0xFF) == pair_lo[ir_hi]
            same = (ir_hi[1:] == ir_hi[:-1]) | (pair[1:] & pair[:-1])
            s = np.concatenate(([0], same.astype(np.int8), [0]))
            d = np.diff(s)
            for st, en in zip(np.nonzero(d == 1)[0], np.nonzero(d == -1)[0]):
                if en - st + 1 < max(min_entries, len(best)):
                    continue
                table = {}
                for i in range(st, en + 1):
                    if rk[i] & pressed:
                        table.setdefault(int(rv[i]), int(ir[i]))
                if len(table) >= min_entries and len(table) > len(best):
                    best = table
        # Also check contiguous `ok` runs where a few secondary-remote entries
        # split the main remote's address-byte run: keep entries matching the
        # run's dominant high byte.
        for r0, r1 in runs:
            if r1 - r0 < max(min_entries, len(best)):
                continue
            rk = k[r0:r1]
            rv = v[r0:r1]
            ir = (rk & np.uint32(0xFFFF)) if old_layout else (rk >> 16)
            hi = (ir >> 8) & 0xFF
            dom = int(np.bincount(hi).argmax())
            table = {}
            for i in range(r1 - r0):
                if int(hi[i]) == dom and rk[i] & pressed:
                    table.setdefault(int(rv[i]), int(ir[i]))
            if len(table) >= min_entries and len(table) > len(best):
                best = table
    return best


def _scan_wide_key_table(ram, min_entries):
    """The key table of the GTMedia V8 UHD (an S3922, SDK 4.0la), whose
    scan_code_to_msg_code (0x80175760) packs the key's type in bits 0..2, its
    state in bit 3, the repeat count in bits 4..7 and a 24-bit code above
    them: the received code's high half << 8 | its low byte, both address
    bytes and rev8(~command).  The table at 0x808EBFB8 holds five remotes one
    after the other (0x01FC, 0xC03F, 0x205D, 0x60DF, 0x807F); returns the
    first with min_entries keys, {vkey: 24-bit code}."""
    import numpy as np
    hdr = np.uint32(PAN_KEY_TYPE_REMOTE | (PAN_KEY_PRESSED << 3))
    ram = ram[:min(len(ram), 0x4000000)]
    n = (len(ram) - 8) // 8 * 8
    for phase in (0, 4) if n > 0 else ():
        w = ram[phase:phase + n].view('<u4')
        k, v = w[0::2], w[1::2]
        ok = ((k & np.uint32(0xFF)) == hdr) & (v < 0x100) & (k >> 16 != 0)
        same = ok[1:] & ok[:-1] & (k[1:] >> 16 == k[:-1] >> 16)
        d = np.diff(np.concatenate(([0], same.astype(np.int8), [0])))
        for st, en in zip(np.flatnonzero(d == 1), np.flatnonzero(d == -1)):
            if en - st + 1 < min_entries:
                continue
            table = {}
            for i in range(st, en + 1):
                table.setdefault(int(v[i]), int(k[i]) >> 8)
            if len(table) >= min_entries and len(set(table.values())) >= min_entries:
                return table
    return {}


def accepted_addresses(ram):
    """The first address bytes of the remotes a firmware takes keys from, in
    the order it compares them; [] when it takes any.  The key_get_key() of
    every Amiko, Edision, Globo and Opticum X4 / X7 build but the Amiko T58
    drops a received code whose address half, `lhu rt, 6(key)`, is none of a
    few standard NEC addresses (0x807F, 0x44BB, ...).  0x00FF by itself is
    a mask like any other, not an address."""
    import numpy as np
    w = ram[:min(len(ram), 0x2000000) & ~3].view("<u4")
    half = np.flatnonzero((w & 0xFC00FFFF) == 0x94000006)
    order = []
    for reads in np.split(half, np.flatnonzero(np.diff(half) > 40) + 1) if len(half) else ():
        near = w[max(0, reads[0] - 4):reads[-1] + 14]
        load = near & 0xFFE00000                    # ori / addiu rt, $zero, imm | xori rt, rs, imm
        load = (load == 0x34000000) | (load == 0x24000000) | (near >> 26 == 0x0E)
        pairs = (near[load & ((near >> 8 ^ near) & 0xFF == 0xFF)] & 0xFFFF).tolist()
        if set(pairs) - {0x00FF}:
            order += [p >> 8 for p in pairs]
    return list(dict.fromkeys(order))


def _key_runs(ram, least=8, mixed=False):
    """[{vkey: ir16}]: the runs of `struct ir_key_map_t` entries in a RAM image
    (_scan_key_table's modern layout) that share an address byte, or, if mixed,
    the remotes, told apart by that byte, in each run of any entries."""
    import numpy as np
    w = ram[:min(len(ram), 0x2000000) & ~3].view("<u4")
    pressed = PAN_KEY_PRESSED << 4
    entry = np.flatnonzero(((w[:-1] & (0xFFFF ^ pressed)) == PAN_KEY_TYPE_REMOTE) & (w[1:] < 0x100) & (w[:-1] > 0xFFFF))
    runs = []
    for phase in (0, 1):
        i = entry[entry % 2 == phase]
        cut = np.diff(i) != 2
        if not mixed:
            cut |= np.diff(w[i] >> 24) != 0
        cut = np.concatenate(([0], np.flatnonzero(cut) + 1, [len(i)]))
        for n in np.flatnonzero(np.diff(cut) >= least).tolist():
            remotes = {}
            for k in i[cut[n]:cut[n + 1]].tolist():
                if w[k] & pressed:
                    remotes.setdefault(int(w[k]) >> 24, {}).setdefault(int(w[k + 1]), int(w[k]) >> 16)
            runs += [table for table in remotes.values() if len(table) >= least]
    return runs


def _accepted_key_table(ram, min_entries):
    """The key table of a remote the firmware takes keys from, {} when it does
    not name any (accepted_addresses): the one with the most of the keys every
    UI needs (virtual keys 0..16), of equals the one compared first.  Its
    entries stand together: another 0x80xx remote, with other commands, is
    mixed into the SDK's own table (0x60xx) in most of these firmwares."""
    order = accepted_addresses(ram)
    best, most = {}, ()
    for table in _key_runs(ram) if order else ():
        address = next(iter(table.values())) >> 8
        if address in order and len(table) >= min_entries:
            rank = (sum(v in table for v in range(17)), -order.index(address), len(table))
            if rank > most:
                best, most = table, rank
    return best


def find_key_table(ram, min_entries=12, codes=()):
    """Find the UI's remote key table (struct ir_key_map_t {IR_KEY_INFO
    key_info; UINT32 ui_vkey;}) in a RAM image (numpy uint8 array): runs of
    8-byte entries whose key_info is type REMOTE, state PRESSED, count 0 and
    whose ir_code shares the NEC address byte -- or, in the T50's table
    (coding "cmd"), is a command and its complement, rev8(c) << 8 |
    rev8(~c).  Some M3602 tables (URZ0083/URZ0086 v1.0.x, KM00183/KM00186)
    interleave a few entries of a second remote address inside the main
    table, so each contiguous run of valid entries is also filtered by its
    dominant address byte.  Falls back to older M3327/M3329 Libcore's 0x0101
    key_info layout when no modern 0x0011 table is present, and to the
    24-bit codes of _scan_wide_key_table when neither is.  Returns
    {vkey: ir16} of the longest run (first entry per vkey), or {} if none is
    found.  A firmware with the tables of several remotes may take keys from
    some of them only (the Amikos drop those of the longest, 0x60xx): there it
    is _accepted_key_table's.  And where the box is known to wake for the POWER
    key of another one (`codes`: wake_codes), the box came with that remote:
    the older URZ0083 firmware's 0x00FD, not the SDK's 0x807F, longer in it."""
    best = _accepted_key_table(ram, min_entries) or _scan_key_table(ram, min_entries, old_layout=False)
    if not best:
        best = _scan_key_table(ram, min_entries, old_layout=True) or _scan_wide_key_table(ram, min_entries)
    if codes and not _wakes(best, codes):
        named = accepted_addresses(ram)
        best = max((table for table in _key_runs(ram, min_entries, mixed=True) if _wakes(table, codes) and
                    (not named or next(iter(table.values())) >> 8 in named)), key=len, default=best)
    if best:
        # Ferguson firmwares (Ariva 104/204/154/254, T750i, T760i) fill unused
        # key-table slots with a dummy 0x40FF or 0x80FF placeholder at the old
        # unshifted vkey numbers (32=CH+, 33=CH-, 51=RED, 52=GREEN, ...); strip
        # any 0x..FF code that repeats >= 3 times for non-digit keys (vkey > 9).
        import collections
        ff_counts = collections.Counter(code for code in best.values() if (code & 0xFF) == 0xFF)
        dummy = {code for code, n in ff_counts.items() if n >= 3}
        if dummy:
            best = {vk: code for vk, code in best.items() if not (code in dummy and vk > 9)}
    return best
