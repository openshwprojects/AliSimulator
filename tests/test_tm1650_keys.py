"""
Fast check of the TM1650 key-scan answer (tm1650_decoder.py), no firmware:

The front-panel driver reads the TM1650 key register with a bit-banged I2C
read (address byte 0x4F, then it clocks 8 bits in from SDA, reading the GPIO
DI register after each SCL rising edge).  The decoder follows the CPU's GPIO
writes and, through di_override(), drives SDA with the key byte it answers:
0x00 (no key) by default, press_key(code) -> the code with the pressed bit
for hold_reads reads, then the code released, as the chip reports its last key.

A Python copy of the firmware's bit-bang (dump_maciej: SCL = GPIO 31, SDA =
GPIO 9, both in bank 0: DO 0x054, DI 0x050) runs transactions through the
decoder and checks the bytes it clocks in.  A second copy drives the bus the
way the Opticum Blue R265 Lite's application does (SCL = GPIO 57, SDA = GPIO
58 in bank 1): open-drain -- DO stays 0, a line is pulled low by making it an
output and released by making it an input -- and it checks that both lines
read high before each START, as that driver does.  Then the chip on a hardware
I2C master (TM1650Slave), as the M3105 boxes' application has it.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import front_panel
import report_artifacts
from tm1650_decoder import TM1650Decoder, TM1650Slave

SCL, SDA = 31, 9
GPIO_DO = (0x054, 0x0D4, 0x0F4, 0x354, 0x454)       # each bank's DO register, its DI register 4 below


class BitBang:
    """The CPU side: DO register writes go to the decoder, DI reads through its override."""

    def __init__(self, dec, scl=SCL, sda=SDA):     # (both pins in one bank)
        self.SCL, self.SDA, self.DO, self.DI = scl % 32, sda % 32, GPIO_DO[scl // 32], GPIO_DO[scl // 32] - 4
        self.dec, self.do = dec, (1 << self.SCL) | (1 << self.SDA)
        self.dir = (1 << self.SCL) | (1 << self.SDA)    # both output while the CPU drives
        dec.on_gpio_write(0xB8000000 + self.DO, 4, self.do)

    def set(self, scl=None, sda=None):
        if scl is not None:
            self.do = (self.do & ~(1 << self.SCL)) | (scl << self.SCL)
        if sda is not None:
            self.do = (self.do & ~(1 << self.SDA)) | (sda << self.SDA)
        self.dec.on_gpio_write(0xB8000000 + self.DO, 4, self.do)

    def read_sda(self):
        di = self.do & self.dir                     # the simulator's loopback for output bits
        di = self.dec.di_override(self.DI, di) & ~self.dir | (self.do & self.dir)
        return (di >> self.SDA) & 1

    def start(self):
        self.set(scl=1, sda=1); self.set(sda=0); self.set(scl=0)

    def stop(self):
        self.set(scl=0, sda=0); self.set(scl=1); self.set(sda=1)

    def write_byte(self, b):
        for i in range(7, -1, -1):
            self.set(sda=(b >> i) & 1); self.set(scl=1); self.set(scl=0)
        self.dir &= ~(1 << self.SDA); self.set(sda=1)   # release SDA for the ACK
        self.set(scl=1); ack = self.read_sda(); self.set(scl=0)
        self.dir |= 1 << self.SDA
        return ack == 0

    def read_byte(self):
        self.dir &= ~(1 << self.SDA); self.set(sda=1)   # SDA input: the chip drives it
        v = 0
        for _ in range(8):
            self.set(scl=1); v = (v << 1) | self.read_sda(); self.set(scl=0)
        self.dir |= 1 << self.SDA
        self.set(sda=1); self.set(scl=1); self.set(scl=0)   # NACK
        return v

    def key_read(self):
        self.start(); ack = self.write_byte(0x4F); v = self.read_byte(); self.stop()
        return v if ack else None

    def display_write(self, addr, data):
        self.start(); a = self.write_byte(addr); d = self.write_byte(data); self.stop()
        return a and d


class OpenDrain(BitBang):
    """The R265 Lite's driver: only the direction register moves (a bit set
    pulls the line low), the decoder gets the pin levels as the simulator
    reports them (an input pin high) and the reads go through its override."""
    SCL, SDA, DO, DI = 57 - 32, 58 - 32, 0x0D4, 0x0D0

    def __init__(self, dec):
        self.dec, self.dir = dec, 0
        self.notify()

    def notify(self):
        self.dec.on_gpio_write(0xB8000000 + self.DO, 4, ~self.dir & 0xFFFFFFFF)     # DO 0: (DO & DIR) | ~DIR

    def set(self, scl=None, sda=None):
        for pin, level in ((self.SCL, scl), (self.SDA, sda)):
            if level is not None:
                self.dir = self.dir & ~(1 << pin) if level else self.dir | (1 << pin)
        self.notify()

    def lines(self):
        di = self.dec.di_override(self.DI, 0) & ~self.dir                       # output pins read DO = 0
        return (di >> self.SCL) & 1, (di >> self.SDA) & 1

    def read_sda(self):
        return self.lines()[1]

    def start(self):
        self.set(scl=1, sda=1)
        self.free = self.lines() == (1, 1)          # the driver's check that nobody holds the bus
        self.set(sda=0); self.set(scl=0)

    def write_byte(self, b):
        for i in range(7, -1, -1):
            self.set(sda=(b >> i) & 1); self.set(scl=1); self.set(scl=0)
        self.set(sda=1); self.set(scl=1); ack = self.read_sda(); self.set(scl=0)
        return ack == 0

    def read_byte(self):
        self.set(sda=1)
        v = 0
        for _ in range(8):
            self.set(scl=1); v = (v << 1) | self.read_sda(); self.set(scl=0)
        self.set(sda=1); self.set(scl=1); self.set(scl=0)  # NACK
        return v


def main():
    ok = True
    dec = TM1650Decoder(scl_gpio=SCL, sda_gpio=SDA, log_handler=lambda m: None)
    bus = BitBang(dec)

    def check(cond, msg):
        nonlocal ok
        print(("  [PASS] " if cond else "  [FAIL] ") + msg)
        ok &= bool(cond)

    check(bus.key_read() == 0x00, "a key read with no key pressed answers 0x00")
    code = TM1650Decoder.key_code(2, 3)                     # KI2 / DIG3
    dec.press_key(code, hold_reads=2)
    reads = [bus.key_read() for _ in range(4)]
    check(reads[:2] == [code | 0x40] * 2, f"two reads answer the pressed key 0x{code | 0x40:02X}: {[hex(r) for r in reads[:2]]}")
    check(reads[2:] == [code & ~0x40] * 2, f"later reads answer it released 0x{code & ~0x40:02X}: {[hex(r) for r in reads[2:]]}")
    check(dec.key_reads_answered == 5 and dec.key_read_count == 5, f"five key reads seen ({dec.key_reads_answered}, {dec.key_read_count})")
    check(bus.display_write(0x68, 0x3F) and dec.digits[0] == 0x3F and dec.get_display_text()[0] == 'O',
          "a display write in between still decodes (digit 1 = 'O')")
    report_artifacts.panel(dec.digits, "display after the write in between", dec.get_display_text())
    check(bus.key_read() == code & ~0x40, "and the key read after it answers the released code")
    check(TM1650Decoder.parse_key_byte(code | 0x40) == "0x4E PRESSED KI2/DIG3", "parse_key_byte names the key")

    # a click in tv_gui.py's window, press_key() without a number: as many reads as the board needs (front_panel.py)
    for dump, needs, what in (("other/sat_main_ali3329-s15125_dump_eeprom_by_h2h_ok.bin", 3, "the M3329 board"),
                              ("FERGUSON ARIVA 54/A54_20190926_V1.3B1.abs", 2, "the Ariva 54"),
                              ("OPTICUM X110P/Opticum_X110p_M3606_MCAS+EMU_VER1.0.11C_20110715.abs", 2, "the X110p's 2011 build"),
                              ("GLOBO HD-XS2/Sw_Globo_HD-XS2_Reta_pol_1.3.5_2015-06-22.abs", 1, "the HD-XS2")):
        board, keys, _desc = front_panel.make_panel(dump, log_handler=lambda m: None)
        bbus = BitBang(board, front_panel.panel_spec(dump)["scl"], front_panel.panel_spec(dump)["sda"])
        down = dict(keys)["▼"]
        board.press_key(down)
        got = [bbus.key_read() for _ in range(12)]
        held = got.count(down | 0x40)
        check(needs <= held <= needs + 1 and got == [down | 0x40] * held + [down] * (12 - held),
              f"{what} takes a key at read {needs}: a click is seen by {held}, then released")
    # images of one board can differ: the X110p's 1.2.5B steps twice at two reads, its builds up to 1.23C need them
    reads = {v: front_panel.make_panel(f"OPTICUM X110P/{v}.abs", log_handler=lambda m: None)[0].hold_reads
             for v in ("Software_mcas_x110p_1.2.0B_2012-04-13", "Software_mcas_x110p_1.23C_2012-07-12",
                       "Software_patch_x110p_1.24C_PVR_2012-09-06", "Software_mcas_x110p_1.2.5B_2012-10-10")}
    check(list(reads.values()) == [2, 2, 1, 1], f"the X110p's builds up to 1.23C hold a click for two reads, later ones for one: {reads}")

    # the Ferguson Ariva T650i's FD650K (front_panel.py): its own digit order and segment wiring,
    # fed the bytes its bootloader and application really write
    spec = front_panel.panel_spec("T650i_V1.13B4_20160721.abs")
    fd = TM1650Decoder(scl_gpio=SCL, sda_gpio=SDA, log_handler=lambda m: None,
                       digit_order=spec["digit_order"], seg_map=spec["seg_map"])
    fbus = BitBang(fd)
    for writes, text, what in ((((0x6C, 0x00), (0x6E, 0xE7), (0x6A, 0xD0), (0x68, 0x00)), " On ", "the bootloader"),
                               (((0x6C, 0x57), (0x6E, 0x95), (0x6A, 0x94), (0x68, 0x95)), "Strt", "the application start")):
        for addr, data in writes:
            fbus.display_write(addr, data)
        check(fd.get_display_text() == text, f"FD650K layout, {what}: {fd.get_display_text()!r} == {text!r}")
    report_artifacts.panel(fd.digits, "the Ferguson T650i's panel when its application starts", fd.get_display_text())

    # the R265 Lite's open-drain bus: the lines read high whenever the chip does not hold SDA
    hd = TM1650Decoder(scl_gpio=57, sda_gpio=58, log_handler=lambda m: None)
    obus = OpenDrain(hd)
    check(obus.lines() == (1, 1), f"open-drain: the idle bus reads high {obus.lines()}")
    check(obus.display_write(0x48, 0x01) and obus.free, "open-drain: a display write is acknowledged, the bus was free")
    for addr, data in ((0x68, 0x54), (0x6A, 0x5C), (0x6C, 0x39), (0x6E, 0x76)):
        obus.display_write(addr, data)
    check(hd.get_display_text() == "noCH", f"open-drain: the digits decode ({hd.get_display_text()!r} == 'noCH')")
    down = TM1650Decoder.key_code(1, 4, pressed=False)
    hd.press_key(down)
    got = [obus.key_read() for _ in range(2)]
    check(got == [down | 0x40, down] and obus.free, f"open-drain: key reads answer KI1/DIG4 pressed, then released "
          f"{[hex(g) for g in got]}")
    check(obus.lines() == (1, 1) and hd.state == 'IDLE', "open-drain: the bus is idle and high again")
    check(hd.key_read_count == 2 and hd.i2c_transaction_count == 7,
          f"open-drain: 7 transactions, 2 key reads ({hd.i2c_transaction_count}, {hd.key_read_count})")

    # an M3105 board's FD650K: on two GPIO pins for the bootloader, on a hardware I2C master for the application
    class Bus:
        """What TM1650Slave takes of the simulator."""
        def __init__(self):
            self.i2c_devices, self.gpio_callback = {0x33: "the demodulator"}, None

    el9119, keys, _desc = front_panel.make_panel("ECHOLINK EL-9119/M3105D_REV2.0B (2013-03-30).bin", log_handler=lambda m: None)
    gpio = BitBang(el9119, scl=8, sda=7)
    for addr, data in ((0x48, 0x01), (0x68, 0x00), (0x6A, 0x3F), (0x6C, 0x37), (0x6E, 0x00)):
        gpio.display_write(addr, data)
    check(el9119.get_display_text() == " ON ", f"the EL-9119's bootloader, over GPIO 8 / 7: {el9119.get_display_text()!r}")
    box = Bus()
    TM1650Slave.attach(box)
    chip = {a: d for a, d in box.i2c_devices.items() if a != 0x33}
    check(sorted(chip) == [0x24, 0x27, 0x34, 0x35, 0x36, 0x37], f"on an I2C master it is a slave per command ({[hex(a) for a in sorted(chip)]})")
    check(chip[0x34].write(b"\x7F") and chip[0x27].read(1) == b"\0" and el9119.get_display_text() == " ON ",
          "without a panel attached they acknowledge and no key is pressed")
    box.gpio_callback = el9119.on_gpio_write
    for addr, data in ((0x24, 0x01), (0x34, 0x3F), (0x35, 0x3F), (0x36, 0x06), (0x37, 0x07)):
        chip[addr].write(bytes([data]))
    check(el9119.get_display_text() == "OO17" and el9119.master_writes == 5, f"its application, over the master: {el9119.get_display_text()!r}")
    power = dict(keys)["PWR"]
    before = chip[0x27].read(1)[0]
    el9119.press_key(power)
    got = [chip[0x27].read(1)[0] for _ in range(3)]
    check(before == 0 and got == [power | 0x40, power & ~0x40, power & ~0x40] and el9119.master_key_reads == 4 and power | 0x40 == 0x77,
          f"and its key reads answer the power button once, then released: {[hex(g) for g in got]}")
    TM1650Slave.detach(box)
    check(box.i2c_devices == {0x33: "the demodulator"}, "taken off the bus again, the other slaves stay")

    # Lemontree EuP MCU 38-byte PT6311 8-character 14-segment VFD frames (Opticum HD X7 Combo)
    from lemontree_decoder import LemontreeDecoder
    lt = LemontreeDecoder(log_handler=lambda m: None)
    lt._handle_command(bytes.fromhex(
        "33220400c000c100c300c400c674c772c911ca78cc11cd78cf44d022d200d300d500d600c121"))
    check(lt.get_display_text() == "  BOOT  " and lt.digits == [0x7C, 0x3F, 0x3F, 0x78],
          f"Lemontree PT6311 VFD bootloader frame decodes '  BOOT  ' ({lt.get_display_text()!r}, digits={lt.digits})")
    lt._handle_command(bytes.fromhex(
        "33220400c000c100c300c400c600c700c911ca78cc53cd19cf00d000d200d300d500d6004136"))
    check(lt.get_display_text() == "   ON   " and lt.digits == [0x00, 0x3F, 0x37, 0x00],
          f"Lemontree PT6311 VFD application frame decodes '   ON   ' ({lt.get_display_text()!r}, digits={lt.digits})")

    print("[PASS] TM1650 key scan" if ok else "[FAIL] TM1650 key scan")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
