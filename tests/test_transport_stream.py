"""
Unit test (fast): the transport stream the demultiplexer model feeds a locked
channel (transport_stream.py, ali/dmx_m36.py).  Checks the table builders -- the
MPEG-2 CRC-32, the section lengths, the TS packetisation with continuity
counters -- and the demultiplexer register model on a booted-but-not-run
dump.bin: the filter RAM write port (mask / value as the driver's
dmx_set_pid writes them), the united ring (base, length, threshold), the
write pointer the firmware reads, the threshold interrupt on line 7 and its
read-to-clear status, and that the feed stops when the ring is full.  Then a
signal on one frequency (set_signal(frequencies=...)): the demodulator's lock
bits and the stream only while the MxL603 model is tuned there.  The filters as
the M3821's driver and as the M3105's set them, and which channel the M3105's
asks for.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules
import datetime
import struct

import transport_stream as ts
import tuners
from simulator import AliMipsSimulator

ok = True


def check(cond, msg):
    global ok
    print(("  [PASS] " if cond else "  [FAIL] ") + msg)
    ok &= bool(cond)


print("=== Unit test: transport stream tables and the demultiplexer model ===")
check(ts.crc32_mpeg2(b"123456789") == 0x0376E6E7, "CRC-32/MPEG-2 check value of '123456789' is 0x0376E6E7")
check(ts.mjd(datetime.date(2026, 10, 10)) == 61323, "MJD of 2026-10-10 is 61323")
mux = ts.Mux(clock=datetime.datetime(2026, 10, 10, 12, 34, 56))
for pid in sorted(mux.known_pids()):
    for sec in mux.sections_for(pid):
        length = struct.unpack(">H", sec[1:3])[0] & 0xFFF
        check(len(sec) == 3 + length, f"PID 0x{pid:04X} table 0x{sec[0]:02X}: section_length {length} matches ({len(sec)} bytes)")
        if sec[0] != ts.TID_TDT:
            check(ts.crc32_mpeg2(sec) == 0, f"PID 0x{pid:04X} table 0x{sec[0]:02X}: the CRC-32 checks")
pat = mux.sections_for(ts.PID_PAT)[0]
check(pat[8:12] == b"\x01\x01\xe1\x00", "the PAT lists programme 0x0101 on PMT PID 0x0100")
tdt = mux.sections_for(ts.PID_TDT)[0]
check(tdt[3:8] == bytes([61323 >> 8, 61323 & 0xFF, 0x12, 0x34, 0x56]), "the TDT carries 2026-10-10 12:34:56 as MJD + BCD")
packets, counter = ts.ts_packets(0x0100, b"\x02" * 300, 5)
check(len(packets) == 2 and all(len(p) == 188 for p in packets), "a 300-byte section takes two 188-byte packets")
check(packets[0][:4] == bytes([0x47, 0x41, 0x00, 0x15]) and packets[0][4] == 0 and packets[1][3] == 0x16 and counter == 7,
      "payload_unit_start and pointer_field 0 on the first packet, continuity counters 5, 6")
check(packets[1][-1] == 0xFF, "the last packet is padded with 0xFF")

# the channel database of dump.bin
image = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dumps", "dump.bin"), "rb").read()
rec = ts.channel_by_pmt_pid(image, 0x0321)
check(rec is not None and rec[0] == 0x001A and rec[1] == 0x0322 and rec[2].startswith("Polsat Sport New"),
      f"dump.bin's channel on PMT PID 0x0321 is programme 0x1A \"Polsat Sport News\", video 0x322 ({rec})")
rec = ts.channel_by_pmt_pid(image, 0x06A5)
check(rec is not None and rec[0] == 0x0011 and rec[2].startswith("TVP Opol"), f"PMT PID 0x06A5 is programme 0x11 \"TVP Opole\" ({rec})")
check(ts.channel_by_pmt_pid(image, 0x1234) is None, "an unknown PMT PID has no record")

# the register model, on a loaded dump.bin (nothing is run)
logs = []
sim = AliMipsSimulator(log_handler=lambda m: logs.append(m) if m.startswith("[DMX]") else None)
sim.setSPIDump(False)
sim.setI2CDump(False)
sim.setUartHandler(lambda c: None)
sim.loadFile("dump.bin")
dmx = sim.attach_mux(mux)
check(dmx is not None and dmx.base == 0x22000 and dmx.line == 7, "the M3801 family has DMX0 at 0xB8022000 on line 7")
base = 0xB8000000 + dmx.base
mu = sim.mu


def guest_write(addr, data):
    """A guest store: the model's write hooks, then the memory (the device
    window runs a write hook before the store lands)."""
    for h in sim._mmio_wr.get(addr & 0xFFFFFF, []):
        h(mu, 0, addr, len(data), int.from_bytes(data, 'little'), None)
    mu.mem_write(addr, data)


def guest_read(addr, n):
    for h in sim._mmio_rd.get(addr & 0xFFFFFF, []):
        h(mu, 0, addr, n, 0, None)
    return int.from_bytes(mu.mem_read(addr, n), 'little')


for index, pid in ((3, ts.PID_PAT), (5, 0x0100), (7, ts.PID_SDT)):      # as dmx_set_pid programs a filter
    mu.mem_write(base + 0x64, bytes([0x1F, 0xFF, 0, 0, 0, 0, 0, 0]))
    mu.mem_write(base + 0x60, bytes([index]))
    guest_write(base + 0x62, bytes([2]))
    mu.mem_write(base + 0x64, bytes([pid >> 8, pid & 0xFF, 0, 0, 0, 0, 0, 0]))
    mu.mem_write(base + 0x60, bytes([0x40 | index]))
    guest_write(base + 0x62, bytes([2]))
check(mu.mem_read(base + 0x62, 1)[0] == 2 and guest_read(base + 0x62, 1) == 0,
      "a filter RAM write completes at once: the go bit reads back clear")
guest_write(base + 0x03, bytes([1]))
check(guest_read(base + 0x03, 1) == 0 and any(m.startswith("[DMX] reset") for m in logs), "the reset bit (+03) reads back clear")
check(dmx.filter_pid(5) == 0x0100 and dmx.filter_pid(3) == 0, "the filters' PIDs are read back from mask and value")
mu.mem_write(base + 0x40, bytes([0xA8]))                                 # filters 3, 5, 7 enabled
mu.mem_write(base + 0xB2, bytes([1]))                                    # united ring at physical 0x500000
mu.mem_write(base + 0xB0, bytes([0]))
mu.mem_write(base + 0xC0, (0x03A00000).to_bytes(4, 'little'))      # the whole address, as the Comsat writes it
mu.mem_write(base + 0x140, (4096).to_bytes(2, 'little'))
mu.mem_write(base + 0x142, (0x50).to_bytes(2, 'little'))
mu.mem_write(base + 0x300, (1).to_bytes(4, 'little'))                    # threshold interrupt of channel 0
mu.mem_write(base + 0x00, bytes([0x20]))                                 # enable
check(dmx.enabled() and dmx.united() and dmx.ring_base() == 0x03A00000 and dmx.ring_length() == 4096,
      f"enabled, united ring at 0x{dmx.ring_base():X} of {dmx.ring_length()} packets")
check(set(dmx.enabled_pids()) == {0, 0x100, 0x11}, "the enabled filters are on PIDs 0x0000, 0x0100, 0x0011")
dmx.service()
check(dmx.write_ptr[0] == 3 and guest_read(base + 0x1C0, 2) == 3, "one repetition of each PID: the write pointer reads 3")
first = bytes(mu.mem_read(0xA0000000 + 0x03A00000, 188))
check(first[:5] == bytes([0x47, 0x40, 0x00, 0x10, 0x00]) and first[5:8] == pat[:3], "the ring's first packet carries the PAT")
check(not sim._ic_lines & (1 << 7), "below the threshold no interrupt is raised")
sim._vt_accum += 10
for _ in range(100):
    dmx.service()
    sim._vt_accum += 0.1
check(dmx.write_ptr[0] >= 0x50 and bool(sim._ic_lines & (1 << 7)) and dmx.status == 1,
      f"after 10 s the ring holds {dmx.write_ptr[0]} packets: the threshold interrupt is up on line 7")
check(guest_read(base + 0x310, 4) == 1 and dmx.status == 0 and not sim._ic_lines & (1 << 7),
      "reading the status (+310) returns bit 0 and clears it, dropping the line")
guest_write(base + 0x1C2, dmx.write_ptr[0].to_bytes(2, 'little'))      # the driver consumed everything
sim._vt_accum += 1
written = dmx.packets_written
dmx.service()
check(dmx.packets_written == written + 3, "with the ring consumed the next due repetition goes in (3 packets)")
mu.mem_write(base + 0x140, (8).to_bytes(2, 'little'))                    # a tiny ring: 8 packets
dmx.write_ptr[0] = 5
guest_write(base + 0x1C2, (6).to_bytes(2, 'little'))                     # only 0 packets free (rd - wr - 1)
sim._vt_accum += 1
written = dmx.packets_written
dmx.service()
check(dmx.packets_written == written, "a full ring takes nothing (the firmware is behind)")
check(any("filter 5 value" in m for m in logs) and any("feeding PID 0x0000" in m for m in logs), "the model logs its filters and feeds")

# a signal on one frequency only (set_signal(frequencies=...)): the demodulator reports lock, and
# the stream flows, while the tuner model is tuned there -- a channel search finds that channel only
mu.mem_write(base + 0x140, (4096).to_bytes(2, 'little'))
guest_write(base + 0x1C2, dmx.write_ptr[0].to_bytes(2, 'little'))      # the ring consumed
tuner, demod = sim.set_signal(True, frequencies=[578_000_000])
lock = 0xB803E01D                                                        # get_lock(): bits 5 / 6
tuner.write(bytes([0x0F, 0x22, 0x10, 0x80, 0x11, 0x76]))                 # the MxL603 on 474 MHz (UHF 21)
sim._vt_accum += 1
written = dmx.packets_written
dmx.service()
check(not sim.tuned_to_signal() and guest_read(lock, 1) & 0x60 == 0 and dmx.packets_written == written,
      f"signal on 578 MHz, tuner on {tuners.describe(tuner)}: no lock, no packets")
tuner.write(bytes([0x10, 0x80, 0x11, 0x90]))                             # 578 MHz (UHF 34): 0x9080 / 64
sim._vt_accum += 1
dmx.service()
check(sim.tuned_to_signal() and guest_read(lock, 1) & 0x60 == 0x60 and dmx.packets_written > written,
      f"tuner on {tuners.describe(tuner)}: the demodulator reports lock and the stream flows")
sim.set_signal(True)
tuner.write(bytes([0x10, 0x80, 0x11, 0x76]))
check(sim.tuned_to_signal() and guest_read(lock, 1) & 0x60 == 0x60, "set_signal(True) without frequencies: a signal everywhere again")

# the M3821's driver (the R265 Lite's) writes each PID filter as one entry: +60 = the filter's
# number with the type bits 0, +64 = the PID's two header bytes, no mask
m21 = AliMipsSimulator(log_handler=lambda m: None)
m21.setSPIDump(False)
m21.setUartHandler(lambda c: None)
m21.loadFile("Opticum Blue R265 Lite/T2GEN265_1.1.5-2022-08-01.abs")
d21 = m21.chip.dmx
check(d21 is not None and d21.base == 0x22000 and d21.pid_entries, "the M3821 family has DMX0 at 0xB8022000, with PID entries")
b21 = 0xB8000000 + d21.base
for index, pid in ((0, ts.PID_PAT), (1, ts.PID_SDT)):
    m21.mu.mem_write(b21 + 0x64, bytes([pid >> 8, pid & 0xFF, 0, 0, 0, 0, 0, 0]))
    m21.mu.mem_write(b21 + 0x60, bytes([index]))
    for h in m21._mmio_wr.get((b21 + 0x62) & 0xFFFFFF, []):
        h(m21.mu, 0, b21 + 0x62, 1, 2, None)
check(d21.filter_pid(0) == ts.PID_PAT and d21.filter_pid(1) == ts.PID_SDT,
      "an M3821 filter entry is its PID: filters 0 / 1 on the PAT / SDT")

# the M3105's two (the Echolink EL-9119's): the same block at 0xB8005000 / 0xB8006000 with its filters' enable bits at
# +60 and the filter RAM's port at +70, whose entries have a five-bit number; no interrupt.  Its driver sets the PMT's
# filter after the elementary streams' and before the PAT's
el9119 = "ECHOLINK EL-9119/M3105D_REV2.0B (2013-03-30).bin"
m05 = AliMipsSimulator(log_handler=lambda m: None)
m05.setSPIDump(False)
m05.setUartHandler(lambda c: None)
m05.loadFile(el9119)
d05 = m05.attach_mux(ts.Mux())
check([d.base for d in m05.chip.demultiplexers] == [0x5000, 0x6000] and d05 is m05.chip.demultiplexers[0] and d05.line is None,
      "the M3105 has two demultiplexers, at 0xB8005000 and 0xB8006000, without an interrupt line")
b05 = 0xB8000000 + d05.base


def m3105_filter(index, pid):
    """One PID filter as the M3105's driver sets it: mask, then value."""
    for kind, data in ((0x00, bytes([0x1F, 0xFF, 0, 0, 0, 0, 0, 0])), (0x20, bytes([pid >> 8, pid & 0xFF, 0, 0, 0, 0, 0, 0]))):
        m05.mu.mem_write(b05 + 0x74, data)
        m05.mu.mem_write(b05 + 0x70, bytes([kind | index]))
        for h in m05._mmio_wr.get((b05 + 0x72) & 0xFFFFFF, []):
            h(m05.mu, 0, b05 + 0x72, 1, 2, None)


m05.mu.mem_write(b05 + 0x60, (1 << 31 | 1 << 17 | 1).to_bytes(4, "little"))
for index, pid in ((31, 0x0123), (17, ts.PID_SDT), (0, ts.PID_PAT)):
    m3105_filter(index, pid)
check(d05.enabled_pids() == {0x0123: 31, ts.PID_SDT: 17, ts.PID_PAT: 0},
      f"its filters 31, 17 and 0 are read back, enabled ({ {hex(p): i for p, i in d05.enabled_pids().items()} })")
# a channel change: its database has two channels with programme 2 and a PMT on PID 0x3EA (two satellites'); the streams
# filtered along with it tell which one is wanted.  When the driver sets the PMT's filter again later -- alone, with the
# sound's, or with other tables' (the EIT's 0x12, 0x23) -- the channel stays
m05.poke(0x80400000, bytes([0xFF, 0, 0, 0xFF, 0xFF]).ljust(16, b"\0") + bytes([0x02, 0, 0, 0, 2]))       # (its section filter)
for video, audio, name in ((0x0069, 0x006A, "Khyber News"), (0x0258, 0x0259, "Paigham TV Pashto")):
    for pid in (video, audio, 0x03EA, ts.PID_PAT):
        m3105_filter(4, pid)
    service = d05.mux.services[0]
    check((service.name, service.service_id, service.pmt_pid, service.video_pid) == (name, 2, 0x03EA, video),
          f"filters on 0x{video:04X}, 0x{audio:04X}, the PMT's 0x03EA, then the PAT: the multiplex carries {service.name}")
    adapted = service.name, service.pmt_pid, service.video_pid, service.audio_pid
    for again in ((0x03EA,), (service.audio_pid, 0x03EA), (ts.PID_EIT, 0x03EA), (0x0023, ts.PID_EIT, 0x03EA)):
        for pid in (*again, ts.PID_PAT):
            m3105_filter(4, pid)
        service = d05.mux.services[0]
        check((service.name, service.pmt_pid, service.video_pid, service.audio_pid) == adapted,
              f"filters on {', '.join(f'0x{p:04X}' for p in again)}, then the PAT: still {service.name}")
m05.poke(0x80400014, b"\x09")
for pid in (0x0069, 0x006A, 0x03EA, ts.PID_PAT):
    m3105_filter(4, pid)
service = d05.mux.services[0]
check(d05._program_number_wanted() == 9 and (service.name, service.service_id, service.video_pid) == ("Khyber News", 2, 0x0069),
      f"the streams count for more than another channel's programme number (9) found in RAM: {service.name}, programme {service.service_id}")
image05 = bytes(m05.rom_image[:0x200000])
got = [ts.channel_by_pmt_pid(image05, 0x03EA, *more) for more in ((2, (0x0069,)), (2, (0x0258, 0x0069)), (9,))]
check([r and r[2] for r in got][0] == "Khyber News" and got[1] is not None and got[2] is None,
      f"channel_by_pmt_pid takes the programme number and the streams filtered with the PMT ({got})")
m05.loadFile("dump.bin")
check(not [h for table in (m05._mmio_rd, m05._mmio_wr) for hs in table.values() for h in hs if getattr(h, "__self__", None) is d05]
      and d05.service not in m05.slice_services, "with dump.bin loaded after it they are off the bus")

# Rich DVB broadcast streams: EIT schedule (0x50) and PES streams (audio, teletext, subtitles)
eit_secs = mux.sections_for(ts.PID_EIT)
check(len(eit_secs) == 3 and eit_secs[0][0] == ts.TID_EIT_PF and eit_secs[2][0] == ts.TID_EIT_SCHED,
      "PID 0x0012 carries both EIT present/following (0x4E x2) and EIT schedule (0x50)")
rich_svc = ts.Service(
    service_id=0x0101,
    name="AliSimulator HD",
    pmt_pid=0x0100,
    video_pid=0x0101,
    audio_pid=0x0102,
    teletext_pid=0x0104,
    subtitle_pid=0x0105,
)
rich_mux = ts.Mux(services=(rich_svc,), clock=datetime.datetime(2026, 10, 10, 12, 34, 56))
pmt_sec = rich_mux.sections_for(0x0100)[0]
check(b"\x06\xe1\x04\xf0\x07\x56\x05pol\x09\x00" in pmt_sec and b"\x06\xe1\x05\xf0\x0a\x59\x08pol\x10\x00\x01\x00\x01" in pmt_sec,
      "PMT with teletext_pid and subtitle_pid carries DVB Teletext (0x56) and Subtitling (0x59) descriptors")
aud_pes = rich_mux.pes_for(0x0102)
ttx_pes = rich_mux.pes_for(0x0104)
sub_pes = rich_mux.pes_for(0x0105)
check(aud_pes[:4] == b"\x00\x00\x01\xc0" and ttx_pes[:4] == b"\x00\x00\x01\xbd" and sub_pes[:4] == b"\x00\x00\x01\xbd",
      "PES builders produce MPEG-1 Layer II audio (0xC0), VBI Teletext (0xBD), and DVB Subtitle (0xBD) packets")
aud_pkts = rich_mux.packets_for(0x0102)
check(len(aud_pkts) >= 1 and aud_pkts[0][:4] == bytes([0x47, 0x41, 0x02, 0x10]) and aud_pkts[0][4:8] == b"\x00\x00\x01\xc0",
      "PES TS packetisation starts directly with 00 00 01 stream_id (no section pointer_field)")

# DVB-S2 (S3501 / M3503 InternalDemod) and DVB-T2 (ATBM7812) lock & I2C repeater gate
import demods
s3501 = demods.S3501()
s3501.set_signal(True)
s3501.write(bytes([0x04]))
check(s3501.locked() and s3501.read(1)[0] == 0x3F, "S3501 DVB-S2 demodulator reports lock (reg 0x04 == 0x3F)")
s3501.write(bytes([0x6C]))
check(int.from_bytes(s3501.read(3), "little") == 27500, "S3501 reports 27500 kSym/s symbol rate at 0x6C..0x6E")

atbm = demods.ATBM7812()
tuner_sub = tuners.MxL603()
atbm.tuner = tuner_sub
atbm.set_signal(True)
atbm.write(bytes([0x00, 0x00]))
check(atbm.read(1)[0] == 0xA8, "ATBM7812 chip ID at (0x00, 0x00) is 0xA8")
atbm.write(bytes([0x88, 0x6C]))
check(atbm.read(1)[0] == 0x01, "ATBM7812 system mode at (0x88, 0x6C) reports DVB-T2 (1)")
atbm.write(bytes([0x17, 0xB7]))
check(atbm.read(1)[0] == 0x05, "ATBM7812 T2 lock FSM at (0x17, 0xB7) reports state 5 (locked)")
atbm.write(bytes([0x01, 0x03, 0x01]))
check(atbm.gate_open and atbm.forward_write(bytes([0x0F, 0x22, 0x10, 0x80, 0x11, 0x90])),
      "ATBM7812 I2C repeater gate (0x01, 0x03)=1 opens and forwards downstream tuner writes")
atbm.write(bytes([0x01, 0x03, 0x00]))
check(not atbm.gate_open and not atbm.forward_write(bytes([0x00, 0x00])),
      "ATBM7812 I2C repeater gate (0x01, 0x03)=0 closes downstream forwarding")

# Smart Card Reader (SMC at 0xB8018800, ISO 7816-3 T=0 Conax 0x0B00 card)
smc_base = 0xB8018800
check(guest_read(smc_base + 0x08, 1) & 0x80 == 0, "before attach_smart_card(), SMC ICCSR bit 7 (card inserted) is 0")
smc = sim.attach_smart_card(True)
check(guest_read(smc_base + 0x08, 1) & 0x80 == 0x80, "after attach_smart_card(), SMC ICCSR bit 7 (card inserted) is 1")
guest_write(smc_base + 0x02, bytes([0xE0]))                 # FIFO_CTRL: flush RX/TX
guest_write(smc_base + 0x01, bytes([0x72]))                 # SCR_CTRL: enable + warm reset -> queues Conax ATR
atr_len = guest_read(smc_base + 0x14, 1)
atr_bytes = bytes(guest_read(smc_base + 0x0A, 1) for _ in range(atr_len))
check(atr_bytes == smc.CONAX_ATR, f"SMC warm reset delivers Conax ATR ({atr_bytes.hex(' ').upper()})")
for b in b"\xFF\x10\x94\x7B":                               # PPS request
    guest_write(smc_base + 0x0B, bytes([b]))
pps_len = guest_read(smc_base + 0x14, 1)
pps_resp = bytes(guest_read(smc_base + 0x0A, 1) for _ in range(pps_len))
check(pps_resp == b"\xFF\x10\x94\x7B", "SMC card echoes 4-byte PPS negotiation (FF 10 94 7B)")
for b in b"\xDD\x26\x00\x00\x03\x10\x01\x01":               # Conax CASS_VER / init APDU
    guest_write(smc_base + 0x0B, bytes([b]))
apdu_len = guest_read(smc_base + 0x14, 1)
apdu_resp = bytes(guest_read(smc_base + 0x0A, 1) for _ in range(apdu_len))
check(apdu_resp[0] == 0x26 and apdu_resp[-2:] == b"\x98\x08",
      f"Conax init APDU returns procedure byte 0x26 and SW 98 08 (8 bytes available)")

# MPEG-2 Video Engine slice decoding & video background compositing
from ali import video_m36
slices = video_m36.encode_dc_iframe_slices([[80, 200], [160, 40]], cb_mb=96, cr_mb=176)
decoded = video_m36.decode_mpeg2_slices(slices, 2, 2)
check(decoded is not None and decoded.shape == (32, 32, 3) and int(decoded[0, 16, 0]) > int(decoded[0, 0, 0]),
      f"encode_dc_iframe_slices / decode_mpeg2_slices round-trips 2x2 macroblocks to {decoded.shape} RGB")
m36 = AliMipsSimulator(log_handler=lambda m: None)
m36.setSPIDump(False)
m36.setUartHandler(lambda c: None)
m36.loadFile("URZ0083_v1.1.2.abs")
ve = m36.chip.video_engine
buf_phys = 0x00500000
m36.mu.mem_write(0x80000000 | buf_phys, slices)
m36.poke(0xB8004208, struct.pack("<I", (2 << 8) | 2))       # VE_SIZE_MB: 2x2 macroblocks (32x32)
m36.poke(0xB8004224, struct.pack("<I", buf_phys))           # VE_BUFFER
m36.poke(0xB8004228, struct.pack("<I", 0))                  # VE_VLD_BITS
m36.poke(0xB800422C, struct.pack("<I", len(slices) * 8))    # VE_VLD_AVAIL
for h in m36._mmio_wr.get(0x4214, []):
    h(m36.mu, 0, 0xB8004214, 4, 1, None)
check(ve.last_picture is not None and ve.last_picture["width"] == 32 and ve.last_picture["slice_count"] == 2,
      f"VideoEngine records last_picture metadata ({ve.last_picture['width']}x{ve.last_picture['height']}, {ve.last_picture['slice_count']} slices)")
comp_rgb = m36.capture_screen(screen=(32, 32), include_video=True)
check(comp_rgb.shape == (32, 32, 3) and int(comp_rgb.max()) > 100,
      "capture_screen(include_video=True) composites over the decoded MPEG-2 video frame")

print(f"\n[{'PASS' if ok else 'FAIL'}] transport stream and demultiplexer model")
sys.exit(0 if ok else 1)
