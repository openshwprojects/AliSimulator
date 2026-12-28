# AliSimulator

An emulator of ALi set-top-box firmware -- and, on platforms of their own, MStar's (the MSD7818 "Kronus" of the Comsat TE 2040, the MSD7T01 "Kriti"), Montage's (the M88CS600x "Sonata" of the Icone i1515HD, the older "Warriors" of the Samtel HS1024-3001) and Sunplus' (the SPHE1506 of the Echolink Zipper 2000) -- (MIPS32 + MIPS16e, Unicorn or the project's own C++ core): it boots a flash dump or an official update image, runs the box's application, draws its OSD through models of the graphics engine and display layers, and lets you drive it with a virtual remote, the front-panel keys and the firmware's UART console. The general introduction -- what is emulated and how (display, front panel, remote, tests, the C++ engine) -- is the article at https://www.elektroda.pl/rtvforum/topic4186501.html (Polish). The self-test report with a screenshot of every supported box is published at https://openshwprojects.github.io/AliSimulator/ after every push.

Quick start: `pip install unicorn capstone numpy pillow`, then `python src/tv_gui.py dump_maciej.bin` (the TV window: pick any image from the toolbar), `python src/gui_simulator.py` (the debugger) or `python run_all_tests.py [--slow] [--engine cpp]` (the tests; `--slow` adds the screen regressions). The C++ engine builds with `cpp\build.bat` (MSVC) or `sh cpp/build.sh` (g++) and is selected with `ALISIM_ENGINE=cpp`. The images and their sidecar JSON files (chip, tuner, panel pins, IR coding, where the image came from) are in `dumps/`, one row per image in `dumps/README.md`; the detailed developer notes that used to be this README are in `docs/development_notes.md`..

For building a small C application for `dump_maciej.bin`, preserving its factory bootloader, and testing repeated UART updates, see [the Maciej bootloader workflow](docs/maciej_bootloader.md). The v4 demo built on it (a command line, the TV picture, the front panel, the remote, USB, the network and the players) is its own repository now, AliApp, with an online build of the full flash image and the USB upgrade file; its released images stay in `firmware/maciej_app/bin/` here, booted and checked by the emulator tests. [The bootloader flash survey](docs/bootloader_flash_survey.md) runs the same UART flash procedure on every image in the emulator.

## Supported chips

| Chip | Module | Chip ID | Receivers | Images | Second CPU (SEE) |
|---|---|---|---|---|---|
| ALi M3801 / M3612 / M3618 (the silicon reports itself as S3811) | `src/chips/m3801.py` | 0x3811 | DVB-T HD, DVB-C HD, DVB-S2 HD and DVB-S2 + DVB-T2/C combo | 20 (+ the SDK test program `ali_sdk.bin`) | no |
| ALi M3601A / M3601E / M3601S / M3602 / M3606 (the M36xx family) | `src/chips/m3602.py` | 0x3602 (M3602), 0x3603 (M3601 / M3606) | DVB-T, DVB-C and DVB-S2 HD | 78 | M3601A / M3606 / S3606H: yes (the `seecode` chunk) |
| ALi M3503 / M3510 / M3511 / M3515 / M3516A / M3516C / M3516F | `src/chips/m3503.py` | 0x3503 (0x35030001 rev B on M3510B / M3511 / M3515 / M3516) | DVB-S2 HD and DVB-S2 + DVB-T2/C combo (128 / 256 MB DDR3) | 32 | ESR-250, Startrack 5900HD, S14010, SR-2070HD, Nate 666HD, Fortec Star 555HD Plus / 2200HD, S-HN4801, Stargold SG-1700HD, Tiger 7110 Plus, Starmax 3000 Spark, Neosat NS-8100, Vizio 999HD: no; the others: yes |
| ALi C3503C / C3503D / C3507 (M3510C / M3510D / M3507) | `src/chips/c3503.py` | 0x3503 (0x3503C000 on C3503C, 0x3503D000 on C3503D), 0x3507 (C3507) | DVB-S2 HD | 11 | no |
| ALi C3505 (M3521A / M3526A / M3529A / M3529F / M3626A / M3712A / M3716A) | `src/chips/c3505.py` | 0x3505 | DVB-S2, DVB-T2/C and DVB-C HD with HEVC (128 / 256 MB DDR3) | 42 | yes |
| ALi S3922 (M3922 / M2661A / M2662A / M3759A) | `src/chips/s3922.py` | 0x3922 | DVB-S2X and DVB-S2X + DVB-T2/C with HEVC, most of them 4K (512 MB DDR) | 13 | an ARM core that only starts the MIPS CPU |
| ALi M3821 / M3821A / M3822P | `src/chips/m3821.py` | 0x3821 | DVB-T2/C HD with HEVC | 7 | M3821A: yes; M3821 / M3822P: yes or no |
| ALi M3329 / M3329C / M3329E, M3328 / M3328F / M3328G and M3105D (M3327 platform) | `src/chips/m3329.py` | 0x3329 (0x3101 on M3329C / M3101C and M3105D, 0x3327 on M3328G) | DVB-S SD (2005-2014), DVB-S2 MPEG-4 SD on the M3105 / M3105D (2012-2014) | 22 | no |
| MStar MSD7818 and MSD7816 "Kronus" (K1), not ALi chips | `src/chips/msd7818.py` on the MStar platform (`src/platforms.py`, `src/mstar/`) | - | DVB-T HD, DVB-S2 HD (MSD7816, the Newmax NM-771) | 25 | no |
| MStar MSD7T01 "Kriti", not an ALi chip either | `src/chips/msd7t01.py` on the same platform | - | DVB-T2 HD | 1 | no |
| Montage M88CS6001 to 6006 "Sonata", not ALi chips | `src/chips/sonata.py` on the Montage platform (`src/platforms.py`, `src/montage/`) | - | DVB-S2 HD | 8 | no SEE; a second MIPS core decodes sound and picture ("AV CPU") |
| Montage "Warriors", the generation before | `src/chips/warriors.py` on the same platform | - | DVB-S2 HD | 2 | the same two cores; another 2D engine, the demodulator outside the chip |
| Sunplus SPHE1506 (1506C, 1506F and their like), not ALi chips | `src/chips/sphe1506.py` on the Sunplus platform (`src/platforms.py`, `src/sunplus/`) | - | DVB-S2 HD | 4 | no SEE; a 65C02 looks after the remote, the front panel and standby ("IOP") |

Every family boots its bootloader and application, draws its first OSD screen and answers the remote in the test suite; the per-box details are in the last table. Two MIPS images stop at their bootloader because their main code is encrypted for an external board security chip that is not modelled: the Ferguson Ariva 52E (I2C 0x62, `run_dump_a52e_security_ic.py`) and the Echolink EL-700 FTA (an 8051 security MCU over UART2 at 0xB8001400 supplying XTEA keys, `run_dump_el700_security_mcu.py`). The S3922 boxes start on an ARM core, whose small loader the simulator stands in for; their bootloader and application are MIPS32 code. The Amikos among them (HD9265+, Mini 4K) draw their hardware check's message and stay there, because a firmware file holds no box's serial number; the GTMedia V8 UHD draws its Factory Test Page and answers the remote. The M3329 boards boot from either parallel NOR or SPI flash and draw their OSD with the CPU (`OSD_M3327C`, or `GeM3602` at 0xB800E000 on the M3329E 7300 PVR); the four M3328 boxes (Startrack SR-140 plus and M3328F, Skystar 1500 super plus, Neosat NEO 2015 FTA) have the 2005 M3329 board's bootloader and 2008-2010 builds of its application, and say "M3328C" on their console, because the revisions the application calls "M3328F" are those whose bootloader calls the chip's boot ROM first, which no dump holds; the eight M3105 / M3105D boxes (Echolink EL-9119, EL-9119 HDMI, EL-999 Ultra Plus and EL-9111 Gold, Samtel 7000 Galaxy, Echostar ES-9090, Galaxy 1000HD, Startrack SR-150) are MPEG-4 receivers whose firmware is built on the later chips' SDK 4.0, with an OSD of 64-byte region headers, hardware I2C masters and the M36xx's demultiplexer: seven show their channels, and three of them find them in a test signal; the Startrack stops where its application starts, because it waits for the answer of its maker's copy-protection chip, which is not in the dump and not modelled (`run_dump_sr150_board_check.py`); the T750i and newer C3505 / M3821A firmwares drive the display engine through register lists in RAM; the Ariva T50 draws with the M3602's own graphics engine (`src/ali/ge_m3602.py`); everything else draws through the GE at 0xB800A000 (`src/ali/ge_m36f.py`) and the GMA display layers (`src/ali/gma_capture.py`). The ALi chips' device models are in `src/ali/`; the chips on the boards around the SoC (front panels, tuners, demodulators, flash parts) are beside it in `src/`. The MStar chip runs on its own platform (`src/platforms.py`): the same cores, time model, idle skipping, tests and GUIs, with MStar's memory map (the RIU register bus at 0x1F000000, the serial flash at 0x1FC00000 and through the XIU at 0x14000000) and its devices in `src/mstar/` -- the PM ISP flash controller, the GE 2D engine, the banked GOP display planes (the capture is the 1920x1080 HD output), the interrupt controller (IRQ on IP2, FIQ on IP3), the IR receiver's hardware NEC decoder and the audio DSPs' start-up handshake; `loadFile` picks the platform from the image.  The Comsat TE 2040 runs its boot block, U-Boot 1.1.6 and its eCos application to the installation wizard, and the remote navigates it (`run_dump_te2040_capture_screen.py`). The other 21 MSD7818 images are the manufacturers' USB upgrade files (Wiwa, Korr, Ferguson Ariva T55 / T65, Not Only TV, Manta, Overmax, Maximum, jTab, Elpio), which the simulator loads as the flash their `spi_wrc` script writes (`src/mstar/upgrade.py`); each box's remote comes from its application's own key table. Eighteen draw their wizards and are navigated (six screen tests, and one for the four builds of 2011 that need the transport-stream processor, `run_dump_mstar_tsp_boxes.py`), the Fergusons draw their channel search, and the Manta stops before drawing: its U-Boot waits for its USB host.  The MSD7816 of the Samtel ST999, a satellite receiver, is the same Kronus with an MSB1310 demodulator and an AV2012 tuner on the hardware I2C master (`src/mstar/iic.py`): it draws its channel banner, menus and channel list and answers its remote (`run_dump_samtel_st999_capture_screen.py`). The MSD7T01 of the Stargold SG-3050T2 is the Kronus's DVB-T2 successor: its U-Boot reads the application with a DMA of its own (`src/mstar/bdma.py`), and it draws its Russian menus, channel list and banners, takes the remote's keys and its front panel's (`run_dump_sg3050t2_capture_screen.py`). The Montage "Sonata" of eight satellite receivers sold in Pakistan has a platform of its own as well: DDR at 0, the serial flash at 0x10000000 and the registers from 0x1FD00000, two MIPS cores on the same memory, and in `src/montage/` its 2D engine, display planes, interrupt controller and timers, mailboxes between the cores, serial flash and I2C masters, infrared receiver, front-panel controller and standby CPU. The Icone i1515HD, the OK Sony make.believe and the boards HMS050S0-B and HMS051S draw their menus and lists, take the keys of the remote and of the front panel and go into and out of standby; the Tiger O5 HD, the Galaxy HS1071, the Samtel 7100 HD and the HMS050S2-C with the software M2.89 draw the dialog "Error 001" and stay there, because their program asks the chip's one-time-programmable memory for its maker's value, which no flash dump holds (`run_dump_montage_boxes_error001.py`; the others: `run_dump_montage_boxes.py`). The Samtel HS1024-3001 has the chip before the Sonata, the "Warriors", which shares most of these devices but draws with another 2D engine (`src/montage/gpe_warriors.py`): it draws its menus, takes the keys of its remote and its front panel, and POWER switches it off and on (the same test). The suite runs on the C++ core (`python run_all_tests.py --slow --jobs 4`); the Unicorn engine (`--engine unicorn`) takes about seven times longer and is kept for lockstep debugging of the core, not for the suite.

## Front-panel display chips

| Chip | Bus | Modelled |
|---|---|---|
| TM1650 | I2C bit-banged on two GPIOs (`src/tm1650_decoder.py`) | 4 digits in the TV window, brightness and on/off, the key matrix KI1-7 x DIG1-4 answered on SDA when a panel button is pressed |
| FD650K (TM1650-compatible) | the same; on the M3105D boards the application drives it through a hardware I2C master (`TM1650Slave`), on several C3503 boxes (S-HN49xx, Ariva 53) it is on port pins beside the GPIO banks (`src/ali/gpio_c3503.py`) | the same decoder with Ferguson's digit layout and 8-key map, the M3105D boards' with 7 keys |
| CH455 (TM1650-compatible) | the same | the same 4-digit display and key matrix protocol |
| HD2015 (TM1650-compatible) | the same | keys (3-button panel without soldered display) |
| Lemontree EuP MCU | I2C 0x28 bit-banged on two GPIOs (`src/lemontree_decoder.py`) | 8-byte CRC-16/XMODEM command frames, 4-digit / 8-char VFD text and front-panel key polling |
| TM1628-class | 3-wire: CLK, DIO, STB (`src/tm1628_decoder.py`) | 4 digits (7-segment, and the GTMedia V8 UHD's 16-segment ones), the key matrix KS1-10 x K1-2 |
| uPD16312 / PT6312-class | 3-wire | the same command set, 7-segment LED and 14-segment VFD digit wirings |
| PT6964 (TM1628-class) | 3-wire | the command set and the display RAM; the digits' segment wiring is not known |
| 74HC164 shift register + 4-digit LED | CLK, DATA + 4 digit strobes (`src/hc164_decoder.py`) | time-multiplexed 4-digit 7-segment scan decoded to stable display text; on the Startrack boards eight keys between the digit strobes and two scan pins |
| SMTM51 microcontroller (StarSat SR-X4000D) | the first serial port, 9600 baud (`src/panel_serial.py`) | 4 characters, the LED, seven buttons, the remote's receiver, which sits there, and the box's power switch |
| two shift registers + 4-digit LED (Newmax NM-771) | CLK, DATA and one key line on the MStar chip's pads (`src/shift_panel.py`) | 4 digits, eight keys |
| the Montage chip's own panel controller | registers at 0xBFED8000 (`src/montage/panel.py`, `SonataPanel` in `src/front_panel.py`) | 4 digits and up to eight keys the chip scans itself; or an FD650 on its serial side |
| the Sunplus chip's I/O processor | the mailbox of register group 8 (`src/sunplus/iop.py`, `ScannedPanel`) | an FD650 behind it, with the same decoder and up to eight keys; or 4 digits and one button that it scans itself |
| none | buttons straight on GPIO inputs (`src/gpio_keys.py`) | two buttons, modelled released |

Which chip and which pins a box has is in its sidecar (`device.panel`); `src/front_panel.py` builds the decoder for a dump from it.

## Tuners and demodulators

| Chip | What it is | Model (`src/tuners.py`, `src/demods.py`) |
|---|---|---|
| Rafael Micro R820T | DVB-T silicon tuner, I2C 0x1A | register file, filter and image-rejection calibration, PLL lock; bit-reversed status reads |
| Rafael Micro R836 / R840 / R850 | DVB-T2/C silicon tuner | 49 registers, both read protocols |
| Rafael Micro R858 | dual-path DVB-C silicon tuner, I2C 0x6A | dual-path register file, bit-reversed status reads, PLL lock |
| MaxLinear MxL603 / MxL608 | DVB-T/T2/C silicon tuner, I2C 0x60 / 0x63 | register protocol, lock status, tuned frequency and bandwidth decoded |
| MaxLinear MxL5007T | DVB-T silicon tuner | the same |
| MaxLinear MxL101SF | DVB-T tuner + demodulator in one chip | registers, lock |
| Airoha AV2011 / AV2012 | DVB-S2 silicon tuner, I2C 0x60 / 0x61 / 0x63 | PLL lock, the fractional-N divider decoded to a frequency |
| Silicon Labs Si2144 | DVB-T2/C silicon tuner | command / property protocol with its status bytes |
| ALi M3031 | DVB-S2 silicon tuner, I2C 0x20 | chip ID, lock |
| RDA Microelectronics RDA5815 / RDA5816 | DVB-S2 silicon tuner, I2C 0x60 / 0x0C | chip ID, lock, 24-bit / 32-bit fractional-N PLL decoded |
| ALi S3501-class DVB-S2 demodulator | the M36xx chips' and the M3105D boards' DVB-S2 demodulator on I2C 0x33 (sidecar `demodModel`); the same core sits inside the M3503 / C3505 at 0xB8028000 and the C3503 at 0xB804C000 | chip ID, lock and signal-quality registers |
| AltoBeam ATBM7812 | DVB-T2 demodulator with an I2C repeater to its tuner | chip ID, gateway, lock |
| Availink AVL6862 / AVL6762 | DVB-T2/C (and DVB-S2 on AVL6862) demodulator on SCB0, SCB3 (0xB8018D00) or bit-banged GPIO I2C, I2C 0x14 | 24-bit big-endian registers, FamilyID / ChipID, patch decompression, core ready word & command mailbox |
| Maxim MAX9670 | SCART switch, I2C 0x4A (sidecar `i2cChips`, `src/board_chips.py`) | registers; the GSR-GN410 does not start without it |
| on-chip demodulators | the M3801's DVB-T (NIM_S3811), the M3503's DVB-S2 (NIM_S3503), the M3821's DVB-T2, the M3712A / M3716A's DVB-C (NIM_S3281) | a lock the firmware sees once "Signal + TS" is on (`src/chips/base.py`) |

With "Signal + TS" on, the tuner reports a lock and the demultiplexer model (`src/ali/dmx_m36.py`) is fed a synthetic DVB transport stream from `src/transport_stream.py`, so channel scans find and store services.

## Tested devices

One row per box (169 boxes, 244 images; the SDK test program `ali_sdk.bin` is not listed). "Boots", "App runs" and "OSD drawn" are what the sidecar records for the box's images; "Remote", "UART console" and "Signal + TS" mean a test in `tests/` covers it on that box (a `-` there means not tested, not necessarily not working).

| Box | SoC | Front panel (GPIO) | Tuner | Images | Boots | App runs | OSD drawn | Remote | UART console | Signal + TS |
|---|---|---|---|---|---|---|---|---|---|---|
| Amiko CHD8270+ | M3516A / M3503 (256 MB, 16 MB flash) | CH455 (SCL 135, SDA 134) | DVB-T2/C + DVB-C | 1 | yes | yes | yes | - | - | - |
| Amiko Eco TC-200 | M3821A | CH455 (SCL 128, SDA 129) | internal DVB-T2/C | 1 | yes | yes | yes | - | - | - |
| Amiko HD8100 Series | M3601A / C3603 | CH455 (SCL 9, SDA 8) | AV2011 (S3501) | 1 | yes | yes | yes | - | - | - |
| Amiko HD8140 | M3612 / M3801 | CH455 (SCL 31, SDA 9) | DVB-T/C | 1 | yes | yes | yes | - | - | - |
| Amiko HD8140C SE | M3712A / C3505 | CH455 (SCL 107, SDA 108) | MxL603 | 1 | yes | yes | yes | - | - | - |
| Amiko HD8142 Twin-C | M3716A / C3505 | CH455 (SCL 107, SDA 108) | R858 | 1 | yes | yes | yes | - | - | - |
| Amiko HD8150 | M3511D / M3503 | CH455 (SCL 135, SDA 134) | AV2026 | 1 | yes | yes | yes | - | - | - |
| Amiko HD8155 | C3505 | CH455 (SCL 107, SDA 110) | internal DVB-S2 | 1 | yes | yes | yes | - | - | - |
| Amiko HD8200 Series | M3606B / C3603 | Lemontree EuP MCU (SCL 44, SDA 43) | AV2011 (S3501) | 1 | yes | yes | yes | - | - | - |
| Amiko HD8240 / GI Black Synaps | M3606B / C3603 | Lemontree EuP MCU (SCL 44, SDA 43) | AV2011 (S3501) | 1 | yes | yes | yes | - | - | - |
| Amiko HD8255+ | M3529A / C3505 (256 MB) | CH455 (SCL 107, SDA 108) | internal DVB-S2 | 1 | yes | yes | yes | - | - | - |
| Amiko HD8260+ | M3516A / M3503 (256 MB, 16 MB flash) | CH455 (SCL 135, SDA 134) | AV2012 + MxL608 (AVL6762) | 1 | yes | yes | yes | - | - | - |
| Amiko HD8265+ | C3505 (256 MB) | CH455 (SCL 107, SDA 108) | AV2012 + MxL608 (AVL6762) | 1 | yes | yes | yes | yes | - | - |
| Amiko HD8270+ | M3516A / M3503 (256 MB, 16 MB flash) | CH455 (SCL 135, SDA 134) | DVB-S2 + DVB-T2/C | 1 | yes | yes | yes | - | - | - |
| Amiko HD8275+ | M3529A / C3505 (256 MB) | CH455 (SCL 107, SDA 108) | AV2012 + MxL608 (AVL6762) | 1 | yes | yes | yes | - | - | - |
| Amiko HD8300 Series | M3606A / C3603 | Lemontree EuP MCU (SCL 103, SDA 102) | AV2011 (S3501) | 1 | yes | yes | yes | - | - | - |
| Amiko HD8840 Combo | M3606C / C3603 | Lemontree EuP MCU (SCL 103, SDA 102) | AV2011 (S3501) + DVB-T/C | 1 | yes | yes | yes | - | - | - |
| Amiko HD9265+ | M3759A / S3922 (512 MB) | CH455 (SCL 180, SDA 181) | AV20xx (AVL6862) | 8 | yes | yes | yes | - | - | - |
| Amiko Impulse H.265 T2/C | M3626A / C3505 | CH455 (SCL 107, SDA 110) | MxL608 (AVL6762) | 1 | yes | yes | yes | - | - | - |
| Amiko Impulse SAT | M3510B / M3503 | CH455 (SCL 135, SDA 134) | AV2026 | 1 | yes | yes | yes | - | - | - |
| Amiko Impulse T2/C | M3821A | CH455 (SCL 128, SDA 129) | internal DVB-T2/C | 1 | yes | yes | yes | - | - | - |
| Amiko Micro HD | M3612 / M3801 | CH455 (SCL 31, SDA 9) | S3501 | 1 | yes | yes | yes | - | - | - |
| Amiko Micro HD SE | M3511B / M3503 | CH455 (SCL 135, SDA 134) | internal DVB-S2 | 1 | yes | yes | yes | yes | - | - |
| Amiko Mini 4K UHD Combo | M2662A / S3922 (512 MB) | CH455 (SCL 180, SDA 181) | internal DVB-S2X + DVB-T2/C | 3 | yes | yes | yes | - | - | - |
| Amiko Mini 4K UHD S2X | M2661A / S3922 (512 MB) | CH455 (SCL 180, SDA 181) | internal DVB-S2X | 1 | yes | yes | yes | - | - | - |
| Amiko Mini Combo Extra | M3526A / C3505 (256 MB) | CH455 (SCL 107, SDA 110) | internal DVB-S2 + DVB-T2/C | 1 | yes | yes | yes | yes | - | - |
| Amiko Mini Combo HD SE | M3516C / M3503 (256 MB, 16 MB flash) | CH455 (SCL 135, SDA 134) | DVB-S2 + DVB-T2/C | 1 | yes | yes | yes | - | - | - |
| Amiko Mini HD | M3606 / M3606F / C3603 | - | S3501 | 2 | yes | yes | yes | - | - | - |
| Amiko Mini HD Combo | M3612 / M3801 | CH455 (SCL 31, SDA 9) | AV2012 + R836 (AVL6862) | 1 | yes | yes | yes | - | - | - |
| Amiko Mini HD RE | M3511A / M3503 | CH455 (SCL 135, SDA 134) | internal DVB-S2 | 1 | yes | yes | yes | - | - | - |
| Amiko Mini HD T2/C | M3612 / M3801 | CH455 (SCL 31, SDA 9) | R836 (AVL6862) | 1 | yes | yes | yes | - | - | - |
| Amiko Mini HD265 | M3521A / C3505 | CH455 (SCL 107, SDA 110) | internal DVB-S2 | 1 | yes | yes | yes | yes | - | - |
| Amiko Mira WiFi | M3510C / C3503C | TM1650-compatible (port pins 0xB805C055 / 0xB805C05D) | internal DVB-S2 | 1 | yes | yes | yes | - | - | - |
| Amiko Mira2 WiFi | M3510D / C3503D | CH455 (SCL 24, SDA 23) | internal DVB-S2 | 1 | yes | yes | yes | - | - | - |
| Amiko SHD-7900 / SHD-8000 | M3602B | Lemontree EuP MCU (SCL 62, SDA 171) | AV2011 (S3501) | 1 | yes | yes | yes | - | - | - |
| Amiko SHD-8110 | M3601A / C3603 | - | S3501 | 1 | yes | yes | yes | - | - | - |
| Amiko SHD-8140 | M3612 / M3801 | CH455 (SCL 31, SDA 9) | AV2012 (S3501) | 1 | yes | yes | yes | - | - | - |
| Amiko SHD-8360 | M3606G / C3603 | Lemontree EuP MCU (SCL 103, SDA 102) | AV2012 (S3501) | 1 | yes | yes | yes | - | - | - |
| Amiko STHD-8800 Combo | M3602A | Lemontree EuP MCU + VFD (SCL 62, SDA 171) | AV2011 (S3501) + DVB-T | 1 | yes | yes | yes | - | - | - |
| Amiko STHD-8820 Combo | M3606A / C3603 | Lemontree EuP MCU (SCL 103, SDA 102) | AV2011 (S3501) + DVB-T/C | 1 | yes | yes | yes | - | - | - |
| Amiko T58 | M3821 | CH455 (SCL 128, SDA 129) | R836 | 1 | yes | yes | yes | yes | - | - |
| Amiko X-Finder 2 | M3516A / M3503 (256 MB, 16 MB flash) | Lemontree meter MCU (SCL 135, SDA 134) | AV2011 / AV2012 + AVL6762 | 1 | yes | yes | yes | - | - | - |
| Amiko X-Finder 3 | M3529F / C3505 (256 MB) | CH455 keypad (SCL 107, SDA 108) | AV2011 + MxL603 (AVL6762) | 1 | yes | yes | yes | - | - | - |
| Amiko X-Finder+ | M3516F / M3503 (256 MB, 16 MB flash) | CH455 keypad/LEDs (SCL 135, SDA 134) | AV2011 + AVL6862 | 1 | yes | yes | yes | - | - | - |
| BigSat DSR 6500 Lux | M3329C | 74HC164 + 4-digit LED (CLK 16, DATA 17, DIG 18..21) | internal DVB-S | 1 | yes | yes | yes | - | - | - |
| BigSat DSR 7035 Plus | M3329C | CH455 (SCL 12, SDA 13) | internal DVB-S | 1 | yes | yes | yes | - | - | - |
| Board GSR-GN410-V1.4 (make unknown) | M3602 class (chip ID 0x3603) | TM1650-compatible (SCL 62, SDA 63) | - (S3501) | 1 | yes | yes | yes | yes | - | - |
| Board HMS050S0-B (make unknown) | Montage M88CS600x | the SoC's panel controller | not modelled (TS2020 / TS2022) | 1 | yes | yes | yes | yes | - | - |
| Board HMS050S2-C, software M2.89 (make unknown) | Montage M88CS600x | FD650 (the SoC's panel controller) | not modelled (TS2020 / TS2022) | 1 | yes | yes | yes ("Error 001") | - | - | - |
| Board HMS051S (make unknown) | Montage M88CS600x | the SoC's panel controller | not modelled (TS2020 / TS2022) | 1 | yes | yes | yes | yes | - | - |
| Board M3510-ME140702-S14010 (make unknown) | M3510A / M3503 | FD650K (SCL 88, SDA 114) | not identified | 1 | yes | yes | yes | yes | - | - |
| Board S-HN4801-V2.0 (make unknown) | M3510A / M3503 | TM1650-compatible (SCL 88, SDA 114) | M3031 | 1 | yes | yes | yes | yes | - | - |
| Board S-HN4907-V1.0 (make unknown) | M3510C / C3503C | FD650K (port pins 0xB805C055 / 0xB805C05D) | M3031 | 1 | yes | yes | yes | yes | - | - |
| Cabletech URZ0083 | M3601E | - | - | 8 | yes | yes | yes | yes | - | - |
| Cabletech URZ0083Q | M3801 | TM1628-class 3-wire (CLK 31, DIO 9, STB 11) | MxL603 | 1 | yes | yes | yes | yes | - | - |
| Cabletech URZ0086 | M3606 | - | MxL101SF | 5 | yes | yes | yes | yes | - | - |
| Cabletech URZ0194S | M3801 | TM1628-class 3-wire (CLK 31, DIO 9, STB 11) | MxL603 | 1 | yes | yes | yes | yes | - | - |
| Cabletech URZ0195 | M3801 | uPD16312-class 3-wire (CLK 31, DIO 9, STB 14) | MxL5007T / MxL603 | 2 | yes | yes | yes | yes | - | - |
| Comsat TE 1050 HD | M3801 | no driver, 2 buttons (GPIO 31 / 9) | MxL603 | 1 | yes | yes | yes | yes | - | yes |
| Comsat TE 2040 | MStar MSD7818 | - | not modelled | 1 | yes | yes | yes | yes | - | - |
| Dynavision Davinci / Sparkle Plus HD | M3602B | Lemontree EuP MCU (SCL 62, SDA 171) | AV2011 (S3501) | 1 | yes | yes | yes | - | - | - |
| Echolink EL-700 FTA | M3329C | SMTM51 MCU on UART2 (0xB8001400) | - | 1 | yes (bootloader only: main code is XTEA-encrypted for the board's security MCU) | no | no | - | - | - |
| Echolink EL-7110 HD | M3601S class (chip ID 0x3603) | FD650K (SCL 62, SDA 63) | AV2012 (S3501) | 1 | yes | yes | yes | yes | - | - |
| Echolink EL-9111 Gold / Track Star 7000 Super | M3105D | FD650K (SCL 10, SDA 9) | AV2012 (S3501) | 1 | yes | yes | yes | yes | - | - |
| Echolink EL-5013 | M3510D / C3503D | CH455 (SCL 24, SDA 23) | internal DVB-S2 | 1 | yes | yes | yes (takes no key) | - | - | - |
| Echolink EL-9119 | M3105D | FD650K (SCL 8, SDA 7; the application: I2C master 2) | AV2012 (S3501) | 1 | yes | yes | yes | yes | - | yes |
| Echolink EL-9119 HDMI | M3105D | FD650K (SCL 8, SDA 7; the application: I2C master 2) | AV2012 (S3501) | 1 | yes | yes | yes | yes | - | - |
| Echolink EL-999 Ultra Plus | M3105 | FD650K (SCL 8, SDA 7) | AV2012 (S3501) | 1 | yes | yes | yes | yes | - | - |
| Echolink Zipper 2000 | Sunplus SPHE1506 | 4 digits and one button (the SoC's I/O processor) | not modelled (AV2011 / RDA5815M / RDA5817) | 1 | yes | yes | yes | yes | - | - |
| Echosonic Mini ESR-250 | M3510A | TM1650-compatible (SCL 135, SDA 134) | RDA5815 | 1 | yes | yes | yes | yes | - | - |
| Echostar ES-9090 / SR-888 | M3105D | FD650K (SCL 8, SDA 7) | AV2012 (S3501) | 1 | yes | yes | yes | yes | - | - |
| Edision Argus Miniplus Highspeed | M3606 / C3603 | - | - | 1 | yes | yes | yes | - | - | - |
| Edision Argus VIP3 | M3606C / C3603 | Lemontree EuP MCU (SCL 103, SDA 102) | AV2011 (S3501) | 1 | yes | yes | yes | - | - | - |
| Edision Optimuss Underline | M3606 / C3603 | - | - | 1 | yes | yes | yes | - | - | - |
| Edision Optimuss Underline 3in1 | M3612 / M3801 | CH455 (SCL 31, SDA 9) | AV2012 + R836 (AVL6862) | 1 | yes | yes | yes | - | - | - |
| Edision Picco S2 | M3510D / C3503D | CH455 (SCL 24, SDA 23) | internal DVB-S2 | 1 | yes | yes | yes | - | - | - |
| Edision Piccollino LED | M3511E / M3503 | CH455 (SCL 135, SDA 134) | internal DVB-S2 | 1 | yes | yes | yes | - | - | - |
| Edision Piccollino S2 | M3521A / C3505 | CH455 (SCL 107, SDA 110) | internal DVB-S2 | 1 | yes | yes | yes | - | - | - |
| Edision Piccollino S2+T2/C | M3526A / C3505 (256 MB) | CH455 (SCL 107, SDA 110) | internal DVB-S2 + DVB-T2/C | 1 | yes | yes | yes | - | - | - |
| Edision Piccollo 3in1 Plus CI | M3516A / M3503 (256 MB, 16 MB flash) | CH455 (SCL 135, SDA 134) | DVB-S2 + DVB-T2/C | 1 | yes | yes | yes | - | - | - |
| Edision Piccollo S2+T2/C | M3529A / C3505 (256 MB) | CH455 (SCL 107, SDA 108) | DVB-S2 + DVB-T2/C | 1 | yes | yes | yes | - | - | - |
| Ferguson Ariva 104 | C3505 | FD650K (SCL 107, SDA 110) | M3031 | 3 | yes | yes | yes | yes | - | - |
| Ferguson Ariva 154 Combo | C3505 | FD650K (SCL 107, SDA 108) | M3031 + R836 | 7 | yes | yes | yes | - | - | - |
| Ferguson Ariva 204 | C3505 | FD650K (SCL 107, SDA 108) | M3031 | 4 | yes | yes | yes | - | - | - |
| Ferguson Ariva 254 Combo | C3505 | FD650K (SCL 107, SDA 108) | M3031 + R836 | 9 | yes | yes | yes | - | - | - |
| Ferguson Ariva 255 Combo | C3505 (256 MB) | FD650K (SCL 107, SDA 108) | M3031 + R836 (AVL6862) | 1 | yes | yes | yes | yes | - | - |
| Ferguson Ariva 255 Combo S | C3505 (256 MB) | FD650K (SCL 107, SDA 108) | RDA5816 + R840 (AVL6862) | 1 | yes | yes | yes | yes | - | - |
| Ferguson Ariva 52E | M3606 class | PT6964 3-wire (CLK 65, DIO 66, STB 64) | - | 1 | yes (bootloader only: the main code needs the board's security IC) | no | no | - | - | - |
| Ferguson Ariva 53 | C3503C | FD650K (port pins 0xB805C055 / 0xB805C05D) | M3031 | 1 | yes | yes | yes | yes | - | - |
| Ferguson Ariva 54 | C3503D | FD650K (SCL 24, SDA 23) | M3031 | 1 | yes | yes | yes | yes | - | - |
| Ferguson Ariva T50 | M3602 | TM1628-class 3-wire (CLK 62, DIO 171, STB 170) | MxL5007T | 1 | yes | yes | yes | yes | - | - |
| Ferguson Ariva T650i | M3801 | FD650K (SCL 31, SDA 9) | MxL603 | 1 | yes | yes | yes | yes | - | yes |
| Ferguson Ariva T750i | M3821 | FD650K (SCL 128, SDA 129) | MxL603 | 1 | yes | yes | yes | yes | - | - |
| Ferguson Ariva T760i | C3505 | FD650K (SCL 107, SDA 110) | - | 4 | yes | yes | yes | yes | - | - |
| Galaxy 1000HD | M3105 | FD650K (SCL 8, SDA 7) | AV2012 (S3501) | 1 | yes | yes | yes | yes | - | - |
| Galaxy HS1071 | Montage M88CS600x | FD650 (the SoC's panel controller) | not modelled (TS2020 / TS2022) | 1 | yes | yes | yes ("Error 001": its maker's check of the original chip) | - | - | - |
| Globo HD-XS2 / Opticum Blue XS65 | M3503 | TM1650-compatible (SCL 135, SDA 134) | AV2011 | 4 | yes | yes | yes | yes | yes | - |
| Fortec Star 2200HD | M3510 / M3503 | TM1650-compatible (SCL 135, SDA 134) | AV2011 / AV2012 | 1 | yes | yes | yes | yes | - | - |
| Fortec Star 555HD Plus | M3510 / M3503 | TM1650-compatible (SCL 135, SDA 134) | RDA5816 | 1 | yes | yes | yes | yes | - | - |
| Getmecom HD-5 | MStar MSD7816 | not modelled | not modelled | 1 | yes | yes | yes | yes | - | - |
| Globo STB HD N3 | M3801 | TM1650 (SCL 31, SDA 9) | R820T | 1 | yes | yes | yes | yes | yes | yes |
| Golden Media Uni-Box 9060 / 9080 HD | M3602B | Lemontree EuP MCU (SCL 62, SDA 171) | AV2011 (S3501) | 1 | yes | yes | yes | - | - | - |
| GTMedia V8 UHD | M3922 / S3922 (512 MB) | TM1628-class, 16-segment (CLK 181, DIO 180, STB 186) | internal DVB-S2X + CXD2856 | 1 | yes | yes | yes | yes | - | - |
| Icone i1515HD | Montage M88CS600x | the SoC's panel controller | not modelled (TS2020 / TS2022) | 1 | yes | yes | yes | yes | - | - |
| ILTV HD | M3602B | Lemontree EuP MCU (SCL 62, SDA 171) | AV2011 (S3501) | 1 | yes | yes | yes | - | - | - |
| Kruger&Matz KM0183 | M3601E | - | - | 3 | yes | yes | yes | - | - | - |
| Kruger&Matz KM0186 | M3606 | - | MxL101SF | 3 | yes | yes | yes | - | - | - |
| Nate 666HD | M3503 | FD650K (SCL 135, SDA 134) | AV2011 / AV2012 (bit-banged I2C) | 1 | yes | yes | yes | yes | - | - |
| Neosat 555HD | M3601S class (chip ID 0x3603) | FD650K (SCL 62, SDA 63) | AV2012 (S3501) | 1 | yes | yes | yes | yes | - | - |
| Neosat NEO 2015 FTA | M3328G | TM1628-class 3-wire (CLK 5, DIO 17, STB 16) | internal DVB-S ("2028" tuner) | 1 | yes | yes | yes | yes | - | - |
| Neosat NS-8100 | M3510A / M3503 | TM1650-compatible (SCL 88, SDA 114) | M3031 | 1 | yes | yes | yes | yes | - | - |
| Neosat SX8888 HD | M3510C / C3503C | TM1650-compatible (port pins 0xB805C055 / 0xB805C05D) | M3031 | 1 | yes | yes | yes | - (blocked by its copy protection) | - | - |
| Newmax NM-771 | MStar Kronus | two shift registers (CLK 20, DATA 19, keys 18) | not modelled | 1 | yes | yes | yes | yes | - | - |
| OK Sony make.believe (HMS050S2-C) | Montage M88CS600x | the SoC's panel controller | not modelled (TS2020 / TS2022) | 1 | yes | yes | yes | yes | - | - |
| Openbox S16 HD PVR | M3601S | TM1650-compatible (SCL 62, SDA 63) | - | 1 | yes | yes | yes | yes | - | - |
| Openbox S16 HD PVR (EU ALi 3606C) | S3606H / M3606C | TM1650-compatible (SCL 62, SDA 63) | AV2011 (S3501) | 1 | yes | yes | yes | yes | - | - |
| Opticum 4000A / Globo 7010A | M3329C | 74HC164 + 4-digit LED (CLK 16, DATA 17, DIG 18..21) | internal DVB-S | 1 | yes | yes | yes | yes | - | - |
| Opticum 7300 PVR CI2CX | M3329E | PT6312 14-segment VFD (CLK 3, DIO 2, STB 4) | internal DVB-S | 1 | yes | yes | yes | yes | - | - |
| Opticum Blue R265 Lite | M3822P | HD2015 (SCL 57, SDA 58) | MxL608 | 3 | yes | yes | yes | yes | yes | yes |
| Opticum HD S50 | M3601S | - | - | 2 | yes | yes | yes | yes | - | - |
| Opticum HD S60 | M3601S | TM1650-compatible (SCL 62, SDA 63) | - | 2 | yes | yes | yes | yes | - | - |
| Opticum HD T90 (update for the T90 / STB HD N2 / N3 boards) | M3801 | TM1650 (SCL 31, SDA 9) | R820T | 1 | yes | yes | yes | yes | yes | - |
| Opticum HD X4 220 | M3602B | Lemontree EuP MCU (SCL 62, SDA 171) | AV2011 (S3501) | 1 | yes | yes | yes | - | - | - |
| Opticum HD X402p / X403p | M3602B | Lemontree EuP MCU (SCL 62, SDA 171) | AV2011 (S3501) | 1 | yes | yes | yes | - | - | - |
| Opticum HD X7 Combo | M3602A | Lemontree EuP MCU + VFD (SCL 62, SDA 171) | AV2011 (S3501) | 1 | yes | yes | yes | - | - | - |
| Opticum HD X110p | M3606 | TM1650-compatible (SCL 9, SDA 8) | AV2011 | 10 | yes | yes | yes | yes | yes | - |
| Opticum STB HD N2 | M3801 | TM1650 (SCL 31, SDA 9) | unknown | 1 | yes | yes | yes | yes | yes | - |
| Opticum X110TS | M3606 | TM1650-compatible (SCL 9, SDA 8) | AV2011 + MxL101SF | 9 | yes | yes | yes | yes | yes | - |
| Opticum X80 Premium | M3329C | CH455 (SCL 30, SDA 31) | internal DVB-S | 1 | yes | yes | yes | yes | - | - |
| Opticum XS65 Combo | M3515 / M3503 (256 MB) | FD650K (SCL 135, SDA 134) | AV2011 | 1 | yes | yes | yes | yes | - | - |
| Opticum XS65 Twin | M3511 / M3503 (256 MB) | FD650K (SCL 135, SDA 134) | AV2011 (2x DVB-S2, S3501) | 1 | yes | yes | yes | yes | - | - |
| Proton HD | M3602B | Lemontree EuP MCU (SCL 62, SDA 171) | AV2011 (S3501) | 1 | yes | yes | yes | - | - | - |
| Rosvania S-HN4905 | M3510C / C3503C | FD650K (port pins 0xB805C055 / 0xB805C05D) | M3031 | 1 | yes | yes | yes | yes | - | - |
| SAB Titan I HD 3602 | M3602B | Lemontree EuP MCU (SCL 62, SDA 171) | AV2011 (S3501) | 1 | yes | yes | yes | - | - | - |
| Samtel 7000 Galaxy | M3105D | FD650K (SCL 8, SDA 7; the application: I2C master 2) | AV2012 (S3501) | 1 | yes | yes | yes | yes | - | - |
| Samtel 7100 HD | Montage M88CS600x | FD650 (the SoC's panel controller) | not modelled (TS2020 / TS2022) | 1 | yes | yes | yes ("Error 001") | - | - | - |
| Samtel HS1024-3001 | Montage "Warriors" | FD650 (the SoC's panel controller) | not modelled (DS3103) | 1 | yes | yes | yes | yes | - | - |
| Samtel ST-2900 | M3329 | TM1650-compatible (SCL 2, SDA 3) | internal DVB-S (RDA5815S) | 1 | yes | yes | yes | yes | - | - |
| Samtel ST999 | MStar MSD7816 | FD650K (not modelled) | AV2012 (MSB1310) | 1 | yes | yes | yes | yes | - | - |
| Satellite board s15125 (2005) | M3329 | TM1650-compatible (SCL 15, SDA 16) | - | 1 | yes | yes | yes | yes | - | - |
| Senator 9900 Super Gold | Sunplus SPHE1506 family ("1507A") | FD650 (the SoC's I/O processor), no keys | not modelled (RDA5815M) | 1 | yes | yes | yes ("Your Device is invalid!": its maker's check) | yes | - | - |
| Skystar 1500 super plus | M3328F | TM1628-class 3-wire (CLK 15, DIO 16, STB 7) | internal DVB-S ("5812" tuner) | 1 | yes | yes | yes | yes | - | - |
| SR 2013 HD | M3601S | TM1628-class 3-wire (CLK 64, DIO 63, STB 62) | AV2012 (S3501) | 1 | yes | yes | yes | yes | - | - |
| Stargold 1050HD | M3618 / M3801 | TM1650-compatible (SCL 31, SDA 9) | AV2012 (S3501) | 1 | yes | yes | yes | yes | - | - |
| Stargold SG-1700HD | M3510A / M3503 | TM1650-compatible (SCL 88, SDA 114) | RDA5815 | 1 | yes | yes | yes | yes | - | - |
| Starmax 3000 Spark | M3510A / M3503 | TM1650-compatible (SCL 88, SDA 114) | RDA5815 | 1 | yes | yes | yes | yes | - | - |
| StarSat SR-2070HD | M3503 class | TM1650-compatible (SCL 135, SDA 134) | RDA5815 | 1 | yes | yes | yes | - (blocked by its copy protection; panel keys work) | - | - |
| StarSat SR-X4000D | M3329C | SMTM51 MCU on the first UART (0xB8001300) | internal DVB-S | 1 | yes | yes | yes | yes | - | - |
| Stargold SG-3050T2 HD | MStar MSD7T01 | TM1650 (SCL 41, SDA 40) | not modelled (MxL608) | 1 | yes | yes | yes | yes | - | - |
| Startrack 140 HD | M3618 / M3801 | CH455 (SCL 31, SDA 9) | AV2012 (S3501) | 1 | yes | yes | yes | yes | - | yes |
| Startrack 2300 HD | M3601S class (chip ID 0x3603) | FD650K (SCL 62, SDA 63) | AV2012 (S3501) | 1 | yes | yes | yes | yes | - | - |
| Startrack 5500 HD | M3510 / C3503C | CH455 (port pins 0xB805C055 / 0xB805C05D) | M3031 | 1 | yes | yes | yes | - (blocked by its copy protection) | - | - |
| Startrack 5900HD | M3510A / M3503 | FD650K (SCL 88, SDA 114) | RDA5815 | 1 | yes | yes | yes | yes | - | - |
| Startrack 6200 | Sunplus SPHE1506 | FD650 (the SoC's I/O processor) | not modelled (AV2011) | 1 | yes | yes | yes | yes | - | - |
| Startrack 7700 HD | Montage "Warriors" | FD650 (the SoC's panel controller) | not modelled (DS3103) | 1 | yes | yes | yes | yes | - | - |
| Startrack M3328F A1-5812 | M3328F | 74HC164 + 4-digit LED and 8 keys (CLK 4, DATA 5, DIG 11 / 12 / 18 / 14, scan 3 / 2) | internal DVB-S ("5812" tuner) | 1 | yes | yes | yes | yes | - | - |
| Startrack SR-140 plus | M3328 | 74HC164 + 4-digit LED and 8 keys (CLK 15, DATA 5, DIG 11 / 12 / 18 / 14, scan 3 / 2) | internal DVB-S (AV2020 tuner) | 1 | yes | yes | yes | yes | - | - |
| Startrack SR-150 | M3105D | FD650K (SCL 9, SDA 10) | - (S3501) | 1 | yes | yes (stops at its start: waits for the maker's copy-protection chip) | no | - | - | - |
| Startrack ST-6100 | M3510C / C3503C | CH455 (port pins 0xB805C055 / 0xB805C05D) | M3031 | 1 | yes | yes | yes (its menu, for 3 s) | - (blocked by its copy protection) | - | - |
| Strong Prima VIII | M3801 | no driver, 2 buttons (GPIO 31 / 9) | MxL603 / Si2144 | 2 | yes | yes | yes | yes | - | - |
| Strong SRT 8115 | M3801 | TM1628-class 3-wire (CLK 31, DIO 9, STB 11) | MxL603 | 1 | yes | yes | yes | yes | - | - |
| Synaps STC-3220 Combo | M3516A / M3503 (256 MB, 16 MB flash) | CH455 (SCL 135, SDA 134) | DVB-S2 + DVB-T2/C | 1 | yes | yes | yes | - | - | - |
| Telezone TZ662 | Sunplus SPHE1506F | FD650 (the SoC's I/O processor) | not modelled (RDA5816) | 1 | yes | yes | yes | yes | - | - |
| Tiger 7110 Plus | M3510 / M3503 | TM1650-compatible (SCL 88, SDA 114) | RDA5815 | 1 | yes | yes | yes | yes | - | - |
| Tiger O5 HD | Montage M88CS600x | FD650 (the SoC's panel controller) | not modelled (TS2020 / TS2022) | 1 | yes | yes | yes ("Error 001") | - | - | - |
| TSA HM09C | M3329C | the chip's own scan block (not modelled) | internal DVB-S | 1 | yes | yes | yes (after POWER: taken in standby) | yes | - | - |
| Thomson THT501 | M36xx | - | MxL101SF | 3 | yes | yes | yes | yes | - | - |
| Vizio 999HD | M3510 / M3503 | TM1650-compatible (SCL 135, SDA 134) | RDA5815 | 1 | yes | yes | yes | yes | - | - |
| Yumatu Full HD IQ / HD X4 | M3602B | Lemontree EuP MCU (SCL 62, SDA 171) | AV2011 (S3501) | 1 | yes | yes | yes | - | - | - |
