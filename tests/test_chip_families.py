#!/usr/bin/env python3
"""
chips.detect() picks each firmware image's chip family from its chunk chain:
the R265 Lite images' "M3821b" bootloader version makes them M3821 -- and so
does the T750i's XIP bootloader on a dual-CPU image whose main code drives
the M3821's demodulator (NIM_S3821) -- the T760i's
boot-ROM bootloader with a SEE program and a main code that names the chip
C3505, the Globo HD-XS2's "M3503" bootloader M3503 -- and so does the
Echosonic ESR-250's "3510-" one (an M3510A) --, the M36xx update images
(HDCPKey "Demo s3602", a maincode named after the M3602 / M3606 demo
projects, or a main-code chunk whose version names the M3601S / M3606) M3602,
and everything else -- the M3801 dumps among them -- falls back to the M3801.
Also checks chunk_chain() on one image's known layout, and that maincode() and
uses_256m_ddr(), which keep their results per image, do not take one build of a
box for another that differs in its compressed maincode only.
"""
import os
import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))   # the simulator's modules

import chips
from chips.base import chunk_chain, maincode, uses_256m_ddr
import dump_catalog
from simulator import resolve_dump

EXPECTED = [
    ("dump.bin", "M3801"),
    ("Ali_3801_Globo_DVBT_dump SPI 4mb.bin", "M3801"),
    ("T650i_V1.13B4_20160721.abs", "M3801"),
    ("M3822P.bin", "M3821"),
    ("T2GEN265_1.2.0-2023-03-17.abs", "M3821"),
    ("URZ0083_V1.2.5.abs", "M3602"),             # HDCPKey "Demo s3602", maincode "Demo M3606"
    ("THT501_V1.1.5a_20120925.abs", "M3602"),    # HDCPKey "Demo s3602", maincode "501"
    ("THT501-V1.0.9.abs", "M3602"),
    ("KM00183_V1.0.8.abs", "M3602"),             # Kruger&Matz KM0183: HDCPKey "Demo s3602"
    ("KM00186_V1.1.1.abs", "M3602"),             # Kruger&Matz KM0186: maincode "M3606 2Tuner"
    ("URZ0086_V1.2.1.abs", "M3602"),             # maincode "M3606 2Tuner"
    ("ArivaT50_20111118_V102B214.abs", "M3602"),  # no HDCPKey chunk: maincode "Demo M3602"
    ("A52E_20160812_V1.31B2.abs", "M3602"),       # Ferguson bootloader "HSJ2", version "37019-01047"
    ("Ferguson_T760i_V1.5B4-14092021.abs", "C3505"),  # boot-ROM bootloader, SEE program, main code names ALI_C3505
    ("Ferguson_T760i_V1.4B8_28072020.abs", "C3505"),
    ("A104_20190910_V1.3B1.abs", "C3505"),            # boot-ROM bootloader ($sp in KSEG1 0xBFE0), SEE program, ALI_C3505
    ("A104_20190926_V1.3B1_PATCH.abs", "C3505"),
    ("Ferguson_T750i_V1.20B2_18092019.abs", "M3821"),  # XIP bootloader, SEE program, main code drives NIM_S3821
    ("AMIKO_T58_1.0.60_fta.abs", "M3821"),             # Amiko T58: single-CPU XIP M3821, HDCPKey "M3821", MainCode drives NIM_S3821_0
    ("AMIKO_ECO_TC-200_2.3.09_emu.abs", "M3821"),      # Amiko Eco TC-200: dual-CPU XIP M3821A ("M3821A 1.1.1" + "M3606 SEE"), NIM_S3821_0
    ("Sw_Globo_HD-XS2_SmartHD_1.3.5_2015-05-08.abs", "M3503"),  # bootloader "M3503---0.1.0"
    ("Sw_Globo_HD-XS2_Reta_pol_1.3.5_2015-06-22.abs", "M3503"),
    ("140_M3511-RETAIL_PL.abs", "M3503"),                       # M3511 package, bootloader "M3503---0.1.0"
    ("140_M3515-COMBO-RETAIL-PL.abs", "M3503"),                 # Opticum XS65 Combo: uppercase BOOTLOADER "M3503---0.1.0", 256 MB M3515
    ("140_TWIN_RETAIL_PL.abs", "M3503"),                        # Opticum XS65 Twin: uppercase BOOTLOADER "M3503---0.1.0", 256 MB twin DVB-S2
    ("Software_GER_RETA_NETWORK_1.2.8_REV.778_RC1_2014-11-28.abs", "M3503"),
    ("Echosonic_Mini_ESR-250__GD25Q32B--DVBS2-M3510A-A3__OK--OK.BIN", "M3503"),   # bootloader "3510-r1362"
    ("Software_UNI_S60_1.0.4.1_PVR_2012-08-28.abs", "M3602"),   # main-code chunk version "M3601S"
    ("Software_S50_1.1.4.1_PVR1_2012-09-26.abs", "M3602"),      # main-code chunk version "M3601S"
    ("Opticum_X110p_M3606_MCAS_NOEMU_VER1.0.11B_20110715.abs", "M3602"),  # maincode "M3606 "
    ("Opticum_X110p_M3606_MCAS+EMU_VER1.0.11C_20110715.abs", "M3602"),   # maincode "M3606 "
    ("Software_mcas_x110p_1.2.0B_2012-04-13.abs", "M3602"),
    ("Software_patch_x110p_1.2.0C_2012-04-13.abs", "M3602"),
    ("Software_mcas_x110p_1.23B_2012-07-12.abs", "M3602"),
    ("Software_mcas_x110p_1.23C_2012-07-12.abs", "M3602"),
    ("Software_patch_x110p_1.24C_PVR_2012-09-06.abs", "M3602"),
    ("Software_mcas_x110p_1.2.5B_2012-10-10.abs", "M3602"),
    ("Software_Conax_X110p_PL_SMART_HD+_1.3.4_RC3_2015-01-23.abs", "M3602"),   # maincode "M3606 "
    ("Software_Patch_X110TS_X110TSE_1.4.0C_PVR_UNI_ENG_2015-05-04.abs", "M3602"),   # "M3606 2Tuner"
    ("Software_Conax_X110TS_1.1.0_PL SMART_HD+_2013-06-10.abs", "M3602"),
    ("Software_Conax_X110TS_1.1.3_PVR_PL_2013-07-29.abs", "M3602"),
    ("Software_Conax_X110TS_1.1.6_PL_SMART_HD+_2013-12-17.abs", "M3602"),
    ("Software_Conax_X110TS_1.17_PVR_UNI_ENG_2014-02-05.abs", "M3602"),
    ("Software_Conax_X110TS_1.1.8_RC3-REV243_PVR_ENG_2014-02-21.abs", "M3602"),
    ("Software_Conax_X110TS_1.1.8_RC4-REV243_PVR_POL_SMART_HD+_2014-02-21.abs", "M3602"),
    ("Software_Conax_X110TS_1.1.9_PL SMART_HD+_2014-04-07.abs", "M3602"),
    ("Software_X110TS_X110TSE_temp_Tiles_to_Sabbat.abs", "M3602"),
    ("Software_S50_special_temp_NPVR_to_PVR_1.1.4.1.abs", "M3602"),
    ("software_S60_special_temp_nopvr_to_pvr_v1.0.4.1.abs", "M3602"),
    ("software_X110p_special_temp_nopvr_to_pvr_v1.2.4.abs", "M3602"),
    ("S16_CHN_2.8.abs", "M3602"),                                # Openbox S16: main-code chunk version "M3601S"
    ("ALI3606_0A010A00_gui_edision_1.6.89.abs", "M3602"),        # Amiko ALI3606: maincode "M3606 "
    ("OPTIMUSS_underline_official_hd_1.5.87.abs", "M3602"),      # Edision Optimuss Underline: maincode "M3606 "
    ("Edision.vip3.0A050800_emu_1.6.60.abs", "M3602"),           # Edision Argus VIP3: bootloader "M3606c 1.1.3", seecode "M3606 SEE"
    ("miniplus_highspeed_official_hd_1.5.87.abs", "M3602"),      # Edision Miniplus Highspeed: maincode "M3606 "
    ("A204_20190903_V1.3B1.abs", "C3505"),                       # Ferguson Ariva 204: boot-ROM bootloader, SEE program, ALI_C3505
    ("A204_20190925_V1.3B1_PATCH.abs", "C3505"),
    ("A204_V1.3B2_31072020.abs", "C3505"),
    ("Ferguson_A204_V1.3B3.abs", "C3505"),
    ("A154Combo_10102018_V1.29B8.abs", "C3505"),                 # Ferguson Ariva 154 Combo: boot-ROM bootloader, SEE program, ALI_C3505
    ("FERGUSON_A154Combo_V1.29B8_10102018_PATCH.abs", "C3505"),
    ("A154Combo_20190305_V1.30B0.abs", "C3505"),
    ("A154Combo_20190305_V1.30B0_PATCH.abs", "C3505"),
    ("A154Combo_20190719_V1.32B1.abs", "C3505"),
    ("Ferguson_A154_V.132B1_24092019_PATCH.abs", "C3505"),
    ("A154_V1.32B4_26082020.abs", "C3505"),
    ("A254Combo_09102018_V1.29B7.abs", "C3505"),                 # Ferguson Ariva 254 Combo: boot-ROM bootloader, SEE program, ALI_C3505
    ("FERGUSON_A254Combo_V1.29B7_10102018_PATCH.abs", "C3505"),
    ("A254Combo_01032019_V1.30B0.abs", "C3505"),
    ("FERGUSON_A254Combo_V1.30B0_01032019_PATCH.abs", "C3505"),
    ("A254Combo_20190719_V1.32B1.abs", "C3505"),
    ("A254Combo_20190924_V1.32B1_PATCH.abs", "C3505"),
    ("254Combo_20200423_V1.32B3.abs", "C3505"),
    ("A254Combo_01062020_V1.32B2.abs", "C3505"),
    ("A254Combo_27072020_V1.32B3.abs", "C3505"),
    ("Ferguson_A255_V1.32B4.abs", "C3505"),                       # Ferguson Ariva 255 Combo: 256 MB DDR3 C3505 (SEE at 0xAE000200)
    ("Ferguson_A255 Slim_V1.30B4_20231103_EU.abs", "C3505"),      # Ferguson Ariva 255 Combo S: 256 MB DDR3 C3505 (HASG4, RDA5816 + R840)
    ("AMIKO 8155 Edision_v.1453.abs", "C3505"),                   # Amiko HD8155: 128 MB DDR3 C3505, maincode(AV) + seecode "M3606 SEE" at 0xA6000200
    ("AMIKO_Impluse_H265_T2C_1.3.87_emu.abs", "C3505"),           # Amiko Impulse H.265 T2/C: 128 MB DDR3 M3626A / C3505, seecode "M3606 SEE" at 0xA6000200
    ("Amiko_HD8140C_SE_1.1.04_emu.abs", "C3505"),                 # Amiko HD8140C SE: 128 MB DDR3 M3712A / C3505 DVB-C, DECV_HEVC_0 + seecode at 0xA6000200
    ("Amiko_HD8142_Twin-C_1.1.11_conax.abs", "C3505"),            # Amiko HD8142 Twin-C: 128 MB DDR3 M3716A / C3505 dual DVB-C, DECV_HEVC_0 + seecode at 0xA6000200
    ("AMIKO 8265+ Edision_v.1529.abs", "C3505"),                  # Amiko HD8265+: 256 MB DDR3 C3505, maincode(AV) + seecode "M3606 SEE" at 0xAE000200
    ("Amiko_HD8275_1.2.02_emu.abs", "C3505"),                     # Amiko HD8275+: 256 MB DDR3 M3529A / C3505 combo, maincode(AV) + seecode "M3606 SEE" at 0xAE000200
    ("AMIKO_XFinder_III_1.0.49_emu.abs", "C3505"),                # Amiko X-Finder 3: 256 MB DDR3 M3529F / C3505 handheld meter, seecode "M3505 SEE" at 0xAE000200
    ("8260_Edision_Piccollo_ v.2468.abs", "M3503"),               # Amiko HD8260+: 16 MB SPI flash, 256 MB DDR3 M3516A / M3503, bootloader "M3516A 1.2.1"
    ("OPTICUM_HD_X4_220_ps_lemontree_1.3.37.abs", "M3602"),       # Opticum HD X4 220: bootloader "M3602B 1.1.5", Lemontree EuP MCU
    ("Opticum HD X402p-403p_220_ps_synaps_rc2_1.5.48_by dreamer1983.abs", "M3602"),  # Opticum HD X402p / X403p: bootloader "M3602B 1.1.6", Lemontree EuP MCU
    ("amstar_yumatu_1.5.25_x4_newoldremote.abs", "M3602"),         # Yumatu Full HD Amstar: 4 MB SPI M3602B, bootloader "M3602B 1.1.6", Lemontree EuP MCU
    ("Opticum_HD_x7_galaxy_UPC_synaps_1.5.24.VI.abs", "M3602"),   # Opticum HD X7 Combo: bootloader "M3602A 1.1.6", Lemontree PT6311 VFD MCU
    ("A53_20190813_V1.33B7.abs", "C3503"),                        # Ferguson Ariva 53: boot-ROM bootloader, no SEE, get_clock_3503D (C3503C)
    ("A54_20190926_V1.3B1.abs", "C3503"),                         # Ferguson Ariva 54: boot-ROM bootloader, no SEE, get_clock_3503D (C3503D)
    ("PICCO_S2_v.1248.abs", "C3503"),                             # Edision Picco S2: bootloader "3510DB 1.1.1", no SEE, get_clock_3503D (C3503D)
    ("STB_HD_T90_N2-3_1.3.2PVR_2014-01-05.abs", "M3801"),
    ("Edision.optimuss.underline.3in1.0E06080emu_1.3.79.abs", "M3801"),  # Edision Optimuss Underline 3in1: ALi M3612 (single-CPU S3811, chip ID 0x3811)
    ("STARTRACK 140 HD/StarTrack 140 HD M3618 V2018.abs", "M3801"),  # Startrack 140 HD: ALi M3618, 4 MB SPI (single CPU, SDK 4.0, S3501 + AV2012)
    ("ALI M3510-S14010/M3510-ME140702-S14010.abs", "M3503"),   # board M3510-ME140702-S14010: the Startrack 5900HD's kind
    ("STARSAT SR-2070HD/STARSAT SR-2070HD.abs", "M3503"),       # StarSat SR-2070HD: the same
    ("NATE 666HD/NATE 666HD DZ03-2AHS63.abs", "M3503"),         # Nate 666HD: 4 MB SPI M3503, bootloader "HS63"
    ("FORTECSTAR 555HD PLUS/FORTECSTAR 555HD Plus ALI3510-S13148.abs", "M3503"),  # Fortec Star 555HD Plus: 4 MB SPI M3510
    ("FORTEC STAR 2200HD/FORTEC STAR 2200HD GSR-GN462-V2.0.abs", "M3503"),  # Fortec Star 2200HD: the same
    ("S-HN4801/S-HN4801-V2.0.abs", "M3503"),                    # board S-HN4801-V2.0: the same
    ("S-HN4907/S-HN4907-V1.0.abs", "C3503"),                    # board S-HN4907-V1.0: 4 MB SPI M3510C, bootloader "cboot"
    ("GSR-GN410/GSR-GN410-V1.4.bin", "M3602"),                  # board GSR-GN410-V1.4: 4 MB SPI, "DVBS2_0.1.0", chip ID 0x3603
    ("ECHOLINK EL-999 ULTRA PLUS/EL-999 Ultra Plus S-GN421.abs", "M3329"),  # Echolink EL-999 Ultra Plus: 2 MB SPI M3105, "DVBS2_0.1.0" too, but chunk ID 0xE3000010
    ("SR 2013 HD/SR 2013 HD 3601_REV4.3_2.bin", "M3602"),       # SR 2013 HD: 4 MB SPI M3601S, chip ID 0x3603
    ("ROSVANIA S-HN4905/ROSVANIA S-HN4905-V3.0.bin", "C3503"),  # Rosvania S-HN4905: 4 MB SPI, bootloader "cboot", as the S-HN4907
    ("STARGOLD 1050HD/STARGOLD 1050HD S_GN426-V3.0.bin", "M3801"),  # Stargold 1050HD: 4 MB SPI M3618, as the Startrack 140 HD
    ("STARGOLD SG-1700HD/STARGOLD SG-1700HD ALI3510A.bin", "M3503"),  # Stargold SG-1700HD: 4 MB SPI M3510A
    ("TIGER 7110 PLUS/TIGER 7110 PLUS PM25LQ032.bin", "M3503"),  # Tiger 7110 Plus: the same application
    ("STARMAX 3000 SPARK/STARMAX 3000 SPARK ALI3510A-S14064.bin", "M3503"),  # Starmax 3000 Spark: the same application
    ("NEOSAT NS-8100/NEOSAT NS-8100 S-HN4805-V1.2.bin", "M3503"),  # Neosat NS-8100: 4 MB SPI M3510A
    ("VIZIO 999HD/VIZIO 999HD ALI3510-S13136.bin", "M3503"),    # Vizio 999HD: 4 MB SPI M3510
    ("ICONE I1515HD/ICONE_i1515HD CHIP HMS050S2-C.bin", "Sonata"),  # Icone i1515HD: 4 MB SPI Montage Sonata, U-Boot and LZMA parts
    ("OK SONY HMS050S2-C/OK SONY make.believe HMS050S2-C.bin", "Sonata"),  # OK Sony: the same
    ("TIGER O5 HD/TIGER O5 HD HS1032-6001-01(B).bin", "Sonata"),  # Tiger O5 HD: the same
    ("GALAXY HS1071/GALAXY AC DC 3G WIFI HS1071-H66-01(B).bin", "Sonata"),  # Galaxy HS1071: the same
    ("SAMTEL 7100 HD/SAMTEL 7100 HD HS1032 6001-01B.bin", "Sonata"),  # Samtel 7100 HD: the same, an older boot block
    ("SAMTEL HS1024-3001/SAMTEL HS1024-3001.bin", "Warriors"),  # Samtel HS1024-3001: 4 MB SPI, the Montage chip before the Sonata
    ("STARTRACK 7700 HD HS1024-3001/StarTrack_7700_HD_HS1024_30001.bin", "Warriors"),  # Startrack 7700 HD: the same board
    ("HMS050S0-B/HMS050S0-B (2014-12-03).bin", "Sonata"),         # board HMS050S0-B: 4 MB SPI Montage Sonata
    ("HMS051S/HMS051S 25.4.18.bin", "Sonata"),                  # board HMS051S: the same
    ("HMS050S2-C/HMS050S2-C demo_M2.89.bin", "Sonata"),         # board HMS050S2-C, software M2.89: the same
    ("ECHOLINK ZIPPER 2000/Echolink Zipper 2000 HSP06C0S4-B.bin", "SPHE1506"),  # Echolink Zipper 2000: 4 MB SPI Sunplus SPHE1506, "SUNPLUS ForrDivx"
    ("TELEZONE TZ662/Telezone TZ662 AO-S06F ML501 V1.1.bin", "SPHE1506"),  # Telezone TZ662: 4 MB SPI SPHE1506F
    ("STARTRACK 6200/Startrack 6200 KDP1100HD A15056.bin", "SPHE1506"),  # Startrack 6200: 4 MB SPI SPHE1506
    ("SENATOR 9900/Senator 9900 Super Gold.bin", "SPHE1506"),  # Senator 9900: 8 MB SPI (0x70E000 bytes of it), "Senator9900-1507A"
    ("ECHOLINK EL-7110 HD/Echolink EL-7110 HD M3510 V1.0.abs", "M3602"),  # Echolink EL-7110 HD: 4 MB SPI M3601S class, "DVBS2---0.1.0", chip ID 0x3603
    ("NEOSAT 555HD/Neosat 555HD ALI3601S-AV012.abs", "M3602"),  # Neosat 555HD: the same program
    ("STARTRACK 2300 HD/Startrack 2300 HD 3601S AV012-S 1239.bin", "M3602"),  # Startrack 2300 HD: half a year younger
    ("STARTRACK 5500 HD/Startrack 5500 HD ALI3510.abs", "C3503"),  # Startrack 5500 HD: 4 MB SPI, bootloader "M3503c--0.1.0"
    ("STARTRACK ST-6100/Startrack ST-6100 ALI3510C HW102.02.013.abs", "C3503"),  # Startrack ST-6100: 4 MB SPI M3510C
    ("ECHOLINK EL-9111 GOLD/Echolink EL-9111 Gold M3105D-AV2012 MPEG4.abs", "M3329"),  # Echolink EL-9111 Gold: 2 MB SPI M3105D, "TDX-1.0.0"
    ("ECHOSTAR ES-9090/Echostar ES-9090 and SR-888 mpeg4.abs", "M3329"),  # Echostar ES-9090: 2 MB SPI M3105D, "DVBS2_0.1.0"
    ("GALAXY 1000HD/Galaxy 1000HD GSR-GN427-v2.0.bin", "M3329"),       # Galaxy 1000HD: the same program
    ("NEWMAX NM-771/NEWMAX NM-771 HD USB PVR HMS160S7.bin", "MSD7818"),  # Newmax NM-771: 4 MB SPI MStar Kronus, "MSVC0000S3"
    ("STARGOLD SG-3050T2/STARGOLD SG-3050T2 MS8373-V2.0 20141218.bin", "MSD7T01"),  # Stargold SG-3050T2: 4 MB SPI MStar Kriti, its U-Boot in LZMA
    ("NEOSAT SX8888 HD/NEOSAT SX8888 HD ALI 3510C S15073.abs", "C3503"),  # Neosat SX8888 HD: 4 MB SPI M3510C
    ("SAMTEL ST-2900/SAMTEL ST-2900 ZB-ALI3329-5815S-V1.1 5wire GD25Q80.bin", "M3329"),  # Samtel ST-2900: 1 MB SPI M3329
    ("GETMECOM HD-5/GETMECOM HD-5 MSD7816-E2022-S1228.bin", "MSD7818"),  # Getmecom HD-5: 4 MB SPI MStar MSD7816
    ("STARTRACK 5900HD/Startrack 5900HD ALI3510A-S14064.abs", "M3503"),  # Startrack 5900HD: 4 MB SPI M3510A, bootloader "1.0.0", maincode "M3503 DVB-S"
    ("ECHOLINK EL-5013/Echolink EL-5013 ALI3510D.abs", "C3503"),  # Echolink EL-5013: 4 MB SPI M3510D, bootloader "M3503d--0.1.0", no SEE
    ("TSA HM09C/TSA M3329C HM09C V1.3 100109 2MB Flash.BIN", "M3329"),  # TSA HM09C: 2 MB SPI M3329C, taken in standby
    ("SAMTEL ST999/MSD7816 M1310 AV2012 S13026 SAMTEL.BIN", "MSD7818"),  # Samtel ST999: 4 MB SPI MStar MSD7816, the same Kronus
    ("srt8115.BIN", "M3801"),
    ("CABLETECH_urz0194s_v1_0_8.bin", "M3801"),
    ("EN25Q32B.bin", "M3801"),
    ("sat_main_ali3329-s15125_dump_eeprom_by_h2h_ok.bin", "M3329"),
    ("dump opticum x80 premium.bin", "M3329"),                    # Opticum X80 Premium: 2 MB SPI M3329C / M3101C (0xE3000010, chip ID 0x3101)
    ("7300PVR.bin", "M3329"),                                     # Opticum 7300 PVR CI2CX: 4 MB SPI M3329E (0xE3000010, chip ID 0x3329)
    ("AMIKO_Mini_Combo_Extra_1.0.46_emu.abs", "C3505"),           # Amiko Mini Combo Extra: 8 MB SPI 256 MB DDR3 M3526A / C3505, bootloader "3526A 1.1.1"
    ("AMIKO_Impulse_SAT_2.3.40_emu.abs", "M3503"),                # Amiko Impulse SAT: 8 MB SPI 128 MB DDR3 M3510B / M3503 rev B, bootloader "M3510B 1.1.1"
    ("AMIKO_HD8150_2.3.40_Synaps_2.3.40_by Dekolte.abs", "M3503"),  # Amiko HD8150: 8 MB SPI 128 MB DDR3 M3511D / M3503 rev B, bootloader "M3511D 1.1.1"
    ("dump bigsat 6500 lux.bin", "M3329"),                        # BigSat DSR 6500 Lux: 2 MB parallel NOR M3329, OSD_M3327 + 74HC164 panel
    ("AMIKO_XFinder2_2.0.48_emu.abs", "M3503"),                   # Amiko X-Finder 2: 16 MB SPI 256 MB DDR3 M3516A / M3503 handheld meter
    ("OPENBOX-S16_Eu1129.abs", "M3602"),                          # Openbox S16 EU: 4 MB SPI dual-CPU S3606H / M3606C (chip ID 0x3603)
    ("DumpFlash Opticum4000a(Globo7xxx)4,5w.bin", "M3329"),       # Opticum 4000A / Globo 7010A: 2 MB parallel NOR M3329 (STO_FLASH_0)
    ("flash ECHOLINK EL700FTA mx29lv160.bin", "M3329"),           # Echolink EL-700 FTA: 2 MB parallel NOR M3329C ("SMT01---0.9.6", PAN_SMTM51_0)
    ("ali_dvbs_v4_rock_3329c_v1.1.7_starsat_20080222.bin", "M3329"),  # StarSat SR-X4000D: 2 MB SPI M3329C ("SMT03---3.0.4", PAN_SMTM51_0)
    ("STARTRACK SR-140 PLUS/SR-140 plus 3328B1 AV2020.BIN", "M3329"),  # Startrack SR-140 plus: 512 KB parallel NOR M3328 (the 2005 board's bootloader)
    ("STARTRACK M3328F/startrackm3328f A1-5812.bin", "M3329"),    # Startrack M3328F: 512 KB parallel NOR M3328F
    ("SKYSTAR 1500 SUPER PLUS/skystar 1500super plus 3328f C1-5812.bin", "M3329"),  # Skystar 1500 super plus: 512 KB parallel NOR M3328F
    ("NEOSAT NEO 2015 FTA/Neosat Neo 2015 FTA.BIN", "M3329"),     # Neosat NEO 2015 FTA: 1 MB parallel NOR M3328G (chip ID 0x3327)
    ("ECHOLINK EL-9119/M3105D_REV2.0B (2013-03-30).bin", "M3329"),  # Echolink EL-9119: 2 MB SPI M3105D ("DMB01---1.0.0", SDK 4.0, DVB-S2 MPEG-4)
    ("ECHOLINK EL-9119 HDMI/EL 9119 HDMI M3501D AV2012.abs", "M3329"),  # Echolink EL-9119 HDMI: the same (the name has the demodulator's number)
    ("SAMTEL 7000 GALAXY/SAMTEL7000mpg4M3105D AV2012.abs", "M3329"),  # Samtel 7000 Galaxy: the same
    ("STARTRACK SR-150/EL 999 MPEG4 ALi m3105D.bin", "M3329"),    # Startrack SR-150: the same, another maker's build
    ("AX502Combo_HSJU_V1.28B22_PVR+mcas+sharing_170410..abs", "M3503"),  # Opticum AX 502 Combo: 8 MB SPI 128 MB DDR3 M3516A / M3503 ("HSJU" bootloader, LZO1X)
    ("A103_20141204_V1.27B8.abs", "M3503"),                       # Ferguson Ariva 103: 8 MB SPI 128 MB DDR3 M3511 / M3503 ("HSM9" bootloader, LZO1X + AT88SC)
    ("A153Combo_20150320_V1.28B3.abs", "M3503"),                  # Ferguson Ariva 153 Combo: 8 MB SPI 128 MB DDR3 M3516 / M3503 ("HSJN" bootloader, LZO1X + AT88SC)
    ("OPENBOX_V8S_3511HD_CMT_150519039D.abs", "M3503"),           # Openbox V8S: 8 MB SPI 128 MB DDR3 M3511 / M3503 ("DVBS2---0.1.0", 13-byte XOR + LZMA SDK 9.x)
    ("OPENBOX_V8SE_CMT_14101606B3.abs", "M3503"),                 # Openbox V8Se: 8 MB SPI 128 MB DDR3 M3511 / M3503 ("DVBS2---0.1.0", 13-byte XOR + LZMA SDK 9.x)
    ("AMIKO_HD8250_2.4.58_emu.abs", "M3503"),                     # Amiko HD8250+: 8 MB SPI 256 MB DDR3 M3516A / M3503 ("M3516A 1.1.7", SEE at 0xAE000200)
    ("skybox s12.abs", "M3602"),                                  # Skybox S12: 4 MB SPI M3602 ("SMT---1.0.0", 256-byte S-box + LZMA SDK 9.x)
    ("SKYBOX F4_GPRS_3601HD_1210310486.abs", "M3602"),            # Skybox F4 GPRS: 4 MB SPI M3601E / M3602 ("DVBS2---0.1.0", 13-byte XOR + LZMA SDK 9.x)
    ("SKYBOX_A3_A4_M5_3606HD_CMT_14012005F1.abs", "M3602"),       # Skybox A3 / A4 / M5: 4 MB SPI M3606 / M3602 ("DVBS2---0.1.0", 13-byte XOR + LZMA SDK 9.x)
    ("X3_OPENBOX_USBWifi_Europe_120726.abs", "M3602"),            # Openbox X3 / Q3: 4 MB SPI M3601E / M3602 ("DVBS2---0.1.0", 13-byte XOR + LZMA SDK 9.x)
]

from concurrent.futures import ThreadPoolExecutor

print("=== Test: chips.detect() picks each image's chip family ===")
failures = 0
detected_by_path = {}
seen_expected = set()
duplicate_expected = []

def _detect_file(path):
    with open(path, "rb") as f:
        return chips.detect(f.read()).__name__

expected_resolved = []
for dump, family in EXPECTED:
    resolved = resolve_dump(dump)
    norm = os.path.normcase(os.path.abspath(resolved))
    if norm in seen_expected:
        duplicate_expected.append(dump)
    seen_expected.add(norm)
    expected_resolved.append((dump, family, resolved, norm))

with ThreadPoolExecutor(max_workers=8) as pool:
    expected_results = list(pool.map(lambda item: _detect_file(item[2]), expected_resolved))

for (dump, family, _resolved, norm), got in zip(expected_resolved, expected_results):
    detected_by_path[norm] = got
    ok = got == family
    failures += not ok
    print(f"  [{'PASS' if ok else 'FAIL'}] {dump}: {got}" + ("" if ok else f" (expected {family})"))

ok_no_dups = not duplicate_expected
failures += not ok_no_dups
print(f"  [{'PASS' if ok_no_dups else 'FAIL'}] EXPECTED has no duplicate entries"
      + ("" if ok_no_dups else f": {duplicate_expected}"))

ok_short = all(chips.detect(buf) is chips.M3801 for buf in (b"", b"\x00" * 64, b"\xFF" * 0x490))
failures += not ok_short
print(f"  [{'PASS' if ok_short else 'FAIL'}] short / empty buffers safely fall back to M3801")

catalog_entries = dump_catalog.catalog()
catalog_mismatches = []
missing_catalog = [(path, os.path.normcase(os.path.abspath(path)))
                   for path, data in catalog_entries
                   if data is not None and os.path.normcase(os.path.abspath(path)) not in detected_by_path]
if missing_catalog:
    with ThreadPoolExecutor(max_workers=8) as pool:
        for (_path, norm), got in zip(missing_catalog, pool.map(lambda item: _detect_file(item[0]), missing_catalog)):
            detected_by_path[norm] = got
for path, data in catalog_entries:
    if data is None:
        continue
    norm = os.path.normcase(os.path.abspath(path))
    got = detected_by_path[norm]
    want_fam = data["device"]["family"].split()[0]
    if got != want_fam:
        catalog_mismatches.append((os.path.basename(path), got, want_fam))
ok_all = len(catalog_entries) >= 100 and not catalog_mismatches
failures += not ok_all
print(f"  [{'PASS' if ok_all else 'FAIL'}] all {len(catalog_entries)} catalog dumps match their sidecar chip family"
      + ("" if ok_all else f": {catalog_mismatches}"))

with open(resolve_dump("URZ0083_V1.2.5.abs"), "rb") as f:
    chain = chunk_chain(f.read())
want = [(0x000000, "bootloader", "DVBT---0.1.0"), (0x01FE00, "HDCPKey", "Demo s3602"),
        (0x020000, "maincode", "Demo M3606"), (0x170000, "Radioback", "1.0.0"),
        (0x177200, "countryband", "1.0.0"), (0x17FF80, "userdb", "1.0.0")]
ok = chain == want
failures += not ok
print(f"  [{'PASS' if ok else 'FAIL'}] chunk_chain(URZ0083_V1.2.5.abs): "
      + ", ".join(f"{name}@0x{off:06X} ({version})" for off, name, version in chain))

import lzma
import struct


def build(word):
    """A 1 MB image with a SEE chunk and a 4 KB maincode of `word` only; its first
    and last 256 bytes and those at a quarter are the same for every word."""
    code = lzma.compress(struct.pack("<I", word) * 1024, format=lzma.FORMAT_ALONE)
    image = bytearray(b"\xFF" * 0x100000)
    for at, cid, body, nxt, name in ((0, 1, b"", 0x20000, b"bootloader"), (0x20000, 0x01FE0101, code, 0x60000, b"maincode"),
                                     (0x80000, 0x02FE0101, b"", 0, b"seecode")):
        image[at:at + 0x80 + len(body)] = struct.pack(">IIII", cid, 0x20000, nxt, 0) + name.ljust(0x70, b"\0") + body
    return image


low, high = 0x3C02AFC0, 0x3C02BFC0          # lui $v0 of SYS_FLASH_BASE_ADDR on a 128 / 256 MB box
got = [(maincode(image)[:4], uses_256m_ddr(image)) for image in (build(low), build(high), build(low))]
want = [(struct.pack("<I", word), word == high) for word in (low, high, low)]
ok = got == want
failures += not ok
print(f"  [{'PASS' if ok else 'FAIL'}] maincode() and uses_256m_ddr() tell two builds with different maincodes apart"
      + ("" if ok else f": {got}"))

from chips.m3329 import M3329
for m3329_dump, want_spi in (
    ("sat_main_ali3329-s15125_dump_eeprom_by_h2h_ok.bin", False),
    ("dump bigsat 6500 lux.bin", False),
    ("DumpFlash Opticum4000a(Globo7xxx)4,5w.bin", False),
    ("flash ECHOLINK EL700FTA mx29lv160.bin", False),
    ("dump opticum x80 premium.bin", True),
    ("7300PVR.bin", True),
    ("ali_dvbs_v4_rock_3329c_v1.1.7_starsat_20080222.bin", True),   # (it names both kinds of driver)
    ("STARTRACK SR-140 PLUS/SR-140 plus 3328B1 AV2020.BIN", False),
    ("STARTRACK M3328F/startrackm3328f A1-5812.bin", False),
    ("SKYSTAR 1500 SUPER PLUS/skystar 1500super plus 3328f C1-5812.bin", False),
    ("NEOSAT NEO 2015 FTA/Neosat Neo 2015 FTA.BIN", False),
    ("ECHOLINK EL-9119/M3105D_REV2.0B (2013-03-30).bin", True),
    ("ECHOLINK EL-9119 HDMI/EL 9119 HDMI M3501D AV2012.abs", True),
    ("SAMTEL 7000 GALAXY/SAMTEL7000mpg4M3105D AV2012.abs", True),
    ("STARTRACK SR-150/EL 999 MPEG4 ALi m3105D.bin", True),
    ("ECHOLINK EL-999 ULTRA PLUS/EL-999 Ultra Plus S-GN421.abs", True),
    ("ECHOLINK EL-9111 GOLD/Echolink EL-9111 Gold M3105D-AV2012 MPEG4.abs", True),
    ("ECHOSTAR ES-9090/Echostar ES-9090 and SR-888 mpeg4.abs", True),
    ("GALAXY 1000HD/Galaxy 1000HD GSR-GN427-v2.0.bin", True),
):
    with open(resolve_dump(m3329_dump), "rb") as f:
        got_spi = M3329._uses_spi_flash(f.read())
    ok = got_spi is want_spi
    failures += not ok
    print(f"  [{'PASS' if ok else 'FAIL'}] M3329._uses_spi_flash({m3329_dump}): {got_spi}")

# The chip word a bootloader insists on (M3329._required_chip_word): the Neosat NEO 2015's goes on as an
# M3328G only, ID 0x3327 with 0x08 above the revision byte; no other image of the family has such a check.
# And the M3105 (M3329._is_m3105), an M3101 with a start-up path and a DDR memory set-up of its own: eight images
M3105 = ("ECHOLINK EL-9119/M3105D_REV2.0B (2013-03-30).bin", "ECHOLINK EL-9119 HDMI/EL 9119 HDMI M3501D AV2012.abs",
         "SAMTEL 7000 GALAXY/SAMTEL7000mpg4M3105D AV2012.abs", "STARTRACK SR-150/EL 999 MPEG4 ALi m3105D.bin",
         "ECHOLINK EL-999 ULTRA PLUS/EL-999 Ultra Plus S-GN421.abs", "ECHOLINK EL-9111 GOLD/Echolink EL-9111 Gold M3105D-AV2012 MPEG4.abs",
         "ECHOSTAR ES-9090/Echostar ES-9090 and SR-888 mpeg4.abs", "GALAXY 1000HD/Galaxy 1000HD GSR-GN427-v2.0.bin")
for m3329_dump, want_word in (
    *((dump, None) for dump in M3105),
    ("NEOSAT NEO 2015 FTA/Neosat Neo 2015 FTA.BIN", (0x3327, 0x0800)),
    ("STARTRACK SR-140 PLUS/SR-140 plus 3328B1 AV2020.BIN", None),
    ("STARTRACK M3328F/startrackm3328f A1-5812.bin", None),
    ("SKYSTAR 1500 SUPER PLUS/skystar 1500super plus 3328f C1-5812.bin", None),
    ("sat_main_ali3329-s15125_dump_eeprom_by_h2h_ok.bin", None),
    ("dump bigsat 6500 lux.bin", None),
    ("DumpFlash Opticum4000a(Globo7xxx)4,5w.bin", None),
    ("flash ECHOLINK EL700FTA mx29lv160.bin", None),
    ("dump opticum x80 premium.bin", None),
    ("7300PVR.bin", None),
    ("ali_dvbs_v4_rock_3329c_v1.1.7_starsat_20080222.bin", None),
):
    with open(resolve_dump(m3329_dump), "rb") as f:
        image = f.read()
    got_word, got_m3105 = M3329._required_chip_word(image), M3329._is_m3105(image)
    ok = got_word == want_word and got_m3105 == (m3329_dump in M3105)
    failures += not ok
    print(f"  [{'PASS' if ok else 'FAIL'}] M3329._required_chip_word({m3329_dump}): "
          + ("none" if got_word is None else f"ID 0x{got_word[0]:04X}, bits 0x{got_word[1]:04X}")
          + (", an M3105" if got_m3105 else ""))

print(f"\n[{'PASS' if not failures else 'FAIL'}] chip family detection")
sys.exit(1 if failures else 0)
