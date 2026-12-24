"""
ALi set-top-box SoCs (the M3329 to the C3505 / C3507 and the M3821 families,
chips/): the device models of the ALi platform (platforms.ALI).

ALi's devices sit in one register window at physical 0x18000000 (kseg1
0xB8000000); the device handlers take offsets in it.  Which of these models a
chip carries is its chip family's choice (chips/*.py); the window itself, the
flash mirrors and the devices every ALi chip has are platforms.AliPlatform's.

  ge_m36f       the GE_M36F 2D graphics engine (0xB800A000), most boxes' OSD
  ge_m3602      the M3602's own graphics engine (0xB800C000, the Ariva T50)
  gma_capture   the GMA display layers: what the OSD shows, as a picture
  video_m36     the MPEG video engine and the video output's field interrupt
  dmx_m36       the transport-stream demultiplexer DMX0 (0xB8022000; two on the M3105, 0xB8005000 / 0xB8006000)
  ir_remote     the M6303 IR receiver (0xB8018100) and the remote's key codes
  i2c_scb       the hardware I2C masters (SCB, 0xB8018200 ...; 0xB8001200 / 0xB8001700 on the M3105)
  smc_m36       the smart-card controller (0xB8018800 / 0xB8018900)
  rtc_m36       the M3801's real-time clock (0xB8018A00)
  watchdog      the watchdog counter (0xB8018500)
  standby       the standby controllers (0xB8018D00; 0xB8050000), which switch the box off and on
  usb_host      the USB 2.0 host controller and the virtual USB devices
  ehci_host     the EHCI host controller of the M3503 and the C3503 / C3505 / C3507 (0xB803A000)
  crypto_engine the S3602-platform chips' crypto engine (0xB8034000)

The MStar platform's devices are mstar/; the chips on the boards around the
SoC (tuners, demodulators, flash parts, front panels) are the modules beside
this package.
"""
