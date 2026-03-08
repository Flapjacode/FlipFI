# C3 Ghost — Flipper Zero Edition

ESP32-C3 WiFi pentest toolkit, converted to a Flipper Zero app.

```
  ORIGINAL: ESP32-C3 ──SPI──► ST7735 TFT (standalone)

  NEW:
  Flipper Zero  ◄──UART 115200──►  ESP32-C3 module
  (UI / menus)                     (WiFi engine)
```

---

## Hardware Wiring

| Flipper GPIO | ESP32-C3 GPIO | Purpose   |
|-------------|--------------|-----------|
| 13 (TX)     | 14 (RX)      | UART TX   |
| 14 (RX)     | 13 (TX)      | UART RX   |
| GND         | GND          | Ground    |
| 3V3         | 3V3          | Power     |

---

## Build — Flipper app

```bash
git clone --recursive https://github.com/flipperdevices/flipperzero-firmware
cd flipperzero-firmware
cp -r /path/to/c3_ghost applications_user/c3_ghost
./fbt fap_c3_ghost
# Copy dist/*.fap to /ext/apps/GPIO/ on Flipper SD card
```

## Build — ESP32 firmware

Open `esp32_firmware.ino` in Arduino IDE, board = **ESP32C3 Dev Module**, flash normally.

---

## App Navigation

```
Main Menu
├── WiFi Scan        Up/Down=scroll, OK=detail
├── WiFi Analyzer    channel bar chart
├── Beacon Spam      OK=start/stop
├── Deauth Attack    Up/Down=target, OK=start/stop
├── Probe Sniff      OK=start/stop
├── Pkt Monitor      OK=start/stop
├── Evil Twin        Up/Down=target, OK=start/stop
├── System Info
└── Settings         Channel +/−
```

Back on Main Menu = exit app.

---

## UART Protocol (plain text, \n terminated)

**Flipper → ESP32:** `CMD:<command>\n`  
**ESP32 → Flipper:** `DATA:...`, `STAT:...`, `PROBE:...`, `BURST:n`, `FRAMES:n`, `CLIENTS:n`, `CHMAP:...`, `CH:n`, `OK`

See README for full command table.

---

## Legal Notice
For authorised security testing only.
