# CZAR Python Bootloader — Developer Guide

---

## Table of Contents

- [1. Overview](#1-overview)
- [2. Tech Stack](#2-tech-stack)
- [3. Configuration (`.env`)](#3-configuration-env)
- [4. Architecture & State](#4-architecture--state)
- [5. Execution Flow](#5-execution-flow)
- [6. Hardware Serial Protocol (512-Byte Display Frame)](#6-hardware-serial-protocol-512-byte-display-frame)
- [7. API Endpoints](#7-api-endpoints)
- [8. Database & Logging](#8-database--logging)
- [9. Build & Packaging](#9-build--packaging)

---

## 1. Overview

CZAR Python Bootloader is a Raspberry Pi touchscreen application for updating Dispenser Unit (DU) display firmware.

Core responsibilities:
- Wi-Fi discovery, connection, and internet verification
- Service engineer authentication (JWT)
- UART/serial + GPIO handshake with display hardware (512-byte frame)
- Authorized firmware lookup and encrypted binary download
- AWS KMS key decryption and AES-256-ECB firmware decryption
- SHA-256 integrity verification and versioned hash packet transmission
- MCU flashing via Microchip UART bootloader protocol
- Local SQLite3/CSV persistence and remote audit log synchronization

---

## 2. Tech Stack

| Component | Technology |
| :--- | :--- |
| Language | Python 3 |
| UI | `ttkbootstrap` (Tkinter, `litera` theme) + T9 on-screen keypad |
| Serial / GPIO | `pyserial`, `gpiozero` (`lgpio` / `gpiochip4` on RPi 5) |
| Networking | `requests` |
| Cryptography | `pycryptodome` (AES-256-ECB, AES-256-CBC), `hashlib` (SHA-256) |
| Cloud KMS | `boto3` (AWS KMS, region `ap-south-1`) |
| Database | `peewee` ORM + SQLite3 |
| Config | `python-dotenv` |
| Packaging | `PyInstaller` |

---

## 3. Configuration (`.env`)

| Variable | Description | Default |
| :--- | :--- | :--- |
| `SERVER_URL` | Backend base URL | `https://bootloader.czarmetricsystem.com/` |
| `DEVICE_ID` | Bootloader device ID | `41999990` |
| `SERIAL_PORT` | UART device path | `/dev/ttyAMA0` |
| `SERIAL_BAUD` | UART baud rate | `115200` |
| `SERIAL_TIMEOUT` | Serial read timeout (seconds) | `15` |
| `GPIOCHIP` | GPIO chip name | `gpiochip4` |
| `BL_DETECT_PIN` | Bootloader detect GPIO pin | `17` |
| `DISPLAY_ON_PIN` | Display control GPIO pin | `4` |
| `HANDSHAKE_TIMEOUT` | Handshake timeout (seconds) | `10` |
| `AES_KEY_HEX` | 64-char hex (32-byte AES-256-CBC key for serial frames) | — |
| `AES_IV_HEX` | 32-char hex (16-byte IV for serial frames) | — |

**Frozen Build Resolution:** Checks for an external `.env` next to the executable first, then falls back to the bundled `.env`.

---

## 4. Architecture & State

### UI Controller
- Initializes SQLite tables on startup.
- Lazily instantiates and caches page frames in `FrameDict`.
- Calls `on_show()` whenever a page is raised.
- Provides `run_on_main_thread()` for safe UI updates from worker threads.

### Global State (`AppState` Singleton, thread-safe via `threading.Lock`)

| Category | Fields |
| :--- | :--- |
| Auth | `phone_number`, `jwt_token`, `service_engineer`, `employee_id` |
| Handshake | `du_number`, `display_number`, `raw_512_bytes`, `bootloader_version`, `hardware_type` |
| Encryption | `is_encryption_enabled`, `encryption_key` (32 bytes) |
| Firmware | `selected_file_id`, `selected_file_name`, `du_options` |
| DB Link | `current_display_session_id`, `current_display_session_timestamp` |

---

## 5. Execution Flow

1. **Startup (Splash):** Loads logo → checks active Wi-Fi → routes to Login or Wi-Fi Scan.
2. **Wi-Fi Setup:** Scan → SSID List (touch drag scroll + black selection border) → Password / Manual Entry (T9 keypad, `Show`/`Hide` toggle, auto-cleared fields) → Internet check → Login.
3. **Authentication:** `POST /api/auth/serviceEngineer/phonelogin` → stores JWT + engineer info.
4. **Hardware Handshake & DU Lookup:**
   - Drives `BL_DETECT_PIN` HIGH.
   - Reads 512 bytes (1024 hex chars) from UART at `115200` baud.
   - Validates SOP/EOP and CRC-16 (scans offsets `1..16` for power-on noise; decrypts with AES-256-CBC if encrypted).
   - Extracts DU number, Display number, FW version, hardware type, and session key.
   - Logs Display + 4 Nozzle records to SQLite & CSV.
   - Calls `GET /api/dispenserUnit/DU_Update`.
   - Single file → auto-download; multiple files → File Selection screen.
5. **Download, Verification & Decryption:**
   - Raises `BL_DETECT_PIN` HIGH.
   - Streams `GET /api/file/fileDownload/{file_id}` (`8192`-byte chunks, up to 3 retries on transient network/`5xx` errors).
   - Verifies downloaded SHA-256 against `X-Encrypted-File-Hash`.
   - Base64-decodes `X-Encrypted-key[0]` and decrypts data key via AWS KMS.
   - Decrypts firmware using AES-256-ECB and verifies `X-Original-File-Hash`.
   - Builds versioned hash packet (`64B` for `v1.0`/`v1.1`, `512B` for `v1.2+`), encrypts with AES-256-CBC if required, lowers `BL_DETECT_PIN` LOW, and writes packet over UART.
6. **MCU Flashing:**
   - Saves decrypted binary to temp directory.
   - Runs Microchip UART bootloader sequence (`UNLOCK`, `DATA`, `VERIFY`, `RESET`).
   - Cleans up temp binary and logs final status.

---

## 6. Hardware Serial Protocol (512-Byte Display Frame)

- **Baud:** `115200` | **Size:** `512` bytes (`1024` hex chars) | **CRC:** CRC-16 over bytes `[0:510]`

### Binary Byte Offsets

| Byte Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | `1` | `SOP` | Start of Packet (`0x2A` / `'*'`) |
| `1 .. 4` | `4` | `DU Number` | 8 digits, starts with `99` |
| `5 .. 8` | `4` | `Display Number` | 8 digits, starts with `12` |
| `9 .. 392` | `384` | `Telemetry` | Display & 4 nozzle records |
| `393` | `1` | `FW_V1` | Major firmware version |
| `394` | `1` | `FW_V2` | Minor firmware version |
| `395 .. 426` | `32` | `Encryption Key` | Session AES-256 key |
| `427` | `1` | `Hardware Type` | v1.2: `0x01` = `display`, `0x02` = `slave_display` |
| `428 .. 508` | `81` | `Reserved` | Padding |
| `509` | `1` | `EOP` | End of Packet (`0x3C` / `'<'`) |
| `510 .. 511` | `2` | `CRC16` | Little-endian CRC-16 |

### Hex-String Offsets (1024 Chars)

| Hex Slice | Length | Field | Format |
| :--- | :--- | :--- | :--- |
| `[2:10]` | `8` | `DuNo` | Hex → int |
| `[10:18]` | `8` | `dispSrNo` | Hex → int |
| `[19:20]` | `1` | `firmware_v1` | Hex → int |
| `[21:22]` | `1` | `firmware_v2` | Hex → int |
| `[22:85]` | `63` | `displayShaSign` | `"0x" + hex` |
| `[87:223]` | `136` | `Nozzle 1` | Nozzle block |
| `[223:359]` | `136` | `Nozzle 2` | Nozzle block |
| `[359:495]` | `136` | `Nozzle 3` | Nozzle block |
| `[495:631]` | `136` | `Nozzle 4` | Nozzle block |
| `[638]` | `1` | `autoMode` | `0` = manual, `1` = auto |
| `[640:647]` | `7` | `onoff` | `0` = off, `1` = on |

### Nozzle Block Layout (Base Offsets: `87, 223, 359, 495`)

| Relative Slice | Length | Field | Format |
| :--- | :--- | :--- | :--- |
| `[+0 : +1]` | `1` | `nozzle_ID` | Hex → int |
| `[+1 : +9]` | `8` | `Amount` (integer) | `"{int}.{frac}"` |
| `[+9 : +13]` | `4` | `Amount` (fraction) | `"{int}.{frac}"` |
| `[+13 : +21]` | `8` | `Volume` (integer) | `"{int}.{frac}"` |
| `[+21 : +25]` | `4` | `Volume` (fraction) | `"{int}.{frac}"` |
| `[+25 : +33]` | `8` | `KFactor` | Hex → int |
| `[+33 : +45]` | `12` | `Timestamp` | `DD, MM, YY, HH, MM, SS` (2 chars each) |
| `[+45 : +53]` | `8` | `TXN` | Hex → int |
| `[+53 : +55]` | `2` | `FW` | `"{maj}.{min}"` (1 char each) |
| `[+55 : +119]` | `64` | `SHA` | `"0x" + hex` |

### Outgoing Hash Packet

- **v1.0 / v1.1 (64 bytes):** `[0] SOP` | `[1..32] SHA-256` | `[33..60] Zero pad` | `[61] EOP` | `[62..63] CRC-16`
- **v1.2+ (512 bytes):** `[0] SOP` | `[1..32] SHA-256` | `[33..40] Employee Code` | `[41..65] Username` | `[66..81] Phone` | `[82..89] Device ID` | `[90..508] Zero pad` | `[509] EOP` | `[510..511] CRC-16`

---

## 7. API Endpoints

| Method & Endpoint | Request / Headers | Response |
| :--- | :--- | :--- |
| `POST /api/auth/serviceEngineer/phonelogin` | `{"phoneNo", "password", "deviceID"}` | `{"token", "data": {"employeeName", "employeeId"}}` |
| `GET /api/dispenserUnit/DU_Update` | Headers: `Authorization`, `deviceID`, `duNumber`, `displayNumber` | `{"response": {"fileName": [...], "fileId": [...]}, "isEncryptionEnable"}` |
| `GET /api/file/fileDownload/{file_id}` | Header: `Authorization` | Encrypted binary stream + `X-Original-File-Hash`, `X-Encrypted-File-Hash`, `X-Encrypted-key` |
| `POST /api/logs/data-log` | `{"Log_ID", "phoneNo", "IP_Address", "Date", "Time", "DISPENSER_Serial_Number", "DISPLAY_Serial_Number", "FileName", "Result", "Error_Description", "errorCode"}` | Status & log acknowledgement |

---

## 8. Database & Logging

- **Storage Directory:** `~/.czar-bootloader/`
- **SQLite Database:** `~/.czar-bootloader/bootloader.db`

| Table | Description |
| :--- | :--- |
| `Display_Session` | 1 row per successful 512-byte handshake |
| `Nozzle_Log` | 4 rows per `Display_Session` (`ON DELETE CASCADE`) |
| `Programming_Log` | 1 row per update attempt (nullable FK `ON DELETE SET NULL`) |

- **Error Codes (`L-XX`, `H-XX`, `D-XX`, `P-15`):** Loaded from `error_codes.json` with built-in fallbacks so all `ErrorCode` attributes remain available in frozen builds.

---

## 9. Build & Packaging

```bash
./scripts/build.sh
# or directly:
pyinstaller bootloader.spec --clean
```

- **Output:** `dist/czar_bootloader/czar_bootloader`
- **Bundled Data:** `assets/czar.png`, `core/error_codes.json`, `.env`, `ttkbootstrap`, `gpiozero`, `lgpio`

