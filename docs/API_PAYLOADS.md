# API & Hardware Protocol Reference

---

## Table of Contents

- [API Reference](#api-reference)
  - [1. Service Engineer Login](#1-service-engineer-login)
  - [2. Fetch Dispenser Unit Firmware List](#2-fetch-dispenser-unit-firmware-list)
  - [3. Download Encrypted Firmware](#3-download-encrypted-firmware)
  - [4. Sync Audit Log](#4-sync-audit-log)
  - [5. AWS KMS Key Decryption](#5-aws-kms-key-decryption)
- [Hardware Serial Protocol (512-Byte Display Frame)](#hardware-serial-protocol-512-byte-display-frame)
  - [Frame Overview](#frame-overview)
  - [Byte Offsets (512-Byte Binary Frame)](#byte-offsets-512-byte-binary-frame)
  - [Hex-String Offsets (1024-Char Hex Representation)](#hex-string-offsets-1024-char-hex-representation)
  - [Nozzle Block Layout (4 × 136 Hex Chars)](#nozzle-block-layout-4--136-hex-chars)
  - [Outgoing Hash Packet Layout](#outgoing-hash-packet-layout)

---

## API Reference

Base URL: `SERVER_URL` (default: `https://bootloader.czarmetricsystem.com/`)

### 1. Service Engineer Login

Authenticates a service engineer and returns a JWT token and profile metadata.

- **Endpoint:** `POST /api/auth/serviceEngineer/phonelogin`
- **Auth:** None
- **Timeout:** `10s`

**Headers**

| Header | Value |
| :--- | :--- |
| `Content-Type` | `application/json` |

**Request Payload**

```json
{
  "phoneNo": "+91-9876543210",
  "password": "your_password",
  "deviceID": "41999990"
}
```

**Response (`200 OK`)**

```json
{
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "data": {
    "employeeName": "DISHANT",
    "employeeId": "CZART013"
  }
}
```

**Error Behavior**

| Condition | Result |
| :--- | :--- |
| Non-200 or missing `token` | Login failed (`L-11` / `E-51`) |
| Connection error / timeout | Network error (`L-10` / `L-12`) |

---

### 2. Fetch Dispenser Unit Firmware List

Retrieves available firmware files and encryption configuration for the connected DU and Display.

- **Endpoint:** `GET /api/dispenserUnit/DU_Update`
- **Auth:** Bearer JWT
- **Timeout:** `15s`

**Headers**

| Header | Value |
| :--- | :--- |
| `Authorization` | `Bearer <jwt_token>` |
| `deviceID` | `41999990` |
| `duNumber` | `99123456` |
| `displayNumber` | `12345678` |

**Response (`200 OK`)**

```json
{
  "response": {
    "fileName": [
      "20260924_LPGV11_15.bin"
    ],
    "fileId": [
      "67d154e22b56ee856455c7e9"
    ]
  },
  "isEncryptionEnable": true
}
```

**Error Response (Non-200)**

```json
{
  "message": "No DU assigned to this Service Engineer"
}
```

---

### 3. Download Encrypted Firmware

Streams the AES-256-ECB encrypted firmware binary along with integrity hashes and the KMS-encrypted data key.

- **Endpoint:** `GET /api/file/fileDownload/{file_id}`
- **Auth:** Bearer JWT
- **Timeout:** `30s` (streamed in `8192`-byte chunks; up to 3 retries on transient network/`5xx` errors)

**Headers**

| Header | Value |
| :--- | :--- |
| `Authorization` | `Bearer <jwt_token>` |

**Response (`200 OK`)**

- **Body:** Raw encrypted binary stream.
- **Headers:**

| Header | Description |
| :--- | :--- |
| `Content-Disposition` | `attachment; filename="<firmware_name>.bin"` |
| `X-Original-File-Hash` | SHA-256 hex digest of decrypted firmware (`D-24` on mismatch) |
| `X-Encrypted-File-Hash` | SHA-256 hex digest of downloaded encrypted bytes (`D-23` on mismatch) |
| `X-Encrypted-key` | JSON array containing base64-encoded AWS KMS ciphertext blob |

Example `X-Encrypted-key` header:

```json
["AQIDAHgRjgNuu/B+uCzOrdl/9temCztSngYHngTa16L0am4/..."]
```

---

### 4. Sync Audit Log

Uploads programming attempt and error records to the backend.

- **Endpoint:** `POST /api/logs/data-log`
- **Auth:** None
- **Timeout:** `10s`

**Headers**

| Header | Value |
| :--- | :--- |
| `Content-Type` | `application/json` |

**Request Payload**

```json
{
  "Log_ID": "41999990_261208140545_1",
  "phoneNo": "+91-9876543210",
  "IP_Address": "192.168.1.25",
  "Date": "08-12-2026",
  "Time": "14:05:45",
  "DISPENSER_Serial_Number": "99123456",
  "DISPLAY_Serial_Number": "12345678",
  "FileName": "20260924_LPGV11_15.bin",
  "Result": "Fail",
  "Error_Description": "Downloaded file hash does not match the expected encrypted hash from server",
  "errorCode": "D-23"
}
```

> On pre-handshake failures (login or handshake timeout), `DISPENSER_Serial_Number`, `DISPLAY_Serial_Number`, and `FileName` are `""`.

---

### 5. AWS KMS Key Decryption

- **Service:** AWS KMS (`ap-south-1`)
- **Operation:** `Decrypt`
- **Input:** `CiphertextBlob` (base64-decoded `X-Encrypted-key[0]`)
- **Output:** `Plaintext` (32-byte AES-256-ECB key used to decrypt the firmware binary; `D-25` on failure)

---

## Hardware Serial Protocol (512-Byte Display Frame)

### Frame Overview

- **Baud Rate:** `115200`
- **Frame Size:** `512` bytes (`1024` hex characters)
- **CRC:** CRC-16 computed over bytes `[0:510]` (stored little-endian at `[510:512]`)
- **Encryption:** Optional AES-256-CBC (if initial SOP/EOP or CRC check fails, the 512-byte frame is decrypted using `AES_KEY` / `AES_IV`)

```
+-----+------------------+----------+----------+----------+-----+--------+
| SOP |     Payload      | Reserved | FW v1/v2 | Enc Key  | EOP | CRC-16 |
| [0] |    [1 .. 392]    |          | [393-394]| [395-426]|[509]|[510-511]|
+-----+------------------+----------+----------+----------+-----+--------+
```

---

### Byte Offsets (512-Byte Binary Frame)

| Byte Offset | Size (Bytes) | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | `1` | `SOP` | Start of Packet marker (`0x2A` / `'*'`) |
| `1 .. 4` | `4` | `DU Number` | Dispenser Unit serial number (8 digits, starts with `99`) |
| `5 .. 8` | `4` | `Display Number` | Display serial number (8 digits, starts with `12`) |
| `9 .. 392` | `384` | `Display & Nozzle Telemetry` | Display firmware, SHA-256 signature, mode, on/off state, and 4 nozzle records |
| `393` | `1` | `FW_V1` | Bootloader/firmware major version |
| `394` | `1` | `FW_V2` | Bootloader/firmware minor version |
| `395 .. 426` | `32` | `Encryption Key` | Per-session AES-256 key (decrypted with AES-256-CBC when frame is encrypted) |
| `427` | `1` | `Hardware Type` | v1.2 only: `0x01` = `display`, `0x02` = `slave_display` |
| `428 .. 508` | `81` | `Reserved / Padding` | Unused / zero-padded |
| `509` | `1` | `EOP` | End of Packet marker (`0x3C` / `'<'`) |
| `510 .. 511` | `2` | `CRC16` | CRC-16 checksum over bytes `[0:510]` |

---

### Hex-String Offsets (1024-Char Hex Representation)

Used for telemetry parsing and `Display_Session` logging:

| Hex Slice | Length (Chars) | Field | Format |
| :--- | :--- | :--- | :--- |
| `[2:10]` | `8` | `DuNo` | Hex -> integer |
| `[10:18]` | `8` | `dispSrNo` | Hex -> integer |
| `[19:20]` | `1` | `firmware_v1` | Hex nibble -> integer |
| `[21:22]` | `1` | `firmware_v2` | Hex nibble -> integer (`"{v1}.{v2}"`) |
| `[22:85]` | `63` | `displayShaSign` | Prefixed with `"0x"` |
| `[87:223]` | `136` | `Nozzle 1` | See nozzle block layout below |
| `[223:359]` | `136` | `Nozzle 2` | See nozzle block layout below |
| `[359:495]` | `136` | `Nozzle 3` | See nozzle block layout below |
| `[495:631]` | `136` | `Nozzle 4` | See nozzle block layout below |
| `[638]` | `1` | `autoMode` | Hex -> integer (`0` = manual, `1` = auto) |
| `[640:647]` | `7` | `onoff` | Hex -> integer (`0` = off, `1` = on) |

---

### Nozzle Block Layout (4 × 136 Hex Chars)

Base offsets: `[87, 223, 359, 495]`

| Relative Slice | Length (Chars) | Field | Format |
| :--- | :--- | :--- | :--- |
| `[+0 : +1]` | `1` | `nozzle_ID` | Hex -> integer |
| `[+1 : +9]` | `8` | `Amount` (integer part) | Combined with fractional as `"{int}.{frac}"` |
| `[+9 : +13]` | `4` | `Amount` (fractional) | Combined with integer part |
| `[+13 : +21]` | `8` | `Volume` (integer part) | Combined with fractional as `"{int}.{frac}"` |
| `[+21 : +25]` | `4` | `Volume` (fractional) | Combined with integer part |
| `[+25 : +33]` | `8` | `KFactor` | Hex -> integer |
| `[+33 : +35]` | `2` | `Date (DD)` | Hex -> integer |
| `[+35 : +37]` | `2` | `Month (MM)` | Hex -> integer |
| `[+37 : +39]` | `2` | `Year (YY)` | Hex -> integer |
| `[+39 : +41]` | `2` | `Hour (HH)` | Hex -> integer |
| `[+41 : +43]` | `2` | `Minute (MM)` | Hex -> integer |
| `[+43 : +45]` | `2` | `Second (SS)` | Hex -> integer (`"DD/MM/YY-HH:MM:SS"`) |
| `[+45 : +53]` | `8` | `TXN` | Hex -> integer |
| `[+53 : +54]` | `1` | `FW` major | Hex -> integer (`"{maj}.{min}"`) |
| `[+54 : +55]` | `1` | `FW` minor | Hex -> integer |
| `[+55 : +119]` | `64` | `SHA` | Prefixed with `"0x"` |

---

### Outgoing Hash Packet Layout

#### v1.0 / v1.1 (64-Byte Packet)

| Byte Offset | Size (Bytes) | Field |
| :--- | :--- | :--- |
| `0` | `1` | `SOP` (`0x2A`) |
| `1 .. 32` | `32` | Firmware `SHA-256` hash |
| `33 .. 60` | `28` | Zero padding |
| `61` | `1` | `EOP` (`0x3C`) |
| `62 .. 63` | `2` | `CRC16` over `[0:62]` |

#### v1.2+ (512-Byte Packet)

| Byte Offset | Size (Bytes) | Field |
| :--- | :--- | :--- |
| `0` | `1` | `SOP` (`0x2A`) |
| `1 .. 32` | `32` | Firmware `SHA-256` hash |
| `33 .. 40` | `8` | `Employee Code` (ASCII) |
| `41 .. 65` | `25` | `Username` (ASCII) |
| `66 .. 81` | `16` | `Phone Number` (ASCII) |
| `82 .. 89` | `8` | `Device ID` (ASCII) |
| `90 .. 508` | `419` | Zero padding |
| `509` | `1` | `EOP` (`0x3C`) |
| `510 .. 511` | `2` | `CRC16` over `[0:510]` |
