"""
Bootloader Download Module for Python Bootloader Application.

This module handles firmware file download, verification, decryption, and
preparation for flashing to the display hardware. It's the core of the
firmware update process.

Key Features:
    - Secure file download with token authentication
    - Encrypted file hash verification (SHA-256)
    - AWS KMS key decryption for file encryption key
    - AES-256-ECB file decryption
    - Original file hash verification after decryption
    - Final packet preparation with encryption support
    - Serial port communication for hash transmission

Process Flow:
    1. Download encrypted firmware from server
    2. Verify downloaded file hash
    3. Decrypt the file encryption key via KMS
    4. Decrypt firmware file with data key
    5. Verify decrypted file hash
    6. Format and encrypt final hash packet
    7. Send hash packet to display via serial
    8. Trigger firmware update via btl_host.py

Functions:
    download_and_flash: Main orchestrator (calls private helpers).
    _download_firmware: Download + header extraction + hash verification.
    _decrypt_firmware: KMS key decrypt + AES file decrypt + hash check.
    _prepare_packet: Strategy pattern packet creation + encryption.
    _send_and_trigger: Serial write + save firmware + trigger update.
"""

import os
import time
import json
import base64
import requests
import tempfile
import hashlib

from utils.crypto_utils import generate_hash, decrypt_file, decrypt_key_kms
from core.protocol.crc import calculate_crc16, calculate_little_endian
from core.protocol.packet_builder import format_hash_to_64_bytes, create_512byte_packet_v12
from utils.gpio_control import turn_BL_Detect_High, turn_BL_Detect_Low
from core.logGenerator import write_log
from core.app_state import AppState
from core.constants import ErrorCode, get_error_name
from utils.decrypt_utils import encrypt_hex_block
from core.serial_port import SerialPort, SerialPortOpenError, SerialPortWriteError

from dotenv import load_dotenv
from utils.logger import logger
load_dotenv()


def sha256_hex_of_bytes(b: bytes) -> str:
    """
    Calculate SHA-256 hash of byte data.
    
    Args:
        b (bytes): Input data to hash.
        
    Returns:
        str: SHA-256 hash as 64-character lowercase hex string.
    """
    return hashlib.sha256(b).hexdigest()



def encrypt_final_packet(final_packet_bytes: bytes) -> bytes:
    """
    Encrypt the final packet (64-byte or 512-byte) using AES-256-CBC.
    
    This encryption is applied when the DU has encryption enabled,
    matching the encryption expected by the display hardware.
    
    Args:
        final_packet_bytes (bytes): Packet containing hash data (64 or 512 bytes).
        
    Returns:
        bytes: Encrypted packet (same size as input).
    """
    from utils.decrypt_utils import AES_KEY, AES_IV
    
    logger.info(f"=== ENCRYPTION DEBUG ===")
    logger.info(f"Packet size: {len(final_packet_bytes)} bytes")
    logger.info(f"Unencrypted packet (hex): {final_packet_bytes.hex()}")
    logger.info(f"AES Key (32 bytes): {AES_KEY.hex() if AES_KEY else 'NOT SET'}")
    logger.info(f"AES IV (16 bytes): {AES_IV.hex() if AES_IV else 'NOT SET'}")
    
    hex_str = final_packet_bytes.hex()
    encrypted_hex = encrypt_hex_block(hex_str)
    encrypted_bytes = bytes.fromhex(encrypted_hex)
    
    logger.info(f"Encrypted packet (hex): {encrypted_bytes.hex()}")
    logger.info(f"========================")
    
    return encrypted_bytes


# ---------------------------------------------------------------------------
# Private helpers — extracted from the former monolithic download_and_flash
# ---------------------------------------------------------------------------

def _report_error(
    err_code: str,
    description: str,
    callback_error,
    device_id: str = "",
    phoneNo: str = "",
    duNumber: str = "",
    displayNumber: str = "",
    fileName: str = "",
    ui_detail: str = "",
) -> None:
    """Log error to audit trail and notify UI with a clean, standardized message."""
    err_name = get_error_name(err_code)
    write_log(
        errorCode=err_code,
        errorName=err_name,
        result="Fail",
        description=description,
        device_id=device_id,
        phoneNo=phoneNo,
        duNumber=duNumber,
        displayNumber=displayNumber,
        fileName=fileName,
    )
    if callback_error:
        msg = f"{err_code} - {err_name}"
        if ui_detail:
            msg = f"{msg}: {ui_detail}"
        callback_error(msg)


def _download_firmware(
    file_id: str,
    token: str,
    device_id: str,
    phoneNo: str = "",
    duNumber: str = "",
    displayNumber: str = "",
    callback_message = None,
    callback_error = None,
) -> dict | None:
    phoneNo = phoneNo or AppState.get_instance().phone_number or ""
    callback_message(f"Requesting file from server...")
    server_url = os.getenv("SERVER_URL")
    if not server_url:
        _report_error(
            ErrorCode.D_DOWNLOAD_API_FAILED,
            "SERVER_URL environment variable is not set",
            callback_error,
            device_id, phoneNo, duNumber, displayNumber, file_id,
            ui_detail="Server URL not configured",
        )
        return None

    download_url = f"{server_url.rstrip('/')}/api/file/fileDownload/{file_id}"
    headers = {"Authorization": f"Bearer {token}"}

    max_attempts = 3
    resp = None
    file_bytes = None
    last_exc = None

    for attempt in range(1, max_attempts + 1):
        try:
            resp = requests.get(download_url, headers=headers, timeout=30, stream=True)
            if resp.status_code >= 500 and attempt < max_attempts:
                logger.warning(f"Download attempt {attempt}/{max_attempts} got HTTP {resp.status_code}; retrying...")
                resp.close()
                callback_message(f"Server error ({resp.status_code}), retrying ({attempt}/{max_attempts})...")
                time.sleep(attempt)
                continue

            if resp.status_code != 200:
                status_code = resp.status_code
                resp.close()
                _report_error(
                    ErrorCode.D_DOWNLOAD_API_FAILED,
                    f"Failed to download file from server. Status code: {status_code}",
                    callback_error,
                    device_id, phoneNo, duNumber, displayNumber, file_id,
                    ui_detail=f"HTTP {status_code}",
                )
                return None

            chunks = bytearray()
            for chunk in resp.iter_content(chunk_size=8192):
                if chunk:
                    chunks.extend(chunk)
            file_bytes = bytes(chunks)
            break
        except (requests.exceptions.ChunkedEncodingError, requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
            last_exc = e
            logger.warning(f"Download attempt {attempt}/{max_attempts} failed: {e}")
            if resp is not None:
                resp.close()
            if attempt < max_attempts:
                callback_message(f"Download interrupted, retrying ({attempt}/{max_attempts})...")
                time.sleep(attempt)
        except requests.exceptions.RequestException as e:
            last_exc = e
            logger.error(f"Download request failed: {e}")
            if resp is not None:
                resp.close()
            break

    if file_bytes is None:
        _report_error(
            ErrorCode.D_DOWNLOAD_API_FAILED,
            f"Firmware download failed after {max_attempts} attempts: {last_exc}",
            callback_error,
            device_id, phoneNo, duNumber, displayNumber, file_id,
            ui_detail="Connection interrupted while downloading firmware",
        )
        return None

    # Read headers (case-insensitive)
    original_hash = resp.headers.get("x-original-file-hash") or resp.headers.get("X-Original-File-Hash")
    encrypted_hash = resp.headers.get("x-encrypted-file-hash") or resp.headers.get("X-Encrypted-File-Hash")
    encrypted_key_hdr = resp.headers.get("x-encrypted-key") or resp.headers.get("X-Encrypted-Key")

    logger.info(f"original hash :  {original_hash}")
    logger.info(f"encrypted hash:  {encrypted_hash}")

    if not original_hash or not encrypted_hash or not encrypted_key_hdr:
        _report_error(
            ErrorCode.D_MISSING_HEADERS,
            "Missing required hash or key headers in firmware download response",
            callback_error,
            device_id, phoneNo, duNumber, displayNumber, file_id,
        )
        return None

    # Validate encrypted file hash
    callback_message("Checking file ....")
    calculated_encrypted_hash = sha256_hex_of_bytes(file_bytes)
    logger.info(f"Calculated encrypted hash: {calculated_encrypted_hash}")
    if calculated_encrypted_hash != encrypted_hash:
        _report_error(
            ErrorCode.D_ENCRYPTED_HASH_MISMATCH,
            "Downloaded file hash does not match the expected encrypted hash from server",
            callback_error,
            device_id, phoneNo, duNumber, displayNumber, file_id,
        )
        return None

    return {
        "file_bytes": file_bytes,
        "original_hash": original_hash,
        "encrypted_key_hdr": encrypted_key_hdr,
    }


def _decrypt_firmware(
    file_bytes: bytes,
    original_hash: str,
    encrypted_key_hdr: str,
    device_id: str,
    phoneNo: str = "",
    duNumber: str = "",
    displayNumber: str = "",
    file_id: str = "",
    callback_message = None,
    callback_error = None,
) -> dict | None:
    phoneNo = phoneNo or AppState.get_instance().phone_number or ""
    callback_message("Please Wait...")

    # Parse encrypted key header
    try:
        parsed = json.loads(encrypted_key_hdr)
        if not isinstance(parsed, list) or len(parsed) == 0:
            _report_error(
                ErrorCode.D_MISSING_HEADERS,
                "Invalid encrypted key header format",
                callback_error,
                device_id, phoneNo, duNumber, displayNumber, file_id,
            )
            return None
        buffer_key_b64 = parsed[0]
        buffer_key_bytes = base64.b64decode(buffer_key_b64)
    except Exception as e:
        _report_error(
            ErrorCode.D_MISSING_HEADERS,
            f"Failed to parse encrypted key header: {e}",
            callback_error,
            device_id, phoneNo, duNumber, displayNumber, file_id,
        )
        return None

    # Decrypt data key via KMS
    callback_message("Checking file ....")
    decrypted_key = decrypt_key_kms(buffer_key_bytes)
    if not decrypted_key:
        _report_error(
            ErrorCode.D_KMS_DECRYPTION_ERROR,
            "AWS KMS failed to decrypt firmware data key",
            callback_error,
            device_id, phoneNo, duNumber, displayNumber, file_id,
        )
        return None

    if len(decrypted_key) not in (16, 24, 32):
        callback_message(f"Warning: decrypted key length = {len(decrypted_key)}")

    # Decrypt firmware file
    callback_message("Decrypting file with data key (AES-256-ECB)...")
    decrypted_bytes = decrypt_file(file_bytes.hex(), decrypted_key)
    if decrypted_bytes is False:
        _report_error(
            ErrorCode.D_AES_DECRYPTION_ERROR,
            "AES-256-ECB firmware decryption failed",
            callback_error,
            device_id, phoneNo, duNumber, displayNumber, file_id,
        )
        return None

    # Verify original hash
    callback_message("Decrypted file. Verifying original hash...")
    calc_orig_hash = sha256_hex_of_bytes(decrypted_bytes)
    logger.info(f"Calculated original hash: {calc_orig_hash}")
    logger.info(f"Expected original hash: {original_hash}")
    if calc_orig_hash != original_hash:
        _report_error(
            ErrorCode.D_ORIGINAL_HASH_MISMATCH,
            "Decrypted file hash does not match the expected original hash from server",
            callback_error,
            device_id, phoneNo, duNumber, displayNumber, file_id,
        )
        return None

    return {
        "decrypted_bytes": decrypted_bytes,
        "original_hash": original_hash,
    }


def _prepare_packet(
    original_hash: str,
    is_encryption_enable: bool,
    callback_message,
    callback_error,
) -> bytes | None:
    """
    Create and optionally encrypt the final hash packet.

    Uses the Strategy Pattern (via BootloaderVersionFactory) to select
    the appropriate packet format based on bootloader version.

    Args:
        original_hash: SHA-256 hash of the decrypted firmware.
        is_encryption_enable: Whether DU has encryption enabled.
        callback_message: Status update callback.
        callback_error: Error callback.

    Returns:
        bytes: Final packet (encrypted if required), or None on failure.
    """
    callback_message(" Please Wait...")

    state = AppState.get_instance()
    bootloader_version = state.bootloader_version_string
    logger.info(f"Bootloader version detected: {bootloader_version or 'Unknown'}")

    try:
        from core.bootloader_version_handler import BootloaderVersionFactory, BootloaderVersionContext

        strategy = BootloaderVersionFactory.get_strategy(bootloader_version)
        service_engg_str = (state.service_engineer or "").replace(" ", "")
        employee_id_str = state.employee_id or "CZART000"
        phone_str = state.phone_number or ""
        logger.info(f"Using {strategy.__class__.__name__} for v{strategy.version}")
        logger.info(f"Service engg and empid: {service_engg_str} , {employee_id_str}")
        logger.info(f"Creating BootloaderVersionContext with hash={original_hash[:16]}..., phone={phone_str}")
        context = BootloaderVersionContext(
            file_hash=original_hash,
            phone_number=phone_str,
            employee_code=employee_id_str,
            username=service_engg_str or "TESTUSER"
        )
        logger.info(f"PacketContext created successfully")

        logger.info(f"Calling strategy.create_packet()...")
        callback_message(f"Creating {strategy.packet_size}-byte packet for bootloader v{strategy.version}...")

        final_packet = strategy.create_packet(context)

        if not isinstance(final_packet, bytes):
            callback_error(f"Strategy returned invalid packet type: {type(final_packet)}")
            return None

        logger.info(f"Created {len(final_packet)}-byte packet for v{strategy.version}")

        # Encrypt if strategy requires it
        if strategy.should_encrypt():
            callback_message(f"Finalising Packets...")
            try:
                final_packet = encrypt_final_packet(final_packet)
                if not isinstance(final_packet, bytes):
                    callback_error(f"Encryption returned invalid type: {type(final_packet)}")
                    return None
                logger.info(f"Successfully encrypted packet for v{strategy.version}")
            except Exception as e:
                callback_error(f"Failed to encrypt packet: {e}")
                return None
        else:
            logger.info(f"Packet will be sent UNENCRYPTED for v{strategy.version}")

    except ValueError as e:
        # Unknown version — fallback to legacy behavior
        callback_message("Bootloader version unknown - using encryption flag...")
        logger.warning(f"Unknown bootloader version: {bootloader_version}. Falling back to encryption flag. Error: {e}")

        final_packet = format_hash_to_64_bytes(original_hash)
        if final_packet is False:
            callback_error("Failed to format 64-byte packet")
            return None

        if is_encryption_enable:
            callback_message("Encrypting 64-byte packet (encryption flag enabled)...")
            try:
                final_packet = encrypt_final_packet(final_packet)
                logger.info("Encrypted 64-byte packet based on encryption flag")
            except Exception as e:
                callback_error(f"Failed to encrypt packet: {e}")
                return None
        else:
            logger.info("Sending UNENCRYPTED packet based on encryption flag")

    return final_packet


def _send_and_trigger(
    final_packet: bytes,
    decrypted_bytes: bytes,
    is_encryption_enable: bool,
    encryption_key: bytes,
    callback_message,
    callback_error,
    callback_firmware_update,
) -> bool:
    """
    Write packet to serial, save firmware to disk, and trigger update.

    Args:
        final_packet: Encrypted/unencrypted hash packet.
        decrypted_bytes: Decrypted firmware binary data.
        is_encryption_enable: Encryption flag for btl_host.
        encryption_key: 32-byte key for btl_host.
        callback_message: Status update callback.
        callback_error: Error callback.
        callback_firmware_update: Callback to start btl_host.py.

    Returns:
        bool: True on success, False on failure.
    """
    # Turn BL detect LOW before writing
    try:
        turn_BL_Detect_Low()
    except Exception as e:
        callback_message(f"Warning: BL detect low failed: {e}")

    # Wait 4 seconds (mirroring JS setTimeout 4000)
    time.sleep(4)

    # Write packet to serial
    callback_message("Opening serial port to write final packet...")
    try:
        with SerialPort(timeout=5) as ser:
            SerialPort.write_packet(ser, final_packet)
            callback_message("Final packet written to serial. Port closed.")
    except SerialPortOpenError as e:
        err_code = ErrorCode.D_SERIAL_WRITE_ERROR
        callback_error(f"{err_code} - {get_error_name(err_code)}: {e}")
        return False
    except SerialPortWriteError as e:
        err_code = ErrorCode.D_SERIAL_WRITE_ERROR
        callback_error(f"{err_code} - {get_error_name(err_code)}: {e}")
        return False

    callback_message("Preparing firmware update...")

    # Wait 5 seconds before firmware update
    time.sleep(6)

    # Save decrypted file to temp location
    try:
        temp_dir = tempfile.gettempdir()
        output_path = os.path.join(temp_dir, "decrypted_firmware.bin")
        with open(output_path, "wb") as f:
            f.write(decrypted_bytes)
        logger.debug(f"Decrypted firmware saved to: {output_path}")
    except Exception as e:
        callback_error(f"Failed to save decrypted file: {e}")
        return False

    # Trigger firmware update
    encryption_key_hex = encryption_key.hex() if encryption_key else ""
    is_enc_flag = "1" if is_encryption_enable else "0"
    callback_firmware_update(output_path, encryption_key_hex, is_enc_flag)

    return True


# ---------------------------------------------------------------------------
# Main orchestrator
# ---------------------------------------------------------------------------

def download_and_flash(file_id: str,
                       token: str,
                       device_id: str,
                       is_encryption_enable: bool,
                       encryption_key: bytes,
                       phoneNo: str = "",
                       duNumber: str = "",
                       displayNumber: str = "",
                       callback_message = None,
                       callback_success = None,
                       callback_error = None,
                       callback_firmware_update = None):
    """
    Downloads firmware, verifies, decrypts, and writes final hash to serial.
    Runs synchronously — call from a thread.

    Data Flow:
      The encryption_key and is_encryption_enable params originate from
      AppState (set in du_reader._store_handshake_data), passed through
      the UI callback dict, then forwarded here by the UI layer.

    Process:
      1. Download firmware from server + verify encrypted hash
      2. Decrypt data key via KMS + decrypt firmware + verify original hash
      3. Create versioned hash packet + optional encryption
      4. Write packet to serial + save firmware + trigger btl_host
    """

    try:
        phoneNo = phoneNo or AppState.get_instance().phone_number or ""
        # Raise BL detect HIGH at start
        try:
            turn_BL_Detect_High()
        except Exception as e:
            callback_message(f"Warning: BL detect high failed: {e}")

        # 1. Download and verify firmware
        download_result = _download_firmware(
            file_id, token, device_id, phoneNo, duNumber, displayNumber,
            callback_message, callback_error,
        )
        if download_result is None:
            turn_BL_Detect_Low()
            return False

        # 2. Decrypt firmware
        decrypt_result = _decrypt_firmware(
            download_result["file_bytes"],
            download_result["original_hash"],
            download_result["encrypted_key_hdr"],
            device_id, phoneNo, duNumber, displayNumber, file_id,
            callback_message, callback_error,
        )
        if decrypt_result is None:
            turn_BL_Detect_Low()
            return False

        # 3. Prepare versioned hash packet
        final_packet = _prepare_packet(
            decrypt_result["original_hash"],
            is_encryption_enable,
            callback_message, callback_error,
        )
        if final_packet is None:
            turn_BL_Detect_Low()
            return False

        # 4. Send packet and trigger firmware update
        return _send_and_trigger(
            final_packet,
            decrypt_result["decrypted_bytes"],
            is_encryption_enable, encryption_key,
            callback_message, callback_error, callback_firmware_update,
        )

    except Exception as e:
        import traceback
        error_tb = traceback.format_exc()
        logger.error(f"Unexpected error in download_and_flash: {e}")
        logger.error(f"Traceback:\n{error_tb}")
        _report_error(
            ErrorCode.D_DOWNLOAD_API_FAILED,
            f"Unexpected error in download_and_flash: {e}",
            callback_error,
            device_id, phoneNo, duNumber, displayNumber, file_id,
            ui_detail="Unexpected error during firmware preparation",
        )
        try:
            turn_BL_Detect_Low()
        except Exception:
            pass
        return False
