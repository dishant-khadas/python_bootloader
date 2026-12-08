"""
Bootloader Constants and Error Codes Module.

This module defines standardized error codes and their corresponding human-readable
descriptions used throughout the application for logging and UI display.
The error codes are dynamically loaded from error_codes.json.
"""
import json
import os
import sys
from utils.logger import logger

class ErrorCode:
    """Dynamically populated error codes from error_codes.json."""
    pass

ERROR_DESCRIPTIONS = {}

_FALLBACK_ERROR_CODES = {
    "L_NETWORK_ERROR": ("L-10", "Login Network Error"),
    "L_INVALID_CREDENTIALS": ("L-11", "Invalid Credentials"),
    "L_API_TIMEOUT": ("L-12", "Login API Timeout"),
    "L_MISSING_AUTH_DATA": ("L-13", "Missing Authentication Data"),
    "H_SERIAL_OPEN_ERROR": ("H-14", "Serial Port Open Error"),
    "H_SERIAL_TIMEOUT": ("H-31", "Serial Read Timeout"),
    "H_NO_DU_ASSIGNED": ("H-39", "No DU Assigned"),
    "H_DU_UPDATE_API_ERROR": ("H-40", "DU_Update API Error"),
    "H_INVALID_FRAME_FORMATTING": ("H-42", "Invalid Frame Formatting"),
    "H_CRC_VALIDATION_FAILED": ("H-43", "CRC Validation Failed"),
    "H_FRAME_DECRYPTION_FAILED": ("H-52", "Frame Decryption Failed"),
    "H_INVALID_SERIAL_NUMBER": ("H-58", "Invalid Serial Number"),
    "H_INVALID_HARDWARE_TYPE": ("H-59", "Invalid Hardware Type"),
    "D_NO_FIRMWARE_AVAILABLE": ("D-20", "No Firmware Available"),
    "D_DOWNLOAD_API_FAILED": ("D-21", "Download API Failed"),
    "D_MISSING_HEADERS": ("D-22", "Missing Headers"),
    "D_ENCRYPTED_HASH_MISMATCH": ("D-23", "Encrypted Hash Mismatch"),
    "D_ORIGINAL_HASH_MISMATCH": ("D-24", "Original Hash Mismatch"),
    "D_KMS_DECRYPTION_ERROR": ("D-25", "KMS Decryption Error"),
    "D_AES_DECRYPTION_ERROR": ("D-26", "AES File Decryption Error"),
    "D_SERIAL_WRITE_ERROR": ("D-28", "Serial Write Error"),
    "D_HASH_PACKET_TIMEOUT": ("D-29", "Hash Packet Timeout"),
    "P_FIRMWARE_UPDATE_FAILED": ("P-15", "Firmware Update Failed"),
}


def _resolve_error_codes_path() -> str:
    """Resolve error_codes.json path for both normal execution and PyInstaller bundles."""
    if getattr(sys, "frozen", False):
        meipass_path = os.path.join(sys._MEIPASS, "core", "error_codes.json")
        if os.path.exists(meipass_path):
            return meipass_path
    return os.path.join(os.path.dirname(__file__), "error_codes.json")


def _load_error_codes():
    """Load error codes from JSON and populate the ErrorCode class."""
    # Always populate built-in fallbacks first so no attribute is ever missing
    for key, (code, name) in _FALLBACK_ERROR_CODES.items():
        setattr(ErrorCode, key, code)
        ERROR_DESCRIPTIONS[code] = name

    json_path = _resolve_error_codes_path()
    try:
        with open(json_path, "r") as f:
            error_data = json.load(f)
            
        for key, data in error_data.items():
            # Add to ErrorCode class as a static attribute
            setattr(ErrorCode, key, data["code"])
            # Map code (e.g., "L-10") to its name
            ERROR_DESCRIPTIONS[data["code"]] = data["name"]
    except Exception as e:
        logger.error(f"Failed to load error_codes.json ({json_path}): {e}")

# Execute loading at import time
_load_error_codes()

def get_error_name(code: str) -> str:
    """Get the human-readable name for an error code."""
    return ERROR_DESCRIPTIONS.get(code, "Unknown Error")
