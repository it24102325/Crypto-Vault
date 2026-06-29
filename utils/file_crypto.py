"""
CryptoVault - File Encryption Utilities
Encrypt and decrypt files using AES-256
"""

import os
from core.encryption import aes_encrypt, aes_decrypt


def encrypt_file(input_path: str, output_path: str, password: str) -> dict:
    """
    Encrypt a file with AES-256.
    Returns a dict with status and file size info.
    """
    try:
        with open(input_path, 'rb') as f:
            data = f.read()

        # Encode binary data to base64 string, then encrypt
        import base64
        b64_data = base64.b64encode(data).decode('utf-8')
        encrypted = aes_encrypt(b64_data, password)

        with open(output_path, 'w') as f:
            f.write(encrypted)

        return {
            "success": True,
            "input_size": len(data),
            "output_size": len(encrypted),
            "output_path": output_path
        }
    except Exception as e:
        return {"success": False, "error": str(e)}


def decrypt_file(input_path: str, output_path: str, password: str) -> dict:
    """
    Decrypt an AES-256 encrypted file.
    Returns a dict with status info.
    """
    try:
        with open(input_path, 'r') as f:
            encrypted = f.read()

        import base64
        b64_data = aes_decrypt(encrypted, password)
        data = base64.b64decode(b64_data.encode('utf-8'))

        with open(output_path, 'wb') as f:
            f.write(data)

        return {
            "success": True,
            "output_size": len(data),
            "output_path": output_path
        }
    except Exception as e:
        return {"success": False, "error": str(e)}
