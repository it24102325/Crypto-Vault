"""
CryptoVault - Hash & Integrity Utilities
SHA-256, MD5, SHA-512, HMAC generation
"""

import hashlib
import hmac


def hash_sha256(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def hash_sha512(text: str) -> str:
    return hashlib.sha512(text.encode('utf-8')).hexdigest()


def hash_md5(text: str) -> str:
    return hashlib.md5(text.encode('utf-8')).hexdigest()


def hmac_sha256(message: str, secret_key: str) -> str:
    key = secret_key.encode('utf-8')
    msg = message.encode('utf-8')
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def compare_hashes(hash1: str, hash2: str) -> bool:
    return hmac.compare_digest(hash1.lower(), hash2.lower())
