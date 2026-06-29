"""
CryptoVault - Core Encryption/Decryption Engine
Supports: AES-256, RSA, Caesar Cipher, Vigenère, Base64, XOR, ROT13
"""

import os
import base64
import hashlib
import string
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, serialization, padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding as sym_padding


# ─────────────────────────────────────────────
#  AES-256 (CBC Mode)
# ─────────────────────────────────────────────

def aes_encrypt(plaintext: str, password: str) -> str:
    """Encrypt plaintext using AES-256-CBC with PKCS7 padding."""
    password_bytes = password.encode('utf-8')
    salt = os.urandom(16)
    key = hashlib.pbkdf2_hmac('sha256', password_bytes, salt, 100_000, dklen=32)
    iv = os.urandom(16)

    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode('utf-8')) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    enc = cipher.encryptor()
    ciphertext = enc.update(padded) + enc.finalize()

    result = base64.b64encode(salt + iv + ciphertext).decode('utf-8')
    return result


def aes_decrypt(ciphertext_b64: str, password: str) -> str:
    """Decrypt AES-256-CBC ciphertext."""
    raw = base64.b64decode(ciphertext_b64.encode('utf-8'))
    salt, iv, ciphertext = raw[:16], raw[16:32], raw[32:]

    password_bytes = password.encode('utf-8')
    key = hashlib.pbkdf2_hmac('sha256', password_bytes, salt, 100_000, dklen=32)

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    dec = cipher.decryptor()
    padded = dec.update(ciphertext) + dec.finalize()

    unpadder = sym_padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()
    return plaintext.decode('utf-8')


# ─────────────────────────────────────────────
#  RSA (2048-bit)
# ─────────────────────────────────────────────

def rsa_generate_keypair():
    """Generate RSA 2048-bit key pair. Returns (private_key_pem, public_key_pem)."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    ).decode('utf-8')

    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')

    return private_pem, public_pem


def rsa_encrypt(plaintext: str, public_key_pem: str) -> str:
    """Encrypt with RSA public key (OAEP padding)."""
    public_key = serialization.load_pem_public_key(
        public_key_pem.encode('utf-8'), backend=default_backend()
    )
    ciphertext = public_key.encrypt(
        plaintext.encode('utf-8'),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return base64.b64encode(ciphertext).decode('utf-8')


def rsa_decrypt(ciphertext_b64: str, private_key_pem: str) -> str:
    """Decrypt with RSA private key."""
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode('utf-8'), password=None, backend=default_backend()
    )
    ciphertext = base64.b64decode(ciphertext_b64.encode('utf-8'))
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return plaintext.decode('utf-8')


# ─────────────────────────────────────────────
#  Caesar Cipher
# ─────────────────────────────────────────────

def caesar_encrypt(text: str, shift: int) -> str:
    result = []
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            result.append(chr((ord(ch) - base + shift) % 26 + base))
        else:
            result.append(ch)
    return ''.join(result)


def caesar_decrypt(text: str, shift: int) -> str:
    return caesar_encrypt(text, -shift)


# ─────────────────────────────────────────────
#  Vigenère Cipher
# ─────────────────────────────────────────────

def vigenere_encrypt(text: str, key: str) -> str:
    key = key.upper()
    key_len = len(key)
    result = []
    key_idx = 0
    for ch in text:
        if ch.isalpha():
            shift = ord(key[key_idx % key_len]) - ord('A')
            base = ord('A') if ch.isupper() else ord('a')
            result.append(chr((ord(ch) - base + shift) % 26 + base))
            key_idx += 1
        else:
            result.append(ch)
    return ''.join(result)


def vigenere_decrypt(text: str, key: str) -> str:
    key = key.upper()
    key_len = len(key)
    result = []
    key_idx = 0
    for ch in text:
        if ch.isalpha():
            shift = ord(key[key_idx % key_len]) - ord('A')
            base = ord('A') if ch.isupper() else ord('a')
            result.append(chr((ord(ch) - base - shift) % 26 + base))
            key_idx += 1
        else:
            result.append(ch)
    return ''.join(result)


# ─────────────────────────────────────────────
#  Base64
# ─────────────────────────────────────────────

def base64_encrypt(text: str) -> str:
    return base64.b64encode(text.encode('utf-8')).decode('utf-8')


def base64_decrypt(text: str) -> str:
    return base64.b64decode(text.encode('utf-8')).decode('utf-8')


# ─────────────────────────────────────────────
#  XOR Cipher
# ─────────────────────────────────────────────

def xor_encrypt(text: str, key: str) -> str:
    key_bytes = key.encode('utf-8')
    text_bytes = text.encode('utf-8')
    result = bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(text_bytes))
    return base64.b64encode(result).decode('utf-8')


def xor_decrypt(ciphertext_b64: str, key: str) -> str:
    key_bytes = key.encode('utf-8')
    data = base64.b64decode(ciphertext_b64.encode('utf-8'))
    result = bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(data))
    return result.decode('utf-8')


# ─────────────────────────────────────────────
#  ROT13
# ─────────────────────────────────────────────

def rot13(text: str) -> str:
    return text.translate(str.maketrans(
        string.ascii_uppercase + string.ascii_lowercase,
        string.ascii_uppercase[13:] + string.ascii_uppercase[:13] +
        string.ascii_lowercase[13:] + string.ascii_lowercase[:13]
    ))
