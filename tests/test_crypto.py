"""
CryptoVault - Unit Tests
Tests all encryption, decryption, and hashing functions
Run with: pytest tests/test_crypto.py -v
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from core.encryption import (
    aes_encrypt, aes_decrypt,
    rsa_generate_keypair, rsa_encrypt, rsa_decrypt,
    caesar_encrypt, caesar_decrypt,
    vigenere_encrypt, vigenere_decrypt,
    base64_encrypt, base64_decrypt,
    xor_encrypt, xor_decrypt,
    rot13
)
from utils.hashing import hash_sha256, hash_sha512, hash_md5, hmac_sha256, compare_hashes

SAMPLE = "Hello, CryptoVault! 🔐"
LONG   = "A" * 200


# ── AES-256 ─────────────────────────────────

class TestAES:
    def test_roundtrip(self):
        password = "S3cr3t!Pass#2024"
        enc = aes_encrypt(SAMPLE, password)
        assert aes_decrypt(enc, password) == SAMPLE

    def test_different_passwords_fail(self):
        enc = aes_encrypt(SAMPLE, "right_password")
        with pytest.raises(Exception):
            aes_decrypt(enc, "wrong_password")

    def test_long_message(self):
        enc = aes_encrypt(LONG, "password")
        assert aes_decrypt(enc, "password") == LONG

    def test_output_is_base64(self):
        import base64
        enc = aes_encrypt(SAMPLE, "test")
        base64.b64decode(enc)  # Should not raise

    def test_unique_ciphertext_each_time(self):
        enc1 = aes_encrypt(SAMPLE, "password")
        enc2 = aes_encrypt(SAMPLE, "password")
        assert enc1 != enc2  # Random IV/salt each time


# ── RSA ─────────────────────────────────────

class TestRSA:
    def test_keygen(self):
        priv, pub = rsa_generate_keypair()
        assert "BEGIN RSA PRIVATE KEY" in priv
        assert "BEGIN PUBLIC KEY" in pub

    def test_roundtrip(self):
        priv, pub = rsa_generate_keypair()
        short_msg = "RSA test!"
        enc = rsa_encrypt(short_msg, pub)
        assert rsa_decrypt(enc, priv) == short_msg

    def test_wrong_key_fails(self):
        priv1, pub1 = rsa_generate_keypair()
        priv2, pub2 = rsa_generate_keypair()
        enc = rsa_encrypt("hello", pub1)
        with pytest.raises(Exception):
            rsa_decrypt(enc, priv2)


# ── Caesar ──────────────────────────────────

class TestCaesar:
    def test_roundtrip(self):
        for shift in [1, 13, 25]:
            enc = caesar_encrypt(SAMPLE, shift)
            assert caesar_decrypt(enc, shift) == SAMPLE

    def test_zero_shift(self):
        assert caesar_encrypt(SAMPLE, 0) == SAMPLE

    def test_preserves_non_alpha(self):
        enc = caesar_encrypt("Hello, World! 123", 3)
        assert ", " in enc
        assert "!" in enc
        assert "123" in enc

    def test_case_preserved(self):
        enc = caesar_encrypt("Hello", 1)
        assert enc[0].isupper()


# ── Vigenère ────────────────────────────────

class TestVigenere:
    def test_roundtrip(self):
        for key in ["KEY", "SECRET", "CRYPTOVAULT"]:
            enc = vigenere_encrypt(SAMPLE, key)
            assert vigenere_decrypt(enc, key) == SAMPLE

    def test_case_insensitive_key(self):
        enc1 = vigenere_encrypt("Hello", "key")
        enc2 = vigenere_encrypt("Hello", "KEY")
        assert enc1 == enc2

    def test_non_alpha_untouched(self):
        enc = vigenere_encrypt("Hi, There!", "KEY")
        assert "," in enc
        assert "!" in enc


# ── Base64 ──────────────────────────────────

class TestBase64:
    def test_roundtrip(self):
        enc = base64_encrypt(SAMPLE)
        assert base64_decrypt(enc) == SAMPLE

    def test_known_value(self):
        assert base64_encrypt("Hello") == "SGVsbG8="

    def test_empty_string(self):
        assert base64_decrypt(base64_encrypt("")) == ""


# ── XOR ─────────────────────────────────────

class TestXOR:
    def test_roundtrip(self):
        for key in ["key", "LONGKEY12345", "a"]:
            enc = xor_encrypt(SAMPLE, key)
            assert xor_decrypt(enc, key) == SAMPLE

    def test_different_keys_fail(self):
        enc = xor_encrypt(SAMPLE, "rightkey")
        # XOR with wrong key produces invalid UTF-8 or garbled text
        try:
            dec = xor_decrypt(enc, "wrongkey")
            assert dec != SAMPLE
        except (UnicodeDecodeError, ValueError):
            pass  # Expected — wrong key often produces invalid bytes

    def test_empty_string(self):
        assert xor_decrypt(xor_encrypt("", "key"), "key") == ""


# ── ROT13 ───────────────────────────────────

class TestROT13:
    def test_roundtrip(self):
        assert rot13(rot13(SAMPLE)) == SAMPLE

    def test_known_value(self):
        assert rot13("Hello") == "Uryyb"

    def test_non_alpha_untouched(self):
        assert rot13("Hello, 123!") == "Uryyb, 123!"


# ── Hashing ─────────────────────────────────

class TestHashing:
    def test_sha256_length(self):
        assert len(hash_sha256(SAMPLE)) == 64

    def test_sha512_length(self):
        assert len(hash_sha512(SAMPLE)) == 128

    def test_md5_length(self):
        assert len(hash_md5(SAMPLE)) == 32

    def test_sha256_known(self):
        # SHA-256 of empty string
        assert hash_sha256("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    def test_hmac_sha256(self):
        h1 = hmac_sha256("message", "secret")
        h2 = hmac_sha256("message", "secret")
        assert h1 == h2

    def test_compare_hashes(self):
        h = hash_sha256(SAMPLE)
        assert compare_hashes(h, h)
        assert not compare_hashes(h, hash_sha256("different"))

    def test_hash_deterministic(self):
        assert hash_sha256(SAMPLE) == hash_sha256(SAMPLE)
