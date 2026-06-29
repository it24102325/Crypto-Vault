# 🔐 CryptoVault

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge&logo=python)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-purple?style=for-the-badge&logo=linux)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![Tests](https://img.shields.io/badge/Tests-31%20Passed-brightgreen?style=for-the-badge)
![Security](https://img.shields.io/badge/AES-256%20Bit-red?style=for-the-badge&logo=letsencrypt)

> **Military-grade message encryption & decryption tool built for Kali Linux.**  
> A cybersecurity portfolio project featuring 7 encryption algorithms, RSA key management, file encryption, and a beautiful Rich terminal UI.

---

## ✨ Features

| Feature | Details |
|---|---|
| 🛡️ **AES-256-CBC** | Symmetric encryption with PBKDF2 key derivation (100k iterations) |
| 🔑 **RSA-2048** | Asymmetric public/private key encryption with OAEP padding |
| 🏛️ **Caesar Cipher** | Classic shift cipher with configurable shift (1–25) |
| 📜 **Vigenère** | Polyalphabetic cipher with keyword-based encryption |
| 📦 **Base64** | Standard encode/decode for binary-safe transmission |
| ⚡ **XOR Cipher** | Bitwise XOR with repeating key |
| 🔄 **ROT13** | Letter rotation (encode = decode) |
| #️⃣ **Hash Generator** | SHA-256, SHA-512, MD5, HMAC-SHA256 |
| 📁 **File Encryption** | Encrypt/decrypt any file with AES-256 |
| 🎨 **Rich Terminal UI** | Interactive menus, spinners, color-coded output |

---

## 📂 Project Structure

```
cryptovault/
├── cryptovault.py          # 🚀 Main entry point
├── requirements.txt        # Python dependencies
├── README.md
│
├── core/
│   └── encryption.py       # All 7 encryption algorithms
│
├── utils/
│   ├── file_crypto.py      # File encrypt/decrypt (AES-256)
│   └── hashing.py          # SHA-256, SHA-512, MD5, HMAC
│
├── ui/
│   └── app.py              # Rich terminal UI (menus, panels, spinners)
│
└── tests/
    └── test_crypto.py      # 31 pytest unit tests (100% pass)
```

---

## 🛠️ Installation

### Prerequisites
- Kali Linux (or any Debian-based Linux)
- Python 3.10+
- pip3

### Step 1 — Clone the Repository
```bash
git clone https://github.com/YOUR_USERNAME/cryptovault.git
cd cryptovault
```

### Step 2 — Install Dependencies
```bash
pip3 install -r requirements.txt --break-system-packages
```

Or use a virtual environment (recommended):
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Step 3 — Run CryptoVault
```bash
python3 cryptovault.py
```

---

## 🚀 Usage

### Encrypt a Message
1. Run `python3 cryptovault.py`
2. Select **1. Encrypt Message**
3. Choose algorithm (e.g., AES-256)
4. Enter your message and password
5. Copy the encrypted output

### Decrypt a Message
1. Select **2. Decrypt Message**
2. Choose the **same** algorithm used for encryption
3. Paste the ciphertext and enter the key/password

### Generate RSA Key Pair
```bash
# From the main menu, select option 4
# Keys are saved as:
#   rsa_key_public.pem   (share this — for encryption)
#   rsa_key_private.pem  (KEEP SECRET — for decryption)
```

### Hash a Message
```bash
# From the main menu, select option 3
# Supports: SHA-256 | SHA-512 | MD5 | HMAC-SHA256
```

### Encrypt a File
```bash
# From the main menu, select option 5
# Input: any file path
# Output: filename.enc (AES-256 encrypted)
```

---

## 🧪 Running Tests

```bash
pytest tests/test_crypto.py -v
```

Expected output:
```
31 passed in 0.89s  ✅
```

Tests cover:
- AES-256 round-trip, wrong password, uniqueness
- RSA key generation, encrypt/decrypt, wrong key
- Caesar with multiple shifts and edge cases
- Vigenère with multiple keys
- Base64 known values and round-trips
- XOR cipher behavior
- ROT13 known values
- All 4 hash algorithms + HMAC

---

## 🔒 Security Notes

| Algorithm | Key Type | Strength | Use For |
|---|---|---|---|
| AES-256 | Password | ⭐⭐⭐⭐⭐ | Secure message/file encryption |
| RSA-2048 | PEM key pair | ⭐⭐⭐⭐⭐ | Key exchange, short messages |
| Vigenère | Keyword | ⭐⭐ | Learning / CTF practice |
| Caesar | Number | ⭐ | Demo only |
| Base64 | None | ☆ | Encoding, NOT encryption |
| XOR | Text key | ⭐⭐ | Learning only |
| ROT13 | None | ☆ | Obfuscation, NOT security |

> ⚠️ **For real security, always use AES-256 or RSA-2048.** Classic ciphers (Caesar, Vigenère, XOR, ROT13) are included for educational purposes only.

---

## 🧰 Dependencies

| Library | Purpose |
|---|---|
| `cryptography` | AES-256, RSA-2048 (FIPS-compliant) |
| `rich` | Beautiful terminal UI |
| `pytest` | Unit testing framework |

---

## 👤 Author

**Muditha** — Cybersecurity Portfolio Project  
Built on Kali Linux | [GitHub](https://github.com/YOUR_USERNAME) | [LinkedIn](https://linkedin.com/in/YOUR_PROFILE)

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

*⭐ If you found this useful, consider starring the repo!*
