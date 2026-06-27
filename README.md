# 🛡️ Image Encryption & Decryption Tool

> A professional cybersecurity desktop application that protects sensitive image files using **AES-256-CBC** encryption, **PBKDF2-HMAC-SHA256** key derivation, and **SHA-256** integrity verification.

---

## 📸 Features

| Feature | Description |
|---|---|
| 🔒 **AES-256 Encryption** | Military-grade AES-256-CBC encryption for image files |
| 🔑 **PBKDF2 Key Derivation** | Password → 256-bit key via 310,000 PBKDF2-HMAC-SHA256 iterations |
| ✅ **Integrity Verification** | SHA-256 hash embedded in encrypted file; verified on decryption |
| 🎲 **Password Generator** | Cryptographically secure strong password generation |
| 📊 **Strength Meter** | Real-time password strength assessment |
| 🖼️ **Image Preview** | Original and encrypted previews in the UI |
| 💾 **Key Export/Import** | Export and import cryptographic keys as JSON files |
| 🎨 **Dark UI** | Modern dark-themed Tkinter interface with ttkbootstrap |

---

## 🏗️ Architecture

```
Image Encryption/
├── app.py            # Main application & UI (4 tabs)
├── crypto_engine.py  # AES-256-CBC encryption/decryption engine
├── integrity.py      # SHA-256 hashing & verification
├── image_handler.py  # Image loading, thumbnails (Pillow)
├── key_manager.py    # Key generation, password tools
├── requirements.txt  # Python dependencies
└── README.md
```

---

## 🔐 Encryption Scheme

### Algorithm: AES-256-CBC
- **Key Size**: 256 bits (32 bytes)
- **Block Mode**: CBC (Cipher Block Chaining)
- **Padding**: PKCS7
- **IV**: 16-byte random (unique per encryption)

### Key Derivation: PBKDF2-HMAC-SHA256
- **Iterations**: 310,000 (OWASP 2023 recommendation)
- **Salt**: 16-byte random (unique per encryption)
- **Output**: 256-bit AES key

### Encrypted File Format (`.enc`)
```
┌─────────────────────────────────────────────┐
│  MAGIC       8 bytes   "IMGCRYPT"           │
│  VERSION     1 byte    File format version  │
│  SALT       16 bytes   PBKDF2 random salt   │
│  IV         16 bytes   AES random IV        │
│  SHA256     32 bytes   Plaintext hash       │
│  EXT_LEN    1 byte     Extension length     │
│  EXT        N bytes    e.g. ".png"          │
│  DATA_LEN   8 bytes    Ciphertext length    │
│  DATA       …bytes     AES-256-CBC output   │
└─────────────────────────────────────────────┘
```

---

## 🚀 Getting Started

### Prerequisites
- Python 3.10 or newer

### Installation

```bash
# 1. Navigate to the project directory
cd "Image Encryption"

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the application
python app.py
```

---

## 📖 Usage Guide

### 🔒 Encrypting an Image
1. Open the **Encrypt** tab
2. Click **Browse** to select an image file (PNG, JPG, BMP, etc.)
3. Enter a strong password **or** click **Generate Password**
4. Choose the output location (defaults to same folder as source)
5. Click **ENCRYPT IMAGE** — the `.enc` file is created

### 🔓 Decrypting an Image
1. Open the **Decrypt** tab
2. Click **Browse** to select the `.enc` file
3. Enter the same password used during encryption
4. Click **DECRYPT IMAGE** — the original image is restored
5. SHA-256 integrity is automatically verified

### 🗝️ Key Manager
- **Generate Password**: Create cryptographically secure passwords of any length
- **AES Key Generator**: Generate a random 256-bit AES key (hex format)
- **Password Strength Checker**: Assess any password's strength in real time
- **Export/Import Keys**: Save and load key files as JSON

---

## 🛡️ Security Notes

- ⚠️ **Keep your password safe** — lost passwords cannot be recovered
- Every encryption uses a unique random salt & IV — identical images produce different ciphertext
- SHA-256 integrity verification detects any tampering or corruption
- Uses Python's `os.urandom()` (CSPRNG) for all random values
- PBKDF2 iteration count follows OWASP 2023 guidelines

---

## 📚 Libraries

| Library | Purpose |
|---|---|
| `cryptography` | AES-256-CBC, PBKDF2-HMAC-SHA256 |
| `Pillow` | Image loading, validation, thumbnails |
| `ttkbootstrap` | Modern dark-themed Tkinter UI |
| `hashlib` | SHA-256 integrity hashing |
| `secrets` | CSPRNG password & key generation |

---

## 🎓 Academic Context

This project demonstrates practical application of:
- **Symmetric Encryption** (AES-256)
- **Key Derivation Functions** (PBKDF2)
- **Cryptographic Hash Functions** (SHA-256)
- **Secure Random Number Generation** (CSPRNG)
- **File Format Design** with embedded metadata
- **Defence-in-depth** security principles

---

*Built as a Cybersecurity Project — demonstrating how cryptography protects digital visual data.*
