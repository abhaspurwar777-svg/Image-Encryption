"""
crypto_engine.py
================
Core encryption/decryption engine using AES-256-CBC with PBKDF2-HMAC-SHA256
key derivation. Implements a custom binary .enc file format.

File Format (.enc):
  [MAGIC: 8 bytes]       - b'IMGCRYPT'
  [VERSION: 1 byte]      - File format version (0x01)
  [SALT: 16 bytes]       - Random salt for PBKDF2
  [IV: 16 bytes]         - Random IV for AES-CBC
  [SHA256: 32 bytes]     - SHA-256 hash of original plaintext data
  [EXT_LEN: 1 byte]      - Length of original file extension string
  [EXT: EXT_LEN bytes]   - Original file extension (e.g. '.png')
  [DATA_LEN: 8 bytes]    - Length of encrypted data (big-endian uint64)
  [ENCRYPTED_DATA: ...]  - AES-256-CBC encrypted image bytes
"""

import os
import struct
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.backends import default_backend


# ── Constants ────────────────────────────────────────────────────────────────
MAGIC        = b'IMGCRYPT'
VERSION      = 0x01
SALT_SIZE    = 16          # bytes
IV_SIZE      = 16          # bytes
KEY_SIZE     = 32          # 256-bit AES key
HASH_SIZE    = 32          # SHA-256 digest size
PBKDF2_ITER  = 310_000     # OWASP 2023 recommendation


# ── Key Derivation ────────────────────────────────────────────────────────────
def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from a password using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITER,
        backend=default_backend()
    )
    return kdf.derive(password.encode('utf-8'))


# ── Hashing ───────────────────────────────────────────────────────────────────
def compute_sha256(data: bytes) -> bytes:
    """Compute SHA-256 hash of raw bytes."""
    return hashlib.sha256(data).digest()


def verify_sha256(data: bytes, expected_hash: bytes) -> bool:
    """Verify SHA-256 integrity of data against an expected digest."""
    return hashlib.sha256(data).digest() == expected_hash


# ── Padding Helpers ───────────────────────────────────────────────────────────
def _pad(data: bytes) -> bytes:
    """Apply PKCS7 padding to make data a multiple of 128 bits (AES block)."""
    padder = padding.PKCS7(128).padder()
    return padder.update(data) + padder.finalize()


def _unpad(data: bytes) -> bytes:
    """Remove PKCS7 padding."""
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(data) + unpadder.finalize()


# ── Encryption ────────────────────────────────────────────────────────────────
def encrypt_image(
    image_data: bytes,
    password: str,
    original_ext: str,
    progress_callback=None
) -> bytes:
    """
    Encrypt raw image bytes with AES-256-CBC.

    Args:
        image_data:        Raw bytes of the original image file.
        password:          User-supplied password string.
        original_ext:      File extension of the source image (e.g. '.png').
        progress_callback: Optional callable(pct: int) for UI progress updates.

    Returns:
        Bytes of the complete .enc file.
    """
    if progress_callback:
        progress_callback(5)

    # Generate random salt and IV
    salt = os.urandom(SALT_SIZE)
    iv   = os.urandom(IV_SIZE)

    if progress_callback:
        progress_callback(15)

    # Derive key
    key = derive_key(password, salt)

    if progress_callback:
        progress_callback(30)

    # Compute integrity hash of plaintext
    sha256_hash = compute_sha256(image_data)

    if progress_callback:
        progress_callback(45)

    # Encrypt
    cipher    = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    padded    = _pad(image_data)
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    if progress_callback:
        progress_callback(75)

    # Build header
    ext_bytes = original_ext.encode('utf-8')
    ext_len   = len(ext_bytes)
    data_len  = len(ciphertext)

    header = (
        MAGIC
        + struct.pack('B', VERSION)
        + salt
        + iv
        + sha256_hash
        + struct.pack('B', ext_len)
        + ext_bytes
        + struct.pack('>Q', data_len)
    )

    if progress_callback:
        progress_callback(95)

    return header + ciphertext


# ── Decryption ────────────────────────────────────────────────────────────────
def decrypt_image(
    enc_data: bytes,
    password: str,
    progress_callback=None
) -> tuple[bytes, str]:
    """
    Decrypt a .enc file back to the original image bytes.

    Args:
        enc_data:          Raw bytes of the .enc file.
        password:          User-supplied password string.
        progress_callback: Optional callable(pct: int) for UI progress updates.

    Returns:
        Tuple of (plaintext_image_bytes, original_extension).

    Raises:
        ValueError: On bad magic, unsupported version, or integrity failure.
        Exception:  On wrong password / decryption error.
    """
    offset = 0

    # Validate magic
    magic = enc_data[offset:offset + 8]
    offset += 8
    if magic != MAGIC:
        raise ValueError("Invalid file format: not an IMGCRYPT file.")

    # Version
    version = struct.unpack('B', enc_data[offset:offset + 1])[0]
    offset += 1
    if version != VERSION:
        raise ValueError(f"Unsupported file format version: {version}")

    if progress_callback:
        progress_callback(10)

    # Salt & IV
    salt = enc_data[offset:offset + SALT_SIZE];  offset += SALT_SIZE
    iv   = enc_data[offset:offset + IV_SIZE];    offset += IV_SIZE

    # Expected SHA-256 hash
    expected_hash = enc_data[offset:offset + HASH_SIZE];  offset += HASH_SIZE

    # Original extension
    ext_len   = struct.unpack('B', enc_data[offset:offset + 1])[0];  offset += 1
    ext_bytes = enc_data[offset:offset + ext_len];                    offset += ext_len
    original_ext = ext_bytes.decode('utf-8')

    # Encrypted data length
    data_len   = struct.unpack('>Q', enc_data[offset:offset + 8])[0];  offset += 8
    ciphertext = enc_data[offset:offset + data_len]

    if progress_callback:
        progress_callback(30)

    # Derive key
    key = derive_key(password, salt)

    if progress_callback:
        progress_callback(55)

    # Decrypt
    cipher    = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    plaintext = _unpad(padded_plaintext)

    if progress_callback:
        progress_callback(80)

    # Integrity check
    if not verify_sha256(plaintext, expected_hash):
        raise ValueError(
            "Integrity check FAILED — wrong password or file is corrupted."
        )

    if progress_callback:
        progress_callback(95)

    return plaintext, original_ext


# ── Key Generation ────────────────────────────────────────────────────────────
def generate_secure_key(length: int = 32) -> bytes:
    """Generate cryptographically secure random key bytes."""
    return os.urandom(length)


def key_to_hex(key: bytes) -> str:
    """Convert key bytes to a hex string for display/storage."""
    return key.hex()


def hex_to_key(hex_str: str) -> bytes:
    """Convert a hex string back to key bytes."""
    return bytes.fromhex(hex_str)
