"""
key_manager.py
==============
Secure key generation, display, export, and import utilities.
Handles generating strong random passwords, exporting keys to files,
and importing keys for decryption.
"""

import os
import json
import base64
import secrets
import string
from pathlib import Path
from datetime import datetime

from crypto_engine import generate_secure_key, key_to_hex, hex_to_key


# ── Password Generation ───────────────────────────────────────────────────────
def generate_strong_password(length: int = 24) -> str:
    """
    Generate a cryptographically strong random password.

    Args:
        length: Desired password length (default 24 characters).

    Returns:
        A secure random password string.
    """
    alphabet = string.ascii_letters + string.digits + '!@#$%^&*()-_=+[]{}|;:,.<>?'
    # Ensure at least one character from each category
    password = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
        secrets.choice('!@#$%^&*()-_=+'),
    ]
    password += [secrets.choice(alphabet) for _ in range(length - 4)]
    secrets.SystemRandom().shuffle(password)
    return ''.join(password)


def assess_password_strength(password: str) -> tuple[str, int, str]:
    """
    Assess the strength of a given password.

    Args:
        password: The password string to evaluate.

    Returns:
        Tuple of (label, score_0_to_100, color_hex).
    """
    score = 0
    length = len(password)

    if length >= 8:   score += 10
    if length >= 12:  score += 15
    if length >= 16:  score += 15
    if length >= 24:  score += 10

    if any(c.isupper() for c in password):    score += 10
    if any(c.islower() for c in password):    score += 10
    if any(c.isdigit() for c in password):    score += 10
    if any(c in '!@#$%^&*()' for c in password): score += 15
    if len(set(password)) > 10:               score += 5

    score = min(score, 100)

    if score < 30:
        return ('Very Weak', score, '#FF4444')
    elif score < 50:
        return ('Weak', score, '#FF8C00')
    elif score < 70:
        return ('Fair', score, '#FFD700')
    elif score < 85:
        return ('Strong', score, '#44CC44')
    else:
        return ('Very Strong', score, '#00FF88')


# ── Key Export / Import ───────────────────────────────────────────────────────
def export_key_to_file(key_hex: str, filepath: str, metadata: dict = None) -> None:
    """
    Export a key (hex string) to a JSON key file.

    Args:
        key_hex:  Hex-encoded key string.
        filepath: Destination file path (.key extension recommended).
        metadata: Optional extra metadata to embed (e.g. associated filename).
    """
    payload = {
        'version':    '1.0',
        'algorithm':  'AES-256-CBC',
        'kdf':        'PBKDF2-HMAC-SHA256',
        'key_hex':    key_hex,
        'created_at': datetime.utcnow().isoformat() + 'Z',
        'metadata':   metadata or {},
    }
    with open(filepath, 'w') as f:
        json.dump(payload, f, indent=2)


def import_key_from_file(filepath: str) -> dict:
    """
    Import a key from a JSON key file.

    Args:
        filepath: Path to the .key file.

    Returns:
        The parsed key payload dict (with 'key_hex', 'algorithm', etc.).
    """
    with open(filepath, 'r') as f:
        payload = json.load(f)
    if 'key_hex' not in payload:
        raise ValueError("Invalid key file: missing 'key_hex' field.")
    return payload


def generate_key_report(key_hex: str) -> str:
    """
    Generate a human-readable security report for a given hex key.

    Args:
        key_hex: Hex-encoded key string.

    Returns:
        Multi-line report string.
    """
    key_bytes = bytes.fromhex(key_hex)
    b64_key   = base64.b64encode(key_bytes).decode()
    return (
        f"Key Algorithm : AES-256-CBC\n"
        f"Key Length    : {len(key_bytes) * 8} bits ({len(key_bytes)} bytes)\n"
        f"KDF           : PBKDF2-HMAC-SHA256\n"
        f"KDF Iterations: 310,000 (OWASP 2023)\n"
        f"Hex           : {key_hex}\n"
        f"Base64        : {b64_key}\n"
        f"Generated     : {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC\n"
    )
