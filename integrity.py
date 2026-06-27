"""
integrity.py
============
File integrity utilities: SHA-256 hashing, file checksum verification,
and tamper-detection helpers for the Image Encryption Tool.
"""

import hashlib
import os
from pathlib import Path


def compute_file_hash(filepath: str) -> str:
    """
    Compute the SHA-256 hash of a file on disk.

    Args:
        filepath: Absolute or relative path to the file.

    Returns:
        Lowercase hex string of the SHA-256 digest.
    """
    sha256 = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            sha256.update(chunk)
    return sha256.hexdigest()


def compute_bytes_hash(data: bytes) -> str:
    """
    Compute the SHA-256 hash of raw bytes.

    Args:
        data: Raw bytes to hash.

    Returns:
        Lowercase hex string of the SHA-256 digest.
    """
    return hashlib.sha256(data).hexdigest()


def verify_file_hash(filepath: str, expected_hex: str) -> bool:
    """
    Verify that a file's SHA-256 hash matches the expected value.

    Args:
        filepath:     Path to the file to check.
        expected_hex: Expected SHA-256 hex digest.

    Returns:
        True if the hashes match, False otherwise.
    """
    return compute_file_hash(filepath).lower() == expected_hex.lower()


def get_file_info(filepath: str) -> dict:
    """
    Gather detailed metadata about a file.

    Args:
        filepath: Path to the file.

    Returns:
        Dict with keys: name, size, size_kb, extension, sha256.
    """
    path = Path(filepath)
    stat = path.stat()
    return {
        'name':      path.name,
        'size':      stat.st_size,
        'size_kb':   round(stat.st_size / 1024, 2),
        'extension': path.suffix.lower(),
        'sha256':    compute_file_hash(filepath),
        'modified':  stat.st_mtime,
    }


def format_hash_display(hex_hash: str, group_size: int = 8) -> str:
    """
    Format a hex hash string into readable groups for UI display.

    Args:
        hex_hash:   Hex string to format.
        group_size: Characters per group.

    Returns:
        Formatted string like 'a1b2c3d4 e5f60718 ...'
    """
    return ' '.join(
        hex_hash[i:i + group_size]
        for i in range(0, len(hex_hash), group_size)
    )
