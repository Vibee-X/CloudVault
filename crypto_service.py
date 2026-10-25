"""
CloudVault - Cryptographic Service
===================================
Handles password-based key derivation (Scrypt), authenticated encryption (AES-256-GCM),
and SHA-256 cryptographic hashing.

Security properties:
- AES-256-GCM provides both confidentiality and data integrity (AEAD).
- Every chunk uses a cryptographically secure, unique 96-bit (12-byte) nonce.
- Keys are derived via Scrypt (N=16384, r=8, p=1, length=32 bytes) from a unique per-file salt.
- Passwords and derived keys are never stored on disk or logged.
- Decryption with an invalid password or tampered ciphertext triggers InvalidTag verification failure.
"""

from __future__ import annotations

import hashlib
import os
from typing import Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# Cryptographic Constants
NONCE_LENGTH_BYTES = 12       # 96 bits recommended for AES-GCM
KEY_LENGTH_BYTES = 32         # 256 bits for AES-256
SALT_LENGTH_BYTES = 16        # 128-bit unique salt per file
TAG_LENGTH_BYTES = 16         # 128-bit authentication tag appended by AESGCM

# Scrypt KDF Parameters (OWASP / RFC 7914 recommended for interactive applications)
SCRYPT_N = 16384              # CPU/memory cost parameter (2^14)
SCRYPT_R = 8                  # Block size parameter
SCRYPT_P = 1                  # Parallelization parameter


class CryptoError(Exception):
    """Base exception for cryptographic errors."""
    pass


class InvalidPasswordOrDataError(CryptoError):
    """Raised when decryption fails due to incorrect password or tampered ciphertext."""
    pass


class ChecksumMismatchError(CryptoError):
    """Raised when the reconstructed file hash does not match the original file hash."""
    pass


def generate_salt() -> bytes:
    """Generate a cryptographically secure random salt for Scrypt key derivation."""
    return os.urandom(SALT_LENGTH_BYTES)


def generate_nonce() -> bytes:
    """Generate a cryptographically secure random 12-byte nonce for AES-GCM."""
    return os.urandom(NONCE_LENGTH_BYTES)


def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derives a 256-bit encryption key from a user password and salt using Scrypt.
    
    Args:
        password: Plaintext password string provided by user.
        salt: Unique per-file salt bytes (at least 16 bytes).
        
    Returns:
        32-byte (256-bit) raw key suitable for AES-256.
        
    Raises:
        ValueError: If password is empty or salt is invalid.
    """
    if not password:
        raise ValueError("Password cannot be empty.")
    if not salt or len(salt) < 16:
        raise ValueError("Salt must be at least 16 bytes.")

    kdf = Scrypt(
        salt=salt,
        length=KEY_LENGTH_BYTES,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        backend=default_backend(),
    )
    return kdf.derive(password.encode("utf-8"))


# Format version identifier for cryptographic domain separation
FORMAT_VERSION = "cloudvault-v1"


def build_chunk_aad(
    file_id: str,
    chunk_index: int,
    total_chunks: int,
    version: str = FORMAT_VERSION,
) -> bytes:
    """
    Constructs canonical associated authenticated data (AAD) for AES-256-GCM.
    Cryptographically binds the chunk to its file ID, position, total chunk count, and format version.

    Canonical format: "version:file_id:chunk_index:total_chunks"

    Args:
        file_id: 32-character hexadecimal file identifier.
        chunk_index: 0-indexed position of this chunk.
        total_chunks: Total number of chunks in the file (must be >= 1).
        version: Format identifier (default: "cloudvault-v1").

    Returns:
        Canonical AAD encoded as bytes.
    """
    if not file_id or not isinstance(file_id, str):
        raise ValueError("file_id must be a valid non-empty string.")
    if chunk_index < 0:
        raise ValueError("chunk_index must be non-negative.")
    if total_chunks <= 0:
        raise ValueError("total_chunks must be positive.")
    if chunk_index >= total_chunks:
        raise ValueError(f"chunk_index ({chunk_index}) cannot exceed or equal total_chunks ({total_chunks}).")

    return f"{version}:{file_id}:{chunk_index}:{total_chunks}".encode("utf-8")


def encrypt_chunk(
    chunk_bytes: bytes,
    key: bytes,
    nonce: bytes | None = None,
    associated_data: bytes | None = None,
) -> Tuple[bytes, bytes]:
    """
    Encrypts a plaintext chunk using AES-256-GCM with optional associated data (AAD).
    
    Args:
        chunk_bytes: Plaintext data (can be 0 bytes for empty file chunk).
        key: 32-byte derived AES key.
        nonce: Optional 12-byte nonce (if None, a fresh one is generated).
        associated_data: Optional authenticated associated data (e.g. canonical chunk AAD).
        
    Returns:
        Tuple of (nonce, combined_chunk_data):
          - nonce: 12-byte nonce used
          - combined_chunk_data: 12-byte nonce prepended to the ciphertext and 16-byte auth tag.
    """
    if len(key) != KEY_LENGTH_BYTES:
        raise ValueError(f"AES-256 requires a {KEY_LENGTH_BYTES}-byte key, got {len(key)} bytes.")
    
    if nonce is None:
        nonce = generate_nonce()
    elif len(nonce) != NONCE_LENGTH_BYTES:
        raise ValueError(f"Nonce must be exactly {NONCE_LENGTH_BYTES} bytes.")

    aesgcm = AESGCM(key)
    # encrypt returns ciphertext concatenated with 16-byte authentication tag
    ciphertext_and_tag = aesgcm.encrypt(nonce, chunk_bytes, associated_data=associated_data)
    
    # Prepend nonce so the chunk file is self-contained: [12-byte Nonce][Ciphertext][16-byte Tag]
    packaged_data = nonce + ciphertext_and_tag
    return nonce, packaged_data


def decrypt_chunk(
    packaged_chunk: bytes,
    key: bytes,
    expected_nonce: bytes | None = None,
    associated_data: bytes | None = None,
) -> bytes:
    """
    Decrypts an AES-256-GCM packaged chunk ([Nonce 12B][Ciphertext][Tag 16B]) with AAD verification.
    
    Args:
        packaged_chunk: Binary content of the encrypted chunk.
        key: 32-byte derived AES key.
        expected_nonce: Optional expected nonce for cross-verification.
        associated_data: Optional authenticated associated data that must match encryption.
        
    Returns:
        Decrypted plaintext bytes.
        
    Raises:
        InvalidPasswordOrDataError: If tag check fails or data is corrupt/tampered.
        ValueError: If key or packaged_chunk format is invalid.
    """
    if len(key) != KEY_LENGTH_BYTES:
        raise ValueError(f"AES-256 requires a {KEY_LENGTH_BYTES}-byte key.")
    
    min_required_len = NONCE_LENGTH_BYTES + TAG_LENGTH_BYTES
    if len(packaged_chunk) < min_required_len:
        raise InvalidPasswordOrDataError(
            f"Chunk size ({len(packaged_chunk)} bytes) is smaller than minimum encrypted payload "
            f"({min_required_len} bytes)."
        )

    nonce = packaged_chunk[:NONCE_LENGTH_BYTES]
    ciphertext_and_tag = packaged_chunk[NONCE_LENGTH_BYTES:]

    if expected_nonce is not None and nonce != expected_nonce:
        raise InvalidPasswordOrDataError("Chunk nonce does not match metadata manifest.")

    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext_and_tag, associated_data=associated_data)
        return plaintext
    except InvalidTag as exc:
        raise InvalidPasswordOrDataError(
            "Decryption failed: Incorrect password, corrupt chunk, or data tampering detected."
        ) from exc


def calculate_sha256(data: bytes) -> str:
    """Computes the lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def verify_sha256(data: bytes, expected_hash: str) -> bool:
    """
    Verifies that the SHA-256 digest of data matches the expected hash.
    
    Args:
        data: Plaintext or reconstructed data.
        expected_hash: Hexadecimal expected SHA-256 string.
        
    Returns:
        True if matched.
        
    Raises:
        ChecksumMismatchError: If hash does not match.
    """
    computed = calculate_sha256(data)
    if computed.lower() != expected_hash.lower():
        raise ChecksumMismatchError(
            f"Integrity check failed: Expected {expected_hash}, computed {computed}."
        )
    return True
