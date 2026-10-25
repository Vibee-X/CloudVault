"""
Unit Tests for CryptoService
============================
Tests key derivation, AES-256-GCM authenticated encryption, unique nonces,
decryption, tamper detection, empty data handling, and SHA-256 validation.
"""

import pytest

from crypto_service import (
    ChecksumMismatchError,
    CryptoError,
    FORMAT_VERSION,
    InvalidPasswordOrDataError,
    build_chunk_aad,
    calculate_sha256,
    decrypt_chunk,
    derive_key,
    encrypt_chunk,
    generate_nonce,
    generate_salt,
    verify_sha256,
)


def test_derive_key_deterministic_and_unique():
    """Key derivation must be deterministic for the same salt, but distinct for different salts or passwords."""
    password = "SuperSecretPassword123!"
    salt1 = generate_salt()
    salt2 = generate_salt()

    key1 = derive_key(password, salt1)
    key1_again = derive_key(password, salt1)
    assert key1 == key1_again
    assert len(key1) == 32  # 256-bit key

    key2 = derive_key(password, salt2)
    assert key1 != key2

    key3 = derive_key("DifferentPassword456!", salt1)
    assert key1 != key3


def test_derive_key_invalid_inputs():
    """Empty passwords or short salts must raise ValueError."""
    salt = generate_salt()
    with pytest.raises(ValueError, match="Password cannot be empty"):
        derive_key("", salt)

    with pytest.raises(ValueError, match="Salt must be at least 16 bytes"):
        derive_key("password", b"short")


def test_encrypt_decrypt_single_chunk():
    """Normal payload encrypts and decrypts accurately."""
    salt = generate_salt()
    key = derive_key("VaultMasterPass", salt)
    plaintext = b"Hello, CloudVault secure storage!"

    nonce, packaged = encrypt_chunk(plaintext, key)
    assert len(nonce) == 12
    # packaged data is 12 bytes nonce + plaintext (33 bytes) + 16 bytes tag = 61 bytes
    assert len(packaged) == 12 + len(plaintext) + 16

    decrypted = decrypt_chunk(packaged, key, expected_nonce=nonce)
    assert decrypted == plaintext


def test_unique_nonces_generated():
    """Encrypting identical plaintext twice produces distinct nonces and distinct ciphertexts."""
    salt = generate_salt()
    key = derive_key("MySecureVaultKey", salt)
    plaintext = b"Identical plaintext data"

    nonce1, packaged1 = encrypt_chunk(plaintext, key)
    nonce2, packaged2 = encrypt_chunk(plaintext, key)

    assert nonce1 != nonce2
    assert packaged1 != packaged2


def test_wrong_password_fails_decryption():
    """Attempting decryption with a different key derived from the wrong password raises InvalidPasswordOrDataError."""
    salt = generate_salt()
    correct_key = derive_key("CorrectPassword123", salt)
    wrong_key = derive_key("WrongPassword123", salt)
    plaintext = b"Sensitive college project data"

    nonce, packaged = encrypt_chunk(plaintext, correct_key)

    with pytest.raises(InvalidPasswordOrDataError):
        decrypt_chunk(packaged, wrong_key, expected_nonce=nonce)


def test_corrupted_ciphertext_fails_tag_verification():
    """Flipping a single bit in the ciphertext or tag must cause AES-GCM verification failure."""
    salt = generate_salt()
    key = derive_key("StrongPassword", salt)
    plaintext = b"Authentic untampered data."

    nonce, packaged = encrypt_chunk(plaintext, key)

    # Corrupt a byte in the middle of ciphertext
    corrupted = bytearray(packaged)
    corrupted[15] ^= 0xFF  # Flip bits
    corrupted = bytes(corrupted)

    with pytest.raises(InvalidPasswordOrDataError):
        decrypt_chunk(corrupted, key, expected_nonce=nonce)


def test_corrupted_nonce_fails_verification():
    """Mismatched expected nonce must fail."""
    salt = generate_salt()
    key = derive_key("StrongPassword", salt)
    plaintext = b"Authentic untampered data."

    nonce, packaged = encrypt_chunk(plaintext, key)
    different_nonce = generate_nonce()

    with pytest.raises(InvalidPasswordOrDataError):
        decrypt_chunk(packaged, key, expected_nonce=different_nonce)


def test_empty_data_encryption_and_decryption():
    """0-byte payload should still produce a valid 28-byte encrypted chunk (12B nonce + 16B tag)."""
    salt = generate_salt()
    key = derive_key("EmptyFilePassword", salt)
    empty_data = b""

    nonce, packaged = encrypt_chunk(empty_data, key)
    assert len(packaged) == 28  # 12 nonce + 0 data + 16 tag

    decrypted = decrypt_chunk(packaged, key, expected_nonce=nonce)
    assert decrypted == b""

    # Wrong password for empty data should also be rejected!
    wrong_key = derive_key("WrongPassword", salt)
    with pytest.raises(InvalidPasswordOrDataError):
        decrypt_chunk(packaged, wrong_key)


def test_truncated_payload_raises_error():
    """Payloads shorter than nonce + tag length (28 bytes) must be rejected."""
    key = derive_key("Pass", generate_salt())
    with pytest.raises(InvalidPasswordOrDataError):
        decrypt_chunk(b"too_short", key)


def test_sha256_calculation_and_verification():
    """SHA-256 calculation and verification behavior."""
    data = b"Verify this CloudVault project string."
    digest = calculate_sha256(data)
    assert isinstance(digest, str)
    assert len(digest) == 64

    # Verification passes
    assert verify_sha256(data, digest) is True

    # Verification fails on altered content
    with pytest.raises(ChecksumMismatchError):
        verify_sha256(b"Altered content", digest)


def test_build_chunk_aad_canonical_format():
    """AAD must match the exact canonical format 'version:file_id:chunk_index:total_chunks'."""
    file_id = "a" * 32
    aad = build_chunk_aad(file_id=file_id, chunk_index=0, total_chunks=3)
    assert aad == f"cloudvault-v1:{file_id}:0:3".encode("utf-8")


def test_build_chunk_aad_validation_errors():
    """Invalid parameters in build_chunk_aad must raise ValueError."""
    with pytest.raises(ValueError, match="file_id must be a valid non-empty string"):
        build_chunk_aad("", 0, 1)

    with pytest.raises(ValueError, match="chunk_index must be non-negative"):
        build_chunk_aad("a" * 32, -1, 1)

    with pytest.raises(ValueError, match="total_chunks must be positive"):
        build_chunk_aad("a" * 32, 0, 0)

    with pytest.raises(ValueError, match="chunk_index .* cannot exceed or equal total_chunks"):
        build_chunk_aad("a" * 32, 3, 3)


def test_chunk_encryption_with_aad_success():
    """Encrypting with canonical AAD and decrypting with the same AAD succeeds."""
    key = derive_key("Password123", generate_salt())
    plaintext = b"Payload with associated authenticated data."
    file_id = "0123456789abcdef0123456789abcdef"
    aad = build_chunk_aad(file_id=file_id, chunk_index=0, total_chunks=1)

    nonce, packaged = encrypt_chunk(plaintext, key, associated_data=aad)
    decrypted = decrypt_chunk(packaged, key, expected_nonce=nonce, associated_data=aad)
    assert decrypted == plaintext


def test_chunk_decryption_rejects_wrong_file_id_aad():
    """Decryption must fail if the chunk is decrypted with a different file_id in AAD."""
    key = derive_key("Password123", generate_salt())
    plaintext = b"Confidential chunk bound to file A"
    file_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    file_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

    aad_a = build_chunk_aad(file_id=file_a, chunk_index=0, total_chunks=1)
    aad_b = build_chunk_aad(file_id=file_b, chunk_index=0, total_chunks=1)

    nonce, packaged = encrypt_chunk(plaintext, key, associated_data=aad_a)

    with pytest.raises(InvalidPasswordOrDataError):
        decrypt_chunk(packaged, key, expected_nonce=nonce, associated_data=aad_b)


def test_chunk_decryption_rejects_wrong_chunk_index_aad():
    """Decryption must fail if the chunk index in AAD does not match (detects chunk swapping)."""
    key = derive_key("Password123", generate_salt())
    plaintext = b"Chunk at index 0"
    file_id = "cccccccccccccccccccccccccccccccc"

    aad_0 = build_chunk_aad(file_id=file_id, chunk_index=0, total_chunks=2)
    aad_1 = build_chunk_aad(file_id=file_id, chunk_index=1, total_chunks=2)

    nonce, packaged = encrypt_chunk(plaintext, key, associated_data=aad_0)

    # Attempt decrypting with chunk_index = 1 AAD
    with pytest.raises(InvalidPasswordOrDataError):
        decrypt_chunk(packaged, key, expected_nonce=nonce, associated_data=aad_1)


def test_chunk_decryption_rejects_wrong_total_chunks_aad():
    """Decryption must fail if total_chunks in AAD does not match (detects truncation)."""
    key = derive_key("Password123", generate_salt())
    plaintext = b"Chunk data"
    file_id = "dddddddddddddddddddddddddddddddd"

    aad_orig = build_chunk_aad(file_id=file_id, chunk_index=0, total_chunks=5)
    aad_tampered = build_chunk_aad(file_id=file_id, chunk_index=0, total_chunks=3)

    nonce, packaged = encrypt_chunk(plaintext, key, associated_data=aad_orig)

    with pytest.raises(InvalidPasswordOrDataError):
        decrypt_chunk(packaged, key, expected_nonce=nonce, associated_data=aad_tampered)


def test_chunk_decryption_rejects_missing_aad_when_encrypted_with_aad():
    """Decryption without AAD must fail when the chunk was encrypted with AAD."""
    key = derive_key("Password123", generate_salt())
    plaintext = b"AAD protected chunk"
    file_id = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
    aad = build_chunk_aad(file_id=file_id, chunk_index=0, total_chunks=1)

    nonce, packaged = encrypt_chunk(plaintext, key, associated_data=aad)

    with pytest.raises(InvalidPasswordOrDataError):
        decrypt_chunk(packaged, key, expected_nonce=nonce, associated_data=None)
