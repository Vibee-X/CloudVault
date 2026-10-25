"""
Storage Service Unit Tests
==========================
Tests chunking, manifest generation, plaintext non-persistence,
multi-chunk reconstruction, empty file handling, tampering, and path traversal protection.
"""

import io
import os
import shutil
import tempfile
from pathlib import Path

import pytest

from crypto_service import ChecksumMismatchError, InvalidPasswordOrDataError
from storage_service import (
    FileNotFoundStorageError,
    InvalidIdentifierError,
    StorageError,
    StorageService,
)


@pytest.fixture
def temp_storage():
    """Provides an isolated temporary storage directory for tests."""
    temp_dir = tempfile.mkdtemp(prefix="cloudvault_test_storage_")
    # Use smaller chunk size for fast multi-chunk testing (e.g. 64 KiB)
    service = StorageService(base_dir=temp_dir, chunk_size=64 * 1024)
    yield service
    shutil.rmtree(temp_dir, ignore_errors=True)


def test_store_and_reconstruct_single_chunk(temp_storage: StorageService):
    """Small file stored in a single chunk can be cleanly decrypted and reconstructed."""
    original_data = b"Short plain text payload for college mini-project testing."
    file_stream = io.BytesIO(original_data)
    password = "CorrectVaultPassword123"

    manifest, mgmt_token = temp_storage.store_file(
        file_stream=file_stream,
        original_filename="notes.txt",
        password=password,
    )

    assert manifest["file_id"] is not None
    assert manifest["original_filename"] == "notes.txt"
    assert manifest["file_size"] == len(original_data)
    assert manifest["chunk_count"] == 1
    assert len(manifest["chunks"]) == 1

    # Verify reconstruction
    reconstructed, rec_manifest = temp_storage.reconstruct_file(manifest["file_id"], password)
    assert reconstructed == original_data
    assert rec_manifest["original_sha256"] == manifest["original_sha256"]


def test_store_and_reconstruct_multi_chunk(temp_storage: StorageService):
    """File spanning multiple chunks (e.g. 150 KiB with 64 KiB chunks = 3 chunks) reconstructs accurately."""
    # 150 KiB payload
    original_data = os.urandom(150 * 1024)
    file_stream = io.BytesIO(original_data)
    password = "MultiChunkSecretPassword!"

    manifest, _ = temp_storage.store_file(
        file_stream=file_stream,
        original_filename="large_data.bin",
        password=password,
    )

    assert manifest["chunk_count"] == 3
    assert len(manifest["chunks"]) == 3
    assert manifest["file_size"] == 150 * 1024

    reconstructed, _ = temp_storage.reconstruct_file(manifest["file_id"], password)
    assert reconstructed == original_data


def test_empty_file_handling(temp_storage: StorageService):
    """An empty 0-byte file must store securely, authenticate with password, and reconstruct to 0 bytes."""
    empty_stream = io.BytesIO(b"")
    password = "PasswordForEmptyFile"

    manifest, _ = temp_storage.store_file(
        file_stream=empty_stream,
        original_filename="empty.txt",
        password=password,
    )

    assert manifest["file_size"] == 0
    assert manifest["chunk_count"] == 1
    assert manifest["original_sha256"] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    reconstructed, _ = temp_storage.reconstruct_file(manifest["file_id"], password)
    assert reconstructed == b""

    # Wrong password on empty file must fail
    with pytest.raises(InvalidPasswordOrDataError):
        temp_storage.reconstruct_file(manifest["file_id"], "WrongPassword")


def test_no_plaintext_saved_to_disk(temp_storage: StorageService):
    """
    CRITICAL SECURITY CHECK:
    Verify that plaintext data NEVER appears anywhere in the storage directory on disk.
    """
    secret_marker = b"CLASSIFIED_TOP_SECRET_COLLEGE_PROJECT_DATA_2026"
    file_stream = io.BytesIO(secret_marker)
    password = "TopSecretVaultPassword"

    manifest, _ = temp_storage.store_file(
        file_stream=file_stream,
        original_filename="classified.txt",
        password=password,
    )

    # Walk all files in temp_storage.base_dir
    for root, _, files in os.walk(temp_storage.base_dir):
        for file in files:
            file_path = Path(root) / file
            raw_bytes = file_path.read_bytes()
            assert secret_marker not in raw_bytes, (
                f"Plaintext leak detected in file: {file_path}!"
            )


def test_wrong_password_reconstruction_fails(temp_storage: StorageService):
    """Reconstructing with an incorrect password raises InvalidPasswordOrDataError."""
    file_stream = io.BytesIO(b"Confidential project files.")
    manifest, _ = temp_storage.store_file(
        file_stream=file_stream,
        original_filename="confidential.txt",
        password="RealPassword123",
    )

    with pytest.raises(InvalidPasswordOrDataError):
        temp_storage.reconstruct_file(manifest["file_id"], "FakePassword999")


def test_corrupted_chunk_fails_reconstruction(temp_storage: StorageService):
    """Tampering with a chunk on disk must be caught by AES-GCM tag check."""
    file_stream = io.BytesIO(b"Data that will be corrupted.")
    password = "SafePassword"
    manifest, _ = temp_storage.store_file(
        file_stream=file_stream,
        original_filename="corrupt_me.txt",
        password=password,
    )

    # Tamper with chunk file
    chunk_file = temp_storage.chunks_dir / manifest["chunks"][0]["filename"]
    chunk_bytes = bytearray(chunk_file.read_bytes())
    # Tamper byte in ciphertext
    chunk_bytes[20] ^= 0xAA
    chunk_file.write_bytes(bytes(chunk_bytes))

    with pytest.raises(InvalidPasswordOrDataError):
        temp_storage.reconstruct_file(manifest["file_id"], password)


def test_path_traversal_defense(temp_storage: StorageService):
    """Identifiers containing path traversal patterns must be rejected."""
    traversal_ids = [
        "../../etc/passwd",
        "..\\..\\windows\\system32",
        "file/../../secret",
        "invalid!id",
        "",
        "a" * 31,  # Only 31 chars instead of 32
        "a" * 33,  # 33 chars
    ]

    for bad_id in traversal_ids:
        with pytest.raises(InvalidIdentifierError):
            temp_storage.validate_file_id(bad_id)


def test_list_and_delete_files(temp_storage: StorageService):
    """Listing and deleting files cleans up chunks and manifest."""
    manifest, _ = temp_storage.store_file(
        file_stream=io.BytesIO(b"To be deleted"),
        original_filename="delete_me.txt",
        password="Pass",
    )

    file_id = manifest["file_id"]
    files = temp_storage.list_files()
    assert len(files) == 1
    assert files[0]["file_id"] == file_id

    # Delete
    result = temp_storage.delete_file(file_id)
    assert result is True

    # Manifest and chunk files should be gone
    assert not (temp_storage.metadata_dir / f"{file_id}.json").exists()
    assert not (temp_storage.chunks_dir / manifest["chunks"][0]["filename"]).exists()

    # Re-reading raises FileNotFoundStorageError
    with pytest.raises(FileNotFoundStorageError):
        temp_storage.get_manifest(file_id)


def test_swapped_chunks_rejected_by_aad(temp_storage: StorageService):
    """
    CRITICAL SECURITY TEST:
    If an attacker swaps chunk 0 and chunk 1 on disk, AES-GCM Associated Data (AAD)
    must immediately reject the swapped chunks with InvalidPasswordOrDataError.
    """
    # 150 KiB file with 64 KiB chunks creates 3 chunks
    original_data = os.urandom(150 * 1024)
    password = "SecretPassword123!"

    manifest, _ = temp_storage.store_file(
        file_stream=io.BytesIO(original_data),
        original_filename="swap_test.bin",
        password=password,
    )
    assert manifest["chunk_count"] == 3

    chunk_0_path = temp_storage.chunks_dir / manifest["chunks"][0]["filename"]
    chunk_1_path = temp_storage.chunks_dir / manifest["chunks"][1]["filename"]

    # Swap contents of chunk 0 and chunk 1 on disk
    c0_bytes = chunk_0_path.read_bytes()
    c1_bytes = chunk_1_path.read_bytes()
    chunk_0_path.write_bytes(c1_bytes)
    chunk_1_path.write_bytes(c0_bytes)

    # Reconstruct must fail AES-GCM AAD authentication
    with pytest.raises(InvalidPasswordOrDataError):
        temp_storage.reconstruct_file(manifest["file_id"], password)


def test_chunk_substitution_from_another_file_rejected_by_aad(temp_storage: StorageService):
    """
    CRITICAL SECURITY TEST:
    If a chunk from file A is substituted into file B (even with identical password and salt),
    AES-GCM AAD must reject it because the file_id differs.
    """
    data_a = os.urandom(150 * 1024)
    data_b = os.urandom(150 * 1024)
    password = "SharedPassword"

    manifest_a, _ = temp_storage.store_file(io.BytesIO(data_a), "file_a.bin", password)
    manifest_b, _ = temp_storage.store_file(io.BytesIO(data_b), "file_b.bin", password)

    # Replace file B's chunk 1 with file A's chunk 1
    chunk_a_1 = (temp_storage.chunks_dir / manifest_a["chunks"][1]["filename"]).read_bytes()
    chunk_b_1_path = temp_storage.chunks_dir / manifest_b["chunks"][1]["filename"]
    chunk_b_1_path.write_bytes(chunk_a_1)

    # Decrypting file B must fail because chunk 1 carries file A's file_id in AAD
    with pytest.raises(InvalidPasswordOrDataError):
        temp_storage.reconstruct_file(manifest_b["file_id"], password)


def test_manifest_chunk_count_tampering_rejected(temp_storage: StorageService):
    """
    Altering the chunk list or chunk_count in the manifest must be rejected.
    """
    original_data = os.urandom(150 * 1024)
    password = "MySafePassword"

    manifest, _ = temp_storage.store_file(io.BytesIO(original_data), "tamper_manifest.bin", password)
    manifest_path = temp_storage._get_manifest_path(manifest["file_id"])

    # Read manifest, delete chunk 1 from chunks array
    import json
    with open(manifest_path, "r", encoding="utf-8") as f:
        m = json.load(f)

    # Drop intermediate chunk
    m["chunks"] = [m["chunks"][0], m["chunks"][2]]
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(m, f)

    with pytest.raises(StorageError):
        temp_storage.reconstruct_file(manifest["file_id"], password)


def test_legacy_file_format_reconstruction_backward_compatibility(temp_storage: StorageService):
    """
    Legacy files created without format_version (prior to AAD introduction)
    must continue to reconstruct correctly without errors.
    """
    from crypto_service import derive_key, encrypt_chunk, generate_salt, calculate_sha256
    import datetime, json

    file_id = os.urandom(16).hex()
    password = "LegacyPassword123"
    salt = generate_salt()
    derived_key = derive_key(password, salt)
    plaintext = b"Legacy unauthenticated AAD file content from v0."

    # Encrypt without AAD (legacy v0 format)
    nonce, enc_chunk = encrypt_chunk(plaintext, derived_key, associated_data=None)
    chunk_path = temp_storage.chunks_dir / f"{file_id}_0.enc"
    chunk_path.write_bytes(enc_chunk)

    # Create legacy manifest (no "format_version" field)
    legacy_manifest = {
        "file_id": file_id,
        "original_filename": "legacy.txt",
        "file_size": len(plaintext),
        "chunk_size": 64 * 1024,
        "chunk_count": 1,
        "salt": salt.hex(),
        "algorithm": "AES-256-GCM",
        "kdf": {
            "name": "Scrypt",
            "n": 16384,
            "r": 8,
            "p": 1,
            "key_length": 32,
        },
        "original_sha256": calculate_sha256(plaintext),
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "chunks": [
            {
                "index": 0,
                "filename": f"{file_id}_0.enc",
                "nonce": nonce.hex(),
                "encrypted_size": len(enc_chunk),
                "encrypted_sha256": calculate_sha256(enc_chunk),
            }
        ],
    }
    manifest_path = temp_storage._get_manifest_path(file_id)
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(legacy_manifest, f)

    # Reconstruct must succeed
    reconstructed, _ = temp_storage.reconstruct_file(file_id, password)
    assert reconstructed == plaintext


# ============================================================================
# Milestone 2 — Management Token Tests
# ============================================================================

def test_store_file_returns_management_token(temp_storage: StorageService):
    """store_file must return a (manifest, raw_token) tuple with a 64-char hex token."""
    manifest, raw_token = temp_storage.store_file(
        file_stream=io.BytesIO(b"Token test data"),
        original_filename="token_test.txt",
        password="TokenPass123",
    )
    assert isinstance(raw_token, str)
    assert len(raw_token) == 64
    assert all(c in "0123456789abcdef" for c in raw_token)
    assert "management_token_hash" in manifest
    assert len(manifest["management_token_hash"]) == 64


def test_validate_management_token_correct(temp_storage: StorageService):
    """validate_management_token returns True with the correct raw token."""
    manifest, raw_token = temp_storage.store_file(
        io.BytesIO(b"Validate me"), "validate.txt", "Password123"
    )
    assert temp_storage.validate_management_token(manifest["file_id"], raw_token) is True


def test_validate_management_token_wrong(temp_storage: StorageService):
    """validate_management_token returns False with a wrong token."""
    manifest, raw_token = temp_storage.store_file(
        io.BytesIO(b"Wrong token test"), "wrong.txt", "Password123"
    )
    assert temp_storage.validate_management_token(manifest["file_id"], "x" * 64) is False


def test_validate_management_token_legacy_file_fail_closed(temp_storage: StorageService):
    """Legacy files without management_token_hash must fail validation (fail-closed)."""
    manifest, _ = temp_storage.store_file(
        io.BytesIO(b"Legacy sim"), "legacy_sim.txt", "Password123"
    )

    # Remove management_token_hash from manifest
    import json
    manifest_path = temp_storage._get_manifest_path(manifest["file_id"])
    with open(manifest_path, "r", encoding="utf-8") as f:
        m = json.load(f)
    del m["management_token_hash"]
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(m, f)

    assert temp_storage.validate_management_token(manifest["file_id"], "a" * 64) is False


def test_list_files_filtered_by_management_tokens(temp_storage: StorageService):
    """list_files with management_tokens only returns authorized files."""
    manifest_a, token_a = temp_storage.store_file(
        io.BytesIO(b"File A"), "a.txt", "Pass123"
    )
    manifest_b, token_b = temp_storage.store_file(
        io.BytesIO(b"File B"), "b.txt", "Pass456"
    )

    # Only token_a → only file A
    files = temp_storage.list_files(management_tokens=[token_a])
    assert len(files) == 1
    assert files[0]["file_id"] == manifest_a["file_id"]

    # Both tokens → both files
    files = temp_storage.list_files(management_tokens=[token_a, token_b])
    assert len(files) == 2

    # No tokens (None) → all files (backward compatibility)
    files = temp_storage.list_files(management_tokens=None)
    assert len(files) == 2
