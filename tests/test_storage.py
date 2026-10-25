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

    manifest = temp_storage.store_file(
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

    manifest = temp_storage.store_file(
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

    manifest = temp_storage.store_file(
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

    manifest = temp_storage.store_file(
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
    manifest = temp_storage.store_file(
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
    manifest = temp_storage.store_file(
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
    manifest = temp_storage.store_file(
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
