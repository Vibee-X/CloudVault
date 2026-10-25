"""
CloudVault - Storage Service
=============================
Manages file splitting into 1 MiB chunks, encrypted storage, manifest creation,
and reconstruction during download.

Supports multiple storage backends:
- Local filesystem (default) via LocalStorageBackend
- Amazon S3 via S3StorageBackend (selected via CLOUDVAULT_STORAGE_BACKEND=s3)

Security rules enforced:
- Plaintext data is never written to disk or uploaded to S3 at any point.
- Only encrypted chunk files/objects (.enc) and JSON metadata manifests are persisted.
- Path traversal defense: All identifiers validated via strict regex (UUID hex).
- Filenames sanitized via werkzeug secure_filename with safe fallback.
- SHA-256 integrity check performed during reconstruction.
- Per-file management tokens: A cryptographically random token is generated on
  upload; only its SHA-256 hash is stored in the manifest. The raw token is
  returned once and must be presented for metadata inspection and deletion.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import io
import os
import re
from pathlib import Path
from typing import BinaryIO, Dict, List, Optional, Tuple

from werkzeug.utils import secure_filename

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
    generate_salt,
    verify_sha256,
)
from storage_backends import (
    FILE_ID_PATTERN,
    FileNotFoundStorageError,
    InvalidIdentifierError,
    LocalStorageBackend,
    S3StorageBackend,
    StorageBackend,
    StorageConfigurationError,
    StorageError,
    validate_file_id,
)

# Configuration Constants
DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB (1,048,576 bytes)
MANAGEMENT_TOKEN_BYTES = 32  # 256-bit management token


class StorageService:
    """Encapsulates chunk storage and manifest persistence for CloudVault."""

    def __init__(
        self,
        base_dir: str | Path = "storage",
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        backend: Optional[StorageBackend] = None,
    ) -> None:
        self.chunk_size = chunk_size

        if backend is not None:
            self.backend = backend
        else:
            # Select backend from environment: default is "local"
            backend_choice = os.environ.get("CLOUDVAULT_STORAGE_BACKEND", "local").lower().strip()
            if backend_choice == "s3":
                bucket = os.environ.get("AWS_S3_BUCKET", "").strip()
                if not bucket:
                    raise StorageConfigurationError(
                        "Missing required configuration: 'AWS_S3_BUCKET' must be set when "
                        "CLOUDVAULT_STORAGE_BACKEND is set to 's3'."
                    )
                region = os.environ.get("AWS_REGION", "us-east-1").strip()
                prefix = os.environ.get("CLOUDVAULT_S3_PREFIX", "cloudvault/").strip()
                self.backend = S3StorageBackend(bucket=bucket, region=region, prefix=prefix)
            elif backend_choice in ("local", ""):
                self.backend = LocalStorageBackend(base_dir=base_dir)
            else:
                raise StorageConfigurationError(
                    f"Unsupported storage backend '{backend_choice}'. Must be 'local' or 's3'."
                )

        # Expose local directory attributes for backward compatibility with local tests
        if isinstance(self.backend, LocalStorageBackend):
            self.base_dir = self.backend.base_dir
            self.chunks_dir = self.backend.chunks_dir
            self.metadata_dir = self.backend.metadata_dir
        else:
            self.base_dir = Path(base_dir).resolve()
            self.chunks_dir = None
            self.metadata_dir = None

    def validate_file_id(self, file_id: str) -> str:
        """
        Validates that a file_id is a 32-character hexadecimal string.
        Guarantees protection against path traversal attacks and S3 key injection.
        """
        return validate_file_id(file_id)

    def sanitize_filename(self, filename: str) -> str:
        """Sanitizes uploaded filename while preserving a sensible name."""
        if not filename or not filename.strip():
            return "unnamed_file.bin"
        cleaned = secure_filename(filename.strip())
        if not cleaned:
            return "uploaded_file.bin"
        return cleaned

    def _get_manifest_path(self, file_id: str) -> Path:
        """Internal helper for local backend path resolution (used in local tests)."""
        if hasattr(self.backend, "_get_manifest_path"):
            return self.backend._get_manifest_path(file_id)
        raise StorageError("Path lookup is only supported for local storage backend.")

    def _get_chunk_path(self, file_id: str, chunk_index: int) -> Path:
        """Internal helper for local backend chunk path resolution (used in local tests)."""
        if hasattr(self.backend, "_get_chunk_path"):
            return self.backend._get_chunk_path(file_id, chunk_index)
        raise StorageError("Chunk path lookup is only supported for local storage backend.")

    @staticmethod
    def _generate_management_token() -> str:
        """Generates a cryptographically random management token (256-bit hex)."""
        return os.urandom(MANAGEMENT_TOKEN_BYTES).hex()

    @staticmethod
    def _hash_management_token(raw_token: str) -> str:
        """Returns SHA-256 hex digest of the raw management token."""
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    def validate_management_token(self, file_id: str, raw_token: str) -> bool:
        """
        Validates a management token against the hash stored in the manifest.
        Uses constant-time comparison (hmac.compare_digest) to prevent timing attacks.

        Returns True if valid, False otherwise.
        Fail-closed: returns False if the manifest has no management_token_hash (legacy file).
        """
        try:
            manifest = self.get_manifest(file_id)
        except FileNotFoundStorageError:
            raise
        except StorageError:
            return False

        stored_hash = manifest.get("management_token_hash")
        if not stored_hash:
            return False

        provided_hash = self._hash_management_token(raw_token)
        return hmac.compare_digest(stored_hash, provided_hash)

    def store_file(
        self,
        file_stream: BinaryIO,
        original_filename: str,
        password: str,
    ) -> Tuple[Dict, str]:
        """
        Splits a stream into 1 MiB chunks, encrypts each chunk using AES-256-GCM
        with Scrypt key derivation, saves only encrypted chunks, and writes the manifest.

        NEVER saves the plaintext file to disk or S3.
        On partial failure, automatically cleans up any saved chunks before re-raising.

        Returns:
            Tuple of (manifest_dict, raw_management_token).
        """
        if not password:
            raise ValueError("An encryption password is required.")

        file_id = os.urandom(16).hex()
        safe_filename = self.sanitize_filename(original_filename)

        raw_management_token = self._generate_management_token()
        management_token_hash = self._hash_management_token(raw_management_token)

        # 1. Generate salt and derive AES key
        salt = generate_salt()
        derived_key = derive_key(password=password, salt=salt)

        # Determine total size and total chunk count ahead of time
        # to bind total_chunks into canonical AES-GCM Associated Data (AAD)
        if hasattr(file_stream, "seek") and hasattr(file_stream, "tell"):
            cur_pos = file_stream.tell()
            file_stream.seek(0, io.SEEK_END)
            stream_length = file_stream.tell() - cur_pos
            file_stream.seek(cur_pos)
            total_chunks = 1 if stream_length == 0 else (stream_length + self.chunk_size - 1) // self.chunk_size
        else:
            chunks_buffer = []
            chunk = file_stream.read(self.chunk_size)
            if not chunk:
                chunks_buffer.append(b"")
            else:
                while chunk:
                    chunks_buffer.append(chunk)
                    chunk = file_stream.read(self.chunk_size)
            total_chunks = len(chunks_buffer)
            file_stream = io.BytesIO(b"".join(chunks_buffer))

        # 2. Stream chunking and encryption
        sha256_hasher = hashlib.sha256()
        total_size = 0
        chunks_metadata = []
        chunk_index = 0
        saved_chunk_indices: List[int] = []

        try:
            first_chunk = file_stream.read(self.chunk_size)

            if len(first_chunk) == 0:
                # Handle empty file (0 bytes)
                aad = build_chunk_aad(
                    file_id=file_id,
                    chunk_index=0,
                    total_chunks=1,
                    version=FORMAT_VERSION,
                )
                nonce, encrypted_chunk = encrypt_chunk(b"", derived_key, associated_data=aad)
                chunk_ref = self.backend.save_chunk(file_id, 0, encrypted_chunk)
                saved_chunk_indices.append(0)

                chunk_hash = calculate_sha256(encrypted_chunk)
                chunks_metadata.append({
                    "index": 0,
                    "filename": chunk_ref,
                    "nonce": nonce.hex(),
                    "encrypted_size": len(encrypted_chunk),
                    "encrypted_sha256": chunk_hash,
                })
                total_size = 0
                original_hash = sha256_hasher.hexdigest()
                chunk_count = 1
            else:
                current_chunk = first_chunk
                while current_chunk:
                    total_size += len(current_chunk)
                    sha256_hasher.update(current_chunk)

                    aad = build_chunk_aad(
                        file_id=file_id,
                        chunk_index=chunk_index,
                        total_chunks=total_chunks,
                        version=FORMAT_VERSION,
                    )
                    nonce, encrypted_chunk = encrypt_chunk(
                        current_chunk,
                        derived_key,
                        associated_data=aad,
                    )
                    chunk_ref = self.backend.save_chunk(file_id, chunk_index, encrypted_chunk)
                    saved_chunk_indices.append(chunk_index)

                    chunk_hash = calculate_sha256(encrypted_chunk)
                    chunks_metadata.append({
                        "index": chunk_index,
                        "filename": chunk_ref,
                        "nonce": nonce.hex(),
                        "encrypted_size": len(encrypted_chunk),
                        "encrypted_sha256": chunk_hash,
                    })

                    chunk_index += 1
                    current_chunk = file_stream.read(self.chunk_size)

                original_hash = sha256_hasher.hexdigest()
                chunk_count = chunk_index

            # 3. Create metadata manifest
            manifest = {
                "file_id": file_id,
                "format_version": FORMAT_VERSION,
                "original_filename": safe_filename,
                "file_size": total_size,
                "chunk_size": self.chunk_size,
                "chunk_count": chunk_count,
                "salt": salt.hex(),
                "algorithm": "AES-256-GCM",
                "kdf": {
                    "name": "Scrypt",
                    "n": 16384,
                    "r": 8,
                    "p": 1,
                    "key_length": 32,
                },
                "original_sha256": original_hash,
                "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "management_token_hash": management_token_hash,
                "chunks": chunks_metadata,
            }

            # 4. Save metadata manifest
            self.backend.save_manifest(file_id, manifest)
            return manifest, raw_management_token

        except Exception as exc:
            # Partial upload failure: cleanup any saved chunks
            if saved_chunk_indices:
                try:
                    self.backend.delete_chunks(file_id, saved_chunk_indices)
                except Exception:
                    pass
            if isinstance(exc, (ValueError, StorageError)):
                raise
            raise StorageError(f"Upload failed: {exc}") from exc

    def get_manifest(self, file_id: str) -> Dict:
        """Loads and returns the metadata manifest for a given file_id."""
        clean_id = self.validate_file_id(file_id)
        return self.backend.get_manifest(clean_id)

    def list_files(self, management_tokens: Optional[List[str]] = None) -> List[Dict]:
        """
        Returns a list of stored files with user-friendly metadata.
        If management_tokens is provided, only files whose management_token_hash
        matches one of the supplied raw tokens are returned.
        """
        token_hashes = set()
        if management_tokens:
            for token in management_tokens:
                if token:
                    token_hashes.add(self._hash_management_token(token))

        all_manifests = self.backend.list_manifests()
        files = []

        for manifest in all_manifests:
            try:
                if management_tokens is not None:
                    stored_hash = manifest.get("management_token_hash", "")
                    if not stored_hash or not any(
                        hmac.compare_digest(stored_hash, th) for th in token_hashes
                    ):
                        continue

                files.append({
                    "file_id": manifest.get("file_id"),
                    "original_filename": manifest.get("original_filename"),
                    "file_size": manifest.get("file_size", 0),
                    "chunk_count": manifest.get("chunk_count", 0),
                    "algorithm": manifest.get("algorithm", "AES-256-GCM"),
                    "original_sha256": manifest.get("original_sha256"),
                    "created_at": manifest.get("created_at"),
                })
            except Exception:
                continue

        files.sort(key=lambda x: x.get("created_at") or "", reverse=True)
        return files

    def reconstruct_file(self, file_id: str, password: str) -> Tuple[bytes, Dict]:
        """
        Decrypts all chunks in order, reconstructs the original file in memory,
        and verifies the reconstructed SHA-256 hash against the manifest.
        """
        manifest = self.get_manifest(file_id)
        salt_bytes = bytes.fromhex(manifest["salt"])
        derived_key = derive_key(password, salt_bytes)

        format_version = manifest.get("format_version")
        total_chunks = manifest.get("chunk_count", len(manifest["chunks"]))

        reconstructed_chunks = []
        chunks_info = sorted(manifest["chunks"], key=lambda c: c["index"])

        if len(chunks_info) != total_chunks:
            raise StorageError(
                f"Manifest chunk count mismatch: expected {total_chunks}, but manifest contains {len(chunks_info)} chunks."
            )

        for expected_index, chunk_info in enumerate(chunks_info):
            chunk_index = chunk_info["index"]
            if chunk_index != expected_index:
                raise StorageError(
                    f"Non-contiguous or missing chunk in manifest: expected index {expected_index}, found {chunk_index}."
                )

            packaged_chunk = self.backend.get_chunk(file_id, chunk_index)
            expected_nonce = bytes.fromhex(chunk_info["nonce"])

            if format_version:
                aad = build_chunk_aad(
                    file_id=file_id,
                    chunk_index=chunk_index,
                    total_chunks=total_chunks,
                    version=format_version,
                )
            else:
                aad = None

            decrypted_chunk = decrypt_chunk(
                packaged_chunk=packaged_chunk,
                key=derived_key,
                expected_nonce=expected_nonce,
                associated_data=aad,
            )
            reconstructed_chunks.append(decrypted_chunk)

        reconstructed_data = b"".join(reconstructed_chunks)

        expected_sha256 = manifest["original_sha256"]
        verify_sha256(reconstructed_data, expected_sha256)

        return reconstructed_data, manifest

    def delete_file(self, file_id: str) -> bool:
        """Deletes all encrypted chunks and the metadata manifest for a file_id."""
        try:
            manifest = self.get_manifest(file_id)
            indices = [c["index"] for c in manifest.get("chunks", [])]
        except Exception:
            indices = None

        return self.backend.delete_file(file_id, chunk_indices=indices)
