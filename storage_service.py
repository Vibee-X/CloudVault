"""
CloudVault - Storage Service
=============================
Manages file splitting into 1 MiB chunks, encrypted storage, manifest creation,
and reconstruction during download.

Security rules enforced:
- Plaintext data is never written to disk at any point.
- Only encrypted chunk files (.enc) and JSON metadata manifests are persisted.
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
import json
import os
import re
from pathlib import Path
from typing import BinaryIO, Dict, Generator, List, Optional, Tuple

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

# Configuration Constants
DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB (1,048,576 bytes)
FILE_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")
MANAGEMENT_TOKEN_BYTES = 32  # 256-bit management token


class StorageError(Exception):
    """Base exception for storage errors."""
    pass


class FileNotFoundStorageError(StorageError):
    """Raised when a requested file or chunk does not exist."""
    pass


class InvalidIdentifierError(StorageError):
    """Raised when a file ID fails regex validation or attempts path traversal."""
    pass


class StorageService:
    """Encapsulates chunk storage and manifest persistence for CloudVault."""

    def __init__(self, base_dir: str | Path = "storage", chunk_size: int = DEFAULT_CHUNK_SIZE) -> None:
        self.base_dir = Path(base_dir).resolve()
        self.chunks_dir = self.base_dir / "chunks"
        self.metadata_dir = self.base_dir / "metadata"
        self.chunk_size = chunk_size

        # Ensure storage subdirectories exist
        self.chunks_dir.mkdir(parents=True, exist_ok=True)
        self.metadata_dir.mkdir(parents=True, exist_ok=True)

    def validate_file_id(self, file_id: str) -> str:
        """
        Validates that a file_id is a 32-character hexadecimal string.
        Guarantees protection against path traversal attacks.
        """
        if not file_id or not isinstance(file_id, str):
            raise InvalidIdentifierError("Invalid file identifier: identifier cannot be empty.")
        clean_id = file_id.strip().lower()
        if not FILE_ID_PATTERN.match(clean_id):
            raise InvalidIdentifierError(
                f"Invalid file identifier '{file_id}'. Must be a 32-character hex UUID."
            )
        return clean_id

    def sanitize_filename(self, filename: str) -> str:
        """
        Sanitizes uploaded filename while preserving a sensible name.
        """
        if not filename or not filename.strip():
            return "unnamed_file.bin"
        
        # secure_filename removes path separators and illegal characters
        cleaned = secure_filename(filename.strip())
        if not cleaned:
            # If secure_filename stripped everything (e.g. only unicode or symbols)
            return "uploaded_file.bin"
        return cleaned

    def _get_manifest_path(self, file_id: str) -> Path:
        clean_id = self.validate_file_id(file_id)
        path = (self.metadata_dir / f"{clean_id}.json").resolve()
        # Verify within metadata_dir
        if not str(path).startswith(str(self.metadata_dir)):
            raise InvalidIdentifierError("Path traversal attempt detected in manifest lookup.")
        return path

    def _get_chunk_path(self, file_id: str, chunk_index: int) -> Path:
        clean_id = self.validate_file_id(file_id)
        if chunk_index < 0:
            raise ValueError("Chunk index must be non-negative.")
        path = (self.chunks_dir / f"{clean_id}_{chunk_index}.enc").resolve()
        # Verify within chunks_dir
        if not str(path).startswith(str(self.chunks_dir)):
            raise InvalidIdentifierError("Path traversal attempt detected in chunk lookup.")
        return path

    @staticmethod
    def _generate_management_token() -> str:
        """
        Generates a cryptographically random management token (256-bit).
        Returns the raw token as a hex string (64 characters).
        """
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
            raise  # Let callers handle missing files with 404
        except StorageError:
            return False

        stored_hash = manifest.get("management_token_hash")
        if not stored_hash:
            # Legacy files without a management token: fail-closed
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

        NEVER saves the plaintext file to disk.

        Args:
            file_stream: Binary file-like object (e.g. request.files['file'].stream).
            original_filename: Name of the uploaded file.
            password: User password used for Scrypt key derivation.

        Returns:
            Tuple of (manifest_dict, raw_management_token).
            The raw management token is returned exactly once and must be stored
            by the client for future metadata inspection and deletion.
        """
        if not password:
            raise ValueError("An encryption password is required.")

        # Generate a secure 32-character hex identifier
        file_id = os.urandom(16).hex()
        safe_filename = self.sanitize_filename(original_filename)

        # Generate management token (raw token returned to client; only hash persisted)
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
            # If stream is non-seekable, buffer chunks in memory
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

        # Read first chunk to detect empty file vs non-empty file
        first_chunk = file_stream.read(self.chunk_size)

        if len(first_chunk) == 0:
            # Handle empty file (0 bytes):
            # We encrypt a 0-byte chunk so AES-GCM authentication tag is generated,
            # ensuring password verification is enforced during download!
            aad = build_chunk_aad(
                file_id=file_id,
                chunk_index=0,
                total_chunks=1,
                version=FORMAT_VERSION,
            )
            nonce, encrypted_chunk = encrypt_chunk(b"", derived_key, associated_data=aad)
            chunk_path = self._get_chunk_path(file_id, 0)

            with open(chunk_path, "wb") as f:
                f.write(encrypted_chunk)

            chunk_hash = calculate_sha256(encrypted_chunk)
            chunks_metadata.append({
                "index": 0,
                "filename": chunk_path.name,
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

                # Encrypt chunk with canonical Associated Data (AAD)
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
                chunk_path = self._get_chunk_path(file_id, chunk_index)

                # Write directly to storage/chunks/ (ONLY encrypted data touches disk)
                with open(chunk_path, "wb") as f:
                    f.write(encrypted_chunk)

                chunk_hash = calculate_sha256(encrypted_chunk)
                chunks_metadata.append({
                    "index": chunk_index,
                    "filename": chunk_path.name,
                    "nonce": nonce.hex(),
                    "encrypted_size": len(encrypted_chunk),
                    "encrypted_sha256": chunk_hash,
                })

                chunk_index += 1
                current_chunk = file_stream.read(self.chunk_size)

            original_hash = sha256_hasher.hexdigest()
            chunk_count = chunk_index

        # 3. Create metadata manifest (NEVER stores password or derived key)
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
        manifest_path = self._get_manifest_path(file_id)
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)

        return manifest, raw_management_token

    def get_manifest(self, file_id: str) -> Dict:
        """Loads and returns the metadata manifest for a given file_id."""
        manifest_path = self._get_manifest_path(file_id)
        if not manifest_path.exists():
            raise FileNotFoundStorageError(f"File with ID '{file_id}' not found.")
        
        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except json.JSONDecodeError as exc:
            raise StorageError(f"Corrupted metadata manifest for file '{file_id}'.") from exc

    def list_files(self, management_tokens: Optional[List[str]] = None) -> List[Dict]:
        """
        Returns a list of stored files with user-friendly metadata.
        Sensitive internals (like salts or nonces) are kept minimal for list view.

        Authorization:
            If management_tokens is provided, only files whose management_token_hash
            matches one of the supplied raw tokens are returned.
            Legacy files without management_token_hash are excluded when tokens are supplied.
        """
        # Pre-compute hashes of all supplied tokens for efficient lookup
        token_hashes = set()
        if management_tokens:
            for token in management_tokens:
                if token:
                    token_hashes.add(self._hash_management_token(token))

        files = []
        for entry in self.metadata_dir.glob("*.json"):
            try:
                with open(entry, "r", encoding="utf-8") as f:
                    manifest = json.load(f)

                # If tokens were supplied, filter: only include files with matching hash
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

        # Sort descending by creation date
        files.sort(key=lambda x: x.get("created_at") or "", reverse=True)
        return files

    def reconstruct_file(self, file_id: str, password: str) -> Tuple[bytes, Dict]:
        """
        Decrypts all chunks in order, reconstructs the original file in memory,
        and verifies the reconstructed SHA-256 hash against the manifest.
        
        Args:
            file_id: File identifier.
            password: User-provided password.
            
        Returns:
            Tuple of (decrypted_file_bytes, manifest_dict).
            
        Raises:
            FileNotFoundStorageError: If file or chunk is missing.
            InvalidPasswordOrDataError: If password is wrong or ciphertext corrupted.
            ChecksumMismatchError: If decrypted data SHA-256 does not match original.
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

            chunk_path = self._get_chunk_path(file_id, chunk_index)

            if not chunk_path.exists():
                raise FileNotFoundStorageError(
                    f"Encrypted chunk {chunk_index} for file '{file_id}' is missing from storage."
                )

            with open(chunk_path, "rb") as f:
                packaged_chunk = f.read()

            expected_nonce = bytes.fromhex(chunk_info["nonce"])

            # Compute canonical AAD if format_version is present (v1 format)
            if format_version:
                aad = build_chunk_aad(
                    file_id=file_id,
                    chunk_index=chunk_index,
                    total_chunks=total_chunks,
                    version=format_version,
                )
            else:
                aad = None  # Legacy format fallback

            decrypted_chunk = decrypt_chunk(
                packaged_chunk=packaged_chunk,
                key=derived_key,
                expected_nonce=expected_nonce,
                associated_data=aad,
            )
            reconstructed_chunks.append(decrypted_chunk)

        reconstructed_data = b"".join(reconstructed_chunks)

        # Verify integrity against original SHA-256
        expected_sha256 = manifest["original_sha256"]
        verify_sha256(reconstructed_data, expected_sha256)

        return reconstructed_data, manifest

    def delete_file(self, file_id: str) -> bool:
        """
        Deletes all encrypted chunks and the metadata manifest for a file_id.
        """
        manifest = self.get_manifest(file_id)
        
        # Delete all chunk files
        for chunk in manifest.get("chunks", []):
            try:
                chunk_path = self._get_chunk_path(file_id, chunk["index"])
                if chunk_path.exists():
                    chunk_path.unlink()
            except Exception:
                pass

        # Delete manifest
        manifest_path = self._get_manifest_path(file_id)
        if manifest_path.exists():
            manifest_path.unlink()

        return True
