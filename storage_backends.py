"""
CloudVault - Storage Backends
=============================
Provides clean storage-backend abstractions supporting:
1. Local filesystem storage (default)
2. Amazon S3 object storage (via Boto3)

Design rules:
- Plaintext data is never written to disk or S3 at any point.
- Only encrypted chunk payloads (.enc) and JSON metadata manifests are persisted.
- Path traversal defense: All identifiers validated before key construction.
- Client-supplied filenames and paths cannot influence S3 object keys.
- Raw management tokens and derived encryption keys are NEVER persisted.
- Boto3 standard credential provider chain is used without hardcoded secrets.
- HTTPS TLS verification remains strictly enabled.
- Predictable object keys under configured prefix:
    <prefix>metadata/<file_id>.json
    <prefix>chunks/<file_id>/<chunk_index>.enc
"""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional

import boto3
from botocore.exceptions import ClientError

FILE_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")


class StorageError(Exception):
    """Base exception for storage errors."""
    pass


class FileNotFoundStorageError(StorageError):
    """Raised when a requested file, manifest, or chunk does not exist."""
    pass


class InvalidIdentifierError(StorageError):
    """Raised when a file ID fails regex validation or attempts path traversal."""
    pass


class StorageConfigurationError(StorageError):
    """Raised when storage configuration is invalid or missing required values."""
    pass


def validate_file_id(file_id: str) -> str:
    """
    Validates that a file_id is a 32-character hexadecimal string.
    Protects against path traversal attacks and S3 key injection.
    """
    if not file_id or not isinstance(file_id, str):
        raise InvalidIdentifierError("Invalid file identifier: identifier cannot be empty.")
    clean_id = file_id.strip().lower()
    if not FILE_ID_PATTERN.match(clean_id):
        raise InvalidIdentifierError(
            f"Invalid file identifier '{file_id}'. Must be a 32-character hex UUID."
        )
    return clean_id


class StorageBackend(ABC):
    """Abstract base class for CloudVault storage backends."""

    @abstractmethod
    def save_chunk(self, file_id: str, chunk_index: int, data: bytes) -> str:
        """
        Saves an encrypted chunk payload.
        Returns the chunk filename / reference identifier.
        """
        pass

    @abstractmethod
    def get_chunk(self, file_id: str, chunk_index: int) -> bytes:
        """Retrieves the encrypted chunk payload bytes."""
        pass

    @abstractmethod
    def save_manifest(self, file_id: str, manifest: Dict) -> None:
        """Persists the JSON metadata manifest."""
        pass

    @abstractmethod
    def get_manifest(self, file_id: str) -> Dict:
        """Retrieves the JSON metadata manifest dictionary."""
        pass

    @abstractmethod
    def list_manifests(self) -> List[Dict]:
        """Lists all stored JSON metadata manifests."""
        pass

    @abstractmethod
    def delete_file(self, file_id: str, chunk_indices: Optional[List[int]] = None) -> bool:
        """Deletes all chunks and the manifest for a file."""
        pass

    @abstractmethod
    def delete_chunks(self, file_id: str, chunk_indices: List[int]) -> None:
        """Deletes specific chunks (used for cleanup during partial upload failures)."""
        pass


class LocalStorageBackend(StorageBackend):
    """
    Local filesystem storage backend.
    Stores encrypted chunks in storage/chunks/<file_id>_<index>.enc
    and metadata in storage/metadata/<file_id>.json.
    """

    def __init__(self, base_dir: str | Path = "storage") -> None:
        self.base_dir = Path(base_dir).resolve()
        self.chunks_dir = self.base_dir / "chunks"
        self.metadata_dir = self.base_dir / "metadata"

        self.chunks_dir.mkdir(parents=True, exist_ok=True)
        self.metadata_dir.mkdir(parents=True, exist_ok=True)

    def _get_manifest_path(self, file_id: str) -> Path:
        clean_id = validate_file_id(file_id)
        path = (self.metadata_dir / f"{clean_id}.json").resolve()
        if not str(path).startswith(str(self.metadata_dir)):
            raise InvalidIdentifierError("Path traversal attempt detected in manifest lookup.")
        return path

    def _get_chunk_path(self, file_id: str, chunk_index: int) -> Path:
        clean_id = validate_file_id(file_id)
        if chunk_index < 0:
            raise ValueError("Chunk index must be non-negative.")
        path = (self.chunks_dir / f"{clean_id}_{chunk_index}.enc").resolve()
        if not str(path).startswith(str(self.chunks_dir)):
            raise InvalidIdentifierError("Path traversal attempt detected in chunk lookup.")
        return path

    def save_chunk(self, file_id: str, chunk_index: int, data: bytes) -> str:
        chunk_path = self._get_chunk_path(file_id, chunk_index)
        with open(chunk_path, "wb") as f:
            f.write(data)
        return chunk_path.name

    def get_chunk(self, file_id: str, chunk_index: int) -> bytes:
        chunk_path = self._get_chunk_path(file_id, chunk_index)
        if not chunk_path.exists():
            raise FileNotFoundStorageError(
                f"Encrypted chunk {chunk_index} for file '{file_id}' is missing from local storage."
            )
        with open(chunk_path, "rb") as f:
            return f.read()

    def save_manifest(self, file_id: str, manifest: Dict) -> None:
        manifest_path = self._get_manifest_path(file_id)
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)

    def get_manifest(self, file_id: str) -> Dict:
        manifest_path = self._get_manifest_path(file_id)
        if not manifest_path.exists():
            raise FileNotFoundStorageError(f"File with ID '{file_id}' not found.")
        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except json.JSONDecodeError as exc:
            raise StorageError(f"Corrupted metadata manifest for file '{file_id}'.") from exc

    def list_manifests(self) -> List[Dict]:
        manifests = []
        for entry in self.metadata_dir.glob("*.json"):
            try:
                with open(entry, "r", encoding="utf-8") as f:
                    manifests.append(json.load(f))
            except Exception:
                continue
        return manifests

    def delete_file(self, file_id: str, chunk_indices: Optional[List[int]] = None) -> bool:
        if chunk_indices is not None:
            self.delete_chunks(file_id, chunk_indices)
        else:
            try:
                manifest = self.get_manifest(file_id)
                indices = [c["index"] for c in manifest.get("chunks", [])]
                self.delete_chunks(file_id, indices)
            except Exception:
                pass

        # Delete manifest
        manifest_path = self._get_manifest_path(file_id)
        if manifest_path.exists():
            manifest_path.unlink()
        return True

    def delete_chunks(self, file_id: str, chunk_indices: List[int]) -> None:
        for idx in chunk_indices:
            try:
                path = self._get_chunk_path(file_id, idx)
                if path.exists():
                    path.unlink()
            except Exception:
                pass


class S3StorageBackend(StorageBackend):
    """
    Amazon S3 storage backend using Boto3.
    Stores encrypted chunk objects and JSON manifests under a configured prefix:
        <prefix>metadata/<file_id>.json
        <prefix>chunks/<file_id>/<chunk_index>.enc
    """

    def __init__(
        self,
        bucket: str,
        region: str = "us-east-1",
        prefix: str = "cloudvault/",
        s3_client: Optional[Any] = None,
    ) -> None:
        if not bucket or not str(bucket).strip():
            raise StorageConfigurationError(
                "Missing required configuration: 'AWS_S3_BUCKET' must be provided for S3StorageBackend."
            )
        self.bucket = str(bucket).strip()
        self.region = str(region).strip() if region else "us-east-1"

        # Normalize prefix: ensure ends with '/' if not empty, strip leading slash
        raw_prefix = str(prefix).strip()
        if raw_prefix and not raw_prefix.endswith("/"):
            raw_prefix += "/"
        self.prefix = raw_prefix.lstrip("/")

        if s3_client is not None:
            self.client = s3_client
        else:
            # Use Boto3's standard credential chain (env vars, ~/.aws/credentials, IAM role)
            # Never hardcode secrets. TLS/HTTPS is enabled by default.
            self.client = boto3.client("s3", region_name=self.region)

    def _manifest_key(self, file_id: str) -> str:
        clean_id = validate_file_id(file_id)
        return f"{self.prefix}metadata/{clean_id}.json"

    def _chunk_key(self, file_id: str, chunk_index: int) -> str:
        clean_id = validate_file_id(file_id)
        if chunk_index < 0:
            raise ValueError("Chunk index must be non-negative.")
        return f"{self.prefix}chunks/{clean_id}/{chunk_index}.enc"

    def _metadata_prefix(self) -> str:
        return f"{self.prefix}metadata/"

    def _chunks_prefix(self, file_id: str) -> str:
        clean_id = validate_file_id(file_id)
        return f"{self.prefix}chunks/{clean_id}/"

    @staticmethod
    def _is_not_found_error(exc: Exception) -> bool:
        """Determines if a Boto3 ClientError represents a 404/NoSuchKey."""
        if isinstance(exc, ClientError):
            code = exc.response.get("Error", {}).get("Code", "")
            status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            return code in ("NoSuchKey", "404", "NotFound") or status == 404
        return False

    def save_chunk(self, file_id: str, chunk_index: int, data: bytes) -> str:
        key = self._chunk_key(file_id, chunk_index)
        try:
            self.client.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=data,
            )
            # Return standard filename reference for chunk metadata
            return f"{chunk_index}.enc"
        except Exception as exc:
            raise StorageError(f"Failed to upload encrypted chunk {chunk_index} to S3: {exc}") from exc

    def get_chunk(self, file_id: str, chunk_index: int) -> bytes:
        key = self._chunk_key(file_id, chunk_index)
        try:
            res = self.client.get_object(Bucket=self.bucket, Key=key)
            return res["Body"].read()
        except Exception as exc:
            if self._is_not_found_error(exc):
                raise FileNotFoundStorageError(
                    f"Encrypted chunk {chunk_index} for file '{file_id}' not found in S3 (key: {key})."
                ) from exc
            raise StorageError(f"Failed to retrieve chunk {chunk_index} from S3: {exc}") from exc

    def save_manifest(self, file_id: str, manifest: Dict) -> None:
        key = self._manifest_key(file_id)
        try:
            body = json.dumps(manifest, indent=2).encode("utf-8")
            self.client.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=body,
                ContentType="application/json",
            )
        except Exception as exc:
            raise StorageError(f"Failed to save manifest to S3 (key: {key}): {exc}") from exc

    def get_manifest(self, file_id: str) -> Dict:
        key = self._manifest_key(file_id)
        try:
            res = self.client.get_object(Bucket=self.bucket, Key=key)
            raw_data = res["Body"].read()
            return json.loads(raw_data.decode("utf-8"))
        except Exception as exc:
            if self._is_not_found_error(exc):
                raise FileNotFoundStorageError(f"File with ID '{file_id}' not found in S3 (key: {key}).") from exc
            if isinstance(exc, (json.JSONDecodeError, UnicodeDecodeError)):
                raise StorageError(f"Corrupted metadata manifest in S3 for file '{file_id}'.") from exc
            raise StorageError(f"Failed to retrieve manifest from S3: {exc}") from exc

    def list_manifests(self) -> List[Dict]:
        """
        Lists all manifests under <prefix>metadata/ with pagination support.
        Handles ContinuationToken seamlessly.
        """
        manifests = []
        prefix = self._metadata_prefix()
        continuation_token = None

        while True:
            kwargs: Dict[str, Any] = {"Bucket": self.bucket, "Prefix": prefix}
            if continuation_token:
                kwargs["ContinuationToken"] = continuation_token

            try:
                res = self.client.list_objects_v2(**kwargs)
            except Exception as exc:
                raise StorageError(f"Failed to list manifests in S3 bucket '{self.bucket}': {exc}") from exc

            contents = res.get("Contents", [])
            for item in contents:
                key = item.get("Key", "")
                if key.endswith(".json"):
                    basename = key.split("/")[-1]
                    file_id = basename[:-5]
                    try:
                        manifest = self.get_manifest(file_id)
                        manifests.append(manifest)
                    except Exception:
                        continue

            if res.get("IsTruncated"):
                continuation_token = res.get("NextContinuationToken")
            else:
                break

        return manifests

    def delete_file(self, file_id: str, chunk_indices: Optional[List[int]] = None) -> bool:
        """
        Deletes all chunks and the manifest object for a given file_id in S3.
        """
        manifest_key = self._manifest_key(file_id)
        keys_to_delete = [manifest_key]

        if chunk_indices is not None:
            keys_to_delete.extend([self._chunk_key(file_id, idx) for idx in chunk_indices])
        else:
            # Query S3 for any chunk objects under the file's chunk prefix
            try:
                chunk_prefix = self._chunks_prefix(file_id)
                res = self.client.list_objects_v2(Bucket=self.bucket, Prefix=chunk_prefix)
                for item in res.get("Contents", []):
                    if item.get("Key"):
                        keys_to_delete.append(item["Key"])
            except Exception:
                pass

        self._delete_keys(keys_to_delete)
        return True

    def delete_chunks(self, file_id: str, chunk_indices: List[int]) -> None:
        """Deletes specific chunks from S3."""
        keys = [self._chunk_key(file_id, idx) for idx in chunk_indices]
        self._delete_keys(keys)

    def _delete_keys(self, keys: List[str]) -> None:
        """Helper to batch delete S3 objects."""
        if not keys:
            return

        # S3 delete_objects accepts up to 1000 objects per request
        batch_size = 1000
        for i in range(0, len(keys), batch_size):
            batch = keys[i : i + batch_size]
            delete_payload = {"Objects": [{"Key": k} for k in batch], "Quiet": True}
            try:
                self.client.delete_objects(Bucket=self.bucket, Delete=delete_payload)
            except Exception:
                # Fallback to individual deletion if delete_objects encounters permission issues
                for k in batch:
                    try:
                        self.client.delete_object(Bucket=self.bucket, Key=k)
                    except Exception:
                        pass
