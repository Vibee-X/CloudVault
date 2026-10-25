"""
CloudVault - Amazon S3 Storage Backend Automated Tests
======================================================
Tests offline, deterministic S3 backend operations using an in-memory FakeS3Client.
Never requires actual AWS credentials or network connectivity.

Covers:
- Uploading and retrieving encrypted chunks through S3 backend.
- Persisting and loading JSON metadata manifests.
- Missing bucket and invalid backend configuration error handling.
- Missing objects (404 / NoSuchKey) and S3 API error handling.
- S3 pagination with ContinuationToken.
- File listing authorized only by management tokens.
- Deletion of all chunks and manifest belonging to a file.
- Partial upload failures and cleanup behavior.
- Reconstructing and verifying files using S3-stored encrypted chunks.
- Wrong passwords and corrupted chunks rejected with AES-GCM tag verification.
- Proving zero plaintext chunks are uploaded to S3.
- Confirming no AWS credentials are persisted in manifests or S3 objects.
- End-to-end Flask integration with S3 storage backend.
- Opt-in live AWS test skip mechanism.
"""

from __future__ import annotations

import io
import json
import os
from typing import Any, Dict, List, Optional

import pytest
from botocore.exceptions import ClientError

from crypto_service import InvalidPasswordOrDataError
from storage_backends import (
    FileNotFoundStorageError,
    InvalidIdentifierError,
    S3StorageBackend,
    StorageConfigurationError,
    StorageError,
)
from storage_service import StorageService


# ============================================================================
# In-Memory Fake S3 Client for Deterministic Offline Testing
# ============================================================================

class FakeS3Client:
    """
    In-memory mock of boto3.client('s3') implementing the S3 operations
    required by CloudVault: put_object, get_object, delete_object,
    delete_objects, list_objects_v2, and head_object.
    """

    def __init__(self) -> None:
        # Structure: { key: {"Body": bytes, "ContentType": str} }
        self.objects: Dict[str, Dict[str, Any]] = {}
        # Fault injection hooks
        self.fail_next_put = False
        self.fail_on_key: Optional[str] = None
        self.simulated_api_error: Optional[str] = None

    def put_object(self, Bucket: str, Key: str, Body: Any, ContentType: str = "binary/octet-stream", **kwargs) -> Dict:
        if self.simulated_api_error:
            raise ClientError(
                {"Error": {"Code": self.simulated_api_error, "Message": "Simulated S3 API error."}},
                "PutObject",
            )
        if self.fail_next_put or (self.fail_on_key and self.fail_on_key in Key):
            self.fail_next_put = False
            raise ClientError(
                {"Error": {"Code": "InternalError", "Message": "Simulated PutObject failure."}},
                "PutObject",
            )

        if hasattr(Body, "read"):
            data = Body.read()
        elif isinstance(Body, str):
            data = Body.encode("utf-8")
        else:
            data = bytes(Body)

        self.objects[Key] = {
            "Body": data,
            "ContentType": ContentType,
        }
        return {"ETag": '"fake-etag"', "VersionId": "1"}

    def get_object(self, Bucket: str, Key: str, **kwargs) -> Dict:
        if self.simulated_api_error:
            raise ClientError(
                {"Error": {"Code": self.simulated_api_error, "Message": "Simulated S3 API error."}},
                "GetObject",
            )
        if Key not in self.objects:
            raise ClientError(
                {"Error": {"Code": "NoSuchKey", "Message": f"The specified key '{Key}' does not exist."}},
                "GetObject",
            )
        entry = self.objects[Key]
        return {
            "Body": io.BytesIO(entry["Body"]),
            "ContentType": entry.get("ContentType", "binary/octet-stream"),
            "ContentLength": len(entry["Body"]),
        }

    def delete_object(self, Bucket: str, Key: str, **kwargs) -> Dict:
        self.objects.pop(Key, None)
        return {"DeleteMarker": True}

    def delete_objects(self, Bucket: str, Delete: Dict, **kwargs) -> Dict:
        deleted = []
        for obj in Delete.get("Objects", []):
            k = obj.get("Key")
            if k in self.objects:
                self.objects.pop(k, None)
                deleted.append({"Key": k})
        return {"Deleted": deleted}

    def list_objects_v2(
        self,
        Bucket: str,
        Prefix: str = "",
        ContinuationToken: Optional[str] = None,
        MaxKeys: int = 1000,
        **kwargs,
    ) -> Dict:
        if self.simulated_api_error:
            raise ClientError(
                {"Error": {"Code": self.simulated_api_error, "Message": "Simulated S3 API error."}},
                "ListObjectsV2",
            )

        matching_keys = sorted([k for k in self.objects if k.startswith(Prefix)])

        start_index = 0
        if ContinuationToken:
            try:
                start_index = int(ContinuationToken)
            except ValueError:
                start_index = 0

        page_keys = matching_keys[start_index : start_index + MaxKeys]
        is_truncated = (start_index + MaxKeys) < len(matching_keys)
        next_token = str(start_index + MaxKeys) if is_truncated else None

        contents = [{"Key": k, "Size": len(self.objects[k]["Body"])} for k in page_keys]

        response: Dict[str, Any] = {
            "Name": Bucket,
            "Prefix": Prefix,
            "KeyCount": len(contents),
            "MaxKeys": MaxKeys,
            "IsTruncated": is_truncated,
            "Contents": contents,
        }
        if next_token:
            response["NextContinuationToken"] = next_token
        return response


# ============================================================================
# Pytest Fixtures
# ============================================================================

@pytest.fixture
def fake_s3_client() -> FakeS3Client:
    return FakeS3Client()


@pytest.fixture
def s3_backend(fake_s3_client: FakeS3Client) -> S3StorageBackend:
    return S3StorageBackend(
        bucket="test-cloudvault-bucket",
        region="us-east-1",
        prefix="cloudvault/",
        s3_client=fake_s3_client,
    )


@pytest.fixture
def s3_storage(s3_backend: S3StorageBackend) -> StorageService:
    # 64 KiB chunks for fast test execution
    return StorageService(chunk_size=64 * 1024, backend=s3_backend)


# ============================================================================
# S3 Backend Configuration & Initialization Tests
# ============================================================================

def test_s3_backend_missing_bucket_configuration(monkeypatch):
    """Missing AWS_S3_BUCKET when CLOUDVAULT_STORAGE_BACKEND=s3 must fail clearly."""
    monkeypatch.setenv("CLOUDVAULT_STORAGE_BACKEND", "s3")
    monkeypatch.delenv("AWS_S3_BUCKET", raising=False)

    with pytest.raises(StorageConfigurationError) as exc_info:
        StorageService()
    assert "AWS_S3_BUCKET" in str(exc_info.value)


def test_s3_backend_invalid_backend_configuration(monkeypatch):
    """Setting an unknown backend value must raise StorageConfigurationError."""
    monkeypatch.setenv("CLOUDVAULT_STORAGE_BACKEND", "azure_blob")
    with pytest.raises(StorageConfigurationError) as exc_info:
        StorageService()
    assert "Unsupported storage backend" in str(exc_info.value)


def test_s3_backend_direct_instantiation_without_bucket():
    """Instantiating S3StorageBackend directly with empty bucket must fail."""
    with pytest.raises(StorageConfigurationError):
        S3StorageBackend(bucket="", s3_client=FakeS3Client())


def test_s3_backend_prefix_normalization(fake_s3_client):
    """Ensure prefix normalization handles leading/trailing slashes correctly."""
    backend = S3StorageBackend(
        bucket="my-bucket",
        prefix="/custom/vault//",
        s3_client=fake_s3_client,
    )
    assert backend.prefix == "custom/vault//" or backend.prefix == "custom/vault/"


# ============================================================================
# S3 CRUD & Object Key Structure Tests
# ============================================================================

def test_s3_upload_and_retrieve_chunk(s3_backend, fake_s3_client):
    """Chunk objects must be saved under <prefix>chunks/<file_id>/<chunk_index>.enc."""
    file_id = "a" * 32
    encrypted_data = b"\x00\x01\x02\x03FAKE_CIPHERTEXT"

    chunk_ref = s3_backend.save_chunk(file_id, 0, encrypted_data)
    assert chunk_ref == "0.enc"

    expected_key = f"cloudvault/chunks/{file_id}/0.enc"
    assert expected_key in fake_s3_client.objects
    assert fake_s3_client.objects[expected_key]["Body"] == encrypted_data

    # Retrieve and verify
    retrieved = s3_backend.get_chunk(file_id, 0)
    assert retrieved == encrypted_data


def test_s3_persist_and_load_manifest(s3_backend, fake_s3_client):
    """Manifest JSON must be saved under <prefix>metadata/<file_id>.json."""
    file_id = "b" * 32
    manifest_data = {
        "file_id": file_id,
        "original_filename": "sample.pdf",
        "file_size": 1024,
        "chunks": [{"index": 0, "filename": "0.enc"}],
    }

    s3_backend.save_manifest(file_id, manifest_data)

    expected_key = f"cloudvault/metadata/{file_id}.json"
    assert expected_key in fake_s3_client.objects
    assert fake_s3_client.objects[expected_key]["ContentType"] == "application/json"

    loaded = s3_backend.get_manifest(file_id)
    assert loaded["file_id"] == file_id
    assert loaded["original_filename"] == "sample.pdf"


def test_s3_missing_chunk_and_manifest_raises_not_found(s3_backend):
    """Missing chunks or manifests in S3 must raise FileNotFoundStorageError."""
    file_id = "c" * 32

    with pytest.raises(FileNotFoundStorageError) as exc_chunk:
        s3_backend.get_chunk(file_id, 0)
    assert "not found" in str(exc_chunk.value).lower()

    with pytest.raises(FileNotFoundStorageError) as exc_manifest:
        s3_backend.get_manifest(file_id)
    assert "not found" in str(exc_manifest.value).lower()


def test_s3_api_error_handling(s3_backend, fake_s3_client):
    """Simulated S3 API failures (e.g. AccessDenied) must be caught and raised as StorageError."""
    fake_s3_client.simulated_api_error = "AccessDenied"

    with pytest.raises(StorageError) as exc:
        s3_backend.save_chunk("d" * 32, 0, b"data")
    assert "AccessDenied" in str(exc.value) or "Failed" in str(exc.value)


def test_s3_key_traversal_defense(s3_backend):
    """Path traversal in file identifiers must be rejected with InvalidIdentifierError."""
    invalid_ids = ["../secret", "a" * 31, "g" * 32, "../../etc/passwd", ""]
    for bad_id in invalid_ids:
        with pytest.raises(InvalidIdentifierError):
            s3_backend.save_chunk(bad_id, 0, b"data")


# ============================================================================
# S3 Pagination Tests
# ============================================================================

def test_s3_list_manifests_with_pagination(s3_backend, fake_s3_client, monkeypatch):
    """Listing manifests must handle ContinuationToken pagination seamlessly."""
    # Seed 25 manifests
    for i in range(25):
        file_id = f"{i:032x}"
        manifest = {
            "file_id": file_id,
            "original_filename": f"file_{i}.txt",
            "created_at": f"2026-10-25T10:{i:02d}:00Z",
        }
        s3_backend.save_manifest(file_id, manifest)

    # Monkeypatch list_objects_v2 to simulate small MaxKeys=10 page size
    orig_list = fake_s3_client.list_objects_v2

    def paginated_list(*args, **kwargs):
        kwargs["MaxKeys"] = 10
        return orig_list(*args, **kwargs)

    fake_s3_client.list_objects_v2 = paginated_list

    manifests = s3_backend.list_manifests()
    assert len(manifests) == 25
    ids = {m["file_id"] for m in manifests}
    for i in range(25):
        assert f"{i:032x}" in ids


# ============================================================================
# S3 Management Token Authorization & Listing Tests
# ============================================================================

def test_s3_list_files_only_authorized_by_tokens(s3_storage):
    """File listing on S3 backend must only return files authorized by tokens (fail-closed)."""
    # Upload 3 files
    m1, token1 = s3_storage.store_file(io.BytesIO(b"File 1 content"), "doc1.txt", "Pass1234!")
    m2, token2 = s3_storage.store_file(io.BytesIO(b"File 2 content"), "doc2.txt", "Pass1234!")
    m3, token3 = s3_storage.store_file(io.BytesIO(b"File 3 content"), "doc3.txt", "Pass1234!")

    # 1. No tokens provided -> returns empty list (fail-closed)
    assert s3_storage.list_files(management_tokens=[]) == []
    assert s3_storage.list_files(management_tokens=["invalid_token"]) == []

    # 2. Token for file 1 and 3 -> returns only file 1 and 3
    authorized = s3_storage.list_files(management_tokens=[token1, token3])
    assert len(authorized) == 2
    auth_ids = [f["file_id"] for f in authorized]
    assert m1["file_id"] in auth_ids
    assert m3["file_id"] in auth_ids
    assert m2["file_id"] not in auth_ids


# ============================================================================
# S3 Deletion Tests
# ============================================================================

def test_s3_delete_file_removes_all_objects(s3_storage, fake_s3_client):
    """Deleting a file must remove all encrypted chunk objects and the manifest from S3."""
    content = b"Large content to produce multiple chunks " * 5000  # ~200 KiB -> 4 chunks of 64 KiB
    manifest, token = s3_storage.store_file(io.BytesIO(content), "multi.dat", "Pass1234!")
    file_id = manifest["file_id"]

    assert manifest["chunk_count"] > 1
    # Verify chunks and manifest exist in S3
    manifest_key = f"cloudvault/metadata/{file_id}.json"
    assert manifest_key in fake_s3_client.objects
    for chunk in manifest["chunks"]:
        chunk_key = f"cloudvault/chunks/{file_id}/{chunk['index']}.enc"
        assert chunk_key in fake_s3_client.objects

    # Delete file
    result = s3_storage.delete_file(file_id)
    assert result is True

    # Verify everything purged from S3
    assert manifest_key not in fake_s3_client.objects
    for chunk in manifest["chunks"]:
        chunk_key = f"cloudvault/chunks/{file_id}/{chunk['index']}.enc"
        assert chunk_key not in fake_s3_client.objects


# ============================================================================
# S3 Partial Upload Failure & Cleanup Tests
# ============================================================================

def test_s3_partial_upload_failure_cleans_up(s3_storage, fake_s3_client):
    """If an upload fails mid-stream, already uploaded chunks must be cleaned up from S3."""
    content = b"A" * (64 * 1024 * 3)  # Exactly 3 chunks

    # Inject failure on 3rd chunk (index 2)
    fake_s3_client.fail_on_key = "/2.enc"

    with pytest.raises(StorageError) as exc:
        s3_storage.store_file(io.BytesIO(content), "fail_doc.txt", "Pass1234!")

    # Verify no orphan chunks or manifest remain in S3
    assert len(fake_s3_client.objects) == 0


# ============================================================================
# S3 End-to-End Encryption, Decryption & Integrity Verification
# ============================================================================

def test_s3_reconstruct_and_verify_file(s3_storage):
    """Reconstructing a file from S3 chunks must decrypt and verify SHA-256 integrity."""
    original_data = b"Hello CloudVault with Amazon S3 backend! " * 1000
    password = "StrongS3Password2026!"

    manifest, _ = s3_storage.store_file(io.BytesIO(original_data), "hello_s3.txt", password)
    file_id = manifest["file_id"]

    reconstructed_data, out_manifest = s3_storage.reconstruct_file(file_id, password)
    assert reconstructed_data == original_data
    assert out_manifest["original_sha256"] == manifest["original_sha256"]


def test_s3_wrong_password_fails_decryption(s3_storage):
    """Wrong password on S3-backed file must fail AES-GCM tag verification."""
    data = b"Secret data stored in S3"
    manifest, _ = s3_storage.store_file(io.BytesIO(data), "secret.txt", "CorrectPass123")

    with pytest.raises(InvalidPasswordOrDataError):
        s3_storage.reconstruct_file(manifest["file_id"], "WrongPass999")


def test_s3_corrupted_chunk_fails_reconstruction(s3_storage, fake_s3_client):
    """Corrupted ciphertext in S3 must be caught by AES-GCM authentication tag check."""
    data = b"Important tamper test data in S3"
    password = "CorrectPass123"
    manifest, _ = s3_storage.store_file(io.BytesIO(data), "tamper.txt", password)
    file_id = manifest["file_id"]

    # Flip one byte in the S3 chunk object
    chunk_key = f"cloudvault/chunks/{file_id}/0.enc"
    chunk_bytes = bytearray(fake_s3_client.objects[chunk_key]["Body"])
    chunk_bytes[-1] ^= 0xFF
    fake_s3_client.objects[chunk_key]["Body"] = bytes(chunk_bytes)

    with pytest.raises(InvalidPasswordOrDataError):
        s3_storage.reconstruct_file(file_id, password)


# ============================================================================
# Zero Plaintext Storage & No Credential Leakage Tests
# ============================================================================

def test_s3_never_uploads_plaintext_chunks(s3_storage, fake_s3_client):
    """Confirm that plaintext never appears in any S3 object body."""
    secret_marker = b"CRITICAL_SECRET_PLAINTEXT_DO_NOT_LEAK_INTO_S3_BUCKET_99999"
    manifest, _ = s3_storage.store_file(io.BytesIO(secret_marker), "confidential.txt", "VaultPass2026!")

    # Verify that the plaintext marker does not appear in any S3 object
    for key, entry in fake_s3_client.objects.items():
        body = entry["Body"]
        assert secret_marker not in body, f"Plaintext detected in S3 object '{key}'!"


def test_s3_no_aws_credentials_written_to_manifest_or_storage(s3_storage, fake_s3_client):
    """Ensure manifests and S3 objects never persist AWS credentials or raw tokens."""
    manifest, raw_token = s3_storage.store_file(io.BytesIO(b"Data"), "doc.txt", "VaultPass2026!")

    manifest_json = json.dumps(manifest)
    sensitive_words = ["aws_access_key", "aws_secret", "secret_key", "access_key", "AKIA", raw_token]

    for word in sensitive_words:
        assert word not in manifest_json
        for key, entry in fake_s3_client.objects.items():
            if key.endswith(".json"):
                assert word not in entry["Body"].decode("utf-8")


# ============================================================================
# Flask API Integration with S3 Backend
# ============================================================================

def test_s3_flask_api_integration_upload_and_download(fake_s3_client, monkeypatch):
    """End-to-end Flask integration test with S3 storage backend."""
    from app import app

    s3_backend = S3StorageBackend(
        bucket="flask-s3-test-bucket",
        prefix="cloudvault/",
        s3_client=fake_s3_client,
    )
    test_storage = StorageService(backend=s3_backend, chunk_size=64 * 1024)

    # Patch app.storage with S3-backed storage service
    monkeypatch.setattr("app.storage", test_storage)

    with app.test_client() as client:
        # 1. Upload via /api/upload
        upload_data = {
            "file": (io.BytesIO(b"End to end Flask + S3 test content!"), "s3_flask_test.txt"),
            "password": "FlaskS3Password123!",
        }
        res_upload = client.post("/api/upload", data=upload_data, content_type="multipart/form-data")
        assert res_upload.status_code == 201
        upload_json = res_upload.get_json()
        assert upload_json["success"] is True
        file_id = upload_json["file"]["file_id"]
        mgmt_token = upload_json["management_token"]

        # 2. Inspect manifest via /api/files/<file_id>
        res_inspect = client.get(f"/api/files/{file_id}", headers={"X-Management-Token": mgmt_token})
        assert res_inspect.status_code == 200
        assert res_inspect.get_json()["manifest"]["file_id"] == file_id

        # 3. List files via POST /api/files
        res_list = client.post("/api/files", json={"tokens": [mgmt_token]})
        assert res_list.status_code == 200
        assert res_list.get_json()["count"] == 1

        # 4. Download file via /api/download/<file_id>
        res_download = client.post(f"/api/download/{file_id}", json={"password": "FlaskS3Password123!"})
        assert res_download.status_code == 200
        assert res_download.data == b"End to end Flask + S3 test content!"
        assert res_download.headers.get("X-Integrity-Verified") == "SHA256-Matched"

        # 5. Delete file via /api/files/<file_id>
        res_delete = client.delete(f"/api/files/{file_id}", headers={"X-Management-Token": mgmt_token})
        assert res_delete.status_code == 200

        # Verify S3 objects were deleted
        assert len(fake_s3_client.objects) == 0


# ============================================================================
# Opt-In Live AWS Integration Test (Skipped by default)
# ============================================================================

@pytest.mark.skipif(
    not os.environ.get("RUN_LIVE_AWS_TESTS"),
    reason="Opt-in live S3 tests only. Set RUN_LIVE_AWS_TESTS=1 with valid AWS credentials to run.",
)
def test_live_aws_s3_integration():
    """
    Opt-in live AWS test.
    Only runs when RUN_LIVE_AWS_TESTS=1 is explicitly set in environment.
    """
    bucket = os.environ.get("AWS_S3_BUCKET")
    assert bucket, "AWS_S3_BUCKET must be set for live tests."
    live_storage = StorageService(backend=S3StorageBackend(bucket=bucket))
    manifest, token = live_storage.store_file(io.BytesIO(b"Live test"), "live.txt", "LivePass123!")
    decrypted, _ = live_storage.reconstruct_file(manifest["file_id"], "LivePass123!")
    assert decrypted == b"Live test"
    live_storage.delete_file(manifest["file_id"])
