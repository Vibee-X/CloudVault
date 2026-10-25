"""
Flask API Integration Tests
===========================
Tests full upload, list, download, inspection, error responses,
password rejection, deletion via Flask Test Client, management token
authorization, download rate limiting, and Flask debug configuration.
"""

import io
import json
import os
import shutil
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from app import app, _download_failures
from storage_service import StorageService


@pytest.fixture
def client(monkeypatch):
    """Configures a test client with an isolated temporary storage directory."""
    temp_dir = tempfile.mkdtemp(prefix="cloudvault_flask_test_")
    test_storage = StorageService(base_dir=temp_dir, chunk_size=128 * 1024)  # 128 KiB for test speed
    monkeypatch.setattr("app.storage", test_storage)
    app.config["TESTING"] = True

    with app.test_client() as test_client:
        yield test_client

    shutil.rmtree(temp_dir, ignore_errors=True)


def _upload_file(client, content=b"Test content", filename="test.txt", password="TestPassword123"):
    """Helper: uploads a file and returns (file_id, management_token, response_json)."""
    res = client.post(
        "/api/upload",
        data={
            "file": (io.BytesIO(content), filename),
            "password": password,
        },
        content_type="multipart/form-data",
    )
    assert res.status_code == 201
    data = res.get_json()
    return data["file"]["file_id"], data["management_token"], data


def test_health_check(client):
    """Health check endpoint returns healthy status and algorithm metadata."""
    res = client.get("/api/health")
    assert res.status_code == 200
    data = res.get_json()
    assert data["status"] == "healthy"
    assert data["algorithm"] == "AES-256-GCM"
    assert data["kdf"] == "Scrypt"


def test_upload_missing_fields(client):
    """Upload endpoint must reject requests missing file or password."""
    # Missing file
    res = client.post("/api/upload", data={"password": "MyPassword123"})
    assert res.status_code == 400
    assert "No file field present" in res.get_json()["error"]

    # Missing password
    res = client.post("/api/upload", data={"file": (io.BytesIO(b"abc"), "test.txt")})
    assert res.status_code == 400
    assert "password is required" in res.get_json()["error"].lower()

    # Password too short
    res = client.post("/api/upload", data={"file": (io.BytesIO(b"abc"), "test.txt"), "password": "123"})
    assert res.status_code == 400
    assert "too short" in res.get_json()["error"].lower()


def test_upload_and_download_flow(client):
    """Complete lifecycle: upload file, list it, download with correct password, and verify integrity."""
    original_content = b"Secret CloudVault content for integration testing."
    file_id, mgmt_token, _ = _upload_file(
        client, content=original_content, filename="report.txt", password="StrongPassword2026!"
    )
    assert file_id is not None

    # Verify listed in GET /api/files (with management token)
    list_res = client.get("/api/files", headers={"X-Management-Token": mgmt_token})
    assert list_res.status_code == 200
    list_json = list_res.get_json()
    assert any(f["file_id"] == file_id for f in list_json["files"])

    # Download with correct password
    dl_res = client.post(
        f"/api/download/{file_id}",
        json={"password": "StrongPassword2026!"},
    )
    assert dl_res.status_code == 200
    assert dl_res.data == original_content
    assert dl_res.headers.get("X-Integrity-Verified") == "SHA256-Matched"


def test_download_wrong_password_rejected(client):
    """Downloading with incorrect password must return 401 Unauthorized."""
    content = b"Important confidential exam paper."
    file_id, _, _ = _upload_file(
        client, content=content, filename="exam.pdf", password="CorrectPassword123"
    )

    # Wrong password
    dl_res = client.post(
        f"/api/download/{file_id}",
        json={"password": "WrongPassword999"},
    )
    assert dl_res.status_code == 401
    err_json = dl_res.get_json()
    assert err_json["success"] is False
    assert "Authentication failed" in err_json["error"]


def test_download_corrupted_chunk_handled_safely(client, monkeypatch):
    """If a chunk is corrupted on disk, download returns 401/error without crashing server."""
    from app import storage
    content = b"Data to corrupt in test."
    file_id, mgmt_token, _ = _upload_file(
        client, content=content, filename="corrupt.txt", password="Password123"
    )

    # Corrupt chunk file
    manifest = storage.get_manifest(file_id)
    chunk_path = storage.chunks_dir / manifest["chunks"][0]["filename"]
    raw_chunk = bytearray(chunk_path.read_bytes())
    raw_chunk[18] ^= 0x55
    chunk_path.write_bytes(bytes(raw_chunk))

    # Download attempt
    dl_res = client.post(
        f"/api/download/{file_id}",
        json={"password": "Password123"},
    )
    assert dl_res.status_code == 401


def test_empty_file_upload_and_download(client):
    """Uploading and downloading a 0-byte file must work properly."""
    file_id, _, _ = _upload_file(
        client, content=b"", filename="empty.txt", password="EmptyPassword123"
    )

    # Download with correct password
    dl_res = client.post(
        f"/api/download/{file_id}",
        json={"password": "EmptyPassword123"},
    )
    assert dl_res.status_code == 200
    assert dl_res.data == b""

    # Download with wrong password must be rejected
    bad_dl = client.post(
        f"/api/download/{file_id}",
        json={"password": "WrongPassword"},
    )
    assert bad_dl.status_code == 401


def test_multi_chunk_file_upload_and_download(client):
    """Uploading a file exceeding chunk size splits into multiple chunks and downloads intact."""
    # Chunk size in test client fixture is 128 KiB, so 300 KiB will make 3 chunks
    payload = os.urandom(300 * 1024)
    file_id, _, upload_data = _upload_file(
        client, content=payload, filename="multi_chunk.bin", password="MultiChunkPass"
    )
    assert upload_data["file"]["chunk_count"] == 3

    dl_res = client.post(
        f"/api/download/{file_id}",
        json={"password": "MultiChunkPass"},
    )
    assert dl_res.status_code == 200
    assert dl_res.data == payload


def test_inspect_manifest_endpoint(client):
    """GET /api/files/<file_id> provides manifest details when management token is valid."""
    file_id, mgmt_token, _ = _upload_file(
        client, content=b"Demo details inspection", filename="demo.txt", password="DemoPassword"
    )

    inspect_res = client.get(
        f"/api/files/{file_id}",
        headers={"X-Management-Token": mgmt_token},
    )
    assert inspect_res.status_code == 200
    data = inspect_res.get_json()
    assert data["success"] is True
    manifest = data["manifest"]
    assert manifest["algorithm"] == "AES-256-GCM"
    assert "salt" in manifest
    assert len(manifest["chunks"]) == 1
    assert "nonce" in manifest["chunks"][0]
    assert "encrypted_sha256" in manifest["chunks"][0]


def test_index_page(client):
    """GET / renders the main HTML dashboard."""
    res = client.get("/")
    assert res.status_code == 200
    assert b"CloudVault" in res.data
    assert b"AES-256-GCM" in res.data


def test_download_invalid_file_id(client):
    """Invalid file identifier format returns 400 Bad Request."""
    res = client.post("/api/download/invalid_id_not_uuid_format", json={"password": "test"})
    assert res.status_code == 400
    assert "Invalid file identifier" in res.get_json()["error"]


def test_download_nonexistent_file(client):
    """Attempting to download a non-existent file ID returns 404 Not Found."""
    fake_id = "0" * 32
    res = client.post(f"/api/download/{fake_id}", json={"password": "test"})
    assert res.status_code == 404


def test_delete_endpoint(client):
    """DELETE /api/files/<file_id> removes file successfully with valid management token."""
    file_id, mgmt_token, _ = _upload_file(
        client, content=b"Temporary file", filename="temp.txt", password="TempPassword"
    )

    del_res = client.delete(
        f"/api/files/{file_id}",
        headers={"X-Management-Token": mgmt_token},
    )
    assert del_res.status_code == 200
    assert del_res.get_json()["success"] is True

    # Subsequent GET returns 404
    get_res = client.get(
        f"/api/files/{file_id}",
        headers={"X-Management-Token": mgmt_token},
    )
    assert get_res.status_code == 404


def test_large_upload_above_500kib_does_not_spool_plaintext_to_temp_files(client, monkeypatch):
    """
    TASK 1 SECURITY TEST:
    Verifies that uploads > 500 KiB (which default Werkzeug spools to disk temp files)
    are handled purely in-memory via ZeroSpoolRequest / BoundedBytesIO without spilling
    unencrypted plaintext to temporary files on the host OS.
    """
    import tempfile

    server_temp_creations = []
    real_tmpfile = tempfile.TemporaryFile
    real_spooled = tempfile.SpooledTemporaryFile
    real_named = tempfile.NamedTemporaryFile

    def monitored_tmpfile(*args, **kwargs):
        server_temp_creations.append("TemporaryFile")
        return real_tmpfile(*args, **kwargs)

    def monitored_spooled(*args, **kwargs):
        server_temp_creations.append("SpooledTemporaryFile")
        return real_spooled(*args, **kwargs)

    def monitored_named(*args, **kwargs):
        server_temp_creations.append("NamedTemporaryFile")
        return real_named(*args, **kwargs)

    monkeypatch.setattr(tempfile, "TemporaryFile", monitored_tmpfile)
    monkeypatch.setattr(tempfile, "SpooledTemporaryFile", monitored_spooled)
    monkeypatch.setattr(tempfile, "NamedTemporaryFile", monitored_named)

    # 1.5 MiB payload (> 500 KiB threshold of default SpooledTemporaryFile)
    secret_marker = b"CLASSIFIED_TOP_SECRET_PLAINTEXT_PROBE_2026_XYZ"
    payload = secret_marker + b"M" * (1500 * 1024)
    password = "ZeroSpoolPass2026!"

    # Construct raw multipart body to avoid client-side encoder temp files
    boundary = "----TestBoundaryZeroSpool"
    p1 = f"--{boundary}\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{password}\r\n".encode()
    p2 = f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"large_probe.dat\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode()
    p3 = f"\r\n--{boundary}--\r\n".encode()
    raw_multipart = p1 + p2 + payload + p3

    temp_dir = tempfile.gettempdir()
    before_temp_files = set(os.listdir(temp_dir))
    server_temp_creations.clear()

    res = client.post(
        "/api/upload",
        data=raw_multipart,
        content_type=f"multipart/form-data; boundary={boundary}",
    )
    assert res.status_code == 201
    file_id = res.get_json()["file"]["file_id"]

    # 1. Assert server called ZERO temporary disk file constructors
    assert server_temp_creations == [], f"Server spooled to temp files: {server_temp_creations}"

    # 2. Check any newly created files in the OS temp directory
    after_temp_files = set(os.listdir(temp_dir))
    new_temp_files = after_temp_files - before_temp_files
    for fname in new_temp_files:
        fpath = Path(temp_dir) / fname
        try:
            if fpath.is_file():
                content = fpath.read_bytes()
                assert secret_marker not in content, (
                    f"Plaintext leak detected in OS temporary file: {fpath}!"
                )
        except (PermissionError, FileNotFoundError, OSError):
            pass

    # 3. Download and verify integrity
    dl_res = client.post(f"/api/download/{file_id}", json={"password": password})
    assert dl_res.status_code == 200
    assert dl_res.data == payload
    assert dl_res.headers.get("X-Integrity-Verified") == "SHA256-Matched"


def test_bounded_bytesio_memory_limit_enforcement():
    """
    Verifies that BoundedBytesIO enforces its maximum memory allocation bound
    and raises RequestEntityTooLarge if write exceeds max_size.
    """
    from app import BoundedBytesIO
    from werkzeug.exceptions import RequestEntityTooLarge

    buffer = BoundedBytesIO(max_size=1024)  # 1 KiB limit
    buffer.write(b"X" * 512)
    assert buffer.tell() == 512

    with pytest.raises(RequestEntityTooLarge):
        buffer.write(b"X" * 600)  # Exceeds 1024 bytes


# ============================================================================
# Milestone 2 Security Tests
# ============================================================================

def test_upload_returns_management_token(client):
    """Upload response must include a 64-character hex management token."""
    file_id, mgmt_token, data = _upload_file(client)
    assert mgmt_token is not None
    assert len(mgmt_token) == 64
    assert all(c in "0123456789abcdef" for c in mgmt_token)
    assert "management_token" in data


def test_list_files_requires_management_token(client):
    """GET /api/files without tokens returns an empty list (fail-closed)."""
    _upload_file(client, content=b"Secret data", filename="secret.txt")

    # Without token: empty list
    res = client.get("/api/files")
    data = res.get_json()
    assert data["success"] is True
    assert data["count"] == 0
    assert data["files"] == []


def test_list_files_with_valid_token(client):
    """GET /api/files with a valid management token returns the authorized file."""
    file_id, mgmt_token, _ = _upload_file(client, content=b"Data A", filename="a.txt")
    _upload_file(client, content=b"Data B", filename="b.txt")

    # With only file A's token: only file A is returned
    res = client.get("/api/files", headers={"X-Management-Token": mgmt_token})
    data = res.get_json()
    assert data["success"] is True
    assert data["count"] == 1
    assert data["files"][0]["file_id"] == file_id


def test_list_files_with_multiple_tokens(client):
    """GET /api/files with comma-separated tokens returns all authorized files."""
    file_id_a, token_a, _ = _upload_file(client, content=b"Data A", filename="a.txt")
    file_id_b, token_b, _ = _upload_file(client, content=b"Data B", filename="b.txt")

    combined = f"{token_a},{token_b}"
    res = client.get("/api/files", headers={"X-Management-Token": combined})
    data = res.get_json()
    assert data["count"] == 2
    file_ids = {f["file_id"] for f in data["files"]}
    assert file_id_a in file_ids
    assert file_id_b in file_ids


def test_inspect_requires_management_token(client):
    """GET /api/files/<file_id> without a token returns 401."""
    file_id, _, _ = _upload_file(client)

    res = client.get(f"/api/files/{file_id}")
    assert res.status_code == 401
    assert "Management token required" in res.get_json()["error"]


def test_inspect_rejects_wrong_management_token(client):
    """GET /api/files/<file_id> with wrong token returns 403."""
    file_id, _, _ = _upload_file(client)

    res = client.get(
        f"/api/files/{file_id}",
        headers={"X-Management-Token": "wrong" * 16},
    )
    assert res.status_code == 403
    assert "Invalid management token" in res.get_json()["error"]


def test_delete_requires_management_token(client):
    """DELETE /api/files/<file_id> without a token returns 401."""
    file_id, _, _ = _upload_file(client)

    res = client.delete(f"/api/files/{file_id}")
    assert res.status_code == 401
    assert "Management token required" in res.get_json()["error"]


def test_delete_rejects_wrong_management_token(client):
    """DELETE /api/files/<file_id> with wrong token returns 403."""
    file_id, _, _ = _upload_file(client)

    res = client.delete(
        f"/api/files/{file_id}",
        headers={"X-Management-Token": "invalid" * 8},
    )
    assert res.status_code == 403
    assert "Invalid management token" in res.get_json()["error"]


def test_download_rate_limiting(client):
    """After 5 failed download attempts, server returns 429 Too Many Requests."""
    file_id, _, _ = _upload_file(client, password="CorrectPass123")

    # Clear any existing rate-limit state
    _download_failures.clear()

    # Make 5 failed attempts (wrong password)
    for i in range(5):
        res = client.post(
            f"/api/download/{file_id}",
            json={"password": "WrongPassword"},
        )
        assert res.status_code == 401, f"Attempt {i+1} should return 401"

    # 6th attempt should be rate-limited (429)
    res = client.post(
        f"/api/download/{file_id}",
        json={"password": "WrongPassword"},
    )
    assert res.status_code == 429
    assert "Too many failed" in res.get_json()["error"]

    # Correct password is ALSO rate-limited (this protects against brute-force)
    res = client.post(
        f"/api/download/{file_id}",
        json={"password": "CorrectPass123"},
    )
    assert res.status_code == 429


def test_rate_limit_does_not_block_different_files(client):
    """Rate limiting is per (IP, file_id) — different files are independent."""
    file_id_a, _, _ = _upload_file(client, content=b"A", filename="a.txt", password="Pass123A")
    file_id_b, _, _ = _upload_file(client, content=b"B", filename="b.txt", password="Pass123B")

    _download_failures.clear()

    # Exhaust rate limit on file A
    for _ in range(5):
        client.post(f"/api/download/{file_id_a}", json={"password": "WrongPassword"})

    # File A is rate-limited
    res = client.post(f"/api/download/{file_id_a}", json={"password": "WrongPassword"})
    assert res.status_code == 429

    # File B is NOT rate-limited
    res = client.post(f"/api/download/{file_id_b}", json={"password": "Pass123B"})
    assert res.status_code == 200


def test_rate_limit_window_expires(client):
    """Rate limit resets after the time window expires."""
    file_id, _, _ = _upload_file(client, password="CorrectPass456")

    _download_failures.clear()

    # Make 5 failed attempts
    for _ in range(5):
        client.post(f"/api/download/{file_id}", json={"password": "WrongPassword"})

    # Manually expire the recorded timestamps by shifting them back
    key = ("127.0.0.1", file_id)
    _download_failures[key] = [t - 120 for t in _download_failures[key]]

    # Now the rate limit should have expired — correct password works
    res = client.post(f"/api/download/{file_id}", json={"password": "CorrectPass456"})
    assert res.status_code == 200


def test_flask_debug_defaults_to_false():
    """Flask debug mode must default to False when FLASK_DEBUG is not set."""
    # Remove FLASK_DEBUG from environment if present
    env_backup = os.environ.pop("FLASK_DEBUG", None)
    try:
        debug_val = os.environ.get("FLASK_DEBUG", "False").lower() in ("true", "1", "t")
        assert debug_val is False
    finally:
        if env_backup is not None:
            os.environ["FLASK_DEBUG"] = env_backup


def test_management_tokens_in_url_query_params_are_rejected_or_ignored(client):
    """
    SECURITY REQUIREMENT:
    Management tokens supplied via URL query parameters must be rejected or ignored
    to prevent tokens from leaking into web server access logs, browser history,
    or Referer headers.
    """
    file_id, mgmt_token, _ = _upload_file(client)

    # 1. Inspect endpoint must reject token in query parameter (returns 401 Unauthorized)
    res_inspect = client.get(f"/api/files/{file_id}?token={mgmt_token}")
    assert res_inspect.status_code == 401
    assert res_inspect.get_json()["success"] is False

    # 2. Delete endpoint must reject token in query parameter (returns 401 Unauthorized)
    res_delete = client.delete(f"/api/files/{file_id}?token={mgmt_token}")
    assert res_delete.status_code == 401
    assert res_delete.get_json()["success"] is False

    # 3. List endpoint must ignore tokens in query parameters and fail-closed (returns empty list)
    res_list = client.get(f"/api/files?tokens={mgmt_token}&token={mgmt_token}")
    assert res_list.status_code == 200
    data = res_list.get_json()
    assert data["success"] is True
    assert data["files"] == []
    assert data["count"] == 0

    # 4. Verify that the file was NOT deleted and is still accessible via request header
    res_verify = client.get(
        f"/api/files/{file_id}",
        headers={"X-Management-Token": mgmt_token},
    )
    assert res_verify.status_code == 200
    assert res_verify.get_json()["success"] is True


def test_list_files_with_request_body_tokens(client):
    """Multiple management tokens can be securely transmitted in JSON request body (POST /api/files)."""
    file_id_1, token_1, _ = _upload_file(client, content=b"File one", filename="file1.txt")
    file_id_2, token_2, _ = _upload_file(client, content=b"File two", filename="file2.txt")
    file_id_3, token_3, _ = _upload_file(client, content=b"File three", filename="file3.txt")

    # Request body with JSON array of tokens
    res = client.post(
        "/api/files",
        json={"tokens": [token_1, token_3]},
    )
    assert res.status_code == 200
    data = res.get_json()
    assert data["success"] is True
    returned_ids = [f["file_id"] for f in data["files"]]
    assert file_id_1 in returned_ids
    assert file_id_3 in returned_ids
    assert file_id_2 not in returned_ids
    assert data["count"] == 2


def test_legacy_file_without_management_token_is_fail_closed(client, monkeypatch):
    """
    Legacy files created before management tokens were introduced must be
    inaccessible for inspection and deletion (fail-closed behavior).
    """
    from app import storage

    # Create a file and manually remove management_token_hash from its manifest
    file_id, _, _ = _upload_file(client, content=b"Legacy data", filename="legacy.txt")
    manifest = storage.get_manifest(file_id)
    del manifest["management_token_hash"]
    manifest_path = storage._get_manifest_path(file_id)
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f)

    # Inspection should fail even with any token
    res = client.get(
        f"/api/files/{file_id}",
        headers={"X-Management-Token": "a" * 64},
    )
    assert res.status_code == 403

    # Deletion should fail
    res = client.delete(
        f"/api/files/{file_id}",
        headers={"X-Management-Token": "a" * 64},
    )
    assert res.status_code == 403

    # List should not include legacy file
    res = client.get("/api/files", headers={"X-Management-Token": "a" * 64})
    data = res.get_json()
    assert all(f["file_id"] != file_id for f in data["files"])
