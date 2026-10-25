"""
Flask API Integration Tests
===========================
Tests full upload, list, download, inspection, error responses,
password rejection, and deletion via Flask Test Client.
"""

import io
import json
import os
import shutil
import tempfile
from pathlib import Path

import pytest

from app import app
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
    upload_res = client.post(
        "/api/upload",
        data={
            "file": (io.BytesIO(original_content), "report.txt"),
            "password": "StrongPassword2026!",
        },
        content_type="multipart/form-data",
    )
    assert upload_res.status_code == 201
    upload_json = upload_res.get_json()
    assert upload_json["success"] is True
    file_id = upload_json["file"]["file_id"]
    assert file_id is not None
    assert upload_json["file"]["original_filename"] == "report.txt"

    # Verify listed in GET /api/files
    list_res = client.get("/api/files")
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
    upload_res = client.post(
        "/api/upload",
        data={
            "file": (io.BytesIO(content), "exam.pdf"),
            "password": "CorrectPassword123",
        },
        content_type="multipart/form-data",
    )
    file_id = upload_res.get_json()["file"]["file_id"]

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
    upload_res = client.post(
        "/api/upload",
        data={
            "file": (io.BytesIO(content), "corrupt.txt"),
            "password": "Password123",
        },
        content_type="multipart/form-data",
    )
    file_id = upload_res.get_json()["file"]["file_id"]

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
    upload_res = client.post(
        "/api/upload",
        data={
            "file": (io.BytesIO(b""), "empty.txt"),
            "password": "EmptyPassword123",
        },
        content_type="multipart/form-data",
    )
    assert upload_res.status_code == 201
    file_id = upload_res.get_json()["file"]["file_id"]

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
    upload_res = client.post(
        "/api/upload",
        data={
            "file": (io.BytesIO(payload), "multi_chunk.bin"),
            "password": "MultiChunkPass",
        },
        content_type="multipart/form-data",
    )
    assert upload_res.status_code == 201
    manifest = upload_res.get_json()["file"]
    assert manifest["chunk_count"] == 3

    dl_res = client.post(
        f"/api/download/{manifest['file_id']}",
        json={"password": "MultiChunkPass"},
    )
    assert dl_res.status_code == 200
    assert dl_res.data == payload


def test_inspect_manifest_endpoint(client):
    """GET /api/files/<file_id> provides manifest details for college demo."""
    upload_res = client.post(
        "/api/upload",
        data={
            "file": (io.BytesIO(b"Demo details inspection"), "demo.txt"),
            "password": "DemoPassword",
        },
        content_type="multipart/form-data",
    )
    file_id = upload_res.get_json()["file"]["file_id"]

    inspect_res = client.get(f"/api/files/{file_id}")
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
    """DELETE /api/files/<file_id> removes file successfully."""
    upload_res = client.post(
        "/api/upload",
        data={
            "file": (io.BytesIO(b"Temporary file"), "temp.txt"),
            "password": "TempPassword",
        },
        content_type="multipart/form-data",
    )
    file_id = upload_res.get_json()["file"]["file_id"]

    del_res = client.delete(f"/api/files/{file_id}")
    assert del_res.status_code == 200
    assert del_res.get_json()["success"] is True

    # Subsequent GET returns 404
    get_res = client.get(f"/api/files/{file_id}")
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
