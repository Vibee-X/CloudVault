"""
CloudVault - Flask Application
==============================
Main web application for Secure Cloud File Storage.

Features:
- RESTful endpoints for file upload, listing, inspection, download, and deletion.
- Enforces AES-256-GCM chunked encryption with Scrypt key derivation.
- Strict input validation, filename sanitization, and path traversal defenses.
- No plaintext storage on disk at any point.
- Per-file management tokens for metadata inspection and deletion authorization.
- Download-attempt rate limiting to deter brute-force password guessing.
"""

from __future__ import annotations

import io
import os
import time
from collections import defaultdict
from pathlib import Path

from flask import Flask, Request, jsonify, render_template, request, send_file
from werkzeug.exceptions import RequestEntityTooLarge

from crypto_service import ChecksumMismatchError, InvalidPasswordOrDataError
from storage_service import (
    FileNotFoundStorageError,
    InvalidIdentifierError,
    S3StorageBackend,
    StorageError,
    StorageService,
)


class BoundedBytesIO(io.BytesIO):
    """
    In-memory byte buffer that strictly limits maximum allocated size.
    Prevents memory exhaustion while ensuring zero bytes of plaintext are written to OS temporary files.
    """
    def __init__(self, max_size: int = 52428800, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.max_size = max_size

    def write(self, b: bytes) -> int:
        if self.tell() + len(b) > self.max_size:
            raise RequestEntityTooLarge(
                f"Uploaded file exceeds in-memory buffer limit of {self.max_size} bytes."
            )
        return super().write(b)


class ZeroSpoolRequest(Request):
    """
    Custom Flask Request class that overrides Werkzeug's default file stream factory.

    By default, Werkzeug routes uploaded files larger than 500 KiB to SpooledTemporaryFile,
    spooling unencrypted plaintext to the host OS temporary directory.
    ZeroSpoolRequest overrides _get_file_stream to provide BoundedBytesIO, ensuring that
    all multipart file streaming remains strictly in memory and never touches disk.
    """
    def _get_file_stream(
        self,
        total_content_length: int | None,
        content_type: str | None,
        filename: str | None = None,
        content_length: int | None = None,
    ) -> io.BytesIO:
        max_size = self.max_content_length or 52428800
        return BoundedBytesIO(max_size=max_size)


# Initialize Flask application
app = Flask(__name__)
app.request_class = ZeroSpoolRequest

# Application Configuration
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", "cloudvault-demo-secret-key-development")
# 50 MiB upload limit (50 * 1024 * 1024 = 52,428,800 bytes)
app.config["MAX_CONTENT_LENGTH"] = int(os.environ.get("MAX_CONTENT_LENGTH", 52428800))

# Initialize Storage Service
STORAGE_BASE_DIR = os.environ.get("STORAGE_BASE_DIR", "storage")
storage = StorageService(base_dir=STORAGE_BASE_DIR)


# ============================================================================
# Download Rate Limiting
# ============================================================================
# Protects password-derived key operations against rapid brute-force attempts.
# Tracks failed download attempts per (client_ip, file_id) pair.
# After MAX_FAILED_ATTEMPTS within RATE_LIMIT_WINDOW_SECONDS, returns HTTP 429.
# Does NOT permanently lock a file — the window resets automatically.

MAX_FAILED_ATTEMPTS = 5
RATE_LIMIT_WINDOW_SECONDS = 60

# Structure: { (client_ip, file_id): [timestamp1, timestamp2, ...] }
_download_failures: dict[tuple[str, str], list[float]] = defaultdict(list)


def _check_rate_limit(client_ip: str, file_id: str) -> bool:
    """
    Returns True if the (client_ip, file_id) pair has exceeded the rate limit.
    Prunes timestamps older than the rate-limit window before checking.
    """
    key = (client_ip, file_id)
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS

    # Prune expired timestamps
    _download_failures[key] = [t for t in _download_failures[key] if t > cutoff]

    return len(_download_failures[key]) >= MAX_FAILED_ATTEMPTS


def _record_failed_attempt(client_ip: str, file_id: str) -> None:
    """Records a failed download attempt timestamp."""
    key = (client_ip, file_id)
    _download_failures[key].append(time.monotonic())


def _get_management_token_from_request() -> str | None:
    """
    Extracts the management token from the request.
    Looks in the X-Management-Token header first, then in the JSON request body.
    URL query parameters are explicitly not supported to prevent sensitive tokens
    from leaking into web server access logs, browser history, or Referer headers.
    """
    token = request.headers.get("X-Management-Token")
    if token:
        return token.strip()
    if request.is_json:
        data = request.get_json(silent=True) or {}
        body_token = data.get("management_token") or data.get("token")
        if body_token and isinstance(body_token, str):
            return body_token.strip()
    return None


# ============================================================================
# Frontend UI Route
# ============================================================================

@app.route("/")
def index():
    """Renders the CloudVault single-page dashboard."""
    return render_template("index.html")


# ============================================================================
# REST API Endpoints
# ============================================================================

@app.route("/api/health", methods=["GET"])
def health_check():
    """System health check endpoint."""
    backend_type = "s3" if isinstance(storage.backend, S3StorageBackend) else "local_filesystem"
    return jsonify({
        "status": "healthy",
        "service": "CloudVault",
        "storage": f"{backend_type}_encrypted",
        "backend": backend_type,
        "algorithm": "AES-256-GCM",
        "kdf": "Scrypt",
    }), 200


@app.route("/api/files", methods=["GET", "POST"])
def list_files():
    """
    Lists encrypted files with user-friendly metadata.
    Requires management tokens to filter authorized files.
    Tokens must be supplied in:
      - X-Management-Token request header (comma-separated), OR
      - JSON request body: {"tokens": ["token1", "token2", ...]} (for POST requests)
    URL query parameters are explicitly ignored/rejected to prevent token
    leakage in access logs, browser history, and proxy caches.
    If no valid tokens are provided, returns an empty list (fail-closed).
    """
    try:
        raw_tokens = []

        # 1. Header (GET or POST)
        header_tokens = request.headers.get("X-Management-Token", "")
        if header_tokens:
            raw_tokens.extend(t.strip() for t in header_tokens.split(",") if t.strip())

        # 2. JSON Request body (for POST requests with multiple tokens)
        if request.is_json:
            body_data = request.get_json(silent=True) or {}
            body_tokens = body_data.get("tokens", [])
            if isinstance(body_tokens, list):
                raw_tokens.extend(str(t).strip() for t in body_tokens if str(t).strip())
            elif isinstance(body_tokens, str):
                raw_tokens.extend(t.strip() for t in body_tokens.split(",") if t.strip())

        # Fail-closed: if no tokens supplied via header or body, return empty list
        if not raw_tokens:
            return jsonify({"success": True, "files": [], "count": 0}), 200

        files = storage.list_files(management_tokens=raw_tokens)
        return jsonify({"success": True, "files": files, "count": len(files)}), 200
    except Exception as exc:
        return jsonify({"success": False, "error": f"Failed to list files: {str(exc)}"}), 500


@app.route("/api/files/<file_id>", methods=["GET"])
def get_file_manifest(file_id: str):
    """
    Retrieves the complete metadata manifest for inspection and educational demo.
    Requires a valid management token via X-Management-Token header.
    """
    try:
        token = _get_management_token_from_request()
        if not token:
            return jsonify({"success": False, "error": "Management token required."}), 401

        if not storage.validate_management_token(file_id, token):
            return jsonify({"success": False, "error": "Invalid management token."}), 403

        manifest = storage.get_manifest(file_id)
        return jsonify({"success": True, "manifest": manifest}), 200
    except InvalidIdentifierError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    except FileNotFoundStorageError as exc:
        return jsonify({"success": False, "error": str(exc)}), 404
    except Exception as exc:
        return jsonify({"success": False, "error": f"Internal server error: {str(exc)}"}), 500


@app.route("/api/upload", methods=["POST"])
def upload_file():
    """
    Accepts a file and an encryption password.
    Splits the file into 1 MiB chunks, encrypts each chunk using AES-256-GCM,
    and writes encrypted chunks to disk. Plaintext is never stored.

    Returns the management token exactly once. The client must store it
    in browser localStorage to manage the file later.
    """
    if "file" not in request.files:
        return jsonify({"success": False, "error": "No file field present in request."}), 400

    file_obj = request.files["file"]
    password = request.form.get("password", "")

    if not file_obj or not file_obj.filename:
        return jsonify({"success": False, "error": "No file selected for upload."}), 400

    if not password or not password.strip():
        return jsonify({"success": False, "error": "An encryption password is required."}), 400

    if len(password) < 4:
        return jsonify({
            "success": False,
            "error": "Password too short. Please use at least 4 characters for security.",
        }), 400

    try:
        manifest, raw_management_token = storage.store_file(
            file_stream=file_obj.stream,
            original_filename=file_obj.filename,
            password=password,
        )
        return jsonify({
            "success": True,
            "message": "File encrypted and stored successfully.",
            "file": {
                "file_id": manifest["file_id"],
                "format_version": manifest.get("format_version", "cloudvault-v1"),
                "original_filename": manifest["original_filename"],
                "file_size": manifest["file_size"],
                "chunk_count": manifest["chunk_count"],
                "algorithm": manifest["algorithm"],
                "original_sha256": manifest["original_sha256"],
                "created_at": manifest["created_at"],
            },
            "management_token": raw_management_token,
        }), 201

    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"success": False, "error": f"Upload failed: {str(exc)}"}), 500


@app.route("/api/download/<file_id>", methods=["POST"])
def download_file(file_id: str):
    """
    Reconstructs and decrypts a file by verifying the provided password,
    decrypting all chunks, and verifying the SHA-256 integrity hash.

    Rate limited: after 5 failed attempts per minute per (client_ip, file_id),
    returns HTTP 429 Too Many Requests.
    """
    client_ip = request.remote_addr or "unknown"

    # Check rate limit BEFORE attempting expensive Scrypt key derivation
    if _check_rate_limit(client_ip, file_id):
        return jsonify({
            "success": False,
            "error": "Too many failed decryption attempts. Please wait before trying again.",
        }), 429

    data = request.get_json(silent=True) or request.form
    password = data.get("password", "")

    if not password:
        return jsonify({"success": False, "error": "Password is required for decryption."}), 400

    try:
        reconstructed_data, manifest = storage.reconstruct_file(file_id, password)

        # Serve decrypted file to user directly from memory
        response = send_file(
            io.BytesIO(reconstructed_data),
            as_attachment=True,
            download_name=manifest["original_filename"],
            mimetype="application/octet-stream",
        )
        response.headers["X-Integrity-Verified"] = "SHA256-Matched"
        response.headers["X-Original-SHA256"] = manifest["original_sha256"]
        return response

    except InvalidIdentifierError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    except FileNotFoundStorageError as exc:
        return jsonify({"success": False, "error": str(exc)}), 404
    except InvalidPasswordOrDataError:
        # Record this failed attempt for rate limiting
        _record_failed_attempt(client_ip, file_id)
        # Crucial security requirement: Reject incorrect password safely
        return jsonify({
            "success": False,
            "error": "Authentication failed: Incorrect password or corrupt/tampered ciphertext.",
        }), 401
    except ChecksumMismatchError as exc:
        return jsonify({"success": False, "error": str(exc)}), 422
    except Exception as exc:
        return jsonify({"success": False, "error": f"Download failed: {str(exc)}"}), 500


@app.route("/api/files/<file_id>", methods=["DELETE"])
def delete_file(file_id: str):
    """
    Deletes all encrypted chunks and the manifest for a file.
    Requires a valid management token via X-Management-Token header (or request body).
    """
    try:
        token = _get_management_token_from_request()
        if not token:
            return jsonify({"success": False, "error": "Management token required."}), 401

        if not storage.validate_management_token(file_id, token):
            return jsonify({"success": False, "error": "Invalid management token."}), 403

        storage.delete_file(file_id)
        return jsonify({"success": True, "message": "File deleted successfully."}), 200
    except InvalidIdentifierError as exc:
        return jsonify({"success": False, "error": str(exc)}), 400
    except FileNotFoundStorageError as exc:
        return jsonify({"success": False, "error": str(exc)}), 404
    except Exception as exc:
        return jsonify({"success": False, "error": f"Failed to delete file: {str(exc)}"}), 500


# ============================================================================
# Global Error Handlers
# ============================================================================

@app.errorhandler(RequestEntityTooLarge)
def handle_file_too_large(e):
    max_mb = app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024)
    return jsonify({
        "success": False,
        "error": f"File is too large! Maximum allowed upload size is {max_mb:.0f} MiB.",
    }), 413


@app.errorhandler(404)
def handle_not_found(e):
    if request.path.startswith("/api/"):
        return jsonify({"success": False, "error": "Endpoint not found."}), 404
    return render_template("index.html"), 404


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    # Task 3: Default debug=False for security. Set FLASK_DEBUG=true for development.
    debug = os.environ.get("FLASK_DEBUG", "False").lower() in ("true", "1", "t")
    backend_name = "Amazon S3" if isinstance(storage.backend, S3StorageBackend) else "Local Filesystem"
    print(f"[*] CloudVault running on http://127.0.0.1:{port} [Storage: {backend_name}]")
    app.run(host="127.0.0.1", port=port, debug=debug)
