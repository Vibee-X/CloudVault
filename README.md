# CloudVault 🔐
### Secure Cloud File Storage — College Mini-Project

CloudVault is a lightweight, beginner-friendly cloud storage application demonstrating **authenticated chunked encryption (AES-256-GCM)**, **password-based key derivation (Scrypt)**, and **cryptographic integrity verification (SHA-256)**.

---

## 🌟 Key Features

1. **Chunked Storage (1 MiB Blocks)**: Large files are sliced into 1 MiB (1,048,576 bytes) chunks to support scalable storage and low-memory streaming.
2. **AES-256-GCM Authenticated Encryption**: Every chunk is encrypted with AES-256-GCM using an authenticated 128-bit tag and a unique, cryptographically random 96-bit nonce per chunk.
3. **Scrypt Key Derivation**: High-entropy 256-bit AES keys are derived from user passwords using a unique 128-bit random salt per file.
4. **Zero-Plaintext Storage Policy**: Uploaded plaintext files are never written to disk. Only encrypted `.enc` chunk files and a small JSON metadata manifest are stored.
5. **No Password or Key Storage**: Neither passwords nor derived encryption keys are stored on disk or kept in server memory.
6. **SHA-256 End-to-End Integrity Verification**: Computes the original file's SHA-256 hash before encryption and verifies that the reconstructed file matches byte-for-byte upon decryption.
7. **Safe Failure Handling**: Gracefully rejects wrong passwords, corrupted chunks, bit flips, invalid identifiers, and path traversal attempts.
8. **Interactive Cryptography Inspector**: Educational modal in the web dashboard allowing students and evaluators to inspect per-file salts, Scrypt parameters, nonces, chunk sizes, and chunk hashes.
9. **Per-File Management Tokens**: Cryptographically random 256-bit tokens authorize metadata inspection and file deletion — without a full login system.
10. **Download Rate Limiting**: Brute-force password guessing is throttled (5 failed attempts per minute per client IP + file ID), returning HTTP 429.

---

## 🏗️ Architecture & Cryptographic Flow

```
┌─────────────────────────────────────────────────────────────┐
│                      UPLOAD & ENCRYPTION                    │
└─────────────────────────────────────────────────────────────┘
 [User File] + [Passphrase]
       │
       ├─► Generate 16-byte Random Salt
       ├─► Scrypt KDF(Passphrase, Salt) ──► 256-bit AES Key (in memory only!)
       ├─► Compute overall SHA-256 of plaintext
       │
       ├─► Slice into 1 MiB Chunks
       │     │
       │     ├─► Chunk 0 ──► Random 12B Nonce ──► AES-256-GCM ──► storage/chunks/<id>_0.enc
       │     ├─► Chunk 1 ──► Random 12B Nonce ──► AES-256-GCM ──► storage/chunks/<id>_1.enc
       │     └─► Chunk N ──► Random 12B Nonce ──► AES-256-GCM ──► storage/chunks/<id>_N.enc
       │
       ├─► Generate 256-bit Management Token (returned to client once; SHA-256 hash stored)
       └─► Save JSON Manifest (File ID, Salt, Nonces, Hashes, Chunk Info, Token Hash)
             ──► storage/metadata/<id>.json
             (NOTE: Passphrase, Key & Raw Token are discarded from memory immediately)

┌─────────────────────────────────────────────────────────────┐
│                    DECRYPTION & DOWNLOAD                    │
└─────────────────────────────────────────────────────────────┘
 [File ID] + [Passphrase]
       │
       ├─► Check Rate Limit (max 5 failures / minute / IP+file)
       ├─► Load Manifest & Retrieve Salt
       ├─► Scrypt KDF(Passphrase, Salt) ──► Re-derive 256-bit AES Key
       │
       ├─► Load each chunk in order (0 to N-1)
       │     │
       │     └─► AES-256-GCM Decrypt (Nonce + Ciphertext + Tag)
       │           ├─► If tag check fails ──► 401 Unauthorized (Wrong Password/Tampered)
       │           └─► If tag check passes ──► Plaintext Chunk Bytes
       │
       ├─► Assemble chunks into complete byte stream
       ├─► Compute SHA-256 of reconstructed stream
       ├─► Assert Reconstructed SHA-256 == Original SHA-256
       └─► Stream decrypted file to user's browser
```

---

## 📁 Project Structure

```
CloudVault/
├── app.py                  # Flask routes, API endpoints, rate limiting, error handling
├── crypto_service.py       # Scrypt KDF, AES-256-GCM chunk encryption/decryption, SHA-256
├── storage_service.py      # Chunk splitting, manifest persistence, management tokens, reconstruction
├── requirements.txt        # Flask, cryptography, pytest dependencies
├── .env.example            # Environment configuration template
├── .gitignore              # Ignores venv, caches, storage/, and environment files
├── README.md               # Project documentation and demo instructions
├── templates/
│   └── index.html          # Responsive single-page dashboard UI
├── static/
│   ├── style.css           # Modern dark-theme glassmorphism CSS
│   └── app.js              # Vanilla JS: upload, modals, token storage, safe DOM rendering
└── tests/
    ├── __init__.py
    ├── test_crypto.py      # Unit tests for key derivation, nonces, tamper detection
    ├── test_storage.py     # Unit tests for chunking, tokens, empty files, directory safety
    └── test_app.py         # Integration tests for Flask endpoints, auth, rate limits
```

---

## 🚀 Setup & Execution Guide (Windows PowerShell)

Follow these exact commands in Windows PowerShell:

### 1. Clone & Enter Directory
```powershell
git clone https://github.com/Vibee-X/CloudVault.git
cd CloudVault
```

### 2. Create and Activate Virtual Environment
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

> **Note**: If PowerShell displays an execution policy error, enable local script execution for the current session:
> ```powershell
> Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
> .\.venv\Scripts\Activate.ps1
> ```

### 3. Install Dependencies
```powershell
pip install -r requirements.txt
```

### 4. Run Automated Test Suite
```powershell
pytest -v
```
All 62 unit and integration tests will execute and pass:
- Scrypt key derivation determinism & uniqueness
- AES-256-GCM chunk encryption & decryption
- Unique nonce generation per chunk
- Wrong password rejection (raises `InvalidPasswordOrDataError` / 401 Unauthorized)
- Bit-flip tamper detection on ciphertext and tags
- Handling 0-byte empty files and multi-chunk files (> 1 MiB)
- Strict verification that **zero plaintext copies exist on disk**
- Path traversal defense & input sanitization
- Management token generation, validation, and fail-closed legacy handling
- Download rate limiting (HTTP 429 after 5 failed attempts per minute)
- Flask debug mode defaults to `False`
- Unsafe innerHTML replaced with safe DOM construction

### 5. Launch the Application
```powershell
python app.py
```
Open your browser and navigate to:
```
http://127.0.0.1:5000
```

---

## 🔑 Management Tokens

CloudVault uses **per-file management tokens** to authorize metadata inspection and file deletion without requiring a login system.

### How It Works

1. **On Upload**: The server generates a cryptographically random 256-bit token (`os.urandom(32).hex()`) and returns it in the upload response. Only the SHA-256 hash of this token is stored in the manifest — the raw token is never persisted on the server.

2. **Browser Storage**: The JavaScript frontend stores each file's management token in `localStorage` under the key `cloudvault_token_<file_id>`. This means tokens persist across page reloads but are scoped to the browser/device.

3. **Authorization Enforcement**:
   - `GET /api/files` or `POST /api/files` — requires tokens in the `X-Management-Token` header (comma-separated) or JSON request body (`{"tokens": [...]}`). Returns only files for which a valid token is provided. Returns an empty list if no tokens are sent.
   - `GET /api/files/<file_id>` — requires a valid token for that specific file via the `X-Management-Token` request header. Returns 401 if missing, 403 if invalid. URL query parameters are explicitly rejected to prevent token leakage in access logs or browser history.
   - `DELETE /api/files/<file_id>` — same header/body authorization as inspection. URL query parameters are rejected.
   - `POST /api/download/<file_id>` — does **not** require a management token; the encryption password is the authorization.

4. **Fail-Closed for Legacy Files**: Files created before management tokens were introduced (no `management_token_hash` in manifest) cannot be inspected or deleted through the API.

5. **Constant-Time Comparison**: Token hashes are compared using `hmac.compare_digest()` to prevent timing side-channel attacks.

### Important Notes

- If you **clear your browser's localStorage**, you will lose access to management tokens. The files remain on disk but cannot be inspected or deleted via the web UI. (In a production system, you would implement a proper user account system.)
- Management tokens are per-browser/per-device. Uploading from one browser and trying to manage from another will not work unless you manually transfer the tokens.

---

## 🚦 Download Rate Limiting

The download endpoint is rate-limited to protect against brute-force password guessing attacks.

| Parameter | Value |
|-----------|-------|
| **Max failed attempts** | 5 per (client IP, file ID) pair |
| **Time window** | 60 seconds |
| **HTTP status on throttle** | 429 Too Many Requests |
| **File locking** | No — the window auto-expires; files are never permanently locked |
| **Password/key logging** | Never — neither passwords nor derived keys are logged or stored |

Rate limiting is enforced **before** the expensive Scrypt key derivation, preventing CPU exhaustion attacks.

---

## ⚙️ Flask Configuration

| Setting | Default | Description |
|---------|---------|-------------|
| `FLASK_DEBUG` | `False` | Debug mode is **off by default** for security. Set to `true` in development only. |
| `FLASK_SECRET_KEY` | `cloudvault-demo-secret-key-development` | Session signing key. Change in production. |
| `MAX_CONTENT_LENGTH` | `52428800` (50 MiB) | Maximum upload size. |
| `STORAGE_BASE_DIR` | `storage` | Directory for encrypted chunks and metadata. |
| `PORT` | `5000` | Server port. |

The server binds to `127.0.0.1` (loopback only) by default. For LAN access during demo, you would need to change the bind address — but be aware this application **does not use HTTPS**, so passwords would be transmitted in plaintext over the network.

---

## 🎓 College Viva / Project Demonstration Steps

When presenting this project to your professor or evaluator, follow this sequence:

### Step 1: Upload a File
1. Open the dashboard at `http://127.0.0.1:5000`.
2. Drag and drop any file (e.g., an image, PDF, or text file) or click browse.
3. Notice the **password strength meter** adjust as you enter a passphrase (e.g., `CollegeDemoPass2026!`).
4. Click **Encrypt & Store in Vault**. Notice the live chunking and upload progress bar.

### Step 2: Prove "Zero Plaintext" on Disk
1. Open the `storage/` directory in VS Code or Windows Explorer.
2. Check `storage/chunks/`: Notice that only `.enc` files exist.
3. Open any `.enc` file in a text editor or hex viewer. Show the evaluator that no human-readable text exists — it is pure high-entropy ciphertext with a 12-byte nonce header and 16-byte authentication tag!
4. Check `storage/metadata/`: Open the JSON manifest. Point out the unique random salt, Scrypt parameters, chunk nonces, SHA-256 checksums, and management token hash. Show that **no password, key, or raw management token is stored**.

### Step 3: Inspect Cryptographic Manifest
1. In the web dashboard, click the **Inspect (Magnifying Glass)** button on the file row.
2. Show the evaluator the exact cryptographic parameters:
   - 128-bit Salt in hex format
   - Scrypt KDF configuration (`N=16384`, `r=8`, `p=1`, `key_length=32` bytes)
   - Unique 96-bit nonces for each individual chunk
   - SHA-256 hash for end-to-end integrity

### Step 4: Demonstrate Wrong Password Rejection
1. Click the **Download (Arrow Down)** icon.
2. Enter an incorrect password like `WrongPassword999` and submit.
3. Show the evaluator that the server rejects it with **401 Unauthorized** ("Authentication failed: Incorrect password or corrupt/tampered ciphertext").
4. Explain that AES-GCM's 16-byte authentication tag cannot be computed without the exact key, guaranteeing both confidentiality and authentication.

### Step 5: Demonstrate Rate Limiting (Bonus Point!)
1. Try submitting 5 wrong passwords rapidly on the same file.
2. After the 5th failed attempt, show that the server returns **429 Too Many Requests**.
3. Explain that this prevents brute-force password guessing without permanently locking the file.

### Step 6: Demonstrate Successful Decryption & Integrity Verification
1. Wait a moment for the rate limit to clear, then re-open the Download modal and enter the correct password `CollegeDemoPass2026!`.
2. Show the evaluator the green **Integrity Verified: SHA-256 Matched!** confirmation.
3. Open the downloaded file to prove it is 100% identical to the original.

### Step 7: Demonstrate Tamper Detection (Bonus Viva Point!)
1. Open `storage/chunks/` and open one of the `.enc` files in a hex editor or Python script.
2. Flip a single bit or change one byte in the ciphertext.
3. Try downloading the file with the correct password.
4. The server detects that the GCM authentication tag does not match the modified data, aborts immediately, and returns an authentication failure, preventing tampered data from being reconstructed!

---

## ⚖️ Realistic Security Considerations & Limitations

> [!NOTE]
> In an academic demonstration, acknowledging limitations shows deep engineering maturity.

- **Demo vs. Enterprise Scope**: This project is designed for local demonstration without external cloud providers or database engines.
- **Client-to-Server Transport**: In a production deployment, **TLS/HTTPS is mandatory** to protect passwords in transit between browser and server. This application currently uses plain HTTP, which means passwords are transmitted in cleartext over the network.
- **Brute-Force & Rate Limiting**: While Scrypt is computationally intensive and memory-hard (deterring GPU cracking), and rate limiting blocks rapid guessing, a production system would also enforce account lockouts and CAPTCHA.
- **Management Token Scope**: Tokens are stored in the browser's `localStorage` and are lost if the browser data is cleared. A production system would use a proper user authentication system (e.g., OAuth, sessions, JWT).
- **In-Memory Rate Limiting**: The current rate limiter uses an in-memory dictionary, which resets on server restart. A production system would use Redis or a persistent store.
- **Single Host Storage**: Chunks are stored on the local file system. An enterprise evolution would distribute chunks across cloud object stores (e.g. AWS S3, Google Cloud Storage, or MinIO) with replication.
- **Browser-Side vs Server-Side Encryption**: In this architecture, encryption occurs on the server stream before writing to disk. A zero-knowledge client would encrypt in the browser via Web Crypto API before transmitting.
