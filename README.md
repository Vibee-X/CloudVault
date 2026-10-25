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
       └─► Save JSON Manifest (File ID, Salt, Nonces, Hashes, Chunk Info)
             ──► storage/metadata/<id>_manifest.json
             (NOTE: Passphrase & Key are discarded from memory immediately)

┌─────────────────────────────────────────────────────────────┐
│                    DECRYPTION & DOWNLOAD                    │
└─────────────────────────────────────────────────────────────┘
 [File ID] + [Passphrase]
       │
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
├── app.py                  # Flask routes, API endpoints, error handling
├── crypto_service.py       # Scrypt KDF, AES-256-GCM chunk encryption/decryption, SHA-256
├── storage_service.py      # Chunk splitting, manifest persistence, reconstruction
├── requirements.txt        # Flask, cryptography, pytest dependencies
├── .env.example            # Environment configuration template
├── .gitignore              # Ignores venv, caches, storage/, and environment files
├── README.md               # Project documentation and demo instructions
├── templates/
│   └── index.html          # Responsive single-page dashboard UI
├── static/
│   ├── style.css           # Modern dark-theme glassmorphism CSS
│   └── app.js              # Vanilla JS: upload progress, modals, live inspection
└── tests/
    ├── __init__.py
    ├── test_crypto.py      # Unit tests for key derivation, nonces, tamper detection
    ├── test_storage.py     # Unit tests for chunking, empty files, directory safety
    └── test_app.py         # Integration tests for Flask endpoints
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
All 30 unit and integration tests will execute and pass:
- Scrypt key derivation determinism & uniqueness
- AES-256-GCM chunk encryption & decryption
- Unique nonce generation per chunk
- Wrong password rejection (raises `InvalidPasswordOrDataError` / 401 Unauthorized)
- Bit-flip tamper detection on ciphertext and tags
- Handling 0-byte empty files and multi-chunk files (> 1 MiB)
- Strict verification that **zero plaintext copies exist on disk**
- Path traversal defense & input sanitization

### 5. Launch the Application
```powershell
python app.py
```
Open your browser and navigate to:
```
http://127.0.0.1:5000
```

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
4. Check `storage/metadata/`: Open the JSON manifest. Point out the unique random salt, Scrypt parameters, chunk nonces, and SHA-256 checksums. Show that **no password or key is stored**.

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

### Step 5: Demonstrate Successful Decryption & Integrity Verification
1. Re-open the Download modal and enter the correct password `CollegeDemoPass2026!`.
2. Show the evaluator the green **Integrity Verified: SHA-256 Matched!** confirmation.
3. Open the downloaded file to prove it is 100% identical to the original.

### Step 6: Demonstrate Tamper Detection (Bonus Viva Point!)
1. Open `storage/chunks/` and open one of the `.enc` files in a hex editor or Python script.
2. Flip a single bit or change one byte in the ciphertext.
3. Try downloading the file with the correct password.
4. The server detects that the GCM authentication tag does not match the modified data, aborts immediately, and returns an authentication failure, preventing tampered data from being reconstructed!

---

## ⚖️ Realistic Security Considerations & Limitations

> [!NOTE]
> In an academic demonstration, acknowledging limitations shows deep engineering maturity.

- **Demo vs. Enterprise Scope**: This project is designed for local demonstration without external cloud providers or database engines.
- **Client-to-Server Transport**: In a production deployment, TLS/HTTPS is mandatory to protect passwords in transit between browser and server.
- **Brute-Force & Rate Limiting**: While Scrypt is computationally intensive and memory-hard (deterring GPU cracking), a production system would enforce account lockouts or rate limiting (e.g. Flask-Limiter).
- **Single Host Storage**: Chunks are stored on the local file system. An enterprise evolution would distribute chunks across cloud object stores (e.g. AWS S3, Google Cloud Storage, or MinIO) with replication.
- **Browser-Side vs Server-Side Encryption**: In this architecture, encryption occurs on the server stream before writing to disk. A zero-knowledge client would encrypt in the browser via Web Crypto API before transmitting.
