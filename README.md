# CloudVault 🔐
### Encrypted file storage for local disk and Amazon S3

CloudVault is a Flask application that encrypts files in 1 MiB chunks before storing them on disk or in Amazon S3. Each file uses a password-derived key. On download, CloudVault authenticates each chunk with AES-256-GCM and checks the reconstructed file against its original SHA-256 digest.

Run the app on a trusted machine. The Flask server receives your password and file contents, and the app has no user accounts.

---

## 🌟 Key Features

1. **Chunked Storage (1 MiB Blocks)**: Large files are sliced into 1 MiB (1,048,576 bytes) chunks to support scalable storage and low-memory streaming.
2. **AES-256-GCM Authenticated Encryption**: Every chunk is encrypted with AES-256-GCM using an authenticated 128-bit tag and a unique, cryptographically random 96-bit nonce per chunk.
3. **Scrypt Key Derivation**: High-entropy 256-bit AES keys are derived from user passwords using a unique 128-bit random salt per file.
4. **Dual Storage Backends (Local Filesystem & Amazon S3)**: Clean storage abstraction allowing the exact same application to store encrypted data on the local filesystem (default) or in an Amazon S3 bucket.
5. **Zero-Plaintext Storage Policy**: Uploaded plaintext files are never written to disk or uploaded to S3. Only encrypted `.enc` chunk files and a small JSON metadata manifest are stored.
6. **No Password or Key Storage**: The server uses passwords and derived keys in memory during processing and does not save them to disk or S3.
7. **SHA-256 End-to-End Integrity Verification**: Computes the original file's SHA-256 hash before encryption and verifies that the reconstructed file matches byte-for-byte upon decryption.
8. **Safe Failure Handling & Rollback**: Gracefully rejects wrong passwords, corrupted chunks, bit flips, invalid identifiers, and path traversal attempts. Automatically cleans up orphan chunks on upload failures.
9. **Interactive Cryptography Inspector**: Use the dashboard to inspect per-file salts, Scrypt parameters, nonces, chunk sizes, and chunk hashes.
10. **Per-File Management Tokens**: Cryptographically random 256-bit tokens authorize metadata inspection and file deletion — without a full login system.
11. **Download Rate Limiting**: Brute-force password guessing is throttled (5 failed attempts per minute per client IP + file ID), returning HTTP 429.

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
       │     ├─► Chunk 0 ──► Random 12B Nonce ──► AES-256-GCM ──► [Storage Backend]
       │     ├─► Chunk 1 ──► Random 12B Nonce ──► AES-256-GCM ──► [Storage Backend]
       │     └─► Chunk N ──► Random 12B Nonce ──► AES-256-GCM ──► [Storage Backend]
       │
       ├─► Generate 256-bit Management Token (returned to client once; SHA-256 hash stored)
       └─► Save JSON Manifest (File ID, Salt, Nonces, Hashes, Chunk Info, Token Hash)
             ──► [Storage Backend]
             (NOTE: Passphrase, Key & Raw Token are discarded from memory immediately)

              ┌──────────────────────────────────────────────┐
              │              STORAGE BACKENDS                │
              ├──────────────────────┬───────────────────────┤
              │ Local Filesystem     │ Amazon S3             │
              ├──────────────────────┼───────────────────────┤
              │ storage/chunks/      │ s3://<bucket>/        │
              │   <id>_0.enc         │   cloudvault/chunks/  │
              │   <id>_1.enc         │     <id>/0.enc        │
              │ storage/metadata/    │     <id>/1.enc        │
              │   <id>.json          │   cloudvault/metadata/│
              │                      │     <id>.json         │
              └──────────────────────┴───────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│                    DECRYPTION & DOWNLOAD                    │
└─────────────────────────────────────────────────────────────┘
 [File ID] + [Passphrase]
       │
       ├─► Check Rate Limit (max 5 failures / minute / IP+file)
       ├─► Fetch Manifest from Active Backend & Retrieve Salt
       ├─► Scrypt KDF(Passphrase, Salt) ──► Re-derive 256-bit AES Key
       │
       ├─► Fetch each chunk in order (0 to N-1) from Active Backend
       │     │
       │     └─► AES-256-GCM Decrypt (Nonce + Ciphertext + Tag + Canonical AAD)
       │           ├─► If tag check fails ──► 401 Unauthorized (Wrong Password/Tampered)
       │           └─► If tag check passes ──► Plaintext Chunk Bytes
       │
       ├─► Assemble chunks into complete byte stream in memory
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
├── storage_backends.py     # Clean storage abstraction: LocalStorageBackend and S3StorageBackend
├── storage_service.py      # Chunk splitting, manifest persistence, management tokens, reconstruction
├── requirements.txt        # Flask, cryptography, pytest, boto3 dependencies
├── .env.example            # Environment configuration template
├── .gitignore              # Ignores venv, caches, storage/, credentials, and environment files
├── README.md               # Project documentation and usage instructions
├── templates/
│   └── index.html          # Responsive single-page dashboard UI
├── static/
│   ├── style.css           # Modern dark-theme glassmorphism CSS
│   └── app.js              # Vanilla JS: upload, modals, token storage, safe DOM rendering
└── tests/
    ├── __init__.py
    ├── test_crypto.py      # Unit tests for key derivation, nonces, tamper detection
    ├── test_storage.py     # Unit tests for chunking, tokens, empty files, directory safety
    ├── test_s3_storage.py  # Unit & integration tests for Amazon S3 backend (using FakeS3Client)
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
All **82 offline unit and integration tests** will execute and pass without requiring AWS credentials or network connectivity:
- Scrypt key derivation determinism & uniqueness
- AES-256-GCM chunk encryption & decryption with Associated Data (AAD)
- Unique nonce generation per chunk
- Wrong password rejection (raises `InvalidPasswordOrDataError` / 401 Unauthorized)
- Bit-flip tamper detection on ciphertext and tags
- Handling 0-byte empty files and multi-chunk files (> 1 MiB)
- Strict verification that **zero plaintext copies exist on disk or in S3**
- Path traversal defense & input sanitization
- Management token generation, validation, and fail-closed legacy handling
- Download rate limiting (HTTP 429 after 5 failed attempts per minute)
- Safe transmission of tokens via request headers and request body
- S3 chunk upload/retrieval, manifest persistence, and pagination with `ContinuationToken`
- S3 partial upload cleanup on mid-stream failures
- S3 end-to-end Flask integration test

---

## 💻 Running the Application

### Option A: Local Mode (Default — No AWS Account Needed)

By default, CloudVault uses the local filesystem backend. No environment variables are required:

```powershell
python app.py
```
Open your browser and navigate to:
```
http://127.0.0.1:5000
```
Encrypted chunks are stored in `storage/chunks/` and manifests in `storage/metadata/`.

---

### Option B: Amazon S3 Storage Mode

To store encrypted chunks and manifests in an Amazon S3 bucket, set the environment variables in PowerShell before launching:

```powershell
# 1. Select the S3 storage backend
$env:CLOUDVAULT_STORAGE_BACKEND = "s3"

# 2. Specify your S3 bucket name (required in S3 mode)
$env:AWS_S3_BUCKET = "my-secure-cloudvault-bucket"

# 3. (Optional) Set AWS region and S3 object prefix
$env:AWS_REGION = "us-east-1"
$env:CLOUDVAULT_S3_PREFIX = "cloudvault/"

# 4. Launch the application
python app.py
```

> [!WARNING]
> If `CLOUDVAULT_STORAGE_BACKEND=s3` is set but `AWS_S3_BUCKET` is missing or empty, CloudVault will fail immediately on startup with `StorageConfigurationError`. It will **never silently fall back** to local storage, preventing false assumptions about where your data is stored.

---

## ☁️ Amazon S3 Setup Guide

To use Amazon S3 with CloudVault, follow these security best practices in the AWS Management Console:

### 1. Create a Private S3 Bucket Manually
1. Open the [Amazon S3 Console](https://console.aws.amazon.com/s3/).
2. Click **Create bucket**.
3. Choose a globally unique bucket name (e.g., `your-unique-cloudvault-bucket`).
4. Select your preferred AWS Region (e.g., `us-east-1`).
5. **Enable all four "Block Public Access" settings**:
   - ☑️ *Block public access to buckets and objects granted through new access control lists (ACLs)*
   - ☑️ *Block public access to buckets and objects granted through any access control lists (ACLs)*
   - ☑️ *Block public access to buckets and objects granted through new public bucket or access point policies*
   - ☑️ *Block public and cross-account access to buckets and objects through any public bucket or access point policies*
6. Keep **Bucket Versioning** disabled (or enabled if you wish to track manifest history).
7. Keep **Default Encryption** enabled (Amazon S3-managed keys `SSE-S3` or `SSE-KMS`).
   > CloudVault's AES-256-GCM encryption is applied **before** transmission, giving you client-side envelope protection in addition to S3 server-side encryption.
8. Click **Create bucket**.

---

### 2. Configure AWS Credentials Securely

CloudVault uses Boto3's standard credential provider chain. **Never hardcode AWS credentials in code or Git.**

Choose one of these secure methods:

#### Method 1: AWS CLI Profile (Recommended for Development)
Run the AWS CLI configuration command:
```powershell
aws configure
```
Enter your AWS Access Key ID, Secret Access Key, default region (e.g., `us-east-1`), and output format (`json`). Boto3 will automatically discover these credentials from `~/.aws/credentials`.

#### Method 2: Environment Variables
Set the standard AWS credential environment variables in your active terminal:
```powershell
$env:AWS_ACCESS_KEY_ID = "<your-access-key-id>"
$env:AWS_SECRET_ACCESS_KEY = "<your-secret-access-key>"
$env:AWS_DEFAULT_REGION = "us-east-1"
```

#### Method 3: IAM Role (Recommended for EC2 / Production)
When deployed on an AWS EC2 instance, ECS container, or Lambda function, attach an IAM role to the instance profile. Boto3 retrieves temporary, rotating credentials automatically through the AWS Instance Metadata Service (IMDS).

---

### 3. Minimal IAM Least-Privilege Policy

Create an IAM user or role with permissions restricted strictly to the configured bucket and application prefix. Do not grant full administrative access.

Attach this policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowCloudVaultPrefixObjectActions",
      "Effect": "Allow",
      "Action": [
        "s3:PutObject",
        "s3:GetObject",
        "s3:DeleteObject"
      ],
      "Resource": "arn:aws:s3:::my-secure-cloudvault-bucket/cloudvault/*"
    },
    {
      "Sid": "AllowCloudVaultPrefixListing",
      "Effect": "Allow",
      "Action": [
        "s3:ListBucket"
      ],
      "Resource": "arn:aws:s3:::my-secure-cloudvault-bucket",
      "Condition": {
        "StringLike": {
          "s3:prefix": [
            "cloudvault/*",
            "cloudvault"
          ]
        }
      }
    }
  ]
}
```

---

### 4. Verifying Encrypted Objects in S3

After uploading a file via CloudVault with S3 mode enabled:
1. Open the [Amazon S3 Console](https://console.aws.amazon.com/s3/) and navigate to your bucket.
2. Under `cloudvault/chunks/<file_id>/`, you will see:
   - `0.enc`
   - `1.enc` (for multi-chunk files)
3. Under `cloudvault/metadata/`, you will see:
   - `<file_id>.json`
4. Inspecting any `.enc` object will reveal high-entropy encrypted ciphertext. No plaintext or passwords are ever stored.

Alternatively, verify using the AWS CLI:
```powershell
aws s3 ls s3://my-secure-cloudvault-bucket/cloudvault/ --recursive
```

---

### 5. AWS costs

S3 storage, requests, and data transfer can incur charges. Check pricing for your region and remove test objects when you finish.

---

## 🔑 Management Tokens

CloudVault uses **per-file management tokens** to authorize metadata inspection and file deletion without requiring a user registration system.

### How It Works

1. **On Upload**: The server generates a cryptographically random 256-bit token (`os.urandom(32).hex()`) and returns it in the upload response. Only the SHA-256 hash of this token is stored in the manifest — the raw token is never persisted on the server or in S3.

2. **Browser Storage**: The JavaScript frontend stores each file's management token in `localStorage` under the key `cloudvault_token_<file_id>`. This means tokens persist across page reloads on that specific browser.

3. **Authorization Enforcement**:
   - `POST /api/files` or `GET /api/files` — requires tokens in the JSON request body (`{"tokens": [...]}`) or `X-Management-Token` header. Returns only files for which a valid token is provided. Returns an empty list if no tokens are sent.
   - `GET /api/files/<file_id>` — requires a valid token for that specific file via the `X-Management-Token` request header. Returns 401 if missing, 403 if invalid. URL query parameters are explicitly rejected to prevent token leakage in server access logs or browser history.
   - `DELETE /api/files/<file_id>` — requires a valid token via `X-Management-Token` header. Returns 401 if missing, 403 if invalid.
   - `POST /api/download/<file_id>` — does **not** require a management token; the encryption passphrase is the authorization.

4. **Fail-Closed for Legacy Files**: Files created without a `management_token_hash` in their manifest cannot be inspected or deleted through the API.

5. **Constant-Time Comparison**: Token hashes are compared using `hmac.compare_digest()` to prevent timing side-channel attacks.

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

## ⚙️ Configuration Reference

| Setting | Default | Description |
|---------|---------|-------------|
| `CLOUDVAULT_STORAGE_BACKEND` | `local` | Storage backend to use: `local` or `s3`. |
| `STORAGE_BASE_DIR` | `storage` | Local directory for encrypted chunks and metadata (used in local mode). |
| `AWS_S3_BUCKET` | *(None)* | S3 bucket name (**required** when `CLOUDVAULT_STORAGE_BACKEND=s3`). |
| `AWS_REGION` | `us-east-1` | AWS region for S3 operations. |
| `CLOUDVAULT_S3_PREFIX` | `cloudvault/` | S3 object key prefix for chunks and metadata. |
| `FLASK_DEBUG` | `False` | Debug mode is **off by default** for security. Set to `true` in development only. |
| `FLASK_SECRET_KEY` | Random per process | Set a private, stable signing key when sharing sessions across workers. |
| `MAX_CONTENT_LENGTH` | `52428800` (50 MiB) | Maximum upload size. |
| `PORT` | `5000` | Server port. |

---

## Try a round trip

1. Open `http://127.0.0.1:5000` and upload a disposable file larger than 1 MiB so you can see multiple chunks.
2. Choose a unique passphrase and select **Encrypt & Store in Vault**. Keep the passphrase for the download.
3. In the same browser, select **Inspect** to review the salt, Scrypt settings, chunk nonces, and file digest.
4. Try downloading with an incorrect passphrase. The server should reject the request with HTTP 401.
5. Download with the original passphrase and compare the two files using `Get-FileHash` in PowerShell.
6. Delete the test file from the dashboard while the browser still has its management token.

## Security considerations and limitations

- **Client-to-Server Transport**: In a production deployment, **TLS/HTTPS is mandatory** to protect passwords in transit between browser and server. When running locally via `http://127.0.0.1:5000`, passwords travel over the local loopback interface.
- **Management Token Scope**: Tokens are stored in browser `localStorage`. If browser cache is cleared, UI management access is lost. A production application would integrate a multi-user authentication system (OAuth 2.0 / OIDC / sessions).
- **In-Memory Rate Limiting**: The download rate limiter uses an in-memory dictionary which resets on server restart. A production system would use a distributed store such as Redis.
- **Server-Side vs Browser-Side Encryption**: In this architecture, encryption occurs on the backend before writing to disk or S3. A zero-knowledge architecture would perform encryption inside the browser via Web Crypto API before transmitting.
