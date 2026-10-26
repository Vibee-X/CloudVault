# CloudVault — Static Documentation Website Deployment

This document records the verified deployment configuration, architecture, and operational procedures for the **CloudVault** static documentation and portfolio website.

---

## 1. Deployment Overview

| Parameter | Value |
|---|---|
| **Project** | CloudVault — Secure Chunk-Encrypted Cloud File Storage |
| **Component** | Static Documentation &amp; Portfolio Website (`docs-site/`) |
| **Live HTTPS URL** | [https://d1wnvkorngeigk.cloudfront.net/](https://d1wnvkorngeigk.cloudfront.net/) |
| **CloudFront Distribution Name** | `cloudvault-docs-cdn` |
| **AWS Region** | `ap-south-1` (Asia Pacific — Mumbai) |
| **Origin Type** | Private Amazon S3 Bucket (Dedicated Documentation Origin) |
| **Origin Access** | CloudFront Origin Access Control (OAC) |
| **Status** | Live &amp; Verified |

---

## 2. Architecture &amp; Delivery Flow

The documentation website is hosted as a completely static site on AWS, using an Amazon CloudFront distribution to serve cached assets over HTTPS from a dedicated, private Amazon S3 bucket.

```
+------------------+
|   User Browser   |
+------------------+
         |
         | 1. HTTPS Request (port 443)
         v
+------------------------------------------------------+
|            Amazon CloudFront CDN Edge                |
|           (cloudvault-docs-cdn Distribution)         |
|                                                      |
|  * Global edge caching                               |
|  * Enforced TLS / HTTPS (HTTP 301 Redirect)          |
|  * Default root object: index.html                   |
|  * Compression: Gzip & Brotli                        |
+------------------------------------------------------+
         |
         | 2. Private REST API Request with SigV4
         |    (Origin Access Control - OAC)
         v
+------------------------------------------------------+
|             Amazon S3 (Private Bucket)               |
|             Region: ap-south-1 (Mumbai)              |
|                                                      |
|  * S3 Block Public Access: Enabled (all 4 settings)  |
|  * Static Website Hosting: Disabled (Private API)    |
|  * Bucket Policy: Read-only for CloudFront OAC       |
|                                                      |
|  Deployed Assets:                                    |
|   ├── index.html                                     |
|   ├── styles.css                                     |
|   ├── script.js                                      |
|   └── favicon.svg                                    |
+------------------------------------------------------+
```

---

## 3. Storage Bucket Separation (Critical Architecture Decision)

CloudVault maintains a strict separation of concerns between its static documentation and its application data:

1. **Dedicated Documentation Website Bucket**:
   - Stores only static public web assets: `index.html`, `styles.css`, `script.js`, and `favicon.svg`.
   - Accessible solely via the Amazon CloudFront distribution through Origin Access Control (OAC).
   - Contains no user data, manifests, encrypted chunks, or application logs.

2. **Encrypted File-Storage Bucket (CloudVault Application)**:
   - Completely separate S3 bucket configured for the Python/Flask application (`CLOUDVAULT_STORAGE_BACKEND=s3`).
   - Stores encrypted chunks (`cloudvault/chunks/<file_id>/<chunk_index>.enc`) and cryptographic metadata manifests (`cloudvault/metadata/<file_id>.json`).
   - Accessed exclusively by the backend Flask server via authenticated AWS SDK (`boto3`) calls using least-privilege IAM credentials.
   - **Never connected to CloudFront** and never directly exposed to web browsers or documentation visitors.

---

## 4. CloudFront &amp; S3 Deployment Settings

- **S3 Origin &amp; Private Access**: The documentation S3 bucket is configured with all four **Block Public Access** settings turned ON. Standard S3 static website hosting is disabled; CloudFront accesses objects through S3 REST endpoints using **Origin Access Control (OAC)** signed with AWS Signature Version 4 (SigV4).
- **Default Root Object**: Set to `index.html`, ensuring requests to `https://d1wnvkorngeigk.cloudfront.net/` serve the homepage directly.
- **Viewer Protocol Policy**: Set to `Redirect HTTP to HTTPS`. Any unencrypted HTTP request is automatically upgraded to HTTPS via a `301 Moved Permanently` redirect.
- **SSL / TLS Termination**: Terminated at the CloudFront edge using the default CloudFront SSL/TLS certificate for `*.cloudfront.net`.
- **AWS WAF**: Web Application Firewall (WAF) was **not enabled** for this static documentation distribution to prevent unnecessary complexity and operational costs for an academic portfolio site.
- **Custom Domains**: No custom DNS records (e.g., Route 53) are configured. The distribution is accessed through the default CloudFront domain name.

---

## 5. Deployed Files &amp; Responsibilities

| File | Format | Purpose |
|---|---|---|
| `index.html` | HTML5 | Main documentation page: project background, features, interactive architecture tabs, SVG flow diagrams, threat analysis table, test results, and PowerShell setup guide. |
| `styles.css` | CSS3 | Dark navy (`#0a0e17`) and electric-blue (`#3b82f6` / `#06b6d4`) visual identity, responsive layouts, glassmorphism, accessible contrast, code formatting, and reduced-motion support. |
| `script.js` | Vanilla JS | Client-side interaction: mobile navigation toggle, architecture tab switching, copy-to-clipboard functionality, and active nav scrollspy. Zero external dependencies, no API calls. |
| `favicon.svg` | SVG | Vector brand icon depicting the CloudVault shield and vault lock with a blue/cyan gradient. |

---

## 6. Verification Results

Manual and automated verification of the live deployment yielded the following results:

1. **HTTP to HTTPS Redirection (Verified)**:
   - Request to `http://d1wnvkorngeigk.cloudfront.net/`
   - Response: `HTTP/1.1 301 Moved Permanently`
   - Header: `Location: https://d1wnvkorngeigk.cloudfront.net/`
   - Confirms that unencrypted HTTP requests are automatically redirected to secure HTTPS.

2. **Asset Delivery over HTTPS (Verified)**:
   - `https://d1wnvkorngeigk.cloudfront.net/` &rarr; `HTTP 200 OK` (`text/html`)
   - `https://d1wnvkorngeigk.cloudfront.net/styles.css` &rarr; `HTTP 200 OK` (`text/css`)
   - `https://d1wnvkorngeigk.cloudfront.net/script.js` &rarr; `HTTP 200 OK` (`text/javascript`)
   - `https://d1wnvkorngeigk.cloudfront.net/favicon.svg` &rarr; `HTTP 200 OK` (`image/svg+xml`)

3. **Client-Side Interactivity (Verified)**:
   - Mobile navigation menu expands, collapses, and responds to click-outside events.
   - Architecture tabs ("Upload Flow", "Download Flow", "Storage Topology", "Manifest Schema") switch views cleanly.
   - Code snippet copy buttons copy command strings and display transient "Copied!" feedback.
   - Zero console errors; zero 404s for favicon or assets.

4. **S3 Bucket Privacy (Verified)**:
   - Direct, unauthenticated HTTP requests to the underlying S3 bucket object URLs were checked and rejected (`HTTP 403 Forbidden`).
   - S3 Block Public Access remains fully active; public access is denied except when routed through the authenticated CloudFront distribution via OAC.

---

## 7. Website Maintenance &amp; Update Workflow

If static site content or styling is modified in the repository, use the following procedure to update the live website:

### Step 1: Upload Updated Files to the Documentation Bucket
Upload the updated files from the local `docs-site/` folder to the dedicated documentation S3 bucket using the AWS CLI or AWS Management Console:

```powershell
# Upload static website assets to the documentation bucket
aws s3 sync docs-site/ s3://<DOCS_WEBSITE_BUCKET_NAME>/ --exclude "README.md" --exclude "DEPLOYMENT.md"
```

### Step 2: Create a CloudFront Cache Invalidation
CloudFront caches edge objects according to origin cache headers. To ensure immediate global delivery of updated files without waiting for cache expiration:

```powershell
# Create an edge cache invalidation
aws cloudfront create-invalidation --distribution-id <DISTRIBUTION_ID> --paths "/*"
```

---

## 8. Cost &amp; Operational Considerations

- **AWS Free Tier Coverage**: New AWS accounts receive 1 TB of CloudFront data transfer out and 10,000,000 HTTP/HTTPS requests per month, alongside 5 GB of standard S3 storage and 20,000 GET requests for 12 months.
- **Pay-As-You-Go Billing**: Static website hosting with S3 and CloudFront incurs minimal operational charges, but it is **not guaranteed to be permanently free**. Beyond free-tier allowances, charges apply for S3 storage ($0.023/GB/month), S3 GET requests ($0.0004 per 1,000), CloudFront data transfer out ($0.085/GB in ap-south-1), and CloudFront invalidation paths beyond the first 1,000 free paths per month.
- **Resource Cleanup**: When the evaluation period ends or resources are no longer required, the documentation S3 bucket, CloudFront distribution, and application storage bucket should be decommissioned to prevent unexpected billing.

---

## 9. Security Limitations &amp; Educational Scope

1. **Decoupled from Backend API**: This static documentation website is entirely static and independent of the CloudVault Flask application. It **does not** provide file upload, chunking, encryption, or download API functionality.
2. **API Isolation**: Amazon CloudFront does **not** deliver or proxy the Flask application API. The Flask backend runs independently as a Python service (`app.py`), either locally or on a separate cloud host.
3. **No WAF / Rate Limiting on Docs**: AWS WAF is not enabled for this distribution. Static assets rely on CloudFront's native DDoS mitigation via AWS Shield Standard.
4. **No Secrets or Credentials**: Neither AWS account IDs, IAM access keys, secret keys, passwords, nor management tokens are stored within the static website files or documentation.
5. **Educational Prototype Statement**: CloudVault is a college mini-project built for educational review and cryptographic demonstration. It is not an enterprise multi-user SaaS platform.
