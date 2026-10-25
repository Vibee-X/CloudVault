# CloudVault — Static Documentation Website

This directory (`docs-site/`) contains the complete, self-contained static documentation and portfolio website for **CloudVault**.

The site presents the project architecture, cryptographic engineering, security model, automated test coverage, and deployment topology in a clean, modern dark navy and electric-blue interface consistent with the CloudVault application design.

---

## 📁 Files in this Directory

| File | Type | Description |
|------|------|-------------|
| `index.html` | HTML5 | The documentation webpage containing project background, features, interactive architecture tabs, SVG diagrams, security matrix, test results, and setup instructions. |
| `styles.css` | CSS3 | Complete stylesheet providing dark-mode tokens, glassmorphism, responsive grids, accessible contrast ratios, code formatting, and reduced-motion preferences. |
| `script.js` | Vanilla JS | Minimal, zero-dependency script for mobile menu toggling, architecture tab switching, code copy-to-clipboard, scrollspy navigation, and back-to-top scrolling. |
| `favicon.svg` | SVG | Self-contained vector favicon using CloudVault's shield, vault lock, and blue/cyan gradient visual identity. |
| `README.md` | Markdown | This documentation and preview guide. |

---

## 🚀 How to Preview Locally (Windows PowerShell)

The documentation site has **zero build dependencies**, requires **no Node.js or npm**, and can be previewed using Python's built-in HTTP server:

```powershell
# From the repository root:
python -m http.server 8000 --directory docs-site
```

Open your browser and navigate to:
```
http://127.0.0.1:8000
```

To stop the server, press `Ctrl + C` in PowerShell.

---

## 🔒 Architectural Independence & Safety Guarantees

1. **Decoupled from Flask API**: The documentation site does not make API requests, upload files, or communicate with the CloudVault backend.
2. **Zero Credentials or Secrets**: Contains no AWS account IDs, access keys, secret keys, bucket names, or private tokens.
3. **Relative Asset Links**: All links and resources use relative paths (`./styles.css`, `./script.js`, `./favicon.svg`), making it directly deployable to any web root or S3 origin path.
4. **Offline & Self-Contained**: Uses system font stacks and inline SVG diagrams; no external CDN calls or trackers that could fail offline.
5. **Educational Prototype Scope**: Prominently highlights that CloudVault is an academic demonstration and not a multi-user commercial SaaS.

---

## ☁️ Future Amazon S3 & CloudFront Deployment

When Milestone 4B is executed to deploy this documentation site to AWS:

### 1. Files to Upload to the Website Bucket
Only the following static assets should be uploaded to the root of the dedicated documentation S3 bucket:
- `index.html`
- `styles.css`
- `script.js`
- `favicon.svg`

*(Note: Do not upload `README.md` or git files to the public distribution).*

### 2. AWS Architecture Overview
```
[ User Browser ]
       │
       ▼ (HTTPS / TLS 1.3)
[ Amazon CloudFront CDN ]
       │
       ▼ (Origin Access Control - OAC)
[ Dedicated Private S3 Bucket ]
   ├── index.html
   ├── styles.css
   └── script.js
```

- **S3 Bucket Settings**: Created with **Block Public Access enabled** (100% private). Static Website Hosting is *disabled* because CloudFront accesses objects directly via REST API using Origin Access Control (OAC).
- **CloudFront Distribution**: Configured with OAC, Default Root Object set to `index.html`, and Viewer Protocol Policy set to `Redirect HTTP to HTTPS`.
- **Cache & Performance**: Enables gzip/brotli compression and edge caching with zero server runtime overhead.
