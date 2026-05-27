# 🔐 VaultPDF — Secure PDF Encryption Platform

A production-ready web app that silently encrypts every uploaded PDF with **AES-256-CBC** on the server.  
Users never see a password prompt. Files are stored exclusively as encrypted `.enc` blobs.

---

## 📁 Project Structure

```
secure-pdf/
├── app.py                  # Flask routes & main application
├── decrypt_tool.py         # ← NEW: standalone CLI decryption utility
├── requirements.txt        # Python dependencies
├── .gitignore              # Excludes key file and uploads
│
├── utils/
│   ├── __init__.py
│   └── crypto.py           # AES-256 encrypt/decrypt + PKCS7 helpers
│
├── templates/
│   └── index.html          # Dashboard UI
│
├── static/
│   ├── style.css           # Premium dark UI styles
│   └── script.js           # Frontend drag-drop, upload, download
│
└── uploads/                # Created automatically (encrypted .enc files only)
```

---

## 🚀 Quick Start (Web App)

### 1. Create a virtual environment (recommended)
```bash
python -m venv venv
source venv/bin/activate        # macOS / Linux
venv\Scripts\activate           # Windows
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Run the server
```bash
python app.py
```

### 4. Open your browser
```
http://127.0.0.1:5000
```

On first run the server auto-generates a random 256-bit key at `.server.key`.  
All uploads are encrypted with this key and stored as `.enc` files in `uploads/`.

---

## 🔓 Standalone Decryption (decrypt_tool.py)

Convert any `.enc` file back to its original PDF **without running the web server**.

### Single file
```bash
# Uses .server.key in the project root automatically
python decrypt_tool.py uploads/abc-1234.enc

# Specify a custom output path
python decrypt_tool.py uploads/abc-1234.enc ~/Desktop/recovered.pdf

# Use a different key file
python decrypt_tool.py uploads/abc-1234.enc --key-file /path/to/.server.key

# Use a raw hex key (64 hex chars = 32 bytes)
python decrypt_tool.py uploads/abc-1234.enc --key-hex 00aabb...ccdd
```

### Batch decrypt — all .enc files in a folder
```bash
python decrypt_tool.py --batch uploads/ --out-dir recovered/
```

**Example output:**
```
  🔐 VaultPDF Decryption Tool
  Key source : .server.key
  Mode       : single file
  Input      : uploads/3f7a2b1c-....enc
  Output     : document.pdf

  ✓  Decryption successful — 248.3 KB written to:
     /home/user/project/document.pdf
```

---

## 🔒 How Encryption Works

```
Upload Flow:
PDF → [server receives] → tempfile → AES-256-CBC encrypt → .enc file stored → tempfile deleted

Download Flow:
.enc file → AES-256-CBC decrypt → tempfile PDF → sent to browser → tempfile deleted
```

### .enc File Format
```
[ 16 bytes: random IV         ]
[  8 bytes: original file size ]  ← little-endian uint64
[  N bytes: encrypted PDF data ]  ← zero-padded to 16-byte AES block boundary
```

- **IV is unique for every file** — encrypting the same PDF twice produces completely different output
- **Original file size is stored** so decryption trims padding exactly without PKCS7 ambiguity
- **No plaintext ever persists on disk** — temp files are deleted immediately after use

---

## 🛡️ Security Features

| Feature | Implementation |
|---------|---------------|
| Encryption | AES-256-CBC |
| IV | Unique random 16 bytes per file |
| Key storage | `.server.key` (chmod 600) |
| File storage | Only `.enc` encrypted files |
| Path traversal | UUID validation on all file IDs |
| Input validation | MIME type + magic bytes (`%PDF`) check |
| File size limit | 50 MB enforced server-side |
| Random filenames | UUID v4 for all stored files |
| Temp file cleanup | Deleted immediately after encrypt/decrypt |
| PKCS7 helpers | `pkcs7_pad` / `pkcs7_unpad` in `utils/crypto.py` |

---

## ⚙️ Configuration

| Setting | Default | Location |
|---------|---------|----------|
| Max upload size | 50 MB | `app.py` → `MAX_CONTENT_LENGTH` |
| Upload directory | `./uploads/` | `app.py` → `UPLOAD_DIR` |
| Key file path | `./.server.key` | `app.py` → `KEY_FILE` |
| Host / Port | `127.0.0.1:5000` | `app.py` → `app.run(...)` |

---

## 🏭 Production Deployment Notes

1. **Key management**: Move the server key to an environment variable or secrets manager:
   ```python
   import os, base64
   ENCRYPTION_KEY = base64.b64decode(os.environ['VAULT_ENCRYPTION_KEY'])
   ```

2. **HTTPS**: Always run behind HTTPS in production (nginx + Let's Encrypt).

3. **Debug mode**: Set `debug=False` and use a proper WSGI server:
   ```bash
   gunicorn -w 4 app:app
   ```

4. **Flask secret key**: Set via environment variable:
   ```python
   app.config['SECRET_KEY'] = os.environ['FLASK_SECRET_KEY']
   ```

---

## 📦 Dependencies

```
Flask>=3.0          # Web framework
cryptography>=42.0  # AES-256 via hazmat primitives
Werkzeug>=3.0       # Secure filename sanitization
```
