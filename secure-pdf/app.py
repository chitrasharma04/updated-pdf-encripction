# app.py — Main Flask application
# Secure PDF Encryption Platform
# All files are encrypted server-side using AES-256. Users never interact with keys.

import os
import uuid
import json
import tempfile
import secrets
from datetime import datetime
from pathlib import Path

from flask import (
    Flask, request, jsonify, render_template,
    send_file, abort, after_this_request
)
from werkzeug.utils import secure_filename
from werkzeug.exceptions import RequestEntityTooLarge

from utils.crypto import encrypt_file, decrypt_file, load_or_create_key

# ─── App Configuration ──────────────────────────────────────────────────────

app = Flask(__name__)

# Secret key for Flask sessions and CSRF
app.config['SECRET_KEY'] = secrets.token_hex(32)

# Max upload size: 50 MB
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024

# Directories
BASE_DIR       = Path(__file__).parent
UPLOAD_DIR     = BASE_DIR / 'uploads'        # Stores encrypted .enc files only
KEY_FILE       = BASE_DIR / '.server.key'    # Master AES-256 encryption key
METADATA_FILE  = BASE_DIR / 'uploads' / '.metadata.json'  # File registry

# Create upload directory if it doesn't exist
UPLOAD_DIR.mkdir(exist_ok=True)

# Load (or generate on first run) the server's master encryption key
ENCRYPTION_KEY = load_or_create_key(str(KEY_FILE))

# Only PDF files are accepted
ALLOWED_MIME_TYPES = {'application/pdf'}
ALLOWED_EXTENSIONS = {'.pdf'}


# ─── Helper Functions ────────────────────────────────────────────────────────

def load_metadata() -> dict:
    """Load the file registry (original names, sizes, timestamps, etc.)."""
    if METADATA_FILE.exists():
        with open(METADATA_FILE, 'r') as f:
            return json.load(f)
    return {}


def save_metadata(data: dict) -> None:
    """Persist the file registry to disk."""
    with open(METADATA_FILE, 'w') as f:
        json.dump(data, f, indent=2)


def is_valid_pdf(file_storage) -> bool:
    """
    Validate that the upload is truly a PDF:
    1. Check file extension
    2. Check MIME type from browser
    3. Read the first 4 bytes to verify the PDF magic bytes (%PDF)
    """
    # Check extension
    ext = Path(file_storage.filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        return False

    # Check MIME type
    if file_storage.content_type not in ALLOWED_MIME_TYPES:
        # Some browsers send 'application/octet-stream'; check magic bytes anyway
        pass

    # Check magic bytes — a real PDF starts with %PDF (hex: 25 50 44 46)
    header = file_storage.read(4)
    file_storage.seek(0)  # Reset stream position after peeking
    if header != b'%PDF':
        return False

    return True


def human_readable_size(size_bytes: int) -> str:
    """Convert byte count to a human-readable string like '2.4 MB'."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 ** 2:
        return f"{size_bytes / 1024:.1f} KB"
    else:
        return f"{size_bytes / (1024 ** 2):.1f} MB"


# ─── Routes ──────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    """Serve the main dashboard."""
    return render_template('index.html')


@app.route('/api/upload', methods=['POST'])
def upload_pdf():
    """
    Receive a PDF upload, validate it, encrypt it with AES-256,
    store the encrypted .enc file, and return metadata to the client.
    The original PDF is NEVER stored — only the encrypted version.
    """
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400

    file = request.files['file']

    if not file.filename:
        return jsonify({'error': 'No file selected'}), 400

    # ── Validation ──
    if not is_valid_pdf(file):
        return jsonify({'error': 'Only valid PDF files are accepted'}), 400

    original_filename = secure_filename(file.filename)
    original_size     = 0

    # ── Save to temp, then encrypt ──
    # We write the upload to a temp file first, then encrypt it into the
    # uploads/ directory. The temp file is deleted immediately after encryption.
    #
    # IMPORTANT: We close the NamedTemporaryFile BEFORE calling encrypt_file.
    # On Windows, a file that is still open cannot be read by another call,
    # causing a PermissionError and silently preventing the .enc from being saved.
    tmp_name = None
    try:
        # Step 1: Save upload to a temp file and immediately close it
        with tempfile.NamedTemporaryFile(delete=False, suffix='.pdf') as tmp:
            file.save(tmp)          # save directly into the file object (more reliable)
            tmp_name = tmp.name     # remember the path; file is closed when 'with' exits

        original_size = os.path.getsize(tmp_name)

        # Step 2: Generate output path for the encrypted file
        file_id      = str(uuid.uuid4())
        enc_filename = f"{file_id}.enc"
        enc_path     = UPLOAD_DIR / enc_filename

        # Step 3: Encrypt — temp file is fully closed now, safe to read on all platforms
        encrypt_file(tmp_name, str(enc_path), ENCRYPTION_KEY)

    except Exception as e:
        return jsonify({'error': f'Encryption failed: {str(e)}'}), 500
    finally:
        # Always clean up the plaintext temp file, whether encryption succeeded or not
        if tmp_name and os.path.exists(tmp_name):
            os.unlink(tmp_name)

    # ── Store metadata ──
    metadata = load_metadata()
    metadata[file_id] = {
        'id':               file_id,
        'original_name':    original_filename,
        'original_size':    original_size,
        'readable_size':    human_readable_size(original_size),
        'enc_filename':     enc_filename,
        'uploaded_at':      datetime.now().isoformat(),
        'uploaded_at_fmt':  datetime.now().strftime('%b %d, %Y at %I:%M %p'),
    }
    save_metadata(metadata)

    return jsonify({
        'success':       True,
        'id':            file_id,
        'original_name': original_filename,
        'readable_size': human_readable_size(original_size),
        'uploaded_at':   metadata[file_id]['uploaded_at_fmt'],
        'message':       'File encrypted and stored securely'
    }), 200


@app.route('/api/files', methods=['GET'])
def list_files():
    """Return the list of all encrypted files stored on the server."""
    metadata = load_metadata()
    files = list(metadata.values())
    # Sort newest first
    files.sort(key=lambda x: x['uploaded_at'], reverse=True)
    return jsonify({'files': files}), 200


@app.route('/api/download/<file_id>', methods=['GET'])
def download_file(file_id: str):
    """
    Decrypt the requested .enc file on-the-fly and stream the original PDF
    back to the user. The decrypted file is saved to a temp location,
    sent to the client, then immediately deleted — it never persists on disk.
    """
    # ── Validate file_id to prevent path traversal ──
    # UUID format check — reject anything that doesn't look like a UUID
    try:
        uuid.UUID(file_id)
    except ValueError:
        abort(400)

    metadata = load_metadata()
    if file_id not in metadata:
        abort(404)

    file_info    = metadata[file_id]
    enc_path     = UPLOAD_DIR / file_info['enc_filename']

    if not enc_path.exists():
        abort(404)

    # ── Decrypt to a temp file ──
    tmp_decrypted = tempfile.NamedTemporaryFile(delete=False, suffix='.pdf')
    tmp_decrypted.close()

    try:
        decrypt_file(str(enc_path), tmp_decrypted.name, ENCRYPTION_KEY)
    except Exception as e:
        os.unlink(tmp_decrypted.name)
        return jsonify({'error': f'Decryption failed: {str(e)}'}), 500

    # ── Register cleanup: delete temp file after response is sent ──
    @after_this_request
    def cleanup(response):
        try:
            if os.path.exists(tmp_decrypted.name):
                os.unlink(tmp_decrypted.name)
        except Exception:
            pass
        return response

    # ── Send the decrypted PDF ──
    return send_file(
        tmp_decrypted.name,
        mimetype='application/pdf',
        as_attachment=True,
        download_name=file_info['original_name']
    )


@app.route('/api/delete/<file_id>', methods=['DELETE'])
def delete_file(file_id: str):
    """Delete an encrypted file and its metadata."""
    try:
        uuid.UUID(file_id)
    except ValueError:
        abort(400)

    metadata = load_metadata()
    if file_id not in metadata:
        abort(404)

    file_info = metadata[file_id]
    enc_path  = UPLOAD_DIR / file_info['enc_filename']

    # Remove the encrypted file
    if enc_path.exists():
        os.unlink(enc_path)

    # Remove from metadata
    del metadata[file_id]
    save_metadata(metadata)

    return jsonify({'success': True, 'message': 'File deleted'}), 200


@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Return dashboard statistics."""
    metadata = load_metadata()
    total_files = len(metadata)
    total_bytes = sum(f['original_size'] for f in metadata.values())
    return jsonify({
        'total_files':  total_files,
        'total_size':   human_readable_size(total_bytes),
        'encryption':   'AES-256-CBC',
        'status':       'Secure'
    }), 200


# ─── Error Handlers ──────────────────────────────────────────────────────────

@app.errorhandler(RequestEntityTooLarge)
def too_large(e):
    return jsonify({'error': 'File exceeds the 50 MB size limit'}), 413

@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Resource not found'}), 404

@app.errorhandler(400)
def bad_request(e):
    return jsonify({'error': 'Bad request'}), 400


# ─── Entry Point ─────────────────────────────────────────────────────────────

if __name__ == '__main__':
    print("=" * 55)
    print("  🔐 Secure PDF Encryption Platform")
    print("=" * 55)
    print(f"  Upload directory : {UPLOAD_DIR}")
    print(f"  Encryption key   : {KEY_FILE} (auto-generated)")
    print(f"  Max upload size  : 50 MB")
    print(f"  Algorithm        : AES-256-CBC")
    print("=" * 55)
    print("  Visit: http://127.0.0.1:5000")
    print("=" * 55)
    app.run(debug=True, host='127.0.0.1', port=5000)
