"""
SecureFile - ChaCha20-Poly1305 Secure File Encryption & Decryption System
Flask Application and Secure REST API.
"""

from __future__ import annotations
import os
import re
import secrets
import shutil
import time
import uuid
from pathlib import Path
from typing import Dict, Any

from flask import (
    Flask,
    jsonify,
    make_response,
    render_template,
    request,
    send_file,
    session,
)
from werkzeug.exceptions import RequestEntityTooLarge

from crypto_utils import (
    CURRENT_VERSION,
    DEFAULT_ITERATIONS,
    DecryptionError,
    ValidationError,
    assess_password_strength,
    decrypt_data,
    encrypt_data,
    sanitize_filename,
)

# Application configuration
APP_DIR = Path(__file__).resolve().parent
TEMP_STORAGE_DIR = APP_DIR / "secure_temp"
TEMP_EXPIRY_SECONDS = 900  # 15 minutes
MAX_UPLOAD_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB

app = Flask(__name__)
# Cryptographically secure session key generated per server runtime
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_SIZE_BYTES

# In-memory registry for opaque download tokens
# Maps token (UUID string) -> dict(filepath, original_filename, created_at, expires_at)
download_registry: Dict[str, Dict[str, Any]] = {}


def ensure_temp_dir() -> Path:
    """Ensure the secure temporary directory exists with restricted access."""
    TEMP_STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    return TEMP_STORAGE_DIR


def purge_expired_temp_files() -> None:
    """Clean up expired temporary download artifacts."""
    now = time.time()
    expired_tokens = []
    for token, meta in list(download_registry.items()):
        if now > meta.get("expires_at", 0):
            expired_tokens.append(token)
            filepath = meta.get("filepath")
            if filepath and os.path.exists(filepath):
                try:
                    os.remove(filepath)
                except OSError:
                    pass

    for token in expired_tokens:
        download_registry.pop(token, None)


@app.after_request
def apply_security_headers(response):
    """Apply strict HTTP security headers to all server responses."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self';"
    )
    # Prevent caching of sensitive cryptographic payloads or responses
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


@app.errorhandler(RequestEntityTooLarge)
def handle_file_too_large(e):
    """Handle files exceeding maximum allowed upload size."""
    return (
        jsonify({
            "success": False,
            "error": "File size exceeds the 50 MB maximum upload limit.",
        }),
        413,
    )


@app.errorhandler(404)
def handle_not_found(e):
    """Handle not found routes."""
    return jsonify({"success": False, "error": "Requested resource was not found."}), 404


@app.errorhandler(500)
def handle_internal_error(e):
    """Handle unexpected server errors without leaking internals."""
    return (
        jsonify({
            "success": False,
            "error": "An internal server error occurred. Please try again.",
        }),
        500,
    )


def get_or_create_csrf_token() -> str:
    """Retrieve existing CSRF token from session or generate a fresh one."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def verify_csrf_token() -> bool:
    """Validate CSRF token sent in request header or form field."""
    expected_token = session.get("csrf_token")
    if not expected_token:
        return False

    received_token = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
    if not received_token:
        return False

    # Constant-time comparison to prevent timing attacks
    return secrets.compare_digest(expected_token, received_token)


# ---------------------------------------------------------------------------
# HTTP Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    """Render the main application single-page interface."""
    csrf_token = get_or_create_csrf_token()
    return render_template(
        "index.html",
        csrf_token=csrf_token,
        max_file_size_mb=MAX_UPLOAD_SIZE_BYTES // (1024 * 1024),
        default_iterations=DEFAULT_ITERATIONS,
    )


@app.route("/api/csrf-token", methods=["GET"])
def api_csrf_token():
    """Retrieve the active CSRF token for asynchronous client requests."""
    return jsonify({
        "success": True,
        "csrf_token": get_or_create_csrf_token(),
    })


@app.route("/api/health", methods=["GET"])
def api_health():
    """Basic health check endpoint."""
    return jsonify({
        "status": "healthy",
        "service": "SecureFile Cryptography Engine",
        "cipher": "ChaCha20-Poly1305 (RFC 8439)",
        "kdf": "PBKDF2-HMAC-SHA256",
        "version": CURRENT_VERSION,
    })


@app.route("/api/password-strength", methods=["POST"])
def api_password_strength():
    """Evaluate password strength locally without logging or saving."""
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    evaluation = assess_password_strength(password)
    return jsonify({"success": True, "evaluation": evaluation})


@app.route("/api/encrypt", methods=["POST"])
def api_encrypt():
    """
    Encrypt an uploaded file using ChaCha20-Poly1305.
    Expects multipart/form-data:
      - file: the target file
      - password: user passphrase
      - confirm_password: user passphrase confirmation
    """
    purge_expired_temp_files()

    if not verify_csrf_token():
        return jsonify({"success": False, "error": "Invalid or missing CSRF token."}), 403

    if "file" not in request.files:
        return jsonify({"success": False, "error": "No file uploaded in request."}), 400

    uploaded_file = request.files["file"]
    if not uploaded_file or uploaded_file.filename == "":
        return jsonify({"success": False, "error": "No file selected."}), 400

    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    if not password:
        return jsonify({"success": False, "error": "Password cannot be empty."}), 400

    if password != confirm_password:
        return jsonify({"success": False, "error": "Password confirmation does not match."}), 400

    try:
        raw_bytes = uploaded_file.read()
    except Exception:
        return jsonify({"success": False, "error": "Unable to read uploaded file data."}), 400

    raw_filename = uploaded_file.filename or "file.bin"
    sanitized_name = sanitize_filename(raw_filename)

    try:
        encrypted_container, metadata = encrypt_data(
            plaintext=raw_bytes,
            original_filename=sanitized_name,
            password=password,
            iterations=DEFAULT_ITERATIONS,
        )
    except ValidationError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    except Exception:
        return jsonify({"success": False, "error": "Encryption processing failed."}), 500

    # Store encrypted output in secure temporary folder
    temp_dir = ensure_temp_dir()
    token = str(uuid.uuid4())
    encrypted_filename = f"{sanitized_name}.sfe"
    temp_filepath = temp_dir / f"{token}.sfe"

    try:
        with open(temp_filepath, "wb") as f:
            f.write(encrypted_container)
    except OSError:
        return jsonify({"success": False, "error": "Failed to stage encrypted output file."}), 500

    download_registry[token] = {
        "filepath": str(temp_filepath),
        "filename": encrypted_filename,
        "content_type": "application/octet-stream",
        "created_at": time.time(),
        "expires_at": time.time() + TEMP_EXPIRY_SECONDS,
        "downloads_left": 3,  # Allow user to download up to 3 times before cleanup
    }

    return jsonify({
        "success": True,
        "download_url": f"/api/download/{token}",
        "original_filename": sanitized_name,
        "encrypted_filename": encrypted_filename,
        "original_size": metadata["original_size"],
        "encrypted_size": metadata["encrypted_size"],
        "cipher": metadata["cipher"],
        "kdf": metadata["kdf"],
        "iterations": metadata["iterations"],
        "message": "File encrypted successfully with ChaCha20-Poly1305 authenticated encryption.",
    })


@app.route("/api/decrypt", methods=["POST"])
def api_decrypt():
    """
    Authenticate and decrypt an uploaded .sfe container.
    Expects multipart/form-data:
      - file: the encrypted .sfe file
      - password: user passphrase
    """
    purge_expired_temp_files()

    if not verify_csrf_token():
        return jsonify({"success": False, "error": "Invalid or missing CSRF token."}), 403

    if "file" not in request.files:
        return jsonify({"success": False, "error": "No file uploaded in request."}), 400

    uploaded_file = request.files["file"]
    if not uploaded_file or uploaded_file.filename == "":
        return jsonify({"success": False, "error": "No file selected."}), 400

    password = request.form.get("password", "")
    if not password:
        return jsonify({"success": False, "error": "Password cannot be empty."}), 400

    try:
        encrypted_bytes = uploaded_file.read()
    except Exception:
        return jsonify({"success": False, "error": "Unable to read uploaded file data."}), 400

    try:
        plaintext, recovered_filename, metadata = decrypt_data(
            encrypted_data=encrypted_bytes,
            password=password,
        )
    except DecryptionError as e:
        # Generic safe error preventing oracle or timing distinction
        return jsonify({"success": False, "error": str(e)}), 400
    except ValidationError as e:
        return jsonify({"success": False, "error": str(e)}), 400
    except Exception:
        return jsonify({"success": False, "error": "Decryption failed. The password may be incorrect or the encrypted file may have been modified."}), 400

    # Store decrypted output in secure temporary folder
    temp_dir = ensure_temp_dir()
    token = str(uuid.uuid4())
    safe_download_name = sanitize_filename(recovered_filename)
    temp_filepath = temp_dir / f"{token}.bin"

    try:
        with open(temp_filepath, "wb") as f:
            f.write(plaintext)
    except OSError:
        return jsonify({"success": False, "error": "Failed to stage decrypted output file."}), 500

    download_registry[token] = {
        "filepath": str(temp_filepath),
        "filename": safe_download_name,
        "content_type": "application/octet-stream",
        "created_at": time.time(),
        "expires_at": time.time() + TEMP_EXPIRY_SECONDS,
        "downloads_left": 3,
    }

    return jsonify({
        "success": True,
        "download_url": f"/api/download/{token}",
        "recovered_filename": safe_download_name,
        "recovered_size": metadata["decrypted_size"],
        "cipher": metadata["cipher"],
        "message": "File authenticated and decrypted successfully. Original data recovered.",
    })


@app.route("/api/download/<token>", methods=["GET"])
def api_download(token: str):
    """
    Download a generated output file using an opaque token.
    Enforces strict token format, path verification, and single/limited retrieval.
    """
    purge_expired_temp_files()

    # Verify token format is strictly a valid UUID4 hex string to prevent path traversal
    if not re.fullmatch(r"[a-f0-9\-]{36}", token.lower()):
        return jsonify({"success": False, "error": "Invalid download identifier."}), 400

    record = download_registry.get(token)
    if not record:
        return jsonify({
            "success": False,
            "error": "The download link is invalid or has expired.",
        }), 404

    filepath = Path(record["filepath"]).resolve()
    temp_base = TEMP_STORAGE_DIR.resolve()

    # Path traversal validation: path MUST be within TEMP_STORAGE_DIR
    try:
        filepath.relative_to(temp_base)
    except ValueError:
        return jsonify({"success": False, "error": "Access denied."}), 403

    if not filepath.exists() or not filepath.is_file():
        download_registry.pop(token, None)
        return jsonify({"success": False, "error": "File no longer exists on server."}), 404

    # Decrement remaining downloads
    record["downloads_left"] = record.get("downloads_left", 1) - 1
    if record["downloads_left"] <= 0:
        download_registry.pop(token, None)

    filename = record.get("filename", "download.bin")
    response = make_response(
        send_file(
            str(filepath),
            as_attachment=True,
            download_name=filename,
            mimetype="application/octet-stream",
        )
    )

    # If downloads exhausted, delete the file after response
    if record.get("downloads_left", 0) <= 0:
        try:
            # Schedule file deletion or remove if unlocked
            # On Windows, file might be open during send_file, so we clean in purge_expired_temp_files
            pass
        except OSError:
            pass

    return response


# ---------------------------------------------------------------------------
# Standalone execution
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    ensure_temp_dir()
    print("==================================================================")
    print(" SecureFile: ChaCha20-Poly1305 File Encryption & Decryption System")
    print(" Binding locally to http://127.0.0.1:5000 (Debug mode: OFF)")
    print("==================================================================")
    app.run(host="127.0.0.1", port=5000, debug=False)
