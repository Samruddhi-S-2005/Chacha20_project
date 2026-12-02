"""
Automated integration tests for Flask routes, API endpoints, CSRF validation,
and file upload/download lifecycles.
"""

import io
import re
import pytest
from app import app, download_registry, TEMP_STORAGE_DIR


@pytest.fixture
def client():
    """Create Flask test client with clean session state."""
    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False
    with app.test_client() as client:
        yield client
    # Clean up registry and temp files
    download_registry.clear()


def get_session_csrf_token(client):
    """Retrieve active CSRF token for test client."""
    res = client.get("/api/csrf-token")
    assert res.status_code == 200
    data = res.get_json()
    assert data["success"] is True
    return data["csrf_token"]


def test_index_route(client):
    """GET / should render HTML page with security headers."""
    response = client.get("/")
    assert response.status_code == 200
    assert b"SecureFile" in response.data
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"
    assert "no-store" in response.headers.get("Cache-Control", "")


def test_health_check(client):
    """GET /api/health should return health status and cipher metadata."""
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.get_json()
    assert data["status"] == "healthy"
    assert "ChaCha20-Poly1305" in data["cipher"]
    assert "PBKDF2" in data["kdf"]


def test_password_strength_route(client):
    """POST /api/password-strength should assess password safely."""
    response = client.post(
        "/api/password-strength",
        json={"password": "MySecretPassword2026!#"},
    )
    assert response.status_code == 200
    data = response.get_json()
    assert data["success"] is True
    assert data["evaluation"]["score"] >= 3


def test_csrf_protection_on_encrypt(client):
    """POST /api/encrypt must reject requests missing valid CSRF token."""
    response = client.post(
        "/api/encrypt",
        data={
            "file": (io.BytesIO(b"Secret text"), "file.txt"),
            "password": "Password123!",
            "confirm_password": "Password123!",
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 403
    assert response.get_json()["success"] is False


def test_encrypt_validation_errors(client):
    """POST /api/encrypt should validate missing inputs and password mismatch."""
    csrf_token = get_session_csrf_token(client)
    headers = {"X-CSRF-Token": csrf_token}

    # Missing file
    res = client.post(
        "/api/encrypt",
        data={"password": "Pass1", "confirm_password": "Pass1"},
        headers=headers,
        content_type="multipart/form-data",
    )
    assert res.status_code == 400
    assert "file" in res.get_json()["error"].lower()

    # Password mismatch
    res = client.post(
        "/api/encrypt",
        data={
            "file": (io.BytesIO(b"Data"), "data.txt"),
            "password": "Password1",
            "confirm_password": "Password2",
        },
        headers=headers,
        content_type="multipart/form-data",
    )
    assert res.status_code == 400
    assert "match" in res.get_json()["error"].lower()


def test_full_encrypt_decrypt_download_workflow(client):
    """Test full cycle: encrypt -> download encrypted -> decrypt -> download plaintext."""
    csrf_token = get_session_csrf_token(client)
    headers = {"X-CSRF-Token": csrf_token}

    original_bytes = b"This is top-secret student research content for 2026."
    filename = "thesis.txt"
    password = "MasterPassword2026!"

    # 1. Encrypt file
    enc_response = client.post(
        "/api/encrypt",
        data={
            "file": (io.BytesIO(original_bytes), filename),
            "password": password,
            "confirm_password": password,
        },
        headers=headers,
        content_type="multipart/form-data",
    )
    assert enc_response.status_code == 200
    enc_json = enc_response.get_json()
    assert enc_json["success"] is True
    assert enc_json["original_filename"] == filename
    assert enc_json["encrypted_filename"] == "thesis.txt.sfe"
    download_url = enc_json["download_url"]

    # 2. Download encrypted container
    dl_response = client.get(download_url)
    assert dl_response.status_code == 200
    encrypted_bytes = dl_response.data
    assert len(encrypted_bytes) > len(original_bytes)

    # 3. Decrypt with wrong password fails safely
    fail_res = client.post(
        "/api/decrypt",
        data={
            "file": (io.BytesIO(encrypted_bytes), "thesis.txt.sfe"),
            "password": "WrongPassword999",
        },
        headers=headers,
        content_type="multipart/form-data",
    )
    assert fail_res.status_code == 400
    fail_json = fail_res.get_json()
    assert fail_json["success"] is False
    assert "Decryption failed" in fail_json["error"]

    # 4. Decrypt with correct password succeeds
    dec_response = client.post(
        "/api/decrypt",
        data={
            "file": (io.BytesIO(encrypted_bytes), "thesis.txt.sfe"),
            "password": password,
        },
        headers=headers,
        content_type="multipart/form-data",
    )
    assert dec_response.status_code == 200
    dec_json = dec_response.get_json()
    assert dec_json["success"] is True
    assert dec_json["recovered_filename"] == filename
    rec_download_url = dec_json["download_url"]

    # 5. Download recovered plaintext
    rec_dl_response = client.get(rec_download_url)
    assert rec_dl_response.status_code == 200
    assert rec_dl_response.data == original_bytes


def test_tampered_file_rejected_by_decrypt_api(client):
    """Uploading a tampered .sfe container must be rejected with safe error."""
    csrf_token = get_session_csrf_token(client)
    headers = {"X-CSRF-Token": csrf_token}
    password = "SafePassword#1"

    # Encrypt
    enc_res = client.post(
        "/api/encrypt",
        data={
            "file": (io.BytesIO(b"Sensitive payload"), "payload.dat"),
            "password": password,
            "confirm_password": password,
        },
        headers=headers,
        content_type="multipart/form-data",
    )
    dl_url = enc_res.get_json()["download_url"]
    encrypted_bytes = bytearray(client.get(dl_url).data)

    # Tamper with encrypted bytes
    encrypted_bytes[-5] ^= 0x5A

    # Attempt decrypt
    dec_res = client.post(
        "/api/decrypt",
        data={
            "file": (io.BytesIO(bytes(encrypted_bytes)), "payload.dat.sfe"),
            "password": password,
        },
        headers=headers,
        content_type="multipart/form-data",
    )
    assert dec_res.status_code == 400
    assert dec_res.get_json()["success"] is False
    assert "Decryption failed" in dec_res.get_json()["error"]


def test_download_security_and_path_traversal(client):
    """Verify download endpoint rejects invalid tokens and path traversal attacks."""
    # Malformed token format
    res = client.get("/api/download/bad-token")
    assert res.status_code == 400

    # Path traversal attempt (rejected either by URL routing with 404 or parameter validation with 400)
    res = client.get("/api/download/../../etc/passwd")
    assert res.status_code in (400, 404)

    # Non-existent UUID token
    res = client.get("/api/download/00000000-0000-0000-0000-000000000000")
    assert res.status_code == 404


def test_temporary_files_cleanup(client):
    """Verify purge_expired_temp_files removes expired files."""
    import time
    from app import purge_expired_temp_files, ensure_temp_dir

    temp_dir = ensure_temp_dir()
    test_file = temp_dir / "test_cleanup_artifact.tmp"
    test_file.write_bytes(b"test cleanup")

    # Add token expired in the past
    token = "11111111-1111-1111-1111-111111111111"
    download_registry[token] = {
        "filepath": str(test_file),
        "filename": "test.tmp",
        "created_at": time.time() - 2000,
        "expires_at": time.time() - 1000,  # Expired
    }

    purge_expired_temp_files()

    assert token not in download_registry
    assert not test_file.exists()


def test_oversized_file_rejected(client):
    """POST /api/encrypt should reject files larger than MAX_CONTENT_LENGTH."""
    csrf_token = get_session_csrf_token(client)
    headers = {"X-CSRF-Token": csrf_token}

    # Simulate a stream larger than 50MB (e.g. 51 MB)
    large_stream = io.BytesIO(b"0" * (51 * 1024 * 1024))
    res = client.post(
        "/api/encrypt",
        data={
            "file": (large_stream, "huge_file.dat"),
            "password": "Password123!",
            "confirm_password": "Password123!",
        },
        headers=headers,
        content_type="multipart/form-data",
    )
    assert res.status_code == 413
    assert res.get_json()["success"] is False
    assert "exceeds" in res.get_json()["error"].lower()

