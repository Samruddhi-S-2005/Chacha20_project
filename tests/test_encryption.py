"""
Automated unit tests for ChaCha20-Poly1305 cryptographic operations and key derivation.
"""

import os
import pytest
from crypto_utils.encryption import (
    derive_key,
    encrypt_data,
    decrypt_data,
    assess_password_strength,
    ValidationError,
    DecryptionError,
    GENERIC_DECRYPTION_ERROR,
)
from crypto_utils.file_format import (
    SALT_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
    DEFAULT_ITERATIONS,
)


def test_password_strength_assessment():
    """Verify local password strength scoring and feedback."""
    res_empty = assess_password_strength("")
    assert res_empty["score"] == 0

    res_weak = assess_password_strength("weak")
    assert res_weak["score"] <= 1

    res_strong = assess_password_strength("MySuperSecurePass2026!#")
    assert res_strong["score"] >= 3
    assert "feedback" in res_strong


def test_derive_key_properties():
    """Verify PBKDF2-HMAC-SHA256 key derivation behavior."""
    salt1 = os.urandom(SALT_SIZE)
    salt2 = os.urandom(SALT_SIZE)
    pwd = "CorrectHorseBatteryStaple"

    # Same password and salt produce identical 32-byte key
    k1a = derive_key(pwd, salt1, iterations=100_000)
    k1b = derive_key(pwd, salt1, iterations=100_000)
    assert len(k1a) == 32
    assert k1a == k1b

    # Different salts produce completely distinct keys
    k2 = derive_key(pwd, salt2, iterations=100_000)
    assert k1a != k2

    # Different passwords produce completely distinct keys
    k3 = derive_key("DifferentPassword", salt1, iterations=100_000)
    assert k1a != k3

    # Empty password raises ValidationError
    with pytest.raises(ValidationError):
        derive_key("", salt1)

    # Invalid salt length raises ValidationError
    with pytest.raises(ValidationError):
        derive_key(pwd, b"short")


def test_encrypt_decrypt_text_file():
    """Encrypt and decrypt plain text data."""
    original_text = b"Confidential Cryptographic Assessment Report - Spring 2026"
    filename = "report.txt"
    password = "CorrectStrongPassword123!"

    # Use 100k iterations in fast unit tests for rapid execution
    encrypted, meta = encrypt_data(original_text, filename, password, iterations=100_000)
    assert len(encrypted) > len(original_text)
    assert meta["original_size"] == len(original_text)
    assert meta["encrypted_size"] == len(encrypted)

    decrypted, rec_filename, rec_meta = decrypt_data(encrypted, password)
    assert decrypted == original_text
    assert rec_filename == filename
    assert rec_meta["decrypted_size"] == len(original_text)


def test_encrypt_decrypt_binary_file():
    """Encrypt and decrypt pseudo-random binary data (simulating images or PDFs)."""
    # 64 KB of synthetic pseudo-random binary data
    original_binary = os.urandom(64 * 1024)
    filename = "test_document.pdf"
    password = "BinaryTestPassword2026!"

    encrypted, meta = encrypt_data(original_binary, filename, password, iterations=100_000)
    assert len(encrypted) >= len(original_binary) + TAG_SIZE

    decrypted, rec_filename, _ = decrypt_data(encrypted, password)
    assert decrypted == original_binary
    assert rec_filename == filename


def test_encrypt_decrypt_empty_file():
    """Verify correct handling of zero-byte (empty) files."""
    empty_bytes = b""
    filename = "empty.txt"
    password = "PasswordForEmptyFile1@"

    encrypted, meta = encrypt_data(empty_bytes, filename, password, iterations=100_000)
    assert meta["original_size"] == 0
    # Even empty file has header and 16-byte Poly1305 MAC tag
    assert len(encrypted) >= 47 + TAG_SIZE

    decrypted, rec_filename, _ = decrypt_data(encrypted, password)
    assert decrypted == b""
    assert rec_filename == filename


def test_encrypt_decrypt_unicode_filename():
    """Verify safe handling of complex Unicode and emoji filenames."""
    content = b"Content under Unicode filename"
    unicode_name = "Projet_Sécurité_秘密_🔒_2026.docx"
    password = "UnicodePassword!2026"

    encrypted, _ = encrypt_data(content, unicode_name, password, iterations=100_000)
    decrypted, rec_filename, _ = decrypt_data(encrypted, password)

    assert decrypted == content
    assert rec_filename == unicode_name


def test_wrong_password_fails_safely():
    """Verify that an incorrect password raises a generic safe DecryptionError."""
    content = b"Super sensitive military secrets"
    filename = "secrets.bin"
    password = "CorrectMasterPassword!"
    wrong_password = "IncorrectPassword123"

    encrypted, _ = encrypt_data(content, filename, password, iterations=100_000)

    with pytest.raises(DecryptionError) as exc_info:
        decrypt_data(encrypted, wrong_password)

    assert str(exc_info.value) == GENERIC_DECRYPTION_ERROR


def test_tampered_ciphertext_fails_authentication():
    """Verify that modifying a single byte in ciphertext fails Poly1305 MAC check."""
    content = b"The transfer amount is $100,000 USD to account 8872."
    filename = "transfer.txt"
    password = "TransferPassword#2026"

    encrypted, meta = encrypt_data(content, filename, password, iterations=100_000)
    raw_bytes = bytearray(encrypted)

    # Flip one bit in the middle of ciphertext
    tamper_idx = len(raw_bytes) - 10
    raw_bytes[tamper_idx] ^= 0x01
    tampered_data = bytes(raw_bytes)

    with pytest.raises(DecryptionError) as exc_info:
        decrypt_data(tampered_data, password)

    assert str(exc_info.value) == GENERIC_DECRYPTION_ERROR


def test_tampered_header_metadata_fails_authentication():
    """
    Verify that tampering with header AAD (e.g. changing version, iterations, or filename)
    causes Poly1305 authentication verification to fail.
    """
    content = b"Important payload"
    filename = "original.txt"
    password = "SecurePassword123!"

    encrypted, meta = encrypt_data(content, filename, password, iterations=100_000)
    raw_bytes = bytearray(encrypted)

    # Tamper with the salt or iteration bytes within the header
    raw_bytes[20] ^= 0xFF
    tampered_data = bytes(raw_bytes)

    with pytest.raises(DecryptionError) as exc_info:
        decrypt_data(tampered_data, password)

    assert str(exc_info.value) == GENERIC_DECRYPTION_ERROR


def test_truncated_file_fails_safely():
    """Verify that a truncated file fails cleanly without exposing exceptions."""
    content = b"Truncation test payload content"
    password = "TestPassword#1"

    encrypted, _ = encrypt_data(content, "test.txt", password, iterations=100_000)
    # Truncate by removing the last 20 bytes
    truncated = encrypted[:-20]

    with pytest.raises(DecryptionError) as exc_info:
        decrypt_data(truncated, password)

    assert str(exc_info.value) == GENERIC_DECRYPTION_ERROR


def test_missing_password_validation():
    """Verify validation error when password is empty."""
    with pytest.raises(ValidationError):
        encrypt_data(b"data", "file.txt", "")

    with pytest.raises(ValidationError):
        decrypt_data(b"data", "")
