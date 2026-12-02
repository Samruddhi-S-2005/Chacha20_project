"""
Automated unit tests for binary container file format and parser.
"""

import os
import struct
import pytest
from crypto_utils.file_format import (
    FileHeader,
    FileFormatError,
    MAGIC_HEADER,
    CURRENT_VERSION,
    KDF_PBKDF2_HMAC_SHA256,
    DEFAULT_ITERATIONS,
    SALT_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
    sanitize_filename,
)


def test_sanitize_filename_path_traversal():
    """Verify that path traversal attempts are neutralized."""
    assert sanitize_filename("../../secret.txt") == "secret.txt"
    assert sanitize_filename("..\\..\\windows\\system32\\calc.exe") == "calc.exe"
    assert sanitize_filename("/etc/shadow") == "shadow"
    assert sanitize_filename("C:\\Users\\Admin\\Documents\\test.pdf") == "test.pdf"


def test_sanitize_filename_edge_cases():
    """Test empty, null-byte, and special character sanitization."""
    assert sanitize_filename("") == "decrypted_file.bin"
    assert sanitize_filename(None) == "decrypted_file.bin"
    assert sanitize_filename(".") == "decrypted_file.bin"
    assert sanitize_filename("..") == "decrypted_file.bin"
    assert sanitize_filename("bad\x00file.png") == "badfile.png"
    # Preserves unicode characters
    assert sanitize_filename("报告_report_📊.pdf") == "报告_report_📊.pdf"


def test_file_header_roundtrip():
    """Verify that a valid header serializes and parses identically."""
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    filename = "sample_document.docx"

    header = FileHeader(
        version=CURRENT_VERSION,
        kdf_id=KDF_PBKDF2_HMAC_SHA256,
        iterations=DEFAULT_ITERATIONS,
        salt=salt,
        nonce=nonce,
        filename=filename,
    )

    header_bytes = header.serialize()
    fake_payload = b"X" * 100 + b"T" * TAG_SIZE
    container = header_bytes + fake_payload

    parsed_header, parsed_header_bytes, parsed_payload = FileHeader.parse(container)

    assert parsed_header.version == CURRENT_VERSION
    assert parsed_header.kdf_id == KDF_PBKDF2_HMAC_SHA256
    assert parsed_header.iterations == DEFAULT_ITERATIONS
    assert parsed_header.salt == salt
    assert parsed_header.nonce == nonce
    assert parsed_header.filename == filename
    assert parsed_header_bytes == header_bytes
    assert parsed_payload == fake_payload


def test_header_rejects_truncated_prefix():
    """Reject data shorter than the minimum prefix size."""
    with pytest.raises(FileFormatError, match="too small"):
        FileHeader.parse(b"SHORT")


def test_header_rejects_invalid_magic():
    """Reject data with wrong magic bytes."""
    data = b"WRONGMAG" + b"\x00" * 60
    with pytest.raises(FileFormatError, match="Invalid file header"):
        FileHeader.parse(data)


def test_header_rejects_unsupported_version():
    """Reject data with unsupported version."""
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    # version = 99
    prefix = struct.pack(">8sHBIB", MAGIC_HEADER, 99, 1, 600000, 16)
    body = salt + bytes([12]) + nonce + struct.pack(">H", 4) + b"test"
    with pytest.raises(FileFormatError, match="Unsupported format version"):
        FileHeader.parse(prefix + body + b"A" * 16)


def test_header_rejects_unsupported_kdf():
    """Reject container specifying unsupported KDF."""
    prefix = struct.pack(">8sHBIB", MAGIC_HEADER, 1, 99, 600000, 16)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    body = salt + bytes([12]) + nonce + struct.pack(">H", 4) + b"test"
    with pytest.raises(FileFormatError, match="Unsupported key derivation function"):
        FileHeader.parse(prefix + body + b"A" * 16)


def test_header_rejects_iteration_bounds():
    """Reject iterations outside safe limits."""
    # Under minimum (e.g. 1000 iterations)
    prefix = struct.pack(">8sHBIB", MAGIC_HEADER, 1, 1, 1000, 16)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    body = salt + bytes([12]) + nonce + struct.pack(">H", 4) + b"test"
    with pytest.raises(FileFormatError, match="Iteration count"):
        FileHeader.parse(prefix + body + b"A" * 16)


def test_header_rejects_missing_payload_tag():
    """Reject container where payload is shorter than 16 bytes (tag)."""
    header = FileHeader(
        version=CURRENT_VERSION,
        kdf_id=KDF_PBKDF2_HMAC_SHA256,
        iterations=DEFAULT_ITERATIONS,
        salt=os.urandom(SALT_SIZE),
        nonce=os.urandom(NONCE_SIZE),
        filename="test.txt",
    )
    header_bytes = header.serialize()
    # Payload has only 10 bytes (less than 16-byte Poly1305 tag)
    with pytest.raises(FileFormatError, match="missing or too short"):
        FileHeader.parse(header_bytes + b"1234567890")
