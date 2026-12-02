"""
Binary file format definition and parsing for SecureFile.

Encrypted File Structure:
+---------------------------------------------------------------+
| Offset | Size (bytes) | Field Description                     |
+---------------------------------------------------------------+
| 0      | 8            | Magic Bytes: b'SECFILE1'              |
| 8      | 2            | Format Version (uint16 big-endian, 1) |
| 10     | 1            | KDF Identifier (uint8, 1=PBKDF2-SHA256|
| 11     | 4            | KDF Iterations (uint32 big-endian)    |
| 15     | 1            | Salt Length (uint8, 16)               |
| 16     | 16           | PBKDF2 Salt (16 bytes)                |
| 32     | 1            | Nonce Length (uint8, 12)              |
| 33     | 12           | ChaCha20 Nonce (12 bytes)             |
| 45     | 2            | Filename Length (uint16 big-endian)   |
| 47     | L_name       | UTF-8 Original Filename (sanitized)   |
+---------------------------------------------------------------+
| 47+L   | Remainder    | Ciphertext + 16-byte Poly1305 Tag     |
+---------------------------------------------------------------+

The entire header (from offset 0 to 47+L) serves as the Associated
Authenticated Data (AAD) for ChaCha20-Poly1305. Any modification to
the header fields (including downgrade of iterations or version)
will cause authentication tag verification to fail during decryption.
"""

from __future__ import annotations
import os
import re
import struct
from dataclasses import dataclass

# Constants
MAGIC_HEADER = b"SECFILE1"
CURRENT_VERSION = 1
KDF_PBKDF2_HMAC_SHA256 = 1
DEFAULT_ITERATIONS = 600_000
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 5_000_000
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16  # ChaCha20-Poly1305 MAC tag is 128-bit (16 bytes)
MAX_FILENAME_LENGTH = 255

# Fixed header prefix: Magic (8) + Version (2) + KDF_ID (1) + Iterations (4) + Salt_Len (1)
# Struct format: 8s H B I B
PREFIX_FORMAT = ">8sHBIB"
PREFIX_SIZE = struct.calcsize(PREFIX_FORMAT)  # 8 + 2 + 1 + 4 + 1 = 16 bytes


class FileFormatError(ValueError):
    """Raised when an encrypted container header is malformed, corrupted, or unsupported."""
    pass


def sanitize_filename(raw_name: str | None) -> str:
    """
    Sanitize an untrusted user-supplied filename to prevent path traversal
    and illegal filesystem characters while preserving Unicode support.
    """
    if not raw_name:
        return "decrypted_file.bin"

    # Remove null bytes
    cleaned = raw_name.replace("\x00", "")

    # Strip directory components (handles both Windows and POSIX separators)
    cleaned = os.path.basename(cleaned.replace("\\", "/"))

    # Remove control characters (ASCII 0-31 and 127)
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", cleaned)

    # Disallow reserved names or dot-only names
    if not cleaned or cleaned in (".", ".."):
        return "decrypted_file.bin"

    # Truncate to maximum allowed filename length
    if len(cleaned.encode("utf-8")) > MAX_FILENAME_LENGTH:
        # Safely truncate encoded bytes
        encoded = cleaned.encode("utf-8")[:MAX_FILENAME_LENGTH]
        cleaned = encoded.decode("utf-8", errors="ignore") or "decrypted_file.bin"

    return cleaned


@dataclass(frozen=True)
class FileHeader:
    version: int
    kdf_id: int
    iterations: int
    salt: bytes
    nonce: bytes
    filename: str

    def serialize(self) -> bytes:
        """Serialize the header structure into exact binary format."""
        sanitized_name = sanitize_filename(self.filename)
        encoded_name = sanitized_name.encode("utf-8")
        if len(encoded_name) > MAX_FILENAME_LENGTH:
            encoded_name = encoded_name[:MAX_FILENAME_LENGTH]

        salt_len = len(self.salt)
        nonce_len = len(self.nonce)
        name_len = len(encoded_name)

        # Prefix packing: Magic(8s), Version(H), KDF_ID(B), Iterations(I), Salt_Len(B)
        prefix = struct.pack(
            PREFIX_FORMAT,
            MAGIC_HEADER,
            self.version,
            self.kdf_id,
            self.iterations,
            salt_len,
        )

        # Body: salt + nonce_len(B) + nonce + name_len(H) + encoded_name
        body = struct.pack(
            f">{salt_len}sB{nonce_len}sH{name_len}s",
            self.salt,
            nonce_len,
            self.nonce,
            name_len,
            encoded_name,
        )

        return prefix + body

    @classmethod
    def parse(cls, data: bytes) -> tuple[FileHeader, bytes, bytes]:
        """
        Parse and strictly validate a binary encrypted file buffer.

        Returns:
            (FileHeader, header_bytes, ciphertext_and_tag)

        Raises:
            FileFormatError: If format is invalid, truncated, or unsupported.
        """
        if len(data) < PREFIX_SIZE:
            raise FileFormatError("File is too small to contain a valid SecureFile header.")

        magic, version, kdf_id, iterations, salt_len = struct.unpack(
            PREFIX_FORMAT, data[:PREFIX_SIZE]
        )

        if magic != MAGIC_HEADER:
            raise FileFormatError("Invalid file header: not a valid SecureFile encrypted container.")

        if version != CURRENT_VERSION:
            raise FileFormatError(
                f"Unsupported format version {version}. Expected version {CURRENT_VERSION}."
            )

        if kdf_id != KDF_PBKDF2_HMAC_SHA256:
            raise FileFormatError(
                f"Unsupported key derivation function identifier: {kdf_id}."
            )

        if iterations < MIN_ITERATIONS or iterations > MAX_ITERATIONS:
            raise FileFormatError(
                f"Iteration count {iterations} is outside acceptable security parameters "
                f"({MIN_ITERATIONS}-{MAX_ITERATIONS})."
            )

        if salt_len != SALT_SIZE:
            raise FileFormatError(
                f"Invalid salt length {salt_len}. Expected {SALT_SIZE} bytes."
            )

        offset = PREFIX_SIZE
        # Check remaining size for salt + nonce_len (1 byte)
        if len(data) < offset + salt_len + 1:
            raise FileFormatError("File is truncated while reading salt.")

        salt = data[offset : offset + salt_len]
        offset += salt_len

        nonce_len = data[offset]
        offset += 1

        if nonce_len != NONCE_SIZE:
            raise FileFormatError(
                f"Invalid nonce length {nonce_len}. Expected {NONCE_SIZE} bytes."
            )

        if len(data) < offset + nonce_len + 2:
            raise FileFormatError("File is truncated while reading nonce.")

        nonce = data[offset : offset + nonce_len]
        offset += nonce_len

        (name_len,) = struct.unpack(">H", data[offset : offset + 2])
        offset += 2

        if name_len > MAX_FILENAME_LENGTH:
            raise FileFormatError("Filename length in header exceeds maximum allowable limit.")

        if len(data) < offset + name_len:
            raise FileFormatError("File is truncated while reading filename metadata.")

        name_bytes = data[offset : offset + name_len]
        offset += name_len

        try:
            filename = name_bytes.decode("utf-8")
        except UnicodeDecodeError:
            filename = "decrypted_file.bin"

        sanitized_name = sanitize_filename(filename)

        header_bytes = data[:offset]
        ciphertext_and_tag = data[offset:]

        # Ciphertext must contain at least the 16-byte Poly1305 authentication tag
        if len(ciphertext_and_tag) < TAG_SIZE:
            raise FileFormatError(
                "Encrypted payload is missing or too short to contain an authentication tag."
            )

        header = cls(
            version=version,
            kdf_id=kdf_id,
            iterations=iterations,
            salt=salt,
            nonce=nonce,
            filename=sanitized_name,
        )

        return header, header_bytes, ciphertext_and_tag
