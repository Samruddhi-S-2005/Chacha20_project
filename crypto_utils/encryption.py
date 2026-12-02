"""
Cryptographic operations module implementing ChaCha20-Poly1305 authenticated
encryption and PBKDF2-HMAC-SHA256 key derivation.
"""

from __future__ import annotations
import secrets
from typing import TypedDict

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .file_format import (
    CURRENT_VERSION,
    DEFAULT_ITERATIONS,
    KDF_PBKDF2_HMAC_SHA256,
    NONCE_SIZE,
    SALT_SIZE,
    FileFormatError,
    FileHeader,
    sanitize_filename,
)

# Generic safe error message required for security
GENERIC_DECRYPTION_ERROR = (
    "Decryption failed. The password may be incorrect or the encrypted file may have been modified."
)


class CryptoError(Exception):
    """Base exception for cryptographic operations."""
    pass


class ValidationError(CryptoError):
    """Raised when user input fails validation."""
    pass


class DecryptionError(CryptoError):
    """Raised when decryption or authentication tag verification fails."""
    pass


class PasswordStrengthResult(TypedDict):
    score: int  # 0 to 4
    label: str
    feedback: list[str]


def assess_password_strength(password: str) -> PasswordStrengthResult:
    """
    Evaluate password strength locally without external network calls.
    Returns a score from 0 (very weak) to 4 (very strong) and constructive tips.
    """
    if not password:
        return {
            "score": 0,
            "label": "Very Weak",
            "feedback": ["Password cannot be empty."],
        }

    feedback: list[str] = []
    length = len(password)

    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)

    points = 0
    if length >= 8:
        points += 1
    else:
        feedback.append("Use at least 8 characters.")

    if length >= 12:
        points += 1

    char_types = sum([has_upper, has_lower, has_digit, has_symbol])
    if char_types >= 3:
        points += 1
    else:
        feedback.append("Include uppercase, lowercase, numbers, and symbols.")

    if char_types == 4 and length >= 12:
        points += 1

    score = min(max(points, 0), 4)

    labels = {
        0: "Very Weak",
        1: "Weak",
        2: "Fair",
        3: "Strong",
        4: "Very Strong",
    }

    if not feedback:
        feedback.append("Great password! It meets high security requirements.")

    return {
        "score": score,
        "label": labels[score],
        "feedback": feedback,
    }


def derive_key(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    """
    Derive a 256-bit (32-byte) symmetric encryption key using PBKDF2-HMAC-SHA256.

    Args:
        password: User-provided plaintext password string.
        salt: Cryptographically random salt bytes.
        iterations: Number of PBKDF2 iterations (default: 600,000).

    Returns:
        32-byte derived symmetric key.
    """
    if not password:
        raise ValidationError("Password must not be empty.")
    if not salt or len(salt) != SALT_SIZE:
        raise ValidationError(f"Salt must be exactly {SALT_SIZE} bytes.")

    password_bytes = password.encode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 32 bytes = 256 bits for ChaCha20
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password_bytes)


def encrypt_data(
    plaintext: bytes,
    original_filename: str,
    password: str,
    iterations: int = DEFAULT_ITERATIONS,
) -> tuple[bytes, dict]:
    """
    Encrypt plaintext bytes using ChaCha20-Poly1305 with PBKDF2-HMAC-SHA256 key derivation.
    The header metadata is authenticated as Associated Authenticated Data (AAD).

    Returns:
        tuple of (encrypted_file_bytes, metadata_dict)
    """
    if not isinstance(plaintext, (bytes, bytearray)):
        raise ValidationError("Plaintext must be provided as raw bytes.")
    if not password:
        raise ValidationError("A non-empty password is required for encryption.")

    # Generate cryptographically secure random salt and nonce
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)

    # Sanitize the filename to store safely in metadata
    sanitized_name = sanitize_filename(original_filename)

    # Construct the binary header
    header = FileHeader(
        version=CURRENT_VERSION,
        kdf_id=KDF_PBKDF2_HMAC_SHA256,
        iterations=iterations,
        salt=salt,
        nonce=nonce,
        filename=sanitized_name,
    )
    header_bytes = header.serialize()

    # Derive the 32-byte encryption key from password and salt
    key = derive_key(password=password, salt=salt, iterations=iterations)

    try:
        # Initialize ChaCha20-Poly1305 AEAD cipher
        cipher = ChaCha20Poly1305(key)

        # Encrypt the plaintext bytes with header authenticated as AAD
        ciphertext_and_tag = cipher.encrypt(
            nonce=nonce,
            data=bytes(plaintext),
            associated_data=header_bytes,
        )
    finally:
        # Avoid leaving key bytes lingering in local variable references
        del key

    # Final container format: Header bytes + (Ciphertext + 16-byte Poly1305 Tag)
    encrypted_container = header_bytes + ciphertext_and_tag

    metadata = {
        "original_filename": sanitized_name,
        "original_size": len(plaintext),
        "encrypted_size": len(encrypted_container),
        "header_size": len(header_bytes),
        "cipher": "ChaCha20-Poly1305 (RFC 8439)",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": iterations,
        "salt_size": SALT_SIZE,
        "nonce_size": NONCE_SIZE,
        "tag_size": 16,
    }

    return encrypted_container, metadata


def decrypt_data(encrypted_data: bytes, password: str) -> tuple[bytes, str, dict]:
    """
    Authenticate and decrypt a SecureFile container using ChaCha20-Poly1305.

    Returns:
        tuple of (decrypted_plaintext_bytes, original_filename, metadata_dict)

    Raises:
        DecryptionError: If the password is wrong, tag mismatch, or data has been tampered with.
        ValidationError: If input format is invalid.
    """
    if not isinstance(encrypted_data, (bytes, bytearray)):
        raise ValidationError("Encrypted input must be raw bytes.")
    if not password:
        raise ValidationError("Password cannot be empty.")

    try:
        header, header_bytes, ciphertext_and_tag = FileHeader.parse(encrypted_data)
    except FileFormatError as exc:
        # File is corrupt, truncated, or invalid format
        raise DecryptionError(GENERIC_DECRYPTION_ERROR) from exc

    # Derive symmetric key using stored salt and iteration count
    try:
        key = derive_key(
            password=password,
            salt=header.salt,
            iterations=header.iterations,
        )
    except Exception as exc:
        raise DecryptionError(GENERIC_DECRYPTION_ERROR) from exc

    try:
        cipher = ChaCha20Poly1305(key)
        # Authenticate and decrypt
        plaintext = cipher.decrypt(
            nonce=header.nonce,
            data=ciphertext_and_tag,
            associated_data=header_bytes,
        )
    except InvalidTag as exc:
        # Cryptographic tag mismatch: wrong password or data modified
        raise DecryptionError(GENERIC_DECRYPTION_ERROR) from exc
    except Exception as exc:
        raise DecryptionError(GENERIC_DECRYPTION_ERROR) from exc
    finally:
        del key

    metadata = {
        "original_filename": header.filename,
        "decrypted_size": len(plaintext),
        "cipher": "ChaCha20-Poly1305",
        "iterations": header.iterations,
        "version": header.version,
    }

    return plaintext, header.filename, metadata
