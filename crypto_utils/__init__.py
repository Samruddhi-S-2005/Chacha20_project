"""
SecureFile Cryptographic Utilities
ChaCha20-Poly1305 file encryption and decryption package.
"""

from .file_format import (
    FileHeader,
    MAGIC_HEADER,
    CURRENT_VERSION,
    KDF_PBKDF2_HMAC_SHA256,
    DEFAULT_ITERATIONS,
    SALT_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
    FileFormatError,
    sanitize_filename,
)
from .encryption import (
    derive_key,
    encrypt_data,
    decrypt_data,
    CryptoError,
    DecryptionError,
    ValidationError,
    assess_password_strength,
)

__all__ = [
    "FileHeader",
    "MAGIC_HEADER",
    "CURRENT_VERSION",
    "KDF_PBKDF2_HMAC_SHA256",
    "DEFAULT_ITERATIONS",
    "SALT_SIZE",
    "NONCE_SIZE",
    "TAG_SIZE",
    "FileFormatError",
    "sanitize_filename",
    "derive_key",
    "encrypt_data",
    "decrypt_data",
    "CryptoError",
    "DecryptionError",
    "ValidationError",
    "assess_password_strength",
]
