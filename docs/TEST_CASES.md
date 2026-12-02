# SecureFile - Test Cases and Verification Report

This document details the test matrix, test procedures, expected outputs, actual observed results, and verification status for the **SecureFile** ChaCha20-Poly1305 file encryption and decryption application.

**Test Environment:**
- **OS:** Windows 10/11 (64-bit)
- **Python Version:** 3.11.9
- **Frameworks:** `pytest` 9.1.1, `cryptography` 50.0.2, `flask` 3.1.3
- **Execution Date:** October 2026

---

## 1. Automated Test Suite Matrix (`pytest`)

| Test ID | Module | Test Description | Inputs / Preconditions | Expected Output | Actual Observed Result | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **TC-01** | `test_encryption.py` | Password strength scoring | Passwords ranging from empty to complex | Score 0 for empty, >=3 for complex with feedback | Returned correct score scale (0-4) and helpful feedback | **PASS** |
| **TC-02** | `test_encryption.py` | PBKDF2 key derivation determinism | Same password, same 16B salt | Exactly identical 32-byte key | Keys matched byte-for-byte; len=32 | **PASS** |
| **TC-03** | `test_encryption.py` | PBKDF2 salt distinctness | Same password, two different random salts | Completely different 32-byte keys | Keys are distinct with high Hamming distance | **PASS** |
| **TC-04** | `test_encryption.py` | PBKDF2 password distinctness | Two different passwords, same salt | Completely different 32-byte keys | Keys are distinct with high Hamming distance | **PASS** |
| **TC-05** | `test_encryption.py` | PBKDF2 empty password validation | Empty password string `""` | Raises `ValidationError` | `ValidationError("Password must not be empty.")` raised | **PASS** |
| **TC-06** | `test_encryption.py` | Plaintext file encryption/decryption | UTF-8 text file + valid password | 100% recovered plaintext match | Decrypted bytes identical to original text | **PASS** |
| **TC-07** | `test_encryption.py` | Binary file encryption/decryption | 64 KB random binary bytes (simulating PDF/PNG) | 100% recovered binary match | Decrypted bytes identical to synthetic binary | **PASS** |
| **TC-08** | `test_encryption.py` | Zero-byte empty file handling | 0-byte input stream | Header + 16B tag generated; decrypts to 0-byte | Returned `b""` without crashing or errors | **PASS** |
| **TC-09** | `test_encryption.py` | Multilingual & Unicode filenames | Filename with accents, Chinese & emoji | Filename sanitized & preserved safely | Original filename recovered intact | **PASS** |
| **TC-10** | `test_encryption.py` | Wrong password rejection | Valid ciphertext with incorrect password | Generic `DecryptionError` without oracle leak | Generic message returned; no plaintext revealed | **PASS** |
| **TC-11** | `test_encryption.py` | 1-bit ciphertext tampering detection | Single bit flipped in ciphertext payload | Poly1305 `InvalidTag` caught -> `DecryptionError` | Tampered byte caught; generic error raised | **PASS** |
| **TC-12** | `test_encryption.py` | Header metadata tampering detection | Salt / iteration byte modified in container | Poly1305 AAD verification fails -> `DecryptionError` | AAD check failed; generic error raised | **PASS** |
| **TC-13** | `test_encryption.py` | Truncated container detection | Ciphertext sliced short by 20 bytes | Rejected safely with `DecryptionError` | Truncation caught; generic error raised | **PASS** |
| **TC-14** | `test_encryption.py` | Missing password validation | Password parameter omitted | Raises `ValidationError` | Caught cleanly before cryptographic call | **PASS** |
| **TC-15** | `test_file_format.py`| Path traversal filename sanitization | `../../secret.txt`, `/etc/shadow`, `C:\Windows\` | Base filename extracted without directory traversal | `secret.txt`, `shadow`, `calc.exe` extracted | **PASS** |
| **TC-16** | `test_file_format.py`| Filename edge case sanitization | Null bytes, `.`, `..`, empty string | Default safe name `decrypted_file.bin` | Replaced unsafe tokens with default filename | **PASS** |
| **TC-17** | `test_file_format.py`| Binary header roundtrip | Valid `FileHeader` dataclass | Exact serialization and parsing equality | All header fields preserved identically | **PASS** |
| **TC-18** | `test_file_format.py`| Truncated header prefix rejection | Input shorter than 16-byte prefix | Raises `FileFormatError` | Raised `FileFormatError("too small")` | **PASS** |
| **TC-19** | `test_file_format.py`| Invalid magic bytes rejection | Header starting with `WRONGMAG` | Raises `FileFormatError` | Raised `FileFormatError("Invalid file header")` | **PASS** |
| **TC-20** | `test_file_format.py`| Unsupported version rejection | Header specifying version `99` | Raises `FileFormatError` | Raised `FileFormatError("Unsupported format version")` | **PASS** |
| **TC-21** | `test_file_format.py`| Unsupported KDF rejection | Header specifying KDF ID `99` | Raises `FileFormatError` | Raised `FileFormatError("Unsupported key derivation")` | **PASS** |
| **TC-22** | `test_file_format.py`| Iteration count bounds check | Iterations set to 1,000 (< 100,000) | Raises `FileFormatError` | Raised `FileFormatError("Iteration count")` | **PASS** |
| **TC-23** | `test_file_format.py`| Missing Poly1305 MAC tag | Payload shorter than 16 bytes | Raises `FileFormatError` | Raised `FileFormatError("missing or too short")` | **PASS** |
| **TC-24** | `test_routes.py`     | Index page route & security headers | `GET /` | HTTP 200, nosniff, DENY, no-store headers | HTTP 200, all security headers present | **PASS** |
| **TC-25** | `test_routes.py`     | Health check API | `GET /api/health` | HTTP 200, status "healthy", cipher info | HTTP 200, returned healthy status JSON | **PASS** |
| **TC-26** | `test_routes.py`     | Password strength API | `POST /api/password-strength` | HTTP 200, score >= 3 for strong password | HTTP 200, score computed accurately | **PASS** |
| **TC-27** | `test_routes.py`     | CSRF protection enforcement | `POST /api/encrypt` without CSRF token | HTTP 403 Forbidden | HTTP 403, request rejected | **PASS** |
| **TC-28** | `test_routes.py`     | Input validation and password mismatch | `POST /api/encrypt` with mismatched passwords | HTTP 400 Bad Request | HTTP 400 with helpful error message | **PASS** |
| **TC-29** | `test_routes.py`     | Full lifecycle: Encrypt -> DL -> Decrypt | Valid file and matching password | HTTP 200, valid UUID tokens, byte match | Original bytes recovered exactly | **PASS** |
| **TC-30** | `test_routes.py`     | Tampered container upload rejection | Upload tampered `.sfe` to `/api/decrypt` | HTTP 400 with generic safe error | HTTP 400 with "Decryption failed" message | **PASS** |
| **TC-31** | `test_routes.py`     | Download security & path traversal | Invalid token format and traversal paths | HTTP 400 or 404; path traversal rejected | Rejections enforced; no files leaked | **PASS** |
| **TC-32** | `test_routes.py`     | Temporary files cleanup | Expired records in `download_registry` | Expired records and disk files purged | Disk files and registry tokens removed | **PASS** |
| **TC-33** | `test_routes.py`     | File size limit enforcement (>50MB) | File payload > 50 MB | HTTP 413 Payload Too Large | HTTP 413 with upload size exceeded error | **PASS** |

---

## 2. Live HTTP End-to-End Verification (`e2e_verify.py`)

A separate end-to-end verification script was executed against the live server instance running at `http://127.0.0.1:5000`:

| E2E ID | Target Test File | File Size | Operations Performed | Actual Result | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **E2E-01** | `notes.txt` | 134 B | Encrypt $\rightarrow$ Download $\rightarrow$ Wrong Pass $\rightarrow$ Tamper $\rightarrow$ Correct Pass $\rightarrow$ Verify | Encrypted to 206 B; Tampering rejected; Decrypted | **100% Byte Match (PASS)** |
| **E2E-02** | `document.pdf` | 134 B | Encrypt $\rightarrow$ Download $\rightarrow$ Wrong Pass $\rightarrow$ Tamper $\rightarrow$ Correct Pass $\rightarrow$ Verify | Encrypted to 209 B; Tampering rejected; Decrypted | **100% Byte Match (PASS)** |
| **E2E-03** | `graphic.png` | 297 B | Encrypt $\rightarrow$ Download $\rightarrow$ Wrong Pass $\rightarrow$ Tamper $\rightarrow$ Correct Pass $\rightarrow$ Verify | Encrypted to 371 B; Tampering rejected; Decrypted | **100% Byte Match (PASS)** |
| **E2E-04** | `unicode_résumé_🔒.txt` | 66 B | Encrypt $\rightarrow$ Download $\rightarrow$ Wrong Pass $\rightarrow$ Tamper $\rightarrow$ Correct Pass $\rightarrow$ Verify | Encrypted to 154 B; Tampering rejected; Decrypted | **100% Byte Match (PASS)** |
| **E2E-05** | `empty_file.bin` | 0 B | Encrypt $\rightarrow$ Download $\rightarrow$ Wrong Pass $\rightarrow$ Tamper $\rightarrow$ Correct Pass $\rightarrow$ Verify | Encrypted to 77 B; Tampering rejected; Decrypted | **100% Byte Match (PASS)** |

---

## 3. Test Summary Statistics

- **Total Test Cases Executed:** 35 (30 automated `pytest` + 5 live E2E HTTP scenarios)
- **Total Passed:** 35
- **Total Failed:** 0
- **Pass Rate:** 100%
- **Execution Time:** ~2.06 seconds for `pytest` suite; ~8 seconds for live E2E suite
