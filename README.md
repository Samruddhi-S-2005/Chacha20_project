# SecureFile: ChaCha20-Poly1305 Secure File Encryption & Decryption System

[![Python 3.11](https://img.shields.io/badge/python-3.11-blue.svg)](https://www.python.org/downloads/)
[![Cryptography](https://img.shields.io/badge/cryptography-ChaCha20--Poly1305-green.svg)](https://cryptography.io/)
[![Flask](https://img.shields.io/badge/framework-Flask%203.1-orange.svg)](https://flask.palletsprojects.com/)
[![Tests](https://img.shields.io/badge/tests-30%20passed%20%7C%20100%25-brightgreen.svg)]()

A modern, web-based, college cryptography and network security capstone project demonstrating **Authenticated Encryption with Associated Data (AEAD)** using **ChaCha20-Poly1305 (RFC 8439)** and **PBKDF2-HMAC-SHA256** key derivation.

---

## 1. Project Overview

**SecureFile** is an educational, local file encryption utility built to demonstrate genuine cryptographic principles. Unlike legacy utilities that use unauthenticated symmetric block ciphers (such as AES-CBC without integrity tags, which are prone to padding oracle and bit-flipping attacks), SecureFile employs **RFC 8439 ChaCha20-Poly1305**.

Every encryption operation derives a 256-bit symmetric key from a user password using **PBKDF2-HMAC-SHA256 with 600,000 iterations** and a unique 16-byte random salt. All container metadata (version, iteration count, salt, nonce, and original filename) is cryptographically bound to the 128-bit Poly1305 authentication tag as **Associated Authenticated Data (AAD)**. If any byte in the header or ciphertext is altered, the authentication check fails and no plaintext is released.

---

## 2. Main Features

- **Genuine AEAD Encryption:** Powered by the Python `cryptography` library (`ChaCha20Poly1305`).
- **Resilient Key Derivation:** PBKDF2-HMAC-SHA256 with 600,000 iterations to withstand offline dictionary and GPU brute-force attacks.
- **Strict Binary Container (`.sfe`):** A custom binary header with magic bytes (`SECFILE1`), format version, KDF configuration, salt, nonce, and length-prefixed filename.
- **Full Metadata Integrity (AAD):** Container header is authenticated as Associated Authenticated Data, preventing version downgrade or metadata tampering.
- **Zero Information Leakage:** Uniform, generic error responses prevent oracle attacks from distinguishing between wrong passwords and corrupted ciphertexts.
- **Client-Side Password Strength Meter:** Evaluates password complexity and entropy locally without transmitting passwords over any external network.
- **Path Traversal & Injection Defense:** Sanitizes filenames, uses opaque UUID4 download tokens, and isolates temporary files.
- **CSRF & Security Headers:** Enforces session-bound CSRF tokens and sets `nosniff`, `DENY`, and `no-store` cache headers.
- **Clean, Modern UI:** Responsive interface built with HTML5, CSS3, and vanilla JavaScript (no React or Node.js runtime).

---

## 3. Technology Stack

- **Backend:** Python 3.11.9
- **Web Framework:** Flask 3.1.3
- **Cryptography:** Python `cryptography` 50.0.2 (using `ChaCha20Poly1305` and `PBKDF2HMAC`)
- **Random Entropy:** Python standard library `secrets` (OS CSPRNG)
- **Frontend:** HTML5, CSS3, Vanilla JavaScript (zero third-party JS frameworks)
- **Automated Testing:** `pytest` 9.1.1
- **Target OS:** Windows 10/11 (with Windows PowerShell) / Linux / macOS

---

## 4. Project Directory Structure

```
CNS_Project/
│
├── app.py                      # Flask application and secure REST API routes
├── requirements.txt            # Project dependencies
├── README.md                   # Setup guide, architecture, and instructions
├── .gitignore                  # Git exclusions for venv, temp files, and caches
│
├── crypto_utils/               # Core cryptographic package
│   ├── __init__.py             # Package exports
│   ├── encryption.py           # ChaCha20-Poly1305 and PBKDF2 operations
│   └── file_format.py          # Binary container serializer, parser, and validator
│
├── templates/
│   └── index.html              # Clean single-page dashboard
│
├── static/
│   ├── css/
│   │   └── style.css           # Professional security utility stylesheet
│   └── js/
│       └── app.js              # Vanilla JS frontend controller
│
├── tests/
│   ├── test_encryption.py      # Cryptographic primitive and key derivation tests
│   ├── test_file_format.py     # Binary container and parser boundary tests
│   └── test_routes.py          # Flask route, CSRF, upload/download, and security tests
│
└── docs/
    ├── PROJECT_REPORT.md       # Comprehensive 24-section college project report
    ├── DEMO_SCRIPT.md          # 5-7 minute demonstration script and viva Q&A
    └── TEST_CASES.md           # Detailed test case matrix with verified results
```

---

## 5. Prerequisites & Environment Setup (Windows PowerShell)

Ensure that **Python 3.11** is installed on your Windows computer.

### Step 1: Open Windows PowerShell
Navigate to the project root directory:
```powershell
cd d:\Samruddhi\Projects\CNS_Project\ChaCha20
```

### Step 2: Create a Python Virtual Environment
```powershell
py -3.11 -m venv .venv
```
*(If `py -3.11` is not mapped, use `python -m venv .venv`)*

### Step 3: Activate the Virtual Environment
```powershell
.\.venv\Scripts\Activate.ps1
```
> **Note on PowerShell Script Execution Policy:**  
> If PowerShell displays an execution policy error, enable script execution for your session by running:
> ```powershell
> Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
> .\.venv\Scripts\Activate.ps1
> ```

### Step 4: Upgrade Pip and Install Dependencies
```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

---

## 6. How to Run the Application

Launch the Flask server in the active virtual environment:
```powershell
python app.py
```

You should see output similar to:
```
==================================================================
 SecureFile: ChaCha20-Poly1305 File Encryption & Decryption System
 Binding locally to http://127.0.0.1:5000 (Debug mode: OFF)
==================================================================
 * Serving Flask app 'app'
 * Debug mode: off
 * Running on http://127.0.0.1:5000
```

Open your browser and navigate to:
```
http://127.0.0.1:5000
```

---

## 7. How to Run Automated Tests

To execute the complete 30-case automated test suite with verbose reporting:

```powershell
python -m pytest -v
```

Expected output:
```
tests/test_encryption.py::test_password_strength_assessment PASSED       [  3%]
...
tests/test_routes.py::test_oversized_file_rejected PASSED                [100%]

============================= 30 passed in 2.06s ==============================
```

To run tests in quiet mode:
```powershell
python -m pytest -q
```

---

## 8. Cryptographic Architecture

### 1. Key Derivation (PBKDF2-HMAC-SHA256)
- **Input:** User passphrase + 16-byte cryptographically secure random salt (`secrets.token_bytes(16)`).
- **Parameters:** 600,000 iterations using HMAC-SHA256.
- **Output:** Exactly 32 bytes (256 bits) of high-entropy key material.
- **Security:** Renders precomputed rainbow tables useless and slows down brute-force cracking attempts by several orders of magnitude.

### 2. Nonce Generation
- A fresh, random 12-byte (96-bit) nonce is generated via `secrets.token_bytes(12)` for every single encryption operation.
- Nonce reuse with the same key is strictly avoided.

### 3. ChaCha20 Stream Cipher
- 256-bit symmetric stream cipher operating on a $4 \times 4$ matrix of 32-bit words across 20 quarter rounds.
- Uses only Addition, Rotation, and XOR (ARX) operations, executing in constant time and immune to cache-timing attacks.

### 4. Poly1305 AEAD Authentication
- Generates a 128-bit authentication tag over the ciphertext and Associated Authenticated Data (AAD).
- The binary header (magic, version, KDF ID, iteration count, salt, nonce, and original filename) is provided as AAD.
- If even one bit in the ciphertext or header is modified, `InvalidTag` is raised and the data is safely rejected.

---

## 9. Binary File Container Specification (`.sfe`)

| Byte Offset | Length (Bytes) | Field Name | Description |
| :--- | :--- | :--- | :--- |
| `0` | 8 | Magic Header | ASCII `SECFILE1` |
| `8` | 2 | Version | Big-endian uint16 (`1`) |
| `10` | 1 | KDF Identifier | uint8 (`1` for PBKDF2-HMAC-SHA256) |
| `11` | 4 | Iteration Count| Big-endian uint32 (`600,000`) |
| `15` | 1 | Salt Length | uint8 (`16`) |
| `16` | 16 | Salt Bytes | 16-byte random salt |
| `32` | 1 | Nonce Length | uint8 (`12`) |
| `33` | 12 | Nonce Bytes | 12-byte random nonce |
| `45` | 2 | Filename Length| Big-endian uint16 ($L$) |
| `47` | $L$ | Original Filename| UTF-8 encoded sanitized filename |
| `47 + L` | Remainder | Payload | Ciphertext + 16-byte Poly1305 MAC tag |

---

## 10. Security Limitations

1. **Host-Level Hygiene:** Encryption protects data at rest and during transmission. If the host machine running the browser is compromised with keyloggers or malware, master passwords may be intercepted.
2. **File Size Limit (50 MB):** The application reads file data into memory buffers for processing. Files larger than 50 MB should be processed using a chunked streaming pipeline (documented in Future Enhancements).
3. **Password Entropy:** The system cannot protect against extremely weak passwords (e.g. `123456`) if an attacker conducts an offline dictionary attack. Users are strongly advised to select passwords with score 3 ("Strong") or higher.

---

## 11. Troubleshooting Common Issues

### Issue 1: PowerShell Script Execution Error
**Message:** `File ... Activate.ps1 cannot be loaded because running scripts is disabled on this system.`  
**Solution:** Run the following command in PowerShell:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### Issue 2: Port 5000 Already in Use
**Message:** `OSError: [Errno 98] Address already in use: ('127.0.0.1', 5000)` or `WinError 10048`  
**Solution:** Another process or background instance is occupying port 5000. Find and stop it in PowerShell:
```powershell
Get-Process -Id (Get-NetTCPConnection -LocalPort 5000).OwningProcess | Stop-Process -Force
```
Or edit the port number in the last line of `app.py` (`app.run(..., port=5001)`).

### Issue 3: Missing Visual C++ Redistributable for Cryptography
**Message:** `ImportError: DLL load failed while importing _rust`  
**Solution:** Ensure the Microsoft Visual C++ 2015-2022 Redistributable (x64) is installed, or upgrade pip and re-install cryptography from the official binary wheel:
```powershell
python -m pip install --upgrade pip
pip install --force-reinstall cryptography
```
