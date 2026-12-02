# ACADEMIC PROJECT REPORT

## ChaCha20-Poly1305-Based Secure File Encryption and Decryption System

---

**Submitted in partial fulfillment of the requirements for the award of the degree of**  
**Bachelor of Engineering / Technology in Computer Science & Engineering**

---

### **Project Team Details**
- **Student Name 1:** [STUDENT_NAME_1] &emsp;&emsp; **USN:** [USN_1]
- **Student Name 2:** [STUDENT_NAME_2] &emsp;&emsp; **USN:** [USN_2]
- **Student Name 3:** [STUDENT_NAME_3] &emsp;&emsp; **USN:** [USN_3]
- **Student Name 4:** [STUDENT_NAME_4] &emsp;&emsp; **USN:** [USN_4]

**Under the Guidance of:**  
**[GUIDE_NAME]**  
*Designation / Department of Computer Science & Engineering*  
*[COLLEGE_NAME]*  
*[AFFILIATED_UNIVERSITY]*  

**Academic Year:** 2025–2026

---

## 1. Abstract

Data confidentiality and integrity are fundamental pillars of modern computer and network security. Legacy file encryption utilities often employ symmetric block ciphers such as AES in unauthenticated modes (e.g., CBC or CTR) alongside ad-hoc MAC schemes, making them vulnerable to padding oracle attacks, bit-flipping manipulations, and metadata tampering. 

This project presents **SecureFile**, a web-based local file encryption and decryption application engineered with Authenticated Encryption with Associated Data (AEAD) using the **ChaCha20-Poly1305** algorithm (RFC 8439). The system implements a password-based security architecture combining PBKDF2-HMAC-SHA256 (600,000 iterations) with a cryptographically secure 128-bit random salt to derive a 256-bit symmetric encryption key. A unique 96-bit nonce is generated for every operation. To enforce end-to-end container integrity, a custom binary file format (`.sfe`) is developed where all critical container metadata—including magic header bytes, format version, key derivation parameters, salt, nonce, and original filename—is bound to the 128-bit Poly1305 MAC tag as Associated Authenticated Data (AAD). 

The system guarantees that any modification to the ciphertext, authentication tag, or container metadata immediately causes authentication failure, preventing unauthorized access and tampering. The application is implemented in Python using Flask and the Python `cryptography` library, featuring a clean, responsive web interface built with vanilla HTML5, CSS3, and JavaScript, backed by an automated test suite executed with `pytest`.

---

## 2. Introduction

Symmetric key cryptography is the primary mechanism for encrypting bulk data due to its high throughput and computational efficiency. However, confidentiality without integrity guarantees is inadequate; an active adversary can tamper with encrypted payloads to alter plaintext upon decryption or exploit error channels to recover secret keys. 

Traditional encryption systems frequently treated encryption and authentication as separate, loosely coupled steps (e.g., Encrypt-and-MAC, MAC-then-Encrypt, or unauthenticated block modes). In recent years, cryptographic engineering has converged on **Authenticated Encryption with Associated Data (AEAD)** as the gold standard. AEAD primitives simultaneously guarantee confidentiality, integrity, and authenticity while cryptographically binding unencrypted contextual metadata to the authentication tag.

ChaCha20-Poly1305, designed by Daniel J. Bernstein and standardized in IETF RFC 8439, is an AEAD cipher that pairs the high-speed ChaCha20 stream cipher with the Poly1305 universal hash message authentication code. It is utilized by major security protocols including TLS 1.3, WireGuard, and OpenSSH. SecureFile harnesses this state-of-the-art AEAD cipher to deliver a transparent, educational, and secure file protection utility.

---

## 3. Problem Statement

Many widely used file encryption utilities and academic demonstrations suffer from key architectural vulnerabilities:
1. **Lack of Authenticated Encryption:** Relying on unauthenticated ciphers where bit-flipping attacks can silently corrupt or maliciously alter the decrypted output without detection.
2. **Weak Key Derivation:** Storing passwords directly, using fast hash functions (e.g., MD5 or single-round SHA-256) prone to instant rainbow-table and GPU brute-force attacks, or omitting unique salts.
3. **Nonce Reuse:** Static or predictable Initialization Vectors / nonces that catastrophic destroy stream cipher confidentiality.
4. **Metadata Vulnerability:** Omitting file metadata (such as original filename, container version, and KDF iterations) from cryptographic verification, enabling downgrade and extension-spoofing attacks.
5. **Information Leakage via Error Messages:** Verbose cryptographic error traces that inform attackers whether a password was incorrect or an authentication tag failed, facilitating oracle attacks.

---

## 4. Objectives

The primary objectives of this project are:
1. **Implement RFC 8439 ChaCha20-Poly1305:** Provide verified authenticated encryption and decryption for arbitrary user files (text, images, PDFs, binaries, and empty files) up to 50 MB.
2. **Implement Resilient Key Derivation:** Derive a 256-bit key from a user passphrase using PBKDF2-HMAC-SHA256 with at least 600,000 iterations and a 16-byte cryptographically secure random salt (`secrets.token_bytes`).
3. **Design a Strict Binary Container Format:** Create a versioned binary container (`.sfe`) with a magic header (`SECFILE1`), version, KDF identifiers, salt, nonce, and length-prefixed sanitized filename.
4. **Enforce Associated Authenticated Data (AAD):** Bind the entire container header to the Poly1305 MAC tag as AAD to prevent metadata tampering and downgrade attacks.
5. **Mitigate Side-Channel and Oracle Leaks:** Return uniform, generic error responses upon failure without exposing keys, passwords, or internal exceptions.
6. **Develop a Professional Web Dashboard:** Provide an accessible single-page web interface with real-time password strength estimation, drag-and-drop file upload, and transparent cryptographic explanations.
7. **Comprehensive Automated Verification:** Validate system correctness with unit, integration, and security test suites using `pytest`.

---

## 5. Scope of the Project

- **In Scope:**
  - Local browser-to-server file encryption and decryption.
  - PBKDF2-HMAC-SHA256 password-based key derivation.
  - ChaCha20-Poly1305 AEAD authenticated encryption.
  - In-memory key management with immediate reference purging.
  - Strict input validation, path traversal defense, and opaque UUID4 download tokens.
  - Cross-platform support (Windows PowerShell, Linux, macOS).
  - Educational visualization of cryptographic mechanics.
- **Out of Scope:**
  - Multi-user authentication databases, cloud object storage, and public internet hosting.
  - Asymmetric public-key infrastructure (PKI) / certificate authorities (CA).
  - Hardware security modules (HSM) or smart-card token readers.

---

## 6. Existing Approach and Limitations

| Approach / Mechanism | Operational Characteristics | Inherent Vulnerabilities & Limitations |
| :--- | :--- | :--- |
| **AES-CBC (Unauthenticated)** | Plaintext XORed with previous ciphertext block; relies on PKCS#7 padding | Vulnerable to padding oracle attacks (Vaudenay attack) and silent bit-flipping. |
| **AES-CTR with separate HMAC** | Counter mode stream cipher with separate hash authentication | "Encrypt-then-MAC" errors if implemented incorrectly; metadata often left unauthenticated. |
| **Single-round Hash (MD5 / SHA-1)** | Passwords hashed directly without salt or iteration slowdown | Trivial to crack using precomputed rainbow tables or GPU hash clusters (billions of hashes/sec). |
| **Static Nonce / IV** | Fixed initialization vector across encryption sessions | Total compromise of stream cipher keystream; allows plaintext recovery via XOR of two ciphertexts. |

---

## 7. Proposed System

The proposed **SecureFile** system addresses each limitation through modern cryptographic design:
1. **AEAD via ChaCha20-Poly1305:** Unifies encryption and authentication in a single, well-analyzed construct. The 128-bit Poly1305 tag is verified before any decrypted data is returned.
2. **High-Work Factor PBKDF2:** 600,000 rounds of HMAC-SHA256 significantly slow down dictionary and brute-force attacks while executing in ~0.15s on modern hardware.
3. **CSPRNG Ephemeral Nonce & Salt:** Uses the operating system's Cryptographically Secure Pseudorandom Number Generator via Python `secrets` for 16-byte salts and 12-byte nonces.
4. **Header Binding (AAD):** The binary header is authenticated as AAD, detecting any tampering with iteration counts, salts, nonces, or filenames.
5. **Ephemeral Storage & Opaque Token Architecture:** Files are staged using unguessable UUID4 tokens, isolated from path traversal, and cleaned up automatically.

---

## 8. Hardware and Software Requirements

### Hardware Requirements
- **Processor:** x86_64 or ARM64 multi-core processor (Intel Core i3/i5/i7, AMD Ryzen, Apple Silicon).
- **RAM:** Minimum 4 GB (8 GB recommended).
- **Storage:** Minimum 500 MB free hard drive / SSD space.

### Software Requirements
- **Operating System:** Windows 10/11, Ubuntu 20.04+, or macOS 12+.
- **Language Environment:** Python 3.11.x (or compatible Python 3.10+).
- **Web Framework:** Flask 3.1+.
- **Cryptographic Library:** Python `cryptography` (version 50.0.2+).
- **Testing Framework:** `pytest` 9.1+.
- **Web Browser:** Any modern evergreen browser (Chrome, Firefox, Edge, Safari) supporting HTML5 / ES6.

---

## 9. System Architecture

```mermaid
graph TD
    User([User Browser / Client])
    
    subgraph Presentation_Layer [Presentation Layer - Web UI]
        HTML[HTML5 / CSS3 Interface]
        JS[Vanilla JavaScript Controller]
        StrengthMeter[Local Password Strength Evaluator]
    end
    
    subgraph Application_Layer [Application Layer - Flask Backend]
        Router[Flask Route Handler]
        CSRF[CSRF Protection Filter]
        TokenManager[Opaque Token & Temp Storage Manager]
    end
    
    subgraph Cryptographic_Core [Cryptographic Core Layer]
        KDF[PBKDF2-HMAC-SHA256 Derivation]
        CSPRNG[CSPRNG Nonce & Salt Generator]
        ChaCha[ChaCha20 256-bit Stream Cipher]
        Poly[Poly1305 128-bit AEAD Authenticator]
        Parser[Binary Container Serializer / Parser]
    end
    
    User -->|HTTP GET / POST| HTML
    HTML --> JS
    JS --> StrengthMeter
    JS -->|AJAX Multipart Request + CSRF| Router
    Router --> CSRF
    CSRF --> TokenManager
    TokenManager --> Cryptographic_Core
    
    Cryptographic_Core --> KDF
    Cryptographic_Core --> CSPRNG
    Cryptographic_Core --> ChaCha
    Cryptographic_Core --> Poly
    Cryptographic_Core --> Parser
    
    TokenManager -->|Opaque Download Token| JS
    JS -->|Trigger Secure Download| User
```

---

## 10. Module Descriptions

### 1. `crypto_utils/file_format.py` (Binary Container Architecture)
Responsible for structuring, serializing, validating, and parsing `.sfe` encrypted files:
- `MAGIC_HEADER`: 8-byte constant identifier (`SECFILE1`).
- `FileHeader`: Immutable dataclass encapsulating version, KDF ID, iterations, salt, nonce, and sanitized filename.
- `sanitize_filename()`: Strips path separators (`/`, `\`), null bytes, and traversal sequences (`..`), preventing directory traversal exploits.
- `FileHeader.serialize()`: Packs metadata fields into big-endian binary representation.
- `FileHeader.parse()`: Validates magic bytes, version bounds, iteration ranges, salt/nonce lengths, and payload tag bounds.

### 2. `crypto_utils/encryption.py` (Cryptographic Engine)
Encapsulates all cryptographic primitives:
- `derive_key()`: Uses `cryptography.hazmat.primitives.kdf.pbkdf2.PBKDF2HMAC` with `hashes.SHA256()` to generate a 32-byte key from password, salt, and iterations.
- `encrypt_data()`: Generates random salt and nonce, packs header, derives key, computes ciphertext and 16-byte Poly1305 MAC tag over plaintext with header as AAD, and returns complete container.
- `decrypt_data()`: Parses header, derives key, verifies Poly1305 tag across ciphertext and header AAD, and returns verified plaintext.
- `assess_password_strength()`: Analyzes length and character entropy client-side without external dependencies.

### 3. `app.py` (Web Application & API Gateway)
Implements the HTTP interface:
- `GET /`: Renders main responsive dashboard.
- `GET /api/csrf-token`: Issues session CSRF tokens.
- `POST /api/encrypt`: Validates input, coordinates encryption, and stages output with a UUID4 download token.
- `POST /api/decrypt`: Authenticates container, decrypts payload, and stages recovered file with UUID4 token.
- `GET /api/download/<token>`: Validates UUID4 token, verifies canonical path within temporary directory, and streams file with `nosniff` and `no-store` headers.
- `purge_expired_temp_files()`: Automatically removes temporary files older than 15 minutes.

### 4. `static/js/app.js` & `static/css/style.css` (User Experience)
- Tabbed view switching between Encrypt and Decrypt.
- Drag-and-drop file upload zone with human-readable file sizes.
- Real-time password strength meter and confirmation matching.
- Asynchronous form handling with loading spinners and accessible error banners.

---

## 11. ChaCha20 Algorithm Overview

ChaCha20 is a stream cipher developed by Daniel J. Bernstein based on the Salsa20 family. It operates on an internal state matrix consisting of 16 32-bit words arranged in a 4x4 grid:

$$\begin{pmatrix} c_0 & c_1 & c_2 & c_3 \\ k_0 & k_1 & k_2 & k_3 \\ k_4 & k_5 & k_6 & k_7 \\ b & n_0 & n_1 & n_2 \end{pmatrix}$$

Where:
- $c_0, c_1, c_2, c_3$: Constant 32-bit words (`"expand 32-byte k"`).
- $k_0 \dots k_7$: Eight 32-bit words forming the 256-bit encryption key.
- $b$: 32-bit block counter (starts at 0 or 1).
- $n_0, n_1, n_2$: Three 32-bit words forming the 96-bit (12-byte) nonce.

ChaCha20 processes the state through 20 rounds (10 column rounds alternating with 10 diagonal rounds) using the **Quarter Round (QR)** function:

$$a \leftarrow a + b; \quad d \leftarrow (d \oplus a) \lll 16;$$
$$c \leftarrow c + d; \quad b \leftarrow (b \oplus c) \lll 12;$$
$$a \leftarrow a + b; \quad d \leftarrow (d \oplus a) \lll 8;$$
$$c \leftarrow c + d; \quad b \leftarrow (b \oplus c) \lll 7;$$

Because ChaCha20 uses only 32-bit integer addition, bitwise XOR, and fixed circular rotations (ARX operations), its execution time is completely independent of the data being processed, making it inherently immune to cache-timing attacks that affect table-based AES implementations.

---

## 12. Poly1305 Authentication Overview

Poly1305 is a high-speed, one-time universal hash authenticator. Given a 256-bit one-time key derived from the ChaCha20 state (where the first 16 bytes serve as $r$ and the second 16 bytes as $s$), Poly1305 evaluates the message $M$ as a polynomial over the prime field:

$$\mathbb{F}_p \quad \text{where} \quad p = 2^{130} - 5$$

The message $M$ is divided into 16-byte blocks $m_1, m_2, \dots, m_k$ and converted to integers. The authentication tag $T$ is computed as:

$$T = \left( \left( \sum_{i=1}^k m_i r^{k - i + 1} \right) \bmod (2^{130} - 5) + s \right) \bmod 2^{128}$$

Poly1305 guarantees information-theoretic unforgeability: without knowledge of the secret key $r$ and $s$, the probability of an adversary successfully forging a valid tag for any altered message is bounded by $\frac{8L}{2^{106}}$, where $L$ is the message length.

---

## 13. Password-Based Key Derivation (PBKDF2-HMAC-SHA256)

Because human-chosen passwords possess low entropy compared to a 256-bit cryptographic key, a Key Derivation Function (KDF) must be employed. SecureFile uses PBKDF2 (Password-Based Key Derivation Function 2) defined in RFC 2898 and NIST SP 800-132.

Given password $P$, 16-byte random salt $S$, iteration count $c = 600,000$, and pseudorandom function $\text{PRF} = \text{HMAC-SHA256}$:

$$DK = \text{PBKDF2}(P, S, c, 32)$$
$$U_1 = \text{PRF}(P, S \mathbin{\Vert} \text{INT\_32\_BE}(1))$$
$$U_2 = \text{PRF}(P, U_1)$$
$$\vdots$$
$$U_c = \text{PRF}(P, U_{c-1})$$
$$F(P, S, c, 1) = U_1 \oplus U_2 \oplus \dots \oplus U_c$$

Deriving the key requires 600,000 sequential HMAC-SHA256 evaluations per attempt. This work factor renders offline dictionary and brute-force cracking computationally prohibitive while taking approximately 150 milliseconds for a legitimate user.

---

## 14. Encryption and Decryption Workflows

### Encryption Workflow

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Browser as Web Browser (app.js)
    participant Flask as Flask Server (app.py)
    participant KDF as PBKDF2-HMAC-SHA256
    participant AEAD as ChaCha20-Poly1305
    participant Storage as Secure Temp Storage

    User->>Browser: Select file & enter password
    Browser->>Browser: Validate match & estimate strength
    Browser->>Flask: POST /api/encrypt (File, Password, CSRF)
    Flask->>Flask: Sanitize filename & validate size (<= 50MB)
    Flask->>Flask: Generate 16B Salt & 12B Nonce (secrets CSPRNG)
    Flask->>KDF: Derive 32B Key (Password, Salt, 600,000 rounds)
    KDF-->>Flask: 32B Symmetric Key
    Flask->>Flask: Build & serialize container header
    Flask->>AEAD: Encrypt(Nonce, Plaintext, AAD=Header)
    AEAD-->>Flask: Ciphertext + 16B Poly1305 Tag
    Flask->>Flask: Assemble Header + Ciphertext + Tag
    Flask->>Flask: Purge symmetric key from memory
    Flask->>Storage: Stage encrypted .sfe with UUID4 token
    Flask-->>Browser: JSON (Download URL, metadata)
    Browser->>User: Display success & Download Button
```

### Decryption Workflow

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Browser as Web Browser (app.js)
    participant Flask as Flask Server (app.py)
    participant Parser as FileHeader Parser
    participant KDF as PBKDF2-HMAC-SHA256
    participant AEAD as ChaCha20-Poly1305

    User->>Browser: Select .sfe container & enter password
    Browser->>Flask: POST /api/decrypt (File, Password, CSRF)
    Flask->>Parser: Parse and validate container header
    alt Header invalid or truncated
        Parser-->>Flask: FileFormatError
        Flask-->>Browser: HTTP 400 "Decryption failed..."
    end
    Parser-->>Flask: Header, HeaderBytes, CiphertextAndTag
    Flask->>KDF: Derive 32B Key (Password, Salt, Stored Iterations)
    KDF-->>Flask: 32B Symmetric Key
    Flask->>AEAD: Decrypt(Nonce, CiphertextAndTag, AAD=HeaderBytes)
    alt Invalid Tag (Wrong Password or Tampered Data)
        AEAD-->>Flask: InvalidTag Exception
        Flask-->>Browser: HTTP 400 "Decryption failed..."
    else Tag Verified (Valid)
        AEAD-->>Flask: Recovered Plaintext Bytes
        Flask->>Flask: Purge symmetric key from memory
        Flask-->>Browser: JSON (Download URL, recovered filename, size)
        Browser->>User: Display success & Download Plaintext Button
    end
```

---

## 15. Encrypted File Format Design

The `.sfe` binary container is defined as follows:

| Field Name | Byte Offset | Size (Bytes) | Data Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `MAGIC_HEADER` | 0 | 8 | ASCII Bytes | Fixed identifier: `b"SECFILE1"` |
| `FORMAT_VERSION` | 8 | 2 | uint16 (Big-Endian) | Container version (`1`) |
| `KDF_IDENTIFIER` | 10 | 1 | uint8 | KDF identifier (`1` = PBKDF2-HMAC-SHA256) |
| `ITERATION_COUNT` | 11 | 4 | uint32 (Big-Endian) | Number of PBKDF2 rounds (`600,000`) |
| `SALT_LENGTH` | 15 | 1 | uint8 | Length of salt in bytes (`16`) |
| `SALT` | 16 | 16 | Binary Bytes | CSPRNG random salt for PBKDF2 |
| `NONCE_LENGTH` | 32 | 1 | uint8 | Length of nonce in bytes (`12`) |
| `NONCE` | 33 | 12 | Binary Bytes | ChaCha20 96-bit initialization nonce |
| `FILENAME_LENGTH`| 45 | 2 | uint16 (Big-Endian) | Length $L$ of UTF-8 encoded original filename |
| `ORIGINAL_FILENAME`| 47 | $L$ | UTF-8 String | Sanitized original filename ($0 \le L \le 255$) |
| `PAYLOAD` | $47 + L$ | Remainder | Binary Stream | ChaCha20 Ciphertext + 16-byte Poly1305 MAC Tag |

> **AAD Guarantee:** The entire header ($47 + L$ bytes) constitutes the Associated Authenticated Data passed to ChaCha20-Poly1305. Tampering with any byte in the header invalidates the Poly1305 MAC tag and aborts decryption.

---

## 16. Security Considerations

1. **Information Leakage Prevention:** Generic, uniform error messages prevent oracle distinction between wrong passwords and corrupted ciphertexts.
2. **Path Traversal Mitigation:** Filenames are sanitized via `sanitize_filename()`; download URLs strictly utilize UUID4 tokens, and filesystem paths are validated against `Path.resolve().relative_to()`.
3. **Cross-Site Request Forgery (CSRF):** All state-changing operations (`POST /api/encrypt` and `POST /api/decrypt`) enforce session-bound CSRF tokens.
4. **Denial of Service (DoS) Defense:** Maximum upload size is strictly capped at 50 MB via `MAX_CONTENT_LENGTH`.
5. **Memory Sanitation:** Symmetric key variables are explicitly dereferenced (`del key`) in `finally` blocks immediately following encryption or decryption.
6. **MIME Sniffing & Cache Prevention:** HTTP security headers enforce `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy`, and `Cache-Control: no-store`.

---

## 17. Implementation Details

- **Language:** Python 3.11.9
- **Core Cryptography:** `cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305`
- **Key Derivation:** `cryptography.hazmat.primitives.kdf.pbkdf2.PBKDF2HMAC`
- **Entropy Generation:** Python `secrets.token_bytes()`
- **HTTP Engine:** Flask 3.1.3
- **Frontend Architecture:** Vanilla JavaScript (ES6), HTML5 semantic markup, CSS3 custom properties

---

## 18. Testing Methodology and Test Cases

The testing methodology incorporates:
1. **Unit Testing:** Individual cryptographic functions (PBKDF2 determinism, entropy, strength evaluation).
2. **Container Format Testing:** Boundary validation, truncated prefix, invalid magic, version bounds, and path traversal sanitization.
3. **Integration Testing:** Full HTTP request lifecycles via Flask test client.
4. **End-to-End Live Verification:** Live server testing over HTTP with diverse file types (Text, PDF, PNG, Unicode, Empty).

---

## 19. Actual Test Results

The test suite was executed against Python 3.11.9 on Windows:

```
platform win32 -- Python 3.11.9, pytest-9.1.1, pluggy-1.7.0
rootdir: D:\Samruddhi\Projects\CNS_Project
collected 30 items

tests/test_encryption.py::test_password_strength_assessment PASSED       [  3%]
tests/test_encryption.py::test_derive_key_properties PASSED              [  6%]
tests/test_encryption.py::test_encrypt_decrypt_text_file PASSED          [ 10%]
tests/test_encryption.py::test_encrypt_decrypt_binary_file PASSED        [ 13%]
tests/test_encryption.py::test_encrypt_decrypt_empty_file PASSED         [ 16%]
tests/test_encryption.py::test_encrypt_decrypt_unicode_filename PASSED   [ 20%]
tests/test_encryption.py::test_wrong_password_fails_safely PASSED        [ 23%]
tests/test_encryption.py::test_tampered_ciphertext_fails_authentication PASSED [ 26%]
tests/test_encryption.py::test_tampered_header_metadata_fails_authentication PASSED [ 30%]
tests/test_encryption.py::test_truncated_file_fails_safely PASSED        [ 33%]
tests/test_encryption.py::test_missing_password_validation PASSED        [ 36%]
tests/test_file_format.py::test_sanitize_filename_path_traversal PASSED  [ 40%]
tests/test_file_format.py::test_sanitize_filename_edge_cases PASSED      [ 43%]
tests/test_file_format.py::test_file_header_roundtrip PASSED             [ 46%]
tests/test_file_format.py::test_header_rejects_truncated_prefix PASSED   [ 50%]
tests/test_file_format.py::test_header_rejects_invalid_magic PASSED      [ 53%]
tests/test_file_format.py::test_header_rejects_unsupported_version PASSED [ 56%]
tests/test_file_format.py::test_header_rejects_unsupported_kdf PASSED    [ 60%]
tests/test_file_format.py::test_header_rejects_iteration_bounds PASSED   [ 63%]
tests/test_file_format.py::test_header_rejects_missing_payload_tag PASSED [ 66%]
tests/test_routes.py::test_index_route PASSED                            [ 70%]
tests/test_routes.py::test_health_check PASSED                           [ 73%]
tests/test_routes.py::test_password_strength_route PASSED                [ 76%]
tests/test_routes.py::test_csrf_protection_on_encrypt PASSED             [ 80%]
tests/test_routes.py::test_encrypt_validation_errors PASSED              [ 83%]
tests/test_routes.py::test_full_encrypt_decrypt_download_workflow PASSED [ 86%]
tests/test_routes.py::test_tampered_file_rejected_by_decrypt_api PASSED  [ 90%]
tests/test_routes.py::test_download_security_and_path_traversal PASSED   [ 93%]
tests/test_routes.py::test_temporary_files_cleanup PASSED                [ 96%]
tests/test_routes.py::test_oversized_file_rejected PASSED                [100%]

============================= 30 passed in 2.06s ==============================
```

**End-to-End Live HTTP Test Results:**
- `notes.txt` (134 bytes): Encrypted (206B) $\rightarrow$ Tamper rejected $\rightarrow$ Wrong password rejected $\rightarrow$ Recovered with 100% byte match.
- `document.pdf` (134 bytes): Encrypted (209B) $\rightarrow$ Tamper rejected $\rightarrow$ Wrong password rejected $\rightarrow$ Recovered with 100% byte match.
- `graphic.png` (297 bytes): Encrypted (371B) $\rightarrow$ Tamper rejected $\rightarrow$ Wrong password rejected $\rightarrow$ Recovered with 100% byte match.
- `unicode_résumé_🔒.txt` (66 bytes): Encrypted (154B) $\rightarrow$ Tamper rejected $\rightarrow$ Wrong password rejected $\rightarrow$ Recovered with 100% byte match.
- `empty_file.bin` (0 bytes): Encrypted (77B) $\rightarrow$ Tamper rejected $\rightarrow$ Wrong password rejected $\rightarrow$ Recovered with 100% byte match.

---

## 20. Limitations

1. **Single-Node In-Memory Architecture:** Designed for single-instance local deployments; not configured for multi-server clustered sessions.
2. **Memory Footprint for Very Large Files:** Uploaded files are read into memory buffers, which limits practical single-file sizes to $\le 50$ MB.
3. **Host Security Dependency:** Local application security inherently relies upon the security of the host machine (absence of keyloggers or malware in the local environment).

---

## 21. Future Enhancements

1. **Chunked Streaming AEAD:** Implement streaming ChaCha20-Poly1305 with per-chunk sequence counters to support files larger than 1 GB without RAM constraints.
2. **Argon2id Key Derivation:** Upgrade KDF options to Argon2id (RFC 9106) for memory-hard resistance against ASIC password-cracking hardware.
3. **Client-Side WebAssembly (Wasm) Encryption:** Execute encryption inside browser Web Workers using compiled WebAssembly to enable zero-knowledge encryption before bytes reach the server.
4. **Hardware Token (FIDO2 / YubiKey) Support:** Integrate WebAuthn credentials as second-factor encryption keys.

---

## 22. Conclusion

The **SecureFile** project successfully demonstrates a complete, robust, and mathematically sound file encryption and decryption application utilizing RFC 8439 ChaCha20-Poly1305 and PBKDF2-HMAC-SHA256. By binding container metadata as Associated Authenticated Data, the design guarantees that any tampering or bit-flipping attack is immediately detected before any plaintext is revealed. Automated unit testing with `pytest` and live end-to-end HTTP verification confirm 100% byte-for-byte fidelity and zero error leakage. The project satisfies all requirements for an academic cryptography and computer security capstone system.

---

## 23. References

1. Nir, Y., & Langley, A. (2018). *ChaCha20 and Poly1305 for IETF Protocols*. RFC 8439, Internet Engineering Task Force (IETF).
2. Bernstein, D. J. (2008). *The ChaCha family of stream ciphers*. State of the Art of Stream Ciphers (SASC).
3. Bernstein, D. J. (2005). *The Poly1305-AES message-authentication code*. Fast Software Encryption (FSE), Lecture Notes in Computer Science.
4. Kaliski, B. (2000). *PKCS #5: Password-Based Cryptography Specification Version 2.0*. RFC 2898 / NIST SP 800-132.
5. Python Cryptographic Authority (PyCA). (2026). *cryptography: Cryptographic Recipes and Primitives*. https://cryptography.io/
6. Pallets Projects. (2026). *Flask: A Python Microframework*. https://flask.palletsprojects.com/
