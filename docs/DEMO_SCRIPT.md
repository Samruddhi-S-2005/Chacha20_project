# SecureFile - Final Project Demonstration Script

**Project Title:** ChaCha20-Poly1305-Based Secure File Encryption and Decryption System  
**Estimated Duration:** 5 to 7 Minutes  
**Target Audience:** Evaluators, Professors, and External Examiners  

---

## Demonstration Setup Checklist (Before Presenting)

1. Open Windows PowerShell in the project directory:
   ```powershell
   cd d:\Samruddhi\Projects\CNS_Project\ChaCha20
   ```
2. Activate the virtual environment:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```
3. Have a terminal tab ready to launch the application:
   ```powershell
   python app.py
   ```
4. Open your web browser to:
   ```
   http://127.0.0.1:5000
   ```
5. Prepare a sample text file (`demo_secret.txt`), a sample PDF, or an image file on your desktop.

---

## Timed Demonstration Flow

### 0:00 - 1:00 | Introduction & Problem Statement

**Action:** Show the title slide or open browser to `http://127.0.0.1:5000`.

**Speaker Talking Points:**
> "Good morning, respected professors and examiners. Today we present **SecureFile**, an authenticated file encryption and decryption system built using **ChaCha20-Poly1305** and **PBKDF2-HMAC-SHA256**.
>
> Many traditional encryption tools use legacy symmetric modes like AES-CBC without authentication. In those systems, attackers can perform bit-flipping attacks, tamper with headers, or exploit padding oracle vulnerabilities.
>
> Our objective was to implement an **AEAD (Authenticated Encryption with Associated Data)** system that guarantees not only absolute confidentiality, but also mathematical proof that neither the encrypted payload nor the file metadata has been altered by even a single bit."

---

### 1:00 - 2:15 | Cryptographic Architecture & Design

**Action:** Scroll down to the **How It Works** and **Technical Specifications** section on the web page.

**Speaker Talking Points:**
> "Here on our dashboard, you can see the 4-phase cryptographic pipeline:
>
> 1. **Key Derivation:** We do not use plain passwords directly. We use PBKDF2 with SHA-256 running **600,000 iterations** combined with a fresh **16-byte random salt** generated using Python's `secrets` module. This provides immense resistance against dictionary and GPU cracking attacks.
> 2. **Fresh Nonce:** For every encryption event, an ephemeral 12-byte nonce is generated. Nonces are never reused.
> 3. **ChaCha20 Stream Cipher:** A 256-bit stream cipher using 20 quarter rounds over a 4x4 matrix. Because it uses only addition, rotation, and XOR (ARX), it is completely immune to cache-timing attacks.
> 4. **Poly1305 MAC with AAD:** Poly1305 computes a 128-bit authentication tag over the ciphertext and the **Associated Authenticated Data (AAD)**. We bind the entire binary container header—including magic bytes, version, iteration count, salt, nonce, and original filename—as AAD. Any tampering with metadata or ciphertext instantly invalidates the tag."

---

### 2:15 - 3:30 | Live Demo 1: Encryption & Password Strength

**Action:**
1. Click **Encrypt a File** tab.
2. Drag and drop or browse to select `demo_secret.txt`.
3. Highlight the displayed file badge showing filename and size.
4. Type `pass` in the password field: show the strength meter turns **Red (Weak)**.
5. Change password to `CollegeCryptoDemo2026!#`: show the strength meter turns **Emerald (Very Strong)** with instant feedback.
6. Toggle the **Show/Hide password eye icon** to confirm input.
7. Click **Encrypt File**.
8. Observe the quick execution (~0.15s), and view the **Result Card**.

**Speaker Talking Points:**
> "Let us perform a live encryption. We choose our file `demo_secret.txt`. 
>
> As I type our password, our local client-side strength meter dynamically scores entropy without leaking the password over the network.
>
> When I click 'Encrypt File', the backend derives the 256-bit key, initializes the AEAD cipher, encrypts the raw bytes, binds the header as AAD, and packs everything into our documented `.sfe` binary format.
>
> Notice the result card: it displays the original filename, the container name `demo_secret.txt.sfe`, original size, and encrypted size. The 72-byte difference accounts for the binary header and the 16-byte Poly1305 MAC tag.
>
> I now click **Download Encrypted File**."

---

### 3:30 - 4:30 | Live Demo 2: Security Verification & Wrong Password Rejection

**Action:**
1. Switch to the **Decrypt a File** tab.
2. Select the downloaded `demo_secret.txt.sfe` file.
3. Enter an incorrect password: `WrongPassword123!`.
4. Click **Decrypt File**.
5. Show the red error alert: *"Decryption failed. The password may be incorrect or the encrypted file may have been modified."*

**Speaker Talking Points:**
> "Now let us verify our security constraints. A crucial requirement in cryptographic engineering is preventing information leakage.
>
> When I attempt decryption with a wrong password, Poly1305 tag verification fails. Notice the error: it is a uniform, generic message. We do not expose whether the password, salt, or tag failed, and we never expose internal exceptions or server traces. This prevents oracle attacks."

---

### 4:30 - 5:30 | Live Demo 3: Tampering & Bit-Flipping Integrity Defense

**Action:**
1. Open PowerShell or a text editor to alter a single byte in `demo_secret.txt.sfe`.
   *(Or explain the automated test case where a single bit was flipped)*:
2. Attempt decryption of the modified file with the **correct password**.
3. Show that decryption is immediately rejected because the Poly1305 MAC tag validation fails.

**Speaker Talking Points:**
> "Next, let us demonstrate integrity defense against active tampering. In legacy AES-CBC or CTR without AEAD, an adversary could flip bits in transit to silently corrupt documents or modify bank balances.
>
> Here, if an adversary flips even a single bit in the ciphertext or tampers with the filename or iteration count in the header, Poly1305 detects the forgery and rejects the file completely. Zero bytes of unauthenticated plaintext are ever released to the user."

---

### 5:30 - 6:15 | Live Demo 4: Successful Decryption & 100% Byte Recovery

**Action:**
1. Enter the correct password: `CollegeCryptoDemo2026!#`.
2. Click **Decrypt File**.
3. Show the success banner: *"Authentication & Decryption Verified - 128-bit Poly1305 Tag Validated"*.
4. Click **Download Recovered Original File**.
5. Open the recovered file in Notepad: demonstrate that the content is 100% identical.

**Speaker Talking Points:**
> "Now, we provide the authentic master password.
>
> The server derives the identical key, authenticates the container header and ciphertext, confirms the Poly1305 MAC, and releases the exact original bytes.
>
> Opening the downloaded file confirms 100% byte-for-byte exact equality with zero corruption."

---

### 6:15 - 7:00 | Automated Test Suite & Conclusion

**Action:**
1. Switch to PowerShell and run:
   ```powershell
   python -m pytest -v
   ```
2. Display the **30 passing tests** covering edge cases, empty files, unicode, tampering, and CSRF.

**Speaker Talking Points:**
> "To ensure rigorous software quality, we implemented 30 automated test cases with pytest covering:
> - Plaintext, binary, PDF, and zero-byte empty files.
> - Unicode and multilingual filenames.
> - Bit-flipping and header tampering detection.
> - Path traversal and CSRF protection.
> - Temporary file lifecycle and cleanup.
>
> All 30 tests pass in approximately 2 seconds. In conclusion, SecureFile provides a mathematically verified, modern AEAD file protection system suitable for real-world educational deployment.
>
> Thank you. We are now ready for your questions."

---

## Common Viva / Examiner Questions & Answers

**Q1: Why did you choose ChaCha20-Poly1305 over AES-256-GCM?**  
*Answer:* While AES-GCM is also an AEAD cipher, standard software AES implementations rely on lookup tables (S-boxes) that can be susceptible to cache-timing attacks unless hardware AES-NI instructions are available. ChaCha20-Poly1305 uses pure ARX operations (Add-Rotate-Xor) that execute in constant time on all CPU architectures, offering superior performance and software side-channel resistance.

**Q2: What is the purpose of Associated Authenticated Data (AAD)?**  
*Answer:* AAD allows metadata that must remain in plaintext (such as file format version, PBKDF2 salt, iteration count, and nonce) to be cryptographically bound to the authentication tag. If an attacker attempts to downgrade the iteration count from 600,000 to 1,000 to facilitate brute-forcing, the Poly1305 tag check fails.

**Q3: Why 600,000 iterations for PBKDF2?**  
*Answer:* NIST and OWASP recommend high iteration counts (minimum 600,000 for PBKDF2-HMAC-SHA256) to ensure that cracking tools like Hashcat or custom ASIC rigs are substantially delayed, while taking only ~0.15s on our server for a single user operation.

**Q4: How do you prevent Path Traversal vulnerabilities in downloads?**  
*Answer:* We use three layers of defense:
1. User-supplied filenames are sanitized with `sanitize_filename()` which strips directory separators and traversal patterns (`..`).
2. Download routes do not take file paths; they take opaque, random UUID4 tokens.
3. The server validates that the canonical target path strictly resides within the isolated temporary storage directory using `Path.resolve().relative_to()`.
