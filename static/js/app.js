/**
 * SecureFile - ChaCha20-Poly1305 Cryptography Frontend Logic
 * Vanilla JavaScript (Zero external framework dependencies)
 */

document.addEventListener("DOMContentLoaded", () => {
  // --------------------------------------------------------------------------
  // Tab Switching
  // --------------------------------------------------------------------------
  const tabBtnEncrypt = document.getElementById("tab-btn-encrypt");
  const tabBtnDecrypt = document.getElementById("tab-btn-decrypt");
  const panelEncrypt = document.getElementById("panel-encrypt");
  const panelDecrypt = document.getElementById("panel-decrypt");

  function switchTab(mode) {
    if (mode === "encrypt") {
      tabBtnEncrypt.classList.add("active");
      tabBtnEncrypt.setAttribute("aria-selected", "true");
      tabBtnDecrypt.classList.remove("active");
      tabBtnDecrypt.setAttribute("aria-selected", "false");

      panelEncrypt.classList.remove("hidden");
      panelDecrypt.classList.add("hidden");
    } else {
      tabBtnDecrypt.classList.add("active");
      tabBtnDecrypt.setAttribute("aria-selected", "true");
      tabBtnEncrypt.classList.remove("active");
      tabBtnEncrypt.setAttribute("aria-selected", "false");

      panelDecrypt.classList.remove("hidden");
      panelEncrypt.classList.add("hidden");
    }
  }

  tabBtnEncrypt.addEventListener("click", () => switchTab("encrypt"));
  tabBtnDecrypt.addEventListener("click", () => switchTab("decrypt"));

  // Also bind navigation links if clicked
  document.querySelectorAll('a[href="#encrypt-section"]').forEach((link) => {
    link.addEventListener("click", (e) => {
      e.preventDefault();
      switchTab("encrypt");
      panelEncrypt.scrollIntoView({ behavior: "smooth" });
    });
  });

  document.querySelectorAll('a[href="#decrypt-section"]').forEach((link) => {
    link.addEventListener("click", (e) => {
      e.preventDefault();
      switchTab("decrypt");
      panelDecrypt.scrollIntoView({ behavior: "smooth" });
    });
  });

  // --------------------------------------------------------------------------
  // Helpers
  // --------------------------------------------------------------------------
  function formatBytes(bytes) {
    if (bytes === 0) return "0 Bytes";
    const k = 1024;
    const sizes = ["Bytes", "KB", "MB", "GB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
  }

  function setupPasswordToggle(inputId, toggleBtnId) {
    const input = document.getElementById(inputId);
    const btn = document.getElementById(toggleBtnId);
    if (!input || !btn) return;

    const openIcon = btn.querySelector(".eye-open");
    const closedIcon = btn.querySelector(".eye-closed");

    btn.addEventListener("click", () => {
      const isPassword = input.type === "password";
      input.type = isPassword ? "text" : "password";
      if (openIcon && closedIcon) {
        openIcon.classList.toggle("hidden", isPassword);
        closedIcon.classList.toggle("hidden", !isPassword);
      }
    });
  }

  setupPasswordToggle("encrypt-password", "toggle-encrypt-pass");
  setupPasswordToggle("encrypt-confirm-password", "toggle-confirm-pass");
  setupPasswordToggle("decrypt-password", "toggle-decrypt-pass");

  // --------------------------------------------------------------------------
  // Password Strength Evaluation (Client-Side)
  // --------------------------------------------------------------------------
  const encPasswordInput = document.getElementById("encrypt-password");
  const encConfirmInput = document.getElementById("encrypt-confirm-password");
  const strengthMeter = document.getElementById("strength-meter");
  const strengthText = document.getElementById("strength-text");
  const strengthTip = document.getElementById("strength-tip");
  const confirmFeedback = document.getElementById("confirm-feedback");

  function evaluatePassword(pwd) {
    if (!pwd) {
      return { score: 0, label: "Strength", tip: "Enter at least 8 characters", color: "#e2e8f0", width: "0%" };
    }

    let points = 0;
    if (pwd.length >= 8) points++;
    if (pwd.length >= 12) points++;
    const hasUpper = /[A-Z]/.test(pwd);
    const hasLower = /[a-z]/.test(pwd);
    const hasDigit = /[0-9]/.test(pwd);
    const hasSymbol = /[^A-Za-z0-9]/.test(pwd);

    const types = (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
    if (types >= 3) points++;
    if (types === 4 && pwd.length >= 12) points++;

    const config = [
      { label: "Very Weak", tip: "Too short or predictable", color: "#dc2626", width: "20%" },
      { label: "Weak", tip: "Add symbols & numbers", color: "#ea580c", width: "40%" },
      { label: "Fair", tip: "Acceptable for standard use", color: "#eab308", width: "65%" },
      { label: "Strong", tip: "Solid security against brute-force", color: "#16a34a", width: "85%" },
      { label: "Very Strong", tip: "Optimal cryptographic entropy", color: "#059669", width: "100%" },
    ];

    const res = config[Math.min(points, 4)];
    return res;
  }

  encPasswordInput.addEventListener("input", () => {
    const val = encPasswordInput.value;
    const res = evaluatePassword(val);
    strengthMeter.style.width = res.width;
    strengthMeter.style.backgroundColor = res.color;
    strengthText.textContent = res.label;
    strengthText.style.color = res.color;
    strengthTip.textContent = res.tip;

    checkPasswordMatch();
  });

  function checkPasswordMatch() {
    const p1 = encPasswordInput.value;
    const p2 = encConfirmInput.value;
    if (!p2) {
      confirmFeedback.textContent = "";
      return true;
    }
    if (p1 !== p2) {
      confirmFeedback.textContent = "Passwords do not match.";
      confirmFeedback.style.color = "#dc2626";
      return false;
    } else {
      confirmFeedback.textContent = "Passwords match.";
      confirmFeedback.style.color = "#16a34a";
      return true;
    }
  }

  encConfirmInput.addEventListener("input", checkPasswordMatch);

  // --------------------------------------------------------------------------
  // Drag & Drop File Upload Handlers
  // --------------------------------------------------------------------------
  function setupDropZone(dropZoneId, inputId, badgeId, nameId, sizeId, removeBtnId) {
    const dropZone = document.getElementById(dropZoneId);
    const fileInput = document.getElementById(inputId);
    const badge = document.getElementById(badgeId);
    const nameEl = document.getElementById(nameId);
    const sizeEl = document.getElementById(sizeId);
    const removeBtn = document.getElementById(removeBtnId);

    function updateBadge(file) {
      if (file) {
        nameEl.textContent = file.name;
        sizeEl.textContent = `(${formatBytes(file.size)})`;
        badge.classList.remove("hidden");
      } else {
        nameEl.textContent = "None";
        sizeEl.textContent = "(0 KB)";
        badge.classList.add("hidden");
        fileInput.value = "";
      }
    }

    ["dragenter", "dragover"].forEach((eventName) => {
      dropZone.addEventListener(eventName, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropZone.classList.add("dragover");
      });
    });

    ["dragleave", "drop"].forEach((eventName) => {
      dropZone.addEventListener(eventName, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropZone.classList.remove("dragover");
      });
    });

    dropZone.addEventListener("drop", (e) => {
      if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        fileInput.files = e.dataTransfer.files;
        updateBadge(e.dataTransfer.files[0]);
      }
    });

    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files.length > 0) {
        updateBadge(fileInput.files[0]);
      } else {
        updateBadge(null);
      }
    });

    removeBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      e.preventDefault();
      updateBadge(null);
    });

    return { updateBadge };
  }

  const encDrop = setupDropZone(
    "encrypt-drop-zone",
    "encrypt-file-input",
    "encrypt-file-badge",
    "encrypt-file-name",
    "encrypt-file-size",
    "encrypt-remove-file"
  );

  const decDrop = setupDropZone(
    "decrypt-drop-zone",
    "decrypt-file-input",
    "decrypt-file-badge",
    "decrypt-file-name",
    "decrypt-file-size",
    "decrypt-remove-file"
  );

  // --------------------------------------------------------------------------
  // Encrypt Form Submission
  // --------------------------------------------------------------------------
  const encryptForm = document.getElementById("encrypt-form");
  const encSubmitBtn = document.getElementById("btn-encrypt-submit");
  const encSpinner = document.getElementById("encrypt-spinner");
  const encErrorAlert = document.getElementById("encrypt-error-alert");
  const encErrorText = document.getElementById("encrypt-error-text");
  const encResultCard = document.getElementById("encrypt-result-card");
  const encResetBtn = document.getElementById("btn-encrypt-reset");

  encryptForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    encErrorAlert.classList.add("hidden");
    encResultCard.classList.add("hidden");

    const fileInput = document.getElementById("encrypt-file-input");
    if (!fileInput.files || fileInput.files.length === 0) {
      showError(encErrorAlert, encErrorText, "Please select a file to encrypt.");
      return;
    }

    const password = encPasswordInput.value;
    const confirmPassword = encConfirmInput.value;

    if (!password) {
      showError(encErrorAlert, encErrorText, "Password is required.");
      return;
    }

    if (password !== confirmPassword) {
      showError(encErrorAlert, encErrorText, "Password confirmation does not match.");
      return;
    }

    const csrfToken = document.getElementById("encrypt-csrf").value;
    const formData = new FormData();
    formData.append("file", fileInput.files[0]);
    formData.append("password", password);
    formData.append("confirm_password", confirmPassword);
    formData.append("csrf_token", csrfToken);

    setLoading(encSubmitBtn, encSpinner, true, "Encrypting File...");

    try {
      const response = await fetch("/api/encrypt", {
        method: "POST",
        body: formData,
        headers: {
          "X-CSRF-Token": csrfToken,
        },
      });

      const data = await response.json();

      if (!response.ok || !data.success) {
        showError(encErrorAlert, encErrorText, data.error || "Encryption failed.");
        return;
      }

      // Display results
      document.getElementById("res-enc-orig-name").textContent = data.original_filename;
      document.getElementById("res-enc-file-name").textContent = data.encrypted_filename;
      document.getElementById("res-enc-orig-size").textContent = formatBytes(data.original_size);
      document.getElementById("res-enc-enc-size").textContent = formatBytes(data.encrypted_size);
      document.getElementById("res-enc-cipher").textContent = data.cipher;
      document.getElementById("res-enc-kdf").textContent = `${data.kdf} (${data.iterations.toLocaleString()} rounds)`;

      const downloadBtn = document.getElementById("btn-download-encrypted");
      downloadBtn.href = data.download_url;
      downloadBtn.setAttribute("download", data.encrypted_filename);

      encResultCard.classList.remove("hidden");
      encResultCard.scrollIntoView({ behavior: "smooth" });
    } catch (err) {
      showError(encErrorAlert, encErrorText, "Network error or server unreachable.");
    } finally {
      setLoading(encSubmitBtn, encSpinner, false, "Encrypt File");
    }
  });

  encResetBtn.addEventListener("click", () => {
    encryptForm.reset();
    encDrop.updateBadge(null);
    encErrorAlert.classList.add("hidden");
    encResultCard.classList.add("hidden");
    strengthMeter.style.width = "0%";
    strengthText.textContent = "Password strength";
    strengthText.style.color = "";
    strengthTip.textContent = "Enter at least 8 characters";
    confirmFeedback.textContent = "";
  });

  // --------------------------------------------------------------------------
  // Decrypt Form Submission
  // --------------------------------------------------------------------------
  const decryptForm = document.getElementById("decrypt-form");
  const decSubmitBtn = document.getElementById("btn-decrypt-submit");
  const decSpinner = document.getElementById("decrypt-spinner");
  const decErrorAlert = document.getElementById("decrypt-error-alert");
  const decErrorText = document.getElementById("decrypt-error-text");
  const decResultCard = document.getElementById("decrypt-result-card");
  const decResetBtn = document.getElementById("btn-decrypt-reset");
  const decPasswordInput = document.getElementById("decrypt-password");

  decryptForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    decErrorAlert.classList.add("hidden");
    decResultCard.classList.add("hidden");

    const fileInput = document.getElementById("decrypt-file-input");
    if (!fileInput.files || fileInput.files.length === 0) {
      showError(decErrorAlert, decErrorText, "Please select an encrypted (.sfe) file.");
      return;
    }

    const password = decPasswordInput.value;
    if (!password) {
      showError(decErrorAlert, decErrorText, "Password is required.");
      return;
    }

    const csrfToken = document.getElementById("decrypt-csrf").value;
    const formData = new FormData();
    formData.append("file", fileInput.files[0]);
    formData.append("password", password);
    formData.append("csrf_token", csrfToken);

    setLoading(decSubmitBtn, decSpinner, true, "Authenticating & Decrypting...");

    try {
      const response = await fetch("/api/decrypt", {
        method: "POST",
        body: formData,
        headers: {
          "X-CSRF-Token": csrfToken,
        },
      });

      const data = await response.json();

      if (!response.ok || !data.success) {
        showError(decErrorAlert, decErrorText, data.error || "Decryption failed.");
        return;
      }

      // Display results
      document.getElementById("res-dec-orig-name").textContent = data.recovered_filename;
      document.getElementById("res-dec-size").textContent = formatBytes(data.recovered_size);

      const downloadBtn = document.getElementById("btn-download-decrypted");
      downloadBtn.href = data.download_url;
      downloadBtn.setAttribute("download", data.recovered_filename);

      decResultCard.classList.remove("hidden");
      decResultCard.scrollIntoView({ behavior: "smooth" });
    } catch (err) {
      showError(decErrorAlert, decErrorText, "Network error or server unreachable.");
    } finally {
      setLoading(decSubmitBtn, decSpinner, false, "Decrypt File");
    }
  });

  decResetBtn.addEventListener("click", () => {
    decryptForm.reset();
    decDrop.updateBadge(null);
    decErrorAlert.classList.add("hidden");
    decResultCard.classList.add("hidden");
  });

  // --------------------------------------------------------------------------
  // UI State Helpers
  // --------------------------------------------------------------------------
  function setLoading(btn, spinner, isLoading, text) {
    const btnText = btn.querySelector(".btn-text");
    if (isLoading) {
      btn.disabled = true;
      spinner.classList.remove("hidden");
      if (btnText) btnText.textContent = text;
    } else {
      btn.disabled = false;
      spinner.classList.add("hidden");
      if (btnText) btnText.textContent = text;
    }
  }

  function showError(alertEl, textEl, message) {
    textEl.textContent = message;
    alertEl.classList.remove("hidden");
    alertEl.scrollIntoView({ behavior: "smooth" });
  }
});
