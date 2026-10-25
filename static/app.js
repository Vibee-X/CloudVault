/**
 * CloudVault - Client Application Logic
 * Vanilla JavaScript implementation for file upload, progress monitoring,
 * vault listing, educational cryptographic inspection, and authenticated download.
 *
 * Security (Milestone 2):
 * - Management tokens stored per-file in localStorage for authorization.
 * - All dynamic manifest values rendered via textContent (never innerHTML).
 * - Download modal displays rate-limit (429) feedback.
 */

document.addEventListener("DOMContentLoaded", () => {
  // --- DOM Elements ---
  const dropZone = document.getElementById("drop-zone");
  const fileInput = document.getElementById("file-input");
  const dropZoneContent = document.getElementById("drop-zone-content");
  const selectedPreview = document.getElementById("selected-file-preview");
  const previewFilename = document.getElementById("preview-filename");
  const previewSize = document.getElementById("preview-size");
  const previewChunks = document.getElementById("preview-chunks");
  const btnClearFile = document.getElementById("btn-clear-file");

  const uploadForm = document.getElementById("upload-form");
  const uploadPassword = document.getElementById("upload-password");
  const btnToggleUploadPass = document.getElementById("btn-toggle-upload-pass");
  const strengthBar = document.getElementById("strength-bar");
  const strengthLabel = document.getElementById("strength-label");
  const uploadProgressContainer = document.getElementById("upload-progress-container");
  const uploadProgressFill = document.getElementById("upload-progress-fill");
  const uploadPercentage = document.getElementById("upload-percentage");
  const uploadStatusText = document.getElementById("upload-status-text");
  const btnUpload = document.getElementById("btn-upload");
  const btnUploadText = document.getElementById("btn-upload-text");

  const vaultSearch = document.getElementById("vault-search");
  const btnRefresh = document.getElementById("btn-refresh");
  const filesLoading = document.getElementById("files-loading");
  const filesEmpty = document.getElementById("files-empty");
  const filesTableWrapper = document.getElementById("files-table-wrapper");
  const filesTableBody = document.getElementById("files-table-body");

  // Stats Elements
  const statTotalFiles = document.getElementById("stat-total-files");
  const statTotalChunks = document.getElementById("stat-total-chunks");
  const statTotalSize = document.getElementById("stat-total-size");

  // Download Modal Elements
  const downloadModal = document.getElementById("download-modal");
  const downloadForm = document.getElementById("download-form");
  const downloadFileIdInput = document.getElementById("download-file-id");
  const downloadFilenameEl = document.getElementById("download-filename");
  const downloadPassword = document.getElementById("download-password");
  const btnToggleDownloadPass = document.getElementById("btn-toggle-download-pass");
  const downloadAlert = document.getElementById("download-alert");
  const btnCloseDownloadModal = document.getElementById("btn-close-download-modal");
  const btnCancelDownload = document.getElementById("btn-cancel-download");
  const btnConfirmDownload = document.getElementById("btn-confirm-download");
  const btnDownloadSpinner = document.getElementById("btn-download-spinner");
  const btnDownloadText = document.getElementById("btn-download-text");

  // Inspector Modal Elements
  const inspectorModal = document.getElementById("inspector-modal");
  const btnCloseInspectModal = document.getElementById("btn-close-inspect-modal");
  const inspectFilename = document.getElementById("inspect-filename");
  const inspectFileId = document.getElementById("inspect-file-id");
  const inspectFileSize = document.getElementById("inspect-file-size");
  const inspectSalt = document.getElementById("inspect-salt");
  const inspectKdf = document.getElementById("inspect-kdf");
  const inspectSha256 = document.getElementById("inspect-sha256");
  const inspectChunkCount = document.getElementById("inspect-chunk-count");
  const inspectChunksBody = document.getElementById("inspect-chunks-body");
  const btnToggleJson = document.getElementById("btn-toggle-json");
  const inspectRawJson = document.getElementById("inspect-raw-json");

  // Delete Modal Elements
  const deleteModal = document.getElementById("delete-modal");
  const deleteFilenameEl = document.getElementById("delete-filename");
  const btnCloseDeleteModal = document.getElementById("btn-close-delete-modal");
  const btnCancelDelete = document.getElementById("btn-cancel-delete");
  const btnConfirmDelete = document.getElementById("btn-confirm-delete");

  // Toast Container
  const toastContainer = document.getElementById("toast-container");

  // State
  let cachedFiles = [];
  let filePendingDelete = null;
  const CHUNK_SIZE = 1024 * 1024; // 1 MiB

  // ============================================================================
  // Management Token Storage (localStorage)
  // ============================================================================
  // Each file gets a unique management token stored as:
  //   cloudvault_token_<file_id> = <raw_token>

  function storeManagementToken(fileId, token) {
    try {
      localStorage.setItem(`cloudvault_token_${fileId}`, token);
    } catch (e) {
      console.warn("Could not store management token in localStorage:", e);
    }
  }

  function getManagementToken(fileId) {
    try {
      return localStorage.getItem(`cloudvault_token_${fileId}`) || "";
    } catch (e) {
      return "";
    }
  }

  function removeManagementToken(fileId) {
    try {
      localStorage.removeItem(`cloudvault_token_${fileId}`);
    } catch (e) {
      // Ignore
    }
  }

  function getAllManagementTokens() {
    const tokens = [];
    try {
      for (let i = 0; i < localStorage.length; i++) {
        const key = localStorage.key(i);
        if (key && key.startsWith("cloudvault_token_")) {
          const val = localStorage.getItem(key);
          if (val) tokens.push(val);
        }
      }
    } catch (e) {
      // Ignore
    }
    return tokens;
  }

  // ============================================================================
  // Utility Functions
  // ============================================================================

  function formatBytes(bytes) {
    if (bytes === 0) return "0 Bytes";
    const k = 1024;
    const sizes = ["Bytes", "KiB", "MiB", "GiB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
  }

  function formatDate(isoString) {
    if (!isoString) return "-";
    try {
      const date = new Date(isoString);
      return date.toLocaleDateString(undefined, {
        month: "short",
        day: "numeric",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return isoString;
    }
  }

  function showToast(message, type = "info") {
    const toast = document.createElement("div");
    toast.className = `toast toast-${type}`;

    const iconSpan = document.createElement("span");
    iconSpan.className = "toast-icon";
    // Use safe SVG creation via innerHTML on the icon container only (static SVG, no user data)
    if (type === "success") {
      iconSpan.innerHTML = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"></polyline></svg>`;
    } else if (type === "error") {
      iconSpan.innerHTML = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>`;
    } else {
      iconSpan.innerHTML = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>`;
    }

    const textSpan = document.createElement("span");
    textSpan.textContent = message;

    toast.appendChild(iconSpan);
    toast.appendChild(textSpan);
    toastContainer.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transform = "translateX(100%)";
      toast.style.transition = "all 0.3s ease";
      setTimeout(() => toast.remove(), 300);
    }, 4000);
  }

  // ============================================================================
  // File Drop & Selection Logic
  // ============================================================================

  function handleFileSelected(file) {
    if (!file) return;

    previewFilename.textContent = file.name;
    previewSize.textContent = formatBytes(file.size);
    const estimatedChunks = file.size === 0 ? 1 : Math.ceil(file.size / CHUNK_SIZE);
    previewChunks.textContent = `Slices into: ${estimatedChunks} chunk${estimatedChunks > 1 ? "s" : ""} (1 MiB AES-256-GCM)`;

    dropZoneContent.style.display = "none";
    selectedPreview.style.display = "flex";
  }

  function clearSelectedFile() {
    fileInput.value = "";
    dropZoneContent.style.display = "block";
    selectedPreview.style.display = "none";
  }

  btnClearFile.addEventListener("click", (e) => {
    e.stopPropagation();
    clearSelectedFile();
  });

  fileInput.addEventListener("change", (e) => {
    if (e.target.files && e.target.files[0]) {
      handleFileSelected(e.target.files[0]);
    }
  });

  ["dragenter", "dragover"].forEach((event) => {
    dropZone.addEventListener(event, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropZone.classList.add("drag-active");
    });
  });

  ["dragleave", "drop"].forEach((event) => {
    dropZone.addEventListener(event, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dropZone.classList.remove("drag-active");
    });
  });

  dropZone.addEventListener("drop", (e) => {
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      fileInput.files = e.dataTransfer.files;
      handleFileSelected(e.dataTransfer.files[0]);
    }
  });

  // ============================================================================
  // Password Strength & Visibility Toggles
  // ============================================================================

  function evaluatePasswordStrength(password) {
    if (!password || password.length < 4) {
      strengthBar.className = "strength-bar";
      strengthLabel.textContent = "Enter at least 4 characters";
      return;
    }

    let score = 0;
    if (password.length >= 8) score++;
    if (password.length >= 12) score++;
    if (/[A-Z]/.test(password)) score++;
    if (/[0-9]/.test(password)) score++;
    if (/[^A-Za-z0-9]/.test(password)) score++;

    if (score <= 2) {
      strengthBar.className = "strength-bar weak";
      strengthLabel.textContent = "Weak password • Consider mixing numbers & symbols";
    } else if (score <= 4) {
      strengthBar.className = "strength-bar medium";
      strengthLabel.textContent = "Good password • Scrypt key derivation provides defense";
    } else {
      strengthBar.className = "strength-bar strong";
      strengthLabel.textContent = "Strong password • High entropy";
    }
  }

  uploadPassword.addEventListener("input", (e) => {
    evaluatePasswordStrength(e.target.value);
  });

  function setupPasswordToggle(button, input) {
    button.addEventListener("click", () => {
      const isPassword = input.type === "password";
      input.type = isPassword ? "text" : "password";
      button.querySelector(".eye-open").style.display = isPassword ? "none" : "block";
      button.querySelector(".eye-closed").style.display = isPassword ? "block" : "none";
    });
  }

  setupPasswordToggle(btnToggleUploadPass, uploadPassword);
  setupPasswordToggle(btnToggleDownloadPass, downloadPassword);

  // ============================================================================
  // Upload Flow
  // ============================================================================

  uploadForm.addEventListener("submit", (e) => {
    e.preventDefault();

    const file = fileInput.files[0];
    const password = uploadPassword.value;

    if (!file && file !== undefined && fileInput.files.length === 0) {
      showToast("Please choose a file to encrypt.", "error");
      return;
    }

    if (!password || password.length < 4) {
      showToast("Please enter a password with at least 4 characters.", "error");
      uploadPassword.focus();
      return;
    }

    // Prepare FormData
    const formData = new FormData();
    formData.append("file", fileInput.files[0]);
    formData.append("password", password);

    // Disable form and show progress
    btnUpload.disabled = true;
    btnUploadText.textContent = "Encrypting & Storing...";
    uploadProgressContainer.style.display = "block";
    uploadProgressFill.style.width = "0%";
    uploadPercentage.textContent = "0%";
    uploadStatusText.textContent = "Streaming chunks to server...";

    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/upload", true);

    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable) {
        const percent = Math.round((event.loaded / event.total) * 90); // reserve 10% for encryption
        uploadProgressFill.style.width = `${percent}%`;
        uploadPercentage.textContent = `${percent}%`;
        uploadStatusText.textContent = `Encrypting 1 MiB chunks with AES-256-GCM... (${percent}%)`;
      }
    };

    xhr.onload = () => {
      btnUpload.disabled = false;
      btnUploadText.textContent = "Encrypt & Store in Vault";

      if (xhr.status === 201) {
        uploadProgressFill.style.width = "100%";
        uploadPercentage.textContent = "100%";
        uploadStatusText.textContent = "Stored securely!";

        setTimeout(() => {
          uploadProgressContainer.style.display = "none";
        }, 800);

        const res = JSON.parse(xhr.responseText);

        // Store management token in localStorage for this file
        if (res.management_token && res.file && res.file.file_id) {
          storeManagementToken(res.file.file_id, res.management_token);
        }

        showToast(
          `Successfully encrypted "${res.file.original_filename}" into ${res.file.chunk_count} chunk(s)!`,
          "success"
        );

        // Reset form
        clearSelectedFile();
        uploadPassword.value = "";
        evaluatePasswordStrength("");
        loadVaultFiles();
      } else {
        uploadProgressContainer.style.display = "none";
        let errMsg = "Upload failed.";
        try {
          const res = JSON.parse(xhr.responseText);
          errMsg = res.error || errMsg;
        } catch {}
        showToast(errMsg, "error");
      }
    };

    xhr.onerror = () => {
      btnUpload.disabled = false;
      btnUploadText.textContent = "Encrypt & Store in Vault";
      uploadProgressContainer.style.display = "none";
      showToast("Network error during file upload.", "error");
    };

    xhr.send(formData);
  });

  // ============================================================================
  // Vault File Listing & Rendering
  // ============================================================================

  async function loadVaultFiles() {
    filesLoading.style.display = "block";
    filesEmpty.style.display = "none";
    filesTableWrapper.style.display = "none";

    try {
      // Multiple tokens: transmit securely via JSON request body (POST /api/files)
      // to avoid URL exposure and header size limits.
      const tokens = getAllManagementTokens();

      const response = await fetch("/api/files", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tokens }),
      });
      const data = await response.json();

      filesLoading.style.display = "none";

      if (data.success && data.files) {
        cachedFiles = data.files;
        renderVaultTable(cachedFiles);
        updateStats(cachedFiles);
      } else {
        showToast(data.error || "Failed to load files.", "error");
      }
    } catch (err) {
      filesLoading.style.display = "none";
      showToast("Could not communicate with CloudVault server.", "error");
    }
  }

  function updateStats(files) {
    const totalFiles = files.length;
    let totalChunks = 0;
    let totalBytes = 0;

    files.forEach((f) => {
      totalChunks += f.chunk_count || 0;
      totalBytes += f.file_size || 0;
    });

    statTotalFiles.textContent = totalFiles;
    statTotalChunks.textContent = totalChunks;
    statTotalSize.textContent = formatBytes(totalBytes);
  }

  function renderVaultTable(files) {
    if (!files || files.length === 0) {
      filesTableWrapper.style.display = "none";
      filesEmpty.style.display = "block";
      return;
    }

    filesEmpty.style.display = "none";
    filesTableWrapper.style.display = "block";
    filesTableBody.innerHTML = "";

    files.forEach((file) => {
      const tr = document.createElement("tr");

      const shortId = file.file_id ? file.file_id.substring(0, 8) + "..." : "";
      const shortHash = file.original_sha256 ? file.original_sha256.substring(0, 10) + "..." : "";

      // Build cells using safe DOM construction (Task 4: no innerHTML for user data)
      // Cell 1: File Details
      const tdDetails = document.createElement("td");
      const fileCell = document.createElement("div");
      fileCell.className = "file-cell";

      const fileIcon = document.createElement("div");
      fileIcon.className = "file-icon";
      fileIcon.innerHTML = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"></path><polyline points="13 2 13 9 20 9"></polyline></svg>`;

      const nameGroup = document.createElement("div");
      nameGroup.className = "file-name-group";

      const nameSpan = document.createElement("span");
      nameSpan.className = "file-name";
      nameSpan.title = file.original_filename || "";
      nameSpan.textContent = file.original_filename || "";

      const idSub = document.createElement("span");
      idSub.className = "file-id-sub";
      idSub.title = "File UUID: " + (file.file_id || "");
      idSub.textContent = "ID: " + shortId;

      nameGroup.appendChild(nameSpan);
      nameGroup.appendChild(idSub);
      fileCell.appendChild(fileIcon);
      fileCell.appendChild(nameGroup);
      tdDetails.appendChild(fileCell);

      // Cell 2: File Size
      const tdSize = document.createElement("td");
      tdSize.textContent = formatBytes(file.file_size);

      // Cell 3: Chunks
      const tdChunks = document.createElement("td");
      const chunkBadge = document.createElement("span");
      chunkBadge.className = "chunk-badge";
      chunkBadge.textContent = file.chunk_count + " chunk" + (file.chunk_count !== 1 ? "s" : "");
      tdChunks.appendChild(chunkBadge);

      // Cell 4: Hash (copy button)
      const tdHash = document.createElement("td");
      const hashBtn = document.createElement("button");
      hashBtn.type = "button";
      hashBtn.className = "hash-pill";
      hashBtn.title = "Click to copy full SHA-256 hash";
      hashBtn.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>`;
      const hashText = document.createTextNode(" " + shortHash);
      hashBtn.appendChild(hashText);
      hashBtn.addEventListener("click", () => {
        navigator.clipboard.writeText(file.original_sha256 || "").then(() => {
          showToast("SHA-256 hash copied to clipboard!", "info");
        });
      });
      tdHash.appendChild(hashBtn);

      // Cell 5: Date
      const tdDate = document.createElement("td");
      tdDate.textContent = formatDate(file.created_at);

      // Cell 6: Actions
      const tdActions = document.createElement("td");
      tdActions.className = "text-right";
      const actionDiv = document.createElement("div");
      actionDiv.className = "action-buttons";

      // Download button
      const btnDl = document.createElement("button");
      btnDl.className = "btn-action btn-action-download";
      btnDl.title = "Decrypt & Download";
      btnDl.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><polyline points="7 10 12 15 17 10"></polyline><line x1="12" y1="15" x2="12" y2="3"></line></svg>`;
      btnDl.addEventListener("click", () => {
        openDownloadModal(file.file_id, file.original_filename);
      });

      // Inspect button
      const btnInsp = document.createElement("button");
      btnInsp.className = "btn-action btn-action-inspect";
      btnInsp.title = "Inspect Cryptographic Manifest & Chunks";
      btnInsp.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>`;
      btnInsp.addEventListener("click", () => {
        openInspectModal(file.file_id);
      });

      // Delete button
      const btnDel = document.createElement("button");
      btnDel.className = "btn-action btn-action-delete";
      btnDel.title = "Delete File & Chunks";
      btnDel.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>`;
      btnDel.addEventListener("click", () => {
        openDeleteModal(file.file_id, file.original_filename);
      });

      actionDiv.appendChild(btnDl);
      actionDiv.appendChild(btnInsp);
      actionDiv.appendChild(btnDel);
      tdActions.appendChild(actionDiv);

      tr.appendChild(tdDetails);
      tr.appendChild(tdSize);
      tr.appendChild(tdChunks);
      tr.appendChild(tdHash);
      tr.appendChild(tdDate);
      tr.appendChild(tdActions);

      filesTableBody.appendChild(tr);
    });
  }

  // Filter Search
  vaultSearch.addEventListener("input", (e) => {
    const term = e.target.value.toLowerCase().trim();
    if (!term) {
      renderVaultTable(cachedFiles);
      return;
    }

    const filtered = cachedFiles.filter((f) => {
      return (
        (f.original_filename && f.original_filename.toLowerCase().includes(term)) ||
        (f.file_id && f.file_id.toLowerCase().includes(term)) ||
        (f.original_sha256 && f.original_sha256.toLowerCase().includes(term))
      );
    });

    renderVaultTable(filtered);
  });

  btnRefresh.addEventListener("click", () => {
    loadVaultFiles();
    showToast("File list refreshed.", "info");
  });

  // ============================================================================
  // Download & Decryption Modal
  // ============================================================================

  function openDownloadModal(fileId, filename) {
    downloadFileIdInput.value = fileId;
    downloadFilenameEl.textContent = filename;
    downloadPassword.value = "";
    downloadAlert.style.display = "none";
    downloadAlert.className = "alert-box";
    downloadAlert.textContent = "";
    downloadModal.style.display = "flex";
    downloadPassword.focus();
  }

  function closeDownloadModal() {
    downloadModal.style.display = "none";
    downloadPassword.value = "";
    downloadAlert.style.display = "none";
  }

  btnCloseDownloadModal.addEventListener("click", closeDownloadModal);
  btnCancelDownload.addEventListener("click", closeDownloadModal);

  downloadForm.addEventListener("submit", async (e) => {
    e.preventDefault();

    const fileId = downloadFileIdInput.value;
    const password = downloadPassword.value;
    const filename = downloadFilenameEl.textContent;

    if (!password) {
      downloadAlert.className = "alert-box alert-error";
      downloadAlert.textContent = "Please enter the decryption password.";
      downloadAlert.style.display = "block";
      return;
    }

    // UI Loading state
    btnConfirmDownload.disabled = true;
    btnDownloadSpinner.style.display = "inline-block";
    btnDownloadText.textContent = "Decrypting chunks...";
    downloadAlert.style.display = "none";

    try {
      const response = await fetch(`/api/download/${fileId}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password }),
      });

      if (response.ok) {
        // Successful decryption and SHA-256 verification
        const hashHeader = response.headers.get("X-Original-SHA256");

        // Task 4: Safe DOM construction instead of innerHTML for success alert
        downloadAlert.className = "alert-box alert-success";
        downloadAlert.textContent = "";
        const strongEl = document.createElement("strong");
        strongEl.textContent = "Integrity Verified!";
        downloadAlert.appendChild(strongEl);
        downloadAlert.appendChild(document.createElement("br"));
        downloadAlert.appendChild(document.createTextNode("AES-256-GCM auth tags matched. SHA-256 integrity check verified."));
        downloadAlert.appendChild(document.createElement("br"));
        if (hashHeader) {
          const hashSpan = document.createElement("span");
          hashSpan.style.fontFamily = "monospace";
          hashSpan.style.fontSize = "0.72rem";
          hashSpan.textContent = hashHeader;
          downloadAlert.appendChild(hashSpan);
        }
        downloadAlert.style.display = "block";

        const blob = await response.blob();
        const downloadUrl = window.URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.style.display = "none";
        a.href = downloadUrl;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(downloadUrl);
        a.remove();

        showToast(`"${filename}" successfully decrypted and downloaded!`, "success");

        setTimeout(() => {
          closeDownloadModal();
          btnConfirmDownload.disabled = false;
          btnDownloadSpinner.style.display = "none";
          btnDownloadText.textContent = "Decrypt & Download";
        }, 1200);

      } else {
        btnConfirmDownload.disabled = false;
        btnDownloadSpinner.style.display = "none";
        btnDownloadText.textContent = "Decrypt & Download";

        let errorText = "Decryption failed.";
        try {
          const errData = await response.json();
          errorText = errData.error || errorText;
        } catch {}

        downloadAlert.className = "alert-box alert-error";
        downloadAlert.textContent = errorText;
        downloadAlert.style.display = "block";
        downloadPassword.select();
      }
    } catch (err) {
      btnConfirmDownload.disabled = false;
      btnDownloadSpinner.style.display = "none";
      btnDownloadText.textContent = "Decrypt & Download";

      downloadAlert.className = "alert-box alert-error";
      downloadAlert.textContent = "Network error during download request.";
      downloadAlert.style.display = "block";
    }
  });

  // ============================================================================
  // Cryptographic Manifest Inspector Modal
  // ============================================================================

  async function openInspectModal(fileId) {
    try {
      const token = getManagementToken(fileId);
      const res = await fetch(`/api/files/${fileId}`, {
        headers: token ? { "X-Management-Token": token } : {},
      });
      const data = await res.json();

      if (!data.success || !data.manifest) {
        showToast(data.error || "Failed to load manifest.", "error");
        return;
      }

      const m = data.manifest;

      // Task 4: All manifest values rendered via safe textContent, never innerHTML
      inspectFilename.textContent = m.original_filename || "";
      inspectFileId.textContent = m.file_id || "";
      inspectFileSize.textContent = `${formatBytes(m.file_size)} (${(m.file_size || 0).toLocaleString()} bytes)`;
      inspectSalt.textContent = m.salt || "";
      inspectKdf.textContent = m.kdf
        ? `${m.kdf.name} (N=${m.kdf.n}, r=${m.kdf.r}, p=${m.kdf.p}, key_length=${m.kdf.key_length * 8}-bit)`
        : "";
      inspectSha256.textContent = m.original_sha256 || "";
      inspectChunkCount.textContent = m.chunk_count || 0;

      // Populate Chunks Table using safe DOM construction
      inspectChunksBody.innerHTML = "";
      (m.chunks || []).forEach((chunk) => {
        const row = document.createElement("tr");

        const tdIndex = document.createElement("td");
        tdIndex.textContent = "#" + chunk.index;

        const tdFilename = document.createElement("td");
        tdFilename.textContent = chunk.filename || "";

        const tdNonce = document.createElement("td");
        tdNonce.title = "Unique 96-bit AES-GCM nonce";
        tdNonce.textContent = chunk.nonce || "";

        const tdSize = document.createElement("td");
        tdSize.textContent = formatBytes(chunk.encrypted_size);

        const tdHash = document.createElement("td");
        tdHash.title = chunk.encrypted_sha256 || "";
        tdHash.textContent = chunk.encrypted_sha256
          ? chunk.encrypted_sha256.substring(0, 16) + "..."
          : "";

        row.appendChild(tdIndex);
        row.appendChild(tdFilename);
        row.appendChild(tdNonce);
        row.appendChild(tdSize);
        row.appendChild(tdHash);

        inspectChunksBody.appendChild(row);
      });

      // Raw JSON
      inspectRawJson.textContent = JSON.stringify(m, null, 2);
      inspectRawJson.style.display = "none";
      btnToggleJson.textContent = "Show Raw JSON Manifest";

      inspectorModal.style.display = "flex";
    } catch (err) {
      showToast("Error retrieving file inspection details.", "error");
    }
  }

  function closeInspectModal() {
    inspectorModal.style.display = "none";
  }

  btnCloseInspectModal.addEventListener("click", closeInspectModal);

  btnToggleJson.addEventListener("click", () => {
    const isHidden = inspectRawJson.style.display === "none";
    inspectRawJson.style.display = isHidden ? "block" : "none";
    btnToggleJson.textContent = isHidden ? "Hide Raw JSON Manifest" : "Show Raw JSON Manifest";
  });

  // ============================================================================
  // Delete Modal
  // ============================================================================

  function openDeleteModal(fileId, filename) {
    filePendingDelete = fileId;
    deleteFilenameEl.textContent = filename;
    deleteModal.style.display = "flex";
  }

  function closeDeleteModal() {
    deleteModal.style.display = "none";
    filePendingDelete = null;
  }

  btnCloseDeleteModal.addEventListener("click", closeDeleteModal);
  btnCancelDelete.addEventListener("click", closeDeleteModal);

  btnConfirmDelete.addEventListener("click", async () => {
    if (!filePendingDelete) return;

    btnConfirmDelete.disabled = true;
    btnConfirmDelete.textContent = "Deleting...";

    try {
      const token = getManagementToken(filePendingDelete);
      const res = await fetch(`/api/files/${filePendingDelete}`, {
        method: "DELETE",
        headers: token ? { "X-Management-Token": token } : {},
      });
      const data = await res.json();

      btnConfirmDelete.disabled = false;
      btnConfirmDelete.textContent = "Delete Permanently";

      if (data.success) {
        // Clean up the management token from localStorage
        removeManagementToken(filePendingDelete);
        closeDeleteModal();
        showToast("File and all encrypted chunks purged from disk.", "success");
        loadVaultFiles();
      } else {
        closeDeleteModal();
        showToast(data.error || "Failed to delete file.", "error");
      }
    } catch (err) {
      btnConfirmDelete.disabled = false;
      btnConfirmDelete.textContent = "Delete Permanently";
      showToast("Network error deleting file.", "error");
    }
  });

  // Close modals when clicking overlay background
  [downloadModal, inspectorModal, deleteModal].forEach((modal) => {
    modal.addEventListener("click", (e) => {
      if (e.target === modal) {
        modal.style.display = "none";
      }
    });
  });

  // Initial Load
  loadVaultFiles();
});
