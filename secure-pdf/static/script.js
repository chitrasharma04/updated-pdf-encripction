/**
 * VaultPDF — Frontend Logic
 * Handles drag-and-drop upload, file listing, download, delete
 */

// ── DOM References ──────────────────────────────────────────────────────────
const dropZone      = document.getElementById('dropZone');
const fileInput     = document.getElementById('fileInput');
const uploadProgress = document.getElementById('uploadProgress');
const progressLabel  = document.getElementById('progressLabel');
const fileList      = document.getElementById('fileList');
const emptyState    = document.getElementById('emptyState');
const toastContainer = document.getElementById('toastContainer');
const modalOverlay  = document.getElementById('modalOverlay');
const modalConfirm  = document.getElementById('modalConfirm');
const modalDesc     = document.getElementById('modalDesc');

// ── State ───────────────────────────────────────────────────────────────────
let pendingDeleteId = null;  // Tracks which file the user wants to delete

// ── Initialization ──────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  loadFiles();
  loadStats();
  setupDropZone();
  setupFileInput();
});

// ── Drag & Drop Setup ────────────────────────────────────────────────────────
function setupDropZone() {
  // Prevent browser from opening files on drop
  ['dragenter', 'dragover', 'dragleave', 'drop'].forEach(event => {
    dropZone.addEventListener(event, e => e.preventDefault());
    document.body.addEventListener(event, e => e.preventDefault());
  });

  dropZone.addEventListener('dragenter', () => dropZone.classList.add('drag-over'));
  dropZone.addEventListener('dragleave', e => {
    // Only remove class if leaving the drop zone entirely (not a child element)
    if (!dropZone.contains(e.relatedTarget)) {
      dropZone.classList.remove('drag-over');
    }
  });

  dropZone.addEventListener('drop', e => {
    dropZone.classList.remove('drag-over');
    const files = e.dataTransfer.files;
    if (files.length > 0) handleFile(files[0]);
  });

  // Click on zone (but not on buttons/labels inside it)
  dropZone.addEventListener('click', e => {
    if (e.target.classList.contains('upload-zone__browse') || e.target.tagName === 'LABEL') return;
    if (uploadProgress.classList.contains('visible')) return;
    fileInput.click();
  });
}

function setupFileInput() {
  fileInput.addEventListener('change', e => {
    if (e.target.files.length > 0) {
      handleFile(e.target.files[0]);
      // Reset so the same file can be uploaded again if needed
      fileInput.value = '';
    }
  });
}

// ── File Handling ────────────────────────────────────────────────────────────
function handleFile(file) {
  // Client-side validation: MIME type
  if (file.type !== 'application/pdf' && !file.name.toLowerCase().endsWith('.pdf')) {
    showToast('Only PDF files are accepted.', 'error');
    return;
  }

  // Client-side validation: size (50 MB limit)
  const MAX_SIZE = 50 * 1024 * 1024;
  if (file.size > MAX_SIZE) {
    showToast('File exceeds the 50 MB size limit.', 'error');
    return;
  }

  uploadFile(file);
}

// ── Upload ───────────────────────────────────────────────────────────────────
async function uploadFile(file) {
  // Show the encrypting overlay
  showUploadProgress('Encrypting with AES-256…');

  const formData = new FormData();
  formData.append('file', file);

  try {
    const response = await fetch('/api/upload', {
      method: 'POST',
      body: formData,
    });

    const data = await response.json();

    if (!response.ok || data.error) {
      throw new Error(data.error || 'Upload failed');
    }

    // Success!
    hideUploadProgress();
    showToast(`✓ "${data.original_name}" encrypted and stored securely.`, 'success');
    loadFiles();
    loadStats();

  } catch (err) {
    hideUploadProgress();
    showToast(err.message || 'Upload failed. Please try again.', 'error');
  }
}

function showUploadProgress(label) {
  progressLabel.textContent = label;
  uploadProgress.classList.add('visible');
}

function hideUploadProgress() {
  uploadProgress.classList.remove('visible');
}

// ── File Listing ─────────────────────────────────────────────────────────────
async function loadFiles() {
  try {
    const response = await fetch('/api/files');
    const data = await response.json();
    renderFileList(data.files || []);
  } catch (err) {
    showToast('Could not load file list.', 'error');
  }
}

function renderFileList(files) {
  // Clear previous content except the empty state placeholder
  const existingRows = fileList.querySelectorAll('.file-row');
  existingRows.forEach(row => row.remove());

  if (files.length === 0) {
    if (emptyState) emptyState.style.display = 'flex';
    return;
  }

  if (emptyState) emptyState.style.display = 'none';

  files.forEach((file, index) => {
    const row = createFileRow(file, index);
    fileList.appendChild(row);
  });
}

function createFileRow(file, index) {
  const row = document.createElement('div');
  row.className = 'file-row';
  row.style.animationDelay = `${index * 0.05}s`;
  row.dataset.id = file.id;

  row.innerHTML = `
    <div class="file-row__thumb">📄</div>
    <div class="file-row__info">
      <div class="file-row__name" title="${escapeHtml(file.original_name)}">
        ${escapeHtml(file.original_name)}
      </div>
      <div class="file-row__meta">
        <span>${escapeHtml(file.readable_size)}</span>
        <span>·</span>
        <span>${escapeHtml(file.uploaded_at_fmt)}</span>
        <span class="file-row__badge">
          🔐 AES-256
        </span>
      </div>
    </div>
    <div class="file-row__actions">
      <button
        class="btn btn--primary"
        onclick="downloadFile('${file.id}', '${escapeHtml(file.original_name)}')"
        title="Download decrypted PDF"
      >
        <svg viewBox="0 0 20 20" fill="none" xmlns="http://www.w3.org/2000/svg" width="14" height="14">
          <path d="M10 3 L10 14" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>
          <path d="M5 10 L10 15 L15 10" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
          <path d="M3 17 L17 17" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>
        </svg>
        Download
      </button>
      <button
        class="btn btn--icon btn--icon-danger"
        onclick="confirmDelete('${file.id}', '${escapeHtml(file.original_name)}')"
        title="Delete file"
      >
        <svg viewBox="0 0 20 20" fill="none" xmlns="http://www.w3.org/2000/svg" width="16" height="16">
          <path d="M3 5 L17 5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>
          <path d="M8 5 L8 3 L12 3 L12 5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
          <path d="M6 5 L6.5 17 L13.5 17 L14 5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
          <path d="M10 8 L10 14" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>
        </svg>
      </button>
    </div>
  `;

  return row;
}

// ── Download ─────────────────────────────────────────────────────────────────
async function downloadFile(fileId, fileName) {
  showToast(`Decrypting "${fileName}"…`, 'info');

  try {
    const response = await fetch(`/api/download/${fileId}`);

    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      throw new Error(data.error || 'Download failed');
    }

    // Create a download from the blob response
    const blob = await response.blob();
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href     = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);

    showToast(`"${fileName}" downloaded.`, 'success');
  } catch (err) {
    showToast(err.message || 'Download failed.', 'error');
  }
}

// ── Delete ───────────────────────────────────────────────────────────────────
function confirmDelete(fileId, fileName) {
  pendingDeleteId = fileId;
  modalDesc.textContent = `This will permanently delete "${fileName}" from the vault. This action cannot be undone.`;
  modalOverlay.classList.add('visible');

  modalConfirm.onclick = () => executeDelete(fileId);
}

async function executeDelete(fileId) {
  closeModal();
  try {
    const response = await fetch(`/api/delete/${fileId}`, { method: 'DELETE' });
    const data = await response.json();

    if (!response.ok || data.error) throw new Error(data.error || 'Delete failed');

    // Animate the row out before removing
    const row = fileList.querySelector(`[data-id="${fileId}"]`);
    if (row) {
      row.style.transition = 'opacity 0.3s, transform 0.3s';
      row.style.opacity = '0';
      row.style.transform = 'translateX(30px)';
      setTimeout(() => {
        row.remove();
        const remainingRows = fileList.querySelectorAll('.file-row');
        if (remainingRows.length === 0 && emptyState) {
          emptyState.style.display = 'flex';
        }
      }, 300);
    }

    loadStats();
    showToast('File permanently deleted from vault.', 'success');
  } catch (err) {
    showToast(err.message || 'Delete failed.', 'error');
  }
}

function closeModal() {
  modalOverlay.classList.remove('visible');
  pendingDeleteId = null;
}

// Close modal when clicking backdrop
modalOverlay.addEventListener('click', e => {
  if (e.target === modalOverlay) closeModal();
});

// ── Stats ─────────────────────────────────────────────────────────────────────
async function loadStats() {
  try {
    const response = await fetch('/api/stats');
    const data = await response.json();

    document.getElementById('statFiles').textContent  = data.total_files;
    document.getElementById('statSize').textContent   = data.total_size || '0 B';
    document.getElementById('statStatus').textContent = '● Active';
  } catch (err) {
    // Stats are non-critical; fail silently
  }
}

// ── Toast Notifications ───────────────────────────────────────────────────────
function showToast(message, type = 'info') {
  const icons = { success: '✅', error: '❌', info: '🔐' };
  const toast = document.createElement('div');
  toast.className = `toast toast--${type}`;
  toast.innerHTML = `
    <span class="toast__icon">${icons[type] || '💬'}</span>
    <span class="toast__msg">${escapeHtml(message)}</span>
  `;
  toastContainer.appendChild(toast);

  // Auto-dismiss after 4 seconds
  setTimeout(() => {
    toast.classList.add('toast--out');
    toast.addEventListener('animationend', () => toast.remove());
  }, 4000);
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}
