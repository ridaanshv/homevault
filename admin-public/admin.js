'use strict';

(function () {
  const loginScreen = document.getElementById('adminLoginScreen');
  const appScreen = document.getElementById('adminAppScreen');
  const loginForm = document.getElementById('adminLoginForm');
  const loginPasswordInput = document.getElementById('adminLoginPassword');
  const loginError = document.getElementById('adminLoginError');
  const loginBtn = document.getElementById('adminLoginBtn');
  const logoutBtn = document.getElementById('adminLogoutBtn');
  const backToVaultLink = document.getElementById('backToVaultLink');

  const statusBanner = document.getElementById('adminStatusBanner');
  const sharesListContainer = document.getElementById('sharesListContainer');

  const browseDrivesBtn = document.getElementById('browseDrivesBtn');
  const browseUpBtn = document.getElementById('browseUpBtn');
  const browsePathBtn = document.getElementById('browsePathBtn');
  const browserCurrentPath = document.getElementById('browserCurrentPath');
  const browserList = document.getElementById('browserList');

  const addShareForm = document.getElementById('addShareForm');
  const sharePathInput = document.getElementById('sharePathInput');
  const shareNameInput = document.getElementById('shareNameInput');
  const addStepUpPassword = document.getElementById('addStepUpPassword');
  const addShareError = document.getElementById('addShareError');
  const addShareSubmitBtn = document.getElementById('addShareSubmitBtn');

  const removeModal = document.getElementById('removeModal');
  const removeModalDesc = document.getElementById('removeModalDesc');
  const removeShareForm = document.getElementById('removeShareForm');
  const removeStepUpPassword = document.getElementById('removeStepUpPassword');
  const removeShareError = document.getElementById('removeShareError');
  const cancelRemoveBtn = document.getElementById('cancelRemoveBtn');
  const confirmRemoveBtn = document.getElementById('confirmRemoveBtn');

  let currentBrowseParent = null;
  let pendingRemoveShareName = null;
  let lastSuggestedName = '';
  let lastRemoveTriggerEl = null;

  function formatBytes(bytes) {
    if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) return '—';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let val = bytes;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx++;
    }
    return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
  }

  async function adminFetch(url, options = {}) {
    const headers = Object.assign(
      {
        'X-Vault-CSRF': '1',
        'X-Requested-With': 'HomeVault'
      },
      options.headers || {}
    );
    if (options.body && typeof options.body === 'object') {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    const res = await fetch(url, Object.assign({}, options, { headers, credentials: 'same-origin' }));
    let data = {};
    try {
      data = await res.json();
    } catch (_) {}
    return { ok: res.ok, status: res.status, data };
  }

  function showError(el, message) {
    if (!message) {
      el.textContent = '';
      el.classList.add('is-hidden');
      return;
    }
    el.textContent = message;
    el.classList.remove('is-hidden');
  }

  function showStatus(message) {
    if (!message) {
      statusBanner.textContent = '';
      statusBanner.classList.remove('alert-success');
      statusBanner.classList.add('is-hidden');
      return;
    }
    statusBanner.textContent = message;
    statusBanner.classList.add('alert-success');
    statusBanner.classList.remove('is-hidden');
  }

  function createSvgIcon(type) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.8');
    svg.setAttribute('class', 'icon-inline');
    svg.setAttribute('aria-hidden', 'true');

    const path = document.createElementNS(ns, 'path');
    path.setAttribute('stroke-linecap', 'round');
    path.setAttribute('stroke-linejoin', 'round');
    if (type === 'drive') {
      path.setAttribute('d', 'M4 6h16a2 2 0 012 2v8a2 2 0 01-2 2H4a2 2 0 01-2-2V8a2 2 0 012-2zm4 6h.01M12 12h.01');
    } else {
      path.setAttribute('d', 'M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v8a2 2 0 01-2 2H5a2 2 0 01-2-2V7z');
    }
    svg.appendChild(path);
    return svg;
  }

  function renderShares(shares) {
    sharesListContainer.textContent = '';
    if (!Array.isArray(shares) || shares.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'field-hint';
      empty.textContent = 'No shared folders configured.';
      sharesListContainer.appendChild(empty);
      return;
    }

    for (const share of shares) {
      const card = document.createElement('div');
      card.className = 'drive-card';

      const title = document.createElement('div');
      title.className = 'drive-card-title';
      title.appendChild(createSvgIcon('folder'));
      const titleText = document.createElement('span');
      titleText.textContent = share.name;
      titleText.title = share.name;
      title.appendChild(titleText);

      const pathEl = document.createElement('div');
      pathEl.className = 'field-hint drive-card-path';
      pathEl.textContent = share.path;
      pathEl.title = share.path;

      const meta = document.createElement('div');
      meta.className = 'drive-card-meta';
      meta.textContent = `${formatBytes(share.freeBytes)} free of ${formatBytes(share.totalBytes)}`;

      card.appendChild(title);
      card.appendChild(pathEl);
      card.appendChild(meta);

      if (
        typeof share.freeBytes === 'number' &&
        typeof share.totalBytes === 'number' &&
        share.totalBytes > 0
      ) {
        const usedBytes = Math.max(0, share.totalBytes - share.freeBytes);
        const pct = Math.min(100, Math.max(0, Math.round((usedBytes / share.totalBytes) * 100)));
        const meter = document.createElement('progress');
        meter.className = 'storage-meter';
        meter.max = 100;
        meter.value = pct;
        meter.setAttribute('aria-label', `${pct}% of drive storage used`);
        card.appendChild(meter);
      }

      const actions = document.createElement('div');
      actions.className = 'modal-actions';

      const removeBtn = document.createElement('button');
      removeBtn.type = 'button';
      removeBtn.className = 'btn btn-danger btn-sm';
      removeBtn.textContent = 'Stop Sharing';
      if (shares.length <= 1) {
        removeBtn.disabled = true;
        removeBtn.title = 'At least one shared folder must remain configured.';
      } else {
        removeBtn.addEventListener('click', () => openRemoveModal(share.name, share.path, removeBtn));
      }

      actions.appendChild(removeBtn);
      card.appendChild(actions);

      if (shares.length <= 1) {
        const minHint = document.createElement('div');
        minHint.className = 'field-hint share-min-hint';
        minHint.textContent = 'At least one shared folder must stay configured. Add another folder first to remove this one.';
        card.appendChild(minHint);
      }

      sharesListContainer.appendChild(card);
    }
  }

  async function loadShares() {
    const res = await adminFetch('/admin-api/shares');
    if (res.status === 401) {
      showLoginScreen();
      return;
    }
    if (res.ok) {
      if (res.data.mainPort) {
        backToVaultLink.href = `http://${window.location.hostname}:${res.data.mainPort}/`;
      }
      renderShares(res.data.shares || []);
    }
  }

  function suggestShareNameFromPath(folderPath) {
    if (!folderPath) return '';
    const trimmed = folderPath.trim().replace(/[\\/]+$/, '');
    if (!trimmed || /^[a-zA-Z]:$/.test(trimmed)) return '';
    const parts = trimmed.split(/[\\/]/).filter(Boolean);
    if (parts.length === 0) return '';
    const leaf = parts[parts.length - 1];
    return leaf.replace(/[^a-zA-Z0-9 _-]/g, '_').slice(0, 40);
  }

  async function browsePath(targetPath = '') {
    let normalizedTarget = typeof targetPath === 'string' ? targetPath.trim() : '';
    if (/^[a-zA-Z]:$/.test(normalizedTarget)) {
      normalizedTarget = `${normalizedTarget}\\`;
    }
    const url = normalizedTarget
      ? `/admin-api/browse?path=${encodeURIComponent(normalizedTarget)}`
      : '/admin-api/browse';

    let res;
    try {
      res = await adminFetch(url);
    } catch (_) {
      showError(addShareError, 'Unable to reach admin server while browsing folders.');
      return;
    }
    if (res.status === 401) {
      showLoginScreen();
      return;
    }
    if (!res.ok) {
      showError(addShareError, res.data.error || 'Could not browse folder.');
      return;
    }
    showError(addShareError, '');

    const { currentPath, parentPath, entries } = res.data;
    currentBrowseParent = parentPath;
    browseUpBtn.disabled = parentPath === null || parentPath === undefined;

    if (currentPath) {
      browserCurrentPath.textContent = `Current folder: ${currentPath}`;
      sharePathInput.value = currentPath;
      const suggested = suggestShareNameFromPath(currentPath);
      if (!shareNameInput.value.trim() || shareNameInput.value.trim() === lastSuggestedName) {
        shareNameInput.value = suggested;
        lastSuggestedName = suggested;
      }
    } else {
      browserCurrentPath.textContent = 'Select a drive to browse its subfolders:';
    }

    browserList.textContent = '';
    if (!Array.isArray(entries) || entries.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'field-hint';
      empty.textContent = 'No subfolders found in this location.';
      browserList.appendChild(empty);
      return;
    }

    for (const item of entries) {
      const row = document.createElement('div');
      row.className = 'move-folder-item';

      const openBtn = document.createElement('button');
      openBtn.type = 'button';
      openBtn.className = 'btn btn-secondary btn-sm browser-entry-btn';
      openBtn.appendChild(createSvgIcon(item.type === 'drive' ? 'drive' : 'folder'));
      const labelSpan = document.createElement('span');
      labelSpan.textContent = item.type === 'drive' ? `Drive ${item.name}` : item.name;
      openBtn.appendChild(labelSpan);
      openBtn.addEventListener('click', () => {
        sharePathInput.value = item.path;
        const suggested = suggestShareNameFromPath(item.path);
        if (!shareNameInput.value.trim() || shareNameInput.value.trim() === lastSuggestedName) {
          shareNameInput.value = suggested;
          lastSuggestedName = suggested;
        }
        browsePath(item.path);
      });

      row.appendChild(openBtn);
      browserList.appendChild(row);
    }
  }

  function openRemoveModal(name, folderPath, triggerEl = null) {
    pendingRemoveShareName = name;
    lastRemoveTriggerEl = triggerEl;
    removeModalDesc.textContent = `Stop sharing "${name}" (${folderPath})? Your files and folders on disk will NOT be deleted or modified.`;
    removeStepUpPassword.value = '';
    showError(removeShareError, '');
    removeModal.classList.remove('is-hidden');
    removeStepUpPassword.focus();
  }

  function closeRemoveModal() {
    pendingRemoveShareName = null;
    removeStepUpPassword.value = '';
    showError(removeShareError, '');
    removeModal.classList.add('is-hidden');
    if (lastRemoveTriggerEl && typeof lastRemoveTriggerEl.focus === 'function') {
      lastRemoveTriggerEl.focus();
    }
    lastRemoveTriggerEl = null;
  }

  function showLoginScreen() {
    closeRemoveModal();
    showStatus('');
    showError(addShareError, '');
    appScreen.classList.add('is-hidden');
    loginScreen.classList.remove('is-hidden');
    loginPasswordInput.value = '';
    loginPasswordInput.focus();
  }

  async function showAppScreen() {
    loginScreen.classList.add('is-hidden');
    appScreen.classList.remove('is-hidden');
    await Promise.all([loadShares(), browsePath('')]);
  }

  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    showError(loginError, '');
    const password = loginPasswordInput.value;
    if (!password) {
      showError(loginError, 'Please enter your vault password.');
      return;
    }
    if (loginBtn) loginBtn.disabled = true;
    try {
      const res = await adminFetch('/admin-api/login', {
        method: 'POST',
        body: { password }
      });
      if (!res.ok) {
        showError(loginError, res.data.error || 'Sign-in failed.');
        return;
      }
      loginPasswordInput.value = '';
      await showAppScreen();
    } catch (_) {
      showError(loginError, 'Unable to reach admin server. Please try again.');
    } finally {
      if (loginBtn) loginBtn.disabled = false;
    }
  });

  logoutBtn.addEventListener('click', async () => {
    try {
      await adminFetch('/admin-api/logout', { method: 'POST' });
    } catch (_) {}
    showLoginScreen();
  });

  browseDrivesBtn.addEventListener('click', () => browsePath(''));
  if (browsePathBtn) {
    browsePathBtn.addEventListener('click', () => {
      const target = sharePathInput.value.trim();
      if (target) browsePath(target);
      else browsePath('');
    });
  }
  browseUpBtn.addEventListener('click', () => {
    if (currentBrowseParent !== null && currentBrowseParent !== undefined) {
      browsePath(currentBrowseParent);
    }
  });

  addShareForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    showError(addShareError, '');
    showStatus('');

    const targetPath = sharePathInput.value.trim();
    const name = shareNameInput.value.trim();
    const password = addStepUpPassword.value;

    if (!targetPath || !name || !password) {
      showError(addShareError, 'Folder path, display name, and vault password confirmation are all required.');
      return;
    }

    if (addShareSubmitBtn) addShareSubmitBtn.disabled = true;
    try {
      const res = await adminFetch('/admin-api/shares/add', {
        method: 'POST',
        body: { name, path: targetPath, password }
      });

      addStepUpPassword.value = '';
      if (res.status === 401 && res.data.error && res.data.error.includes('session')) {
        showLoginScreen();
        return;
      }
      if (!res.ok) {
        showError(addShareError, res.data.error || 'Could not add shared folder.');
        return;
      }

      sharePathInput.value = '';
      shareNameInput.value = '';
      lastSuggestedName = '';
      renderShares(res.data.shares || []);
      showStatus(`Shared folder "${res.data.added.name}" added in-place.`);
    } catch (_) {
      showError(addShareError, 'Unable to reach admin server. Please try again.');
    } finally {
      if (addShareSubmitBtn) addShareSubmitBtn.disabled = false;
    }
  });

  cancelRemoveBtn.addEventListener('click', closeRemoveModal);
  removeModal.addEventListener('click', (e) => {
    if (e.target === removeModal) closeRemoveModal();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !removeModal.classList.contains('is-hidden')) {
      closeRemoveModal();
    }
  });

  removeShareForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    showError(removeShareError, '');
    if (!pendingRemoveShareName) return;

    const password = removeStepUpPassword.value;
    if (!password) {
      showError(removeShareError, 'Please enter your vault password to confirm.');
      return;
    }

    if (confirmRemoveBtn) confirmRemoveBtn.disabled = true;
    cancelRemoveBtn.disabled = true;
    try {
      const res = await adminFetch('/admin-api/shares/remove', {
        method: 'POST',
        body: { name: pendingRemoveShareName, password }
      });

      removeStepUpPassword.value = '';
      if (res.status === 401 && res.data.error && res.data.error.includes('session')) {
        showLoginScreen();
        return;
      }
      if (!res.ok) {
        showError(removeShareError, res.data.error || 'Failed to stop sharing folder.');
        return;
      }

      const removedName = pendingRemoveShareName;
      closeRemoveModal();
      renderShares(res.data.shares || []);
      showStatus(`Stopped sharing "${removedName}". All files on disk remain untouched.`);
    } catch (_) {
      showError(removeShareError, 'Unable to reach admin server. Please try again.');
    } finally {
      if (confirmRemoveBtn) confirmRemoveBtn.disabled = false;
      cancelRemoveBtn.disabled = false;
    }
  });

  async function init() {
    const res = await adminFetch('/admin-api/session');
    if (res.ok && res.data.authenticated) {
      if (res.data.mainPort) {
        backToVaultLink.href = `http://${window.location.hostname}:${res.data.mainPort}/`;
      }
      await showAppScreen();
    } else {
      showLoginScreen();
    }
  }

  init();
})();
