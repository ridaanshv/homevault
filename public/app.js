'use strict';

(function () {
  const CHUNK_SIZE = 8 * 1024 * 1024;
  const MAX_BUFFERED_DOWNLOAD_BYTES = 250 * 1024 * 1024;

  const state = {
    authenticated: false,
    roots: [],
    pins: [],
    adminPort: 3001,
    currentRoot: '',
    currentPath: '',
    mode: 'browse', // 'browse' | 'trash' | 'search'
    viewMode: localStorage.getItem('hv_view_mode') || 'list',
    sortBy: 'name',
    sortDir: 'asc',
    items: [],
    selectedPaths: new Set(),
    uploads: [],
    downloads: [],
    previewItem: null,
    previewHistoryPushed: false,
    editor: {
      open: false,
      root: '',
      relPath: '',
      name: '',
      originalContent: '',
      mtimeMs: 0
    },
    promptAction: null,
    moveState: {
      items: [],
      destRoot: '',
      destPath: ''
    }
  };

  // DOM Elements
  const el = {
    loginView: document.getElementById('login-view'),
    loginForm: document.getElementById('login-form'),
    loginPassword: document.getElementById('login-password'),
    loginError: document.getElementById('login-error'),
    appView: document.getElementById('app-view'),
    themeToggleBtn: document.getElementById('theme-toggle-btn'),
    logoutBtn: document.getElementById('logout-btn'),
    searchInput: document.getElementById('search-input'),
    searchClearBtn: document.getElementById('search-clear-btn'),
    pinnedSidebarSection: document.getElementById('pinned-sidebar-section'),
    pinsNav: document.getElementById('pins-nav'),
    rootsNav: document.getElementById('roots-nav'),
    trashNavBtn: document.getElementById('trash-nav-btn'),
    explorerConnectorBtn: document.getElementById('explorer-connector-btn'),
    explorerConnectorModal: document.getElementById('explorer-connector-modal'),
    explorerConnectorCloseBtn: document.getElementById('explorer-connector-close-btn'),
    mainDropzone: document.getElementById('main-dropzone'),
    dropOverlay: document.getElementById('drop-overlay'),
    browseToolbar: document.getElementById('browse-toolbar'),
    topLevelHint: document.getElementById('top-level-hint'),
    topLevelHintText: document.getElementById('top-level-hint-text'),
    openAdminPortBtn: document.getElementById('open-admin-port-btn'),
    trashToolbar: document.getElementById('trash-toolbar'),
    searchToolbar: document.getElementById('search-toolbar'),
    searchHeading: document.getElementById('search-heading'),
    searchMeta: document.getElementById('search-meta'),
    exitSearchBtn: document.getElementById('exit-search-btn'),
    folderBackBtn: document.getElementById('folder-back-btn'),
    breadcrumbs: document.getElementById('breadcrumbs'),
    fileUploadInput: document.getElementById('file-upload-input'),
    folderUploadInput: document.getElementById('folder-upload-input'),
    uploadFilesBtn: document.getElementById('upload-files-btn'),
    uploadFolderBtn: document.getElementById('upload-folder-btn'),
    newFolderBtn: document.getElementById('new-folder-btn'),
    pinFolderBtn: document.getElementById('pin-folder-btn'),
    sortSelect: document.getElementById('sort-select'),
    viewModeBtn: document.getElementById('view-mode-btn'),
    emptyTrashBtn: document.getElementById('empty-trash-btn'),
    selectionBar: document.getElementById('selection-bar'),
    selectAllCheckbox: document.getElementById('select-all-checkbox'),
    selectionCountLabel: document.getElementById('selection-count-label'),
    batchDownloadBtn: document.getElementById('batch-download-btn'),
    batchMoveBtn: document.getElementById('batch-move-btn'),
    batchDeleteBtn: document.getElementById('batch-delete-btn'),
    batchClearBtn: document.getElementById('batch-clear-btn'),
    statusBanner: document.getElementById('status-banner'),
    loadingState: document.getElementById('loading-state'),
    emptyState: document.getElementById('empty-state'),
    emptyStateTitle: document.getElementById('empty-state-title'),
    emptyStateDesc: document.getElementById('empty-state-desc'),
    itemsContainer: document.getElementById('items-container'),
    uploadPanel: document.getElementById('upload-panel'),
    uploadPanelTitle: document.getElementById('upload-panel-title'),
    uploadClearDoneBtn: document.getElementById('upload-clear-done-btn'),
    uploadList: document.getElementById('upload-list'),
    previewModal: document.getElementById('preview-modal'),
    previewModalTitle: document.getElementById('preview-modal-title'),
    previewEditBtn: document.getElementById('preview-edit-btn'),
    previewDownloadBtn: document.getElementById('preview-download-btn'),
    previewDownloadBar: document.getElementById('preview-download-bar'),
    previewDownloadStatus: document.getElementById('preview-download-status'),
    previewDownloadProgress: document.getElementById('preview-download-progress'),
    previewDownloadCancelBtn: document.getElementById('preview-download-cancel-btn'),
    previewDownloadSaveBtn: document.getElementById('preview-download-save-btn'),
    previewCloseBtn: document.getElementById('preview-close-btn'),
    previewBody: document.getElementById('preview-body'),
    editorModal: document.getElementById('editor-modal'),
    editorModalTitle: document.getElementById('editor-modal-title'),
    editorModalMeta: document.getElementById('editor-modal-meta'),
    editorSaveBtn: document.getElementById('editor-save-btn'),
    editorCloseBtn: document.getElementById('editor-close-btn'),
    editorAlert: document.getElementById('editor-alert'),
    editorTextarea: document.getElementById('editor-textarea'),
    promptModal: document.getElementById('prompt-modal'),
    promptModalTitle: document.getElementById('prompt-modal-title'),
    promptCancelBtn: document.getElementById('prompt-cancel-btn'),
    promptForm: document.getElementById('prompt-form'),
    promptInputLabel: document.getElementById('prompt-input-label'),
    promptInput: document.getElementById('prompt-input'),
    promptError: document.getElementById('prompt-error'),
    moveModal: document.getElementById('move-modal'),
    moveModalTitle: document.getElementById('move-modal-title'),
    moveCancelBtn: document.getElementById('move-cancel-btn'),
    moveRootSelect: document.getElementById('move-root-select'),
    moveBreadcrumbs: document.getElementById('move-breadcrumbs'),
    moveFolderList: document.getElementById('move-folder-list'),
    moveError: document.getElementById('move-error'),
    moveConfirmBtn: document.getElementById('move-confirm-btn'),
    connectFolderBtn: document.getElementById('connect-folder-btn'),
    emptyConnectFolderBtn: document.getElementById('empty-connect-folder-btn'),
    emptyOpenDialogBtn: document.getElementById('empty-open-dialog-btn'),
    emptyActions: document.getElementById('empty-actions'),
    connectModal: document.getElementById('connect-modal'),
    connectForm: document.getElementById('connect-form'),
    connectNameInput: document.getElementById('connect-name-input'),
    connectPathInput: document.getElementById('connect-path-input'),
    connectBrowseBtn: document.getElementById('connect-browse-btn'),
    connectOpenDialogBtn: document.getElementById('connect-open-dialog-btn'),
    connectOpenDialogText: document.getElementById('connect-open-dialog-text'),
    connectSubmitBtn: document.getElementById('connect-submit-btn'),
    connectNotice: document.getElementById('connect-notice'),
    connectError: document.getElementById('connect-error'),
    connectCancelBtn: document.getElementById('connect-cancel-btn'),
    connectBrowserUpBtn: document.getElementById('connect-browser-up-btn'),
    connectBrowserCurrent: document.getElementById('connect-browser-current'),
    connectBrowserList: document.getElementById('connect-browser-list')
  };

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const idx = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
    const val = n / Math.pow(1024, idx);
    return `${val >= 10 || idx === 0 ? Math.round(val) : val.toFixed(1)} ${units[idx]}`;
  }

  function formatDate(ms) {
    if (!ms) return '';
    try {
      const d = new Date(ms);
      return d.toLocaleDateString(undefined, {
        year: 'numeric',
        month: 'short',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit'
      });
    } catch (_) {
      return '';
    }
  }

  async function apiFetch(url, options = {}) {
    const headers = Object.assign(
      {
        'X-Vault-CSRF': '1',
        'X-Requested-With': 'HomeVault'
      },
      options.headers || {}
    );
    if (options.body && typeof options.body === 'object' && !(options.body instanceof ArrayBuffer) && !(options.body instanceof Blob)) {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    const res = await fetch(url, Object.assign({}, options, { headers, credentials: 'same-origin' }));
    if (res.status === 401 && !url.startsWith('/auth/')) {
      showLoginScreen('Your session expired. Sign in again to continue.');
      throw new Error('Authentication required');
    }
    let data = null;
    const ct = res.headers.get('content-type') || '';
    if (ct.includes('application/json')) {
      data = await res.json();
    } else {
      data = await res.text();
    }
    if (!res.ok) {
      const err = new Error((data && data.error) || `Request failed (${res.status})`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function showBanner(message, isError = false) {
    if (!message) {
      el.statusBanner.classList.add('is-hidden');
      el.statusBanner.textContent = '';
      return;
    }
    el.statusBanner.textContent = message;
    el.statusBanner.classList.toggle('alert-error', Boolean(isError));
    el.statusBanner.classList.remove('is-hidden');
  }

  function createCategorySvg(category) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.7');
    svg.setAttribute('class', 'icon-inline');
    svg.setAttribute('aria-hidden', 'true');

    const path = document.createElementNS(ns, 'path');
    path.setAttribute('stroke-linecap', 'round');
    path.setAttribute('stroke-linejoin', 'round');

    if (category === 'folder') {
      path.setAttribute('d', 'M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v8a2 2 0 01-2 2H5a2 2 0 01-2-2V7z');
    } else if (category === 'image') {
      path.setAttribute('d', 'M4 5h16a1 1 0 011 1v12a1 1 0 01-1 1H4a1 1 0 01-1-1V6a1 1 0 011-1zm3 9l3-3 4 4 3-3 3 3');
    } else if (category === 'video') {
      path.setAttribute('d', 'M4 6h12a1 1 0 011 1v10a1 1 0 01-1 1H4a1 1 0 01-1-1V7a1 1 0 011-1zm13 4l4-2v8l-4-2v-4z');
    } else if (category === 'audio') {
      path.setAttribute('d', 'M9 18V5l10-2v13M9 18a3 3 0 11-6 0 3 3 0 016 0zm10-2a3 3 0 11-6 0 3 3 0 016 0z');
    } else {
      path.setAttribute('d', 'M7 3h7l5 5v12a1 1 0 01-1 1H7a1 1 0 01-1-1V4a1 1 0 011-1zm7 1v4h4');
    }
    svg.appendChild(path);
    return svg;
  }

  // Theme management
  function applySavedTheme() {
    const saved = localStorage.getItem('hv_theme') || 'auto';
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.setAttribute('data-theme', saved);
      el.themeToggleBtn.textContent = `Theme: ${saved === 'dark' ? 'Dark' : 'Light'}`;
    } else {
      document.documentElement.removeAttribute('data-theme');
      el.themeToggleBtn.textContent = 'Theme: Auto';
    }
  }

  function cycleTheme() {
    const current = localStorage.getItem('hv_theme') || 'auto';
    const next = current === 'auto' ? 'dark' : current === 'dark' ? 'light' : 'auto';
    localStorage.setItem('hv_theme', next);
    applySavedTheme();
  }

  // Auth Screens
  function showLoginScreen(errMsg) {
    state.authenticated = false;
    for (const d of state.downloads) {
      if (d.controller) {
        try { d.controller.abort(); } catch (_) {}
      }
      revokeDownloadTaskBlob(d);
    }
    state.downloads = [];
    state.pins = [];
    renderPinsSidebar();
    if (el.previewModal && !el.previewModal.classList.contains('is-hidden')) {
      closePreviewModal(true);
    }
    renderUploadQueue();
    el.appView.classList.add('is-hidden');
    el.loginView.classList.remove('is-hidden');
    if (errMsg) {
      el.loginError.textContent = errMsg;
      el.loginError.classList.remove('is-hidden');
    } else {
      el.loginError.classList.add('is-hidden');
    }
    el.loginPassword.focus();
  }

  async function showAppScreen() {
    state.authenticated = true;
    el.loginView.classList.add('is-hidden');
    el.appView.classList.remove('is-hidden');
    applyViewModeButton();
    await loadRoots();
  }

  async function loadRoots() {
    try {
      const data = await apiFetch('/api/roots');
      state.roots = data.roots || [];
      state.adminPort = data.adminPort !== undefined ? data.adminPort : 3001;
      await loadPins();
      renderRootsSidebar();
      if (state.mode === 'browse') {
        if (state.currentRoot && state.roots.some((r) => r.name === state.currentRoot)) {
          await loadFolder(state.currentRoot, state.currentPath);
        } else {
          const hashTarget = parseFolderHash(window.location.hash);
          if (hashTarget && state.roots.some((r) => r.name === hashTarget.root)) {
            await loadFolder(hashTarget.root, hashTarget.path);
          } else {
            showDrivesScreen();
          }
        }
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  function normalizePinPath(rawPath) {
    return String(rawPath || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
  }

  function isFolderPinned(rootName, relPath) {
    const r = String(rootName || '').toLowerCase();
    const p = normalizePinPath(relPath).toLowerCase();
    return state.pins.some((item) => item.root.toLowerCase() === r && normalizePinPath(item.path).toLowerCase() === p);
  }

  function createPinSvg() {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('class', 'icon-inline');
    svg.setAttribute('viewBox', '0 0 20 20');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.75');
    svg.setAttribute('aria-hidden', 'true');
    const pathEl = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    pathEl.setAttribute('d', 'M5 3.5A1.5 1.5 0 016.5 2h7A1.5 1.5 0 0115 3.5v14l-5-3.2L5 17.5v-14z');
    pathEl.setAttribute('stroke-linecap', 'round');
    pathEl.setAttribute('stroke-linejoin', 'round');
    svg.appendChild(pathEl);
    return svg;
  }

  function parseFolderHash(hashStr) {
    const raw = String(hashStr || '').replace(/^#/, '');
    if (!raw) return null;
    const params = new URLSearchParams(raw);
    const root = params.get('open');
    if (!root) return null;
    return {
      root,
      path: normalizePinPath(params.get('path') || '')
    };
  }

  function syncFolderHash(rootName, relPath) {
    if (state.previewHistoryPushed || !window.history || typeof window.history.replaceState !== 'function') {
      return;
    }
    try {
      const baseUrl = window.location.pathname + window.location.search;
      if (!rootName) {
        if (window.location.hash) {
          window.history.replaceState(null, '', baseUrl);
        }
        return;
      }
      const normPath = normalizePinPath(relPath);
      const hash = normPath
        ? `#open=${encodeURIComponent(rootName)}&path=${encodeURIComponent(normPath)}`
        : `#open=${encodeURIComponent(rootName)}`;
      if (window.location.hash !== hash) {
        window.history.replaceState(null, '', `${baseUrl}${hash}`);
      }
    } catch (_) {}
  }

  function updatePinFolderButton() {
    if (!el.pinFolderBtn) return;
    const inSharedFolder = state.mode === 'browse' && Boolean(state.currentRoot);
    el.pinFolderBtn.classList.toggle('is-hidden', !inSharedFolder);
    if (!inSharedFolder) return;
    const pinned = isFolderPinned(state.currentRoot, state.currentPath);
    el.pinFolderBtn.textContent = pinned ? 'Unpin Folder' : 'Pin Folder';
    el.pinFolderBtn.setAttribute('aria-pressed', pinned ? 'true' : 'false');
    el.pinFolderBtn.classList.toggle('is-pinned', pinned);
  }

  function renderPinsSidebar() {
    if (!el.pinnedSidebarSection || !el.pinsNav) return;
    if (!state.pins || state.pins.length === 0) {
      el.pinnedSidebarSection.classList.add('is-hidden');
      el.pinsNav.textContent = '';
      return;
    }

    el.pinnedSidebarSection.classList.remove('is-hidden');
    el.pinsNav.textContent = '';

    for (const pin of state.pins) {
      const btn = document.createElement('button');
      btn.type = 'button';
      const isCurrent =
        state.mode === 'browse' &&
        state.currentRoot === pin.root &&
        normalizePinPath(state.currentPath) === normalizePinPath(pin.path);
      btn.className = 'root-tab' + (isCurrent ? ' is-active' : '');

      const title = document.createElement('span');
      title.className = 'root-tab-title';
      title.appendChild(createPinSvg());

      const nameText = document.createElement('span');
      nameText.textContent = pin.name;
      title.appendChild(nameText);

      const meta = document.createElement('span');
      meta.className = 'root-tab-meta';
      meta.textContent = pin.path ? `${pin.root} / ${pin.path}` : pin.root;

      btn.appendChild(title);
      btn.appendChild(meta);
      btn.addEventListener('click', () => {
        el.searchInput.value = '';
        el.searchClearBtn.classList.add('is-hidden');
        loadFolder(pin.root, pin.path || '');
      });
      el.pinsNav.appendChild(btn);
    }
  }

  async function loadPins() {
    try {
      const data = await apiFetch('/api/pins');
      state.pins = Array.isArray(data.pins) ? data.pins : [];
    } catch (_) {
      state.pins = [];
    }
    renderPinsSidebar();
    updatePinFolderButton();
  }

  async function togglePinFolder(rootName, relPath) {
    if (!rootName) return;
    const normPath = normalizePinPath(relPath);
    const pinned = isFolderPinned(rootName, normPath);
    try {
      const data = await apiFetch('/api/pins', {
        method: pinned ? 'DELETE' : 'POST',
        body: { root: rootName, path: normPath }
      });
      state.pins = Array.isArray(data.pins) ? data.pins : [];
      renderPinsSidebar();
      updatePinFolderButton();
      if (state.mode === 'browse' && !state.currentRoot) {
        showDrivesScreen();
      } else if (state.mode === 'browse' || state.mode === 'search') {
        renderFileItems(state.items, state.mode);
      }
      showBanner(pinned ? 'Removed folder from Home pins.' : 'Pinned folder to Home page.');
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  function renderRootsSidebar() {
    el.rootsNav.textContent = '';
    for (const root of state.roots) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'root-tab' + (state.mode === 'browse' && state.currentRoot === root.name ? ' is-active' : '');

      const title = document.createElement('span');
      title.className = 'root-tab-title';

      const driveSvg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      driveSvg.setAttribute('class', 'icon-inline');
      driveSvg.setAttribute('viewBox', '0 0 24 24');
      driveSvg.setAttribute('fill', 'none');
      driveSvg.setAttribute('stroke', 'currentColor');
      driveSvg.setAttribute('stroke-width', '1.75');
      driveSvg.setAttribute('aria-hidden', 'true');

      const ellipse = document.createElementNS('http://www.w3.org/2000/svg', 'ellipse');
      ellipse.setAttribute('cx', '12');
      ellipse.setAttribute('cy', '5');
      ellipse.setAttribute('rx', '9');
      ellipse.setAttribute('ry', '3');

      const p1 = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      p1.setAttribute('d', 'M21 12c0 1.66-4 3-9 3s-9-1.34-9-3');

      const p2 = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      p2.setAttribute('d', 'M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5');

      driveSvg.appendChild(ellipse);
      driveSvg.appendChild(p1);
      driveSvg.appendChild(p2);

      const nameText = document.createElement('span');
      nameText.textContent = root.name;

      title.appendChild(driveSvg);
      title.appendChild(nameText);

      const total = Number(root.totalBytes) || 0;
      const free = Number(root.freeBytes) || 0;
      const used = Math.max(0, total - free);
      const pct = total > 0 ? Math.min(100, Math.round((used / total) * 100)) : 0;

      const progress = document.createElement('progress');
      progress.className = 'storage-gauge';
      progress.value = used;
      progress.max = total > 0 ? total : 100;
      progress.setAttribute('aria-label', `${pct}% storage used`);

      const meta = document.createElement('span');
      meta.className = 'root-tab-meta';
      if (total > 0) {
        meta.textContent = `${formatBytes(free)} free of ${formatBytes(total)} (${pct}%)`;
      } else {
        meta.textContent = `${formatBytes(free)} free`;
      }

      btn.appendChild(title);
      btn.appendChild(progress);
      btn.appendChild(meta);
      btn.addEventListener('click', () => {
        state.mode = 'browse';
        state.currentRoot = root.name;
        state.currentPath = '';
        el.searchInput.value = '';
        el.searchClearBtn.classList.add('is-hidden');
        renderRootsSidebar();
        loadFolder(root.name, '');
      });
      el.rootsNav.appendChild(btn);
    }

    renderPinsSidebar();
    el.trashNavBtn.classList.toggle('is-active', state.mode === 'trash');
  }

  function updateToolbarVisibility() {
    el.browseToolbar.classList.toggle('is-hidden', state.mode !== 'browse');
    el.trashToolbar.classList.toggle('is-hidden', state.mode !== 'trash');
    el.searchToolbar.classList.toggle('is-hidden', state.mode !== 'search');

    const inSharedFolder = state.mode === 'browse' && Boolean(state.currentRoot);
    el.uploadFilesBtn.classList.toggle('is-hidden', !inSharedFolder);
    el.uploadFolderBtn.classList.toggle('is-hidden', !inSharedFolder);
    el.newFolderBtn.classList.toggle('is-hidden', !inSharedFolder);
    updatePinFolderButton();

    const isTopLevelDrives = state.mode === 'browse' && !state.currentRoot;
    if (el.connectFolderBtn) {
      el.connectFolderBtn.classList.toggle('is-hidden', !isTopLevelDrives);
    }
    if (el.topLevelHint) {
      el.topLevelHint.classList.toggle('is-hidden', !isTopLevelDrives);
      // Cosmetic convenience only: The real security boundary is the separate loopback-only admin port
      // (127.0.0.1:ADMIN_PORT), which is never proxied by tailscale serve and has no routes on port 3000.
      const host = window.location.hostname;
      const isLocalLoopback = (host === '127.0.0.1' || host === 'localhost') && Boolean(state.adminPort);
      if (isLocalLoopback) {
        if (el.topLevelHintText) {
          el.topLevelHintText.textContent = 'These folders are shared in place, nothing is copied.';
        }
        if (el.openAdminPortBtn) {
          el.openAdminPortBtn.href = `http://127.0.0.1:${state.adminPort}/`;
          el.openAdminPortBtn.classList.remove('is-hidden');
        }
      } else {
        if (el.topLevelHintText) {
          el.topLevelHintText.textContent = 'Shared folders are managed on the server PC.';
        }
        if (el.openAdminPortBtn) {
          el.openAdminPortBtn.classList.add('is-hidden');
        }
      }
    }
  }

  function navigateFolderBack() {
    if (!state.currentRoot) return;
    if (!state.currentPath) {
      showDrivesScreen();
      return;
    }
    const parts = state.currentPath.split('/').filter(Boolean);
    parts.pop();
    loadFolder(state.currentRoot, parts.join('/'));
  }

  function renderBreadcrumbs() {
    if (el.folderBackBtn) {
      if (state.currentRoot) {
        el.folderBackBtn.classList.remove('is-hidden');
      } else {
        el.folderBackBtn.classList.add('is-hidden');
      }
    }
    el.breadcrumbs.textContent = '';
    const drivesBtn = document.createElement('button');
    drivesBtn.type = 'button';
    drivesBtn.className = 'crumb-btn' + (!state.currentRoot ? ' is-active' : '');
    drivesBtn.textContent = 'Drives';
    drivesBtn.addEventListener('click', () => showDrivesScreen());
    el.breadcrumbs.appendChild(drivesBtn);

    if (!state.currentRoot) {
      return;
    }

    const sep0 = document.createElement('span');
    sep0.className = 'crumb-sep';
    sep0.textContent = '/';
    el.breadcrumbs.appendChild(sep0);

    const rootBtn = document.createElement('button');
    rootBtn.type = 'button';
    rootBtn.className = 'crumb-btn' + (!state.currentPath ? ' is-active' : '');
    rootBtn.textContent = state.currentRoot;
    rootBtn.addEventListener('click', () => loadFolder(state.currentRoot, ''));
    el.breadcrumbs.appendChild(rootBtn);

    const parts = state.currentPath ? state.currentPath.split('/').filter(Boolean) : [];
    let acc = '';
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      acc = acc ? `${acc}/${part}` : part;
      const targetPath = acc;

      const sep = document.createElement('span');
      sep.className = 'crumb-sep';
      sep.textContent = '/';
      el.breadcrumbs.appendChild(sep);

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'crumb-btn' + (i === parts.length - 1 ? ' is-active' : '');
      btn.textContent = part;
      btn.addEventListener('click', () => loadFolder(state.currentRoot, targetPath));
      el.breadcrumbs.appendChild(btn);
    }
  }

  function showDrivesScreen() {
    state.mode = 'browse';
    state.currentRoot = '';
    state.currentPath = '';
    state.selectedPaths.clear();
    syncFolderHash('', '');
    updateSelectionBar();
    updateToolbarVisibility();
    renderRootsSidebar();
    renderBreadcrumbs();
    showBanner('');

    el.itemsContainer.textContent = '';
    el.loadingState.classList.add('is-hidden');

    const hasPins = state.pins && state.pins.length > 0;
    const hasRoots = state.roots && state.roots.length > 0;

    if (!hasRoots && !hasPins) {
      el.emptyStateTitle.textContent = 'No folders shared yet';
      el.emptyStateDesc.textContent = 'Connect an existing folder on this PC to share it in place. Nothing will be copied or duplicated.';
      if (el.emptyActions) el.emptyActions.classList.remove('is-hidden');
      el.emptyState.classList.remove('is-hidden');
      if (el.topLevelHint) el.topLevelHint.classList.add('is-hidden');
      return;
    }

    if (el.emptyActions) el.emptyActions.classList.add('is-hidden');
    el.emptyState.classList.add('is-hidden');

    if (hasPins) {
      const pinnedHeading = document.createElement('h3');
      pinnedHeading.className = 'home-section-heading';
      pinnedHeading.textContent = 'Pinned Folders';
      el.itemsContainer.appendChild(pinnedHeading);

      for (const pin of state.pins) {
        const row = document.createElement('div');
        row.className = 'file-item is-directory drive-root-card pinned-folder-card';
        row.tabIndex = 0;
        row.setAttribute('role', 'button');
        row.setAttribute('aria-label', `Open pinned folder ${pin.name}`);

        const icon = document.createElement('div');
        icon.className = 'item-icon item-icon-folder pinned-item-icon';
        icon.appendChild(createPinSvg());

        const details = document.createElement('div');
        details.className = 'item-details';

        const nameEl = document.createElement('div');
        nameEl.className = 'item-name';
        nameEl.textContent = pin.name;
        nameEl.title = pin.name;

        const metaEl = document.createElement('div');
        metaEl.className = 'item-meta';
        metaEl.textContent = pin.path ? `Pinned · ${pin.root} / ${pin.path}` : `Pinned · ${pin.root}`;

        details.appendChild(nameEl);
        details.appendChild(metaEl);

        const actions = document.createElement('div');
        actions.className = 'item-actions';

        const unpinBtn = document.createElement('button');
        unpinBtn.type = 'button';
        unpinBtn.className = 'btn btn-ghost btn-sm is-pinned';
        unpinBtn.textContent = 'Unpin';
        unpinBtn.addEventListener('click', (e) => {
          e.stopPropagation();
          togglePinFolder(pin.root, pin.path);
        });
        actions.appendChild(unpinBtn);

        row.appendChild(icon);
        row.appendChild(details);
        row.appendChild(actions);

        const openPinned = () => {
          loadFolder(pin.root, pin.path || '');
        };

        row.addEventListener('click', openPinned);
        row.addEventListener('keydown', (e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            openPinned();
          }
        });

        el.itemsContainer.appendChild(row);
      }

      if (hasRoots) {
        const drivesHeading = document.createElement('h3');
        drivesHeading.className = 'home-section-heading';
        drivesHeading.textContent = 'Drives';
        el.itemsContainer.appendChild(drivesHeading);
      }
    }

    for (const root of state.roots) {
      const row = document.createElement('div');
      row.className = 'file-item is-directory drive-root-card';
      row.tabIndex = 0;
      row.setAttribute('role', 'button');
      row.setAttribute('aria-label', `Open shared folder ${root.name}`);

      const icon = document.createElement('div');
      icon.className = 'item-icon item-icon-folder';
      icon.appendChild(createCategorySvg('folder'));

      const details = document.createElement('div');
      details.className = 'item-details';

      const nameEl = document.createElement('div');
      nameEl.className = 'item-name';
      nameEl.textContent = root.name;
      nameEl.title = root.name;

      const metaEl = document.createElement('div');
      metaEl.className = 'item-meta';
      const freeStr = formatBytes(root.freeBytes);
      const totalStr = formatBytes(root.totalBytes);
      const pathStr = root.path ? `${root.path} · ` : '';
      metaEl.textContent = totalStr
        ? `Shared folder (in place) · ${pathStr}${freeStr} free of ${totalStr}`
        : `Shared folder (in place) · ${pathStr}${freeStr} free`;

      details.appendChild(nameEl);
      details.appendChild(metaEl);

      if (
        typeof root.freeBytes === 'number' &&
        typeof root.totalBytes === 'number' &&
        root.totalBytes > 0
      ) {
        const usedBytes = Math.max(0, root.totalBytes - root.freeBytes);
        const pct = Math.min(100, Math.max(0, Math.round((usedBytes / root.totalBytes) * 100)));
        const meter = document.createElement('progress');
        meter.className = 'storage-meter';
        meter.max = 100;
        meter.value = pct;
        meter.setAttribute('aria-label', `${pct}% of drive storage used`);
        details.appendChild(meter);
      }

      const actions = document.createElement('div');
      actions.className = 'item-actions';

      row.appendChild(icon);
      row.appendChild(details);
      row.appendChild(actions);

      const openDrive = () => {
        loadFolder(root.name, '');
      };

      row.addEventListener('click', openDrive);
      row.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          openDrive();
        }
      });

      el.itemsContainer.appendChild(row);
    }
  }

  async function loadFolder(rootName, relPath = '') {
    if (!rootName) {
      showDrivesScreen();
      return;
    }
    state.mode = 'browse';
    state.searchQuery = '';
    state.currentRoot = rootName;
    state.currentPath = relPath;
    state.selectedPaths.clear();
    syncFolderHash(rootName, relPath);
    updateSelectionBar();
    updateToolbarVisibility();
    renderRootsSidebar();
    renderBreadcrumbs();
    showBanner('');

    el.itemsContainer.textContent = '';
    el.emptyState.classList.add('is-hidden');
    el.loadingState.classList.remove('is-hidden');

    try {
      const q = new URLSearchParams({
        root: rootName,
        path: relPath,
        sort: state.sortBy,
        dir: state.sortDir
      });
      const data = await apiFetch(`/api/files/list?${q.toString()}`);
      state.items = data.items || [];
      el.loadingState.classList.add('is-hidden');
      renderFileItems(state.items, 'browse');
    } catch (err) {
      el.loadingState.classList.add('is-hidden');
      showBanner(`Could not load folder: ${err.message}. Verify the folder exists or go back to the drive root.`, true);
    }
  }

  function applyViewModeButton() {
    const isGrid = state.viewMode === 'grid';
    el.itemsContainer.className = isGrid ? 'items-grid' : 'items-list';
    el.viewModeBtn.textContent = isGrid ? 'List View' : 'Grid View';
  }

  function updateSelectionBar() {
    const count = state.selectedPaths.size;
    if (count === 0 || state.mode !== 'browse') {
      el.selectionBar.classList.add('is-hidden');
      el.selectAllCheckbox.checked = false;
      return;
    }
    el.selectionBar.classList.remove('is-hidden');
    el.selectionCountLabel.textContent = `${count} selected`;
    el.selectAllCheckbox.checked = state.items.length > 0 && count === state.items.length;
  }

  function renderHighlightedName(btn, fullText, query) {
    btn.textContent = '';
    if (!query || typeof query !== 'string') {
      btn.textContent = fullText;
      return;
    }
    const lowerText = fullText.toLowerCase();
    const lowerQuery = query.toLowerCase();
    let idx = 0;
    while (idx < fullText.length) {
      const matchIdx = lowerText.indexOf(lowerQuery, idx);
      if (matchIdx === -1) {
        btn.appendChild(document.createTextNode(fullText.slice(idx)));
        break;
      }
      if (matchIdx > idx) {
        btn.appendChild(document.createTextNode(fullText.slice(idx, matchIdx)));
      }
      const mark = document.createElement('mark');
      mark.className = 'search-match';
      mark.textContent = fullText.slice(matchIdx, matchIdx + query.length);
      btn.appendChild(mark);
      idx = matchIdx + query.length;
    }
  }

  function renderFileItems(items, mode) {
    el.itemsContainer.textContent = '';

    if (!items || items.length === 0) {
      el.emptyState.classList.remove('is-hidden');
      if (mode === 'trash') {
        el.emptyStateTitle.textContent = 'Trash is empty';
        el.emptyStateDesc.textContent = 'Deleted files and folders will appear here until you permanently remove them.';
      } else if (mode === 'search') {
        el.emptyStateTitle.textContent = 'No matching files or folders';
        el.emptyStateDesc.textContent = 'Try a shorter search term or check another spelling.';
      } else {
        el.emptyStateTitle.textContent = 'This folder is empty';
        el.emptyStateDesc.textContent = 'Upload files, upload a whole folder, or drag and drop items onto this page.';
      }
      return;
    }

    el.emptyState.classList.add('is-hidden');

    for (const item of items) {
      const row = document.createElement('article');
      row.className = 'file-row';

      const main = document.createElement('div');
      main.className = 'file-main';

      if (mode === 'browse') {
        const cbWrap = document.createElement('label');
        cbWrap.className = 'checkbox-tap-target';
        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.className = 'checkbox-input';
        cb.setAttribute('aria-label', `Select ${item.name}`);
        cb.checked = state.selectedPaths.has(item.relPath);
        cb.addEventListener('change', () => {
          if (cb.checked) state.selectedPaths.add(item.relPath);
          else state.selectedPaths.delete(item.relPath);
          updateSelectionBar();
        });
        cbWrap.appendChild(cb);
        main.appendChild(cbWrap);
      }

      const thumbWrap = document.createElement('div');
      thumbWrap.className = 'file-thumb-wrap';
      thumbWrap.appendChild(createCategorySvg(item.isDirectory ? 'folder' : item.category));
      main.appendChild(thumbWrap);

      const info = document.createElement('div');
      info.className = 'file-info';

      const nameBtn = document.createElement('button');
      nameBtn.type = 'button';
      nameBtn.className = 'file-name-btn';
      const displayName = mode === 'trash' ? item.originalName : item.name;
      if (mode === 'search' && state.searchQuery) {
        renderHighlightedName(nameBtn, displayName, state.searchQuery);
      } else {
        nameBtn.textContent = displayName;
      }
      nameBtn.title = displayName;
      nameBtn.addEventListener('click', () => {
        if (mode === 'trash') return;
        if (item.isDirectory) {
          loadFolder(item.root, item.relPath);
        } else if (item.editableText && !item.inlineAllowed) {
          openEditorModal(item.root, item.relPath);
        } else {
          openPreviewModal(item);
        }
      });
      info.appendChild(nameBtn);

      const meta = document.createElement('div');
      meta.className = 'file-meta';
      if (mode === 'trash') {
        meta.textContent = `${item.root}: /${item.originalRelPath} · Deleted ${formatDate(item.deletedAt)}`;
      } else if (mode === 'search') {
        const loc = item.parentRelPath ? `/${item.parentRelPath}` : '/';
        const sizePart = item.isDirectory ? 'Folder' : formatBytes(item.size);
        meta.textContent = `${item.root}: ${loc} · ${sizePart} · ${formatDate(item.mtimeMs)}`;
      } else {
        const sizePart = item.isDirectory ? 'Folder' : formatBytes(item.size);
        meta.textContent = `${sizePart} · ${formatDate(item.mtimeMs)}`;
      }
      info.appendChild(meta);
      main.appendChild(info);

      const actions = document.createElement('div');
      actions.className = 'file-actions';

      if (mode === 'trash') {
        const restoreBtn = document.createElement('button');
        restoreBtn.type = 'button';
        restoreBtn.className = 'btn btn-secondary btn-sm';
        restoreBtn.textContent = 'Restore';
        restoreBtn.addEventListener('click', () => handleRestoreTrashItem(item));

        const delForeverBtn = document.createElement('button');
        delForeverBtn.type = 'button';
        delForeverBtn.className = 'btn btn-danger btn-sm';
        delForeverBtn.textContent = 'Delete Forever';
        delForeverBtn.addEventListener('click', () => handleDeleteTrashForever(item));

        actions.appendChild(restoreBtn);
        actions.appendChild(delForeverBtn);
      } else {
        if (mode === 'search') {
          const openFolderBtn = document.createElement('button');
          openFolderBtn.type = 'button';
          openFolderBtn.className = 'btn btn-secondary btn-sm';
          openFolderBtn.textContent = 'Open Folder';
          openFolderBtn.addEventListener('click', () => {
            el.searchInput.value = '';
            el.searchClearBtn.classList.add('is-hidden');
            loadFolder(item.root, item.parentRelPath || '');
          });
          actions.appendChild(openFolderBtn);
        }

        if (!item.isDirectory && item.editableText) {
          const editBtn = document.createElement('button');
          editBtn.type = 'button';
          editBtn.className = 'btn btn-secondary btn-sm';
          editBtn.textContent = 'Edit';
          editBtn.addEventListener('click', () => openEditorModal(item.root, item.relPath));
          actions.appendChild(editBtn);
        }

        if (item.isDirectory) {
          const folderPinned = isFolderPinned(item.root, item.relPath);
          const pinBtn = document.createElement('button');
          pinBtn.type = 'button';
          pinBtn.className = 'btn btn-ghost btn-sm' + (folderPinned ? ' is-pinned' : '');
          pinBtn.textContent = folderPinned ? 'Unpin' : 'Pin';
          pinBtn.addEventListener('click', () => togglePinFolder(item.root, item.relPath));
          actions.appendChild(pinBtn);
        }

        const dlBtn = document.createElement('button');
        dlBtn.type = 'button';
        dlBtn.className = 'btn btn-secondary btn-sm';
        dlBtn.textContent = item.isDirectory ? 'Zip' : 'Download';
        dlBtn.addEventListener('click', () => triggerDownload(item.root, item.relPath, item));
        actions.appendChild(dlBtn);

        const renameBtn = document.createElement('button');
        renameBtn.type = 'button';
        renameBtn.className = 'btn btn-ghost btn-sm';
        renameBtn.textContent = 'Rename';
        renameBtn.addEventListener('click', () => openRenamePrompt(item));
        actions.appendChild(renameBtn);

        const moveBtn = document.createElement('button');
        moveBtn.type = 'button';
        moveBtn.className = 'btn btn-ghost btn-sm';
        moveBtn.textContent = 'Move';
        moveBtn.addEventListener('click', () => openMoveDialog([{ root: item.root, path: item.relPath }]));
        actions.appendChild(moveBtn);

        const trashBtn = document.createElement('button');
        trashBtn.type = 'button';
        trashBtn.className = 'btn btn-ghost btn-sm';
        trashBtn.textContent = 'Delete';
        trashBtn.addEventListener('click', () => handleDeleteItems([{ root: item.root, path: item.relPath }]));
        actions.appendChild(trashBtn);
      }

      row.appendChild(main);
      row.appendChild(actions);
      el.itemsContainer.appendChild(row);
    }
  }

  function makeItemKey(rootName, relPath) {
    return `${rootName || ''}:${relPath || ''}`;
  }

  function parseDispositionFilename(headerVal, fallback) {
    if (!headerVal) return fallback;
    const utf8Match = /filename\*=UTF-8''([^;\r\n]+)/i.exec(headerVal);
    if (utf8Match && utf8Match[1]) {
      try {
        return decodeURIComponent(utf8Match[1].trim());
      } catch (_) {}
    }
    const basicMatch = /filename="([^"]+)"/i.exec(headerVal);
    if (basicMatch && basicMatch[1]) {
      return basicMatch[1].trim();
    }
    return fallback;
  }

  function formatTransferSpeed(bps) {
    if (!Number.isFinite(bps) || bps <= 0) return '';
    return `${formatBytes(bps)}/s`;
  }

  function getDownloadStatusText(task) {
    if (task.status === 'completed') {
      return `Downloaded (${formatBytes(task.totalSize || task.downloadedBytes)})`;
    }
    if (task.status === 'handed_off') {
      return 'Opened browser download (large file)';
    }
    if (task.status === 'cancelled') {
      return 'Cancelled';
    }
    if (task.status === 'error') {
      return `Error: ${task.errorMessage || 'Download failed'}`;
    }
    const speedStr = formatTransferSpeed(task.speedBps);
    const speedSuffix = speedStr ? ` · ${speedStr}` : '';
    if (task.totalSize > 0) {
      const pct = Math.min(100, Math.floor((task.downloadedBytes / task.totalSize) * 100));
      return `Downloading ${pct}% · ${formatBytes(task.downloadedBytes)} / ${formatBytes(task.totalSize)}${speedSuffix}`;
    }
    return `Downloading ${formatBytes(task.downloadedBytes)}${speedSuffix}`;
  }

  function updateDownloadProgressBarElement(progEl, task) {
    if (!progEl || !task) return;
    progEl.max = 100;
    if (task.status === 'completed' || task.status === 'handed_off') {
      progEl.value = 100;
    } else if (task.totalSize > 0) {
      const pct = Math.min(100, Math.floor((task.downloadedBytes / task.totalSize) * 100));
      progEl.value = pct;
    } else if (task.status === 'downloading') {
      progEl.removeAttribute('value');
    } else {
      progEl.value = 0;
    }
  }

  async function saveDownloadBlob(task, preferShare = false) {
    if (!task || !task.blob || !task.blobUrl) return;
    if (preferShare && typeof navigator.share === 'function' && typeof File === 'function') {
      try {
        const fileObj = new File([task.blob], task.fileName, {
          type: task.mimeType || 'application/octet-stream'
        });
        if (!navigator.canShare || navigator.canShare({ files: [fileObj] })) {
          await navigator.share({ files: [fileObj], title: task.fileName });
          return;
        }
      } catch (err) {
        if (err && err.name === 'AbortError') return;
      }
    }

    const a = document.createElement('a');
    a.href = task.blobUrl;
    a.download = task.fileName || 'download';
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  function handoffDirectDownload(url, fileName) {
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName || '';
    a.target = '_blank';
    a.rel = 'noopener';
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  function revokeDownloadTaskBlob(task) {
    if (task && task.blobUrl) {
      try {
        URL.revokeObjectURL(task.blobUrl);
      } catch (_) {}
      task.blobUrl = null;
    }
    if (task) {
      task.blob = null;
    }
  }

  function cancelDownloadTask(task) {
    if (!task || task.status !== 'downloading') return;
    task.status = 'cancelled';
    if (task.controller) {
      try {
        task.controller.abort();
      } catch (_) {}
      task.controller = null;
    }
    revokeDownloadTaskBlob(task);
    renderUploadQueue();
    syncPreviewDownloadBar();
  }

  function getLatestDownloadForItem(rootName, relPath) {
    const targetKey = makeItemKey(rootName, relPath);
    for (let i = state.downloads.length - 1; i >= 0; i--) {
      if (state.downloads[i].itemKey === targetKey) {
        return state.downloads[i];
      }
    }
    return null;
  }

  async function startTrackedDownload({ url, fileName, expectedSize = 0, itemKey = '', isZip = false }) {
    if (!url) return;

    // Avoid duplicate parallel download of the exact same item
    if (itemKey) {
      const existing = getLatestDownloadForItem(
        itemKey.slice(0, itemKey.indexOf(':')),
        itemKey.slice(itemKey.indexOf(':') + 1)
      );
      if (existing && existing.status === 'downloading') {
        syncPreviewDownloadBar();
        renderUploadQueue();
        return;
      }
    }

    const safeName = fileName || (isZip ? 'download.zip' : 'download');
    const numericSize = Number(expectedSize) > 0 ? Number(expectedSize) : 0;

    if (numericSize > MAX_BUFFERED_DOWNLOAD_BYTES) {
      state.downloads.push({
        id: `${Date.now()}-${Math.random().toString(16).slice(2)}`,
        kind: 'download',
        url,
        fileName: safeName,
        itemKey,
        isZip,
        totalSize: numericSize,
        downloadedBytes: numericSize,
        speedBps: 0,
        mimeType: 'application/octet-stream',
        status: 'handed_off',
        errorMessage: '',
        controller: null,
        blob: null,
        blobUrl: null,
        startedAt: Date.now()
      });
      renderUploadQueue();
      syncPreviewDownloadBar();
      handoffDirectDownload(url, safeName);
      return;
    }

    const task = {
      id: `${Date.now()}-${Math.random().toString(16).slice(2)}`,
      kind: 'download',
      url,
      fileName: safeName,
      itemKey,
      isZip,
      totalSize: numericSize,
      downloadedBytes: 0,
      speedBps: 0,
      mimeType: 'application/octet-stream',
      status: 'downloading',
      errorMessage: '',
      controller: new AbortController(),
      blob: null,
      blobUrl: null,
      startedAt: Date.now()
    };

    state.downloads.push(task);
    renderUploadQueue();
    syncPreviewDownloadBar();

    let lastRenderAt = 0;
    const refreshDownloadViews = (force) => {
      const now = Date.now();
      if (!force && now - lastRenderAt < 80) return;
      lastRenderAt = now;
      renderUploadQueue();
      syncPreviewDownloadBar();
    };

    try {
      const res = await fetch(url, {
        credentials: 'same-origin',
        signal: task.controller.signal
      });

      if (res.status === 401) {
        task.status = 'error';
        task.errorMessage = 'Session expired';
        task.controller = null;
        showLoginScreen('Your session expired. Please sign in again.');
        return;
      }

      if (!res.ok) {
        let errText = `Download failed (${res.status})`;
        try {
          const errJson = await res.json();
          if (errJson && errJson.error) errText = errJson.error;
        } catch (_) {}
        throw new Error(errText);
      }

      const cl = Number(res.headers.get('Content-Length') || 0);
      if (Number.isFinite(cl) && cl > 0) {
        task.totalSize = cl;
      }
      const disp = res.headers.get('Content-Disposition');
      task.fileName = parseDispositionFilename(disp, task.fileName);
      const ct = res.headers.get('Content-Type');
      if (ct) {
        task.mimeType = ct.split(';')[0].trim() || task.mimeType;
      }

      if (task.totalSize > MAX_BUFFERED_DOWNLOAD_BYTES) {
        task.status = 'handed_off';
        if (task.controller) {
          try { task.controller.abort(); } catch (_) {}
          task.controller = null;
        }
        refreshDownloadViews(true);
        handoffDirectDownload(url, task.fileName);
        return;
      }

      refreshDownloadViews(true);

      const chunks = [];
      if (res.body && typeof res.body.getReader === 'function') {
        const reader = res.body.getReader();
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value && value.byteLength > 0) {
            task.downloadedBytes += value.byteLength;
            if (task.downloadedBytes > MAX_BUFFERED_DOWNLOAD_BYTES) {
              chunks.length = 0;
              task.status = 'handed_off';
              try { await reader.cancel(); } catch (_) {}
              task.controller = null;
              refreshDownloadViews(true);
              handoffDirectDownload(url, task.fileName);
              return;
            }
            chunks.push(value);
            const elapsedSec = Math.max((Date.now() - task.startedAt) / 1000, 0.1);
            task.speedBps = Math.round(task.downloadedBytes / elapsedSec);
            refreshDownloadViews(false);
          }
        }
      } else {
        const buf = await res.arrayBuffer();
        const bytes = new Uint8Array(buf);
        if (bytes.byteLength > MAX_BUFFERED_DOWNLOAD_BYTES) {
          task.status = 'handed_off';
          task.controller = null;
          refreshDownloadViews(true);
          handoffDirectDownload(url, task.fileName);
          return;
        }
        chunks.push(bytes);
        task.downloadedBytes = bytes.byteLength;
      }

      if (task.status !== 'downloading') return;

      const blob = new Blob(chunks, { type: task.mimeType || 'application/octet-stream' });
      task.blob = blob;
      task.blobUrl = URL.createObjectURL(blob);
      task.totalSize = task.downloadedBytes;
      task.status = 'completed';
      task.controller = null;
      refreshDownloadViews(true);
      await saveDownloadBlob(task, false);
    } catch (err) {
      if (task.status === 'handed_off') return;
      if (err && err.name === 'AbortError') {
        if (task.status !== 'cancelled') task.status = 'cancelled';
      } else {
        task.status = 'error';
        task.errorMessage = (err && err.message) || 'Download failed';
      }
      task.controller = null;
      refreshDownloadViews(true);
    }
  }

  function triggerDownload(rootName, relPath, itemMeta = null) {
    const params = new URLSearchParams({ root: rootName, path: relPath });
    const url = `/api/files/download?${params.toString()}`;
    const segments = String(relPath || '').split('/').filter(Boolean);
    const leaf = itemMeta && itemMeta.name
      ? itemMeta.name
      : (segments.length > 0 ? segments[segments.length - 1] : rootName);
    const isDir = Boolean(itemMeta && itemMeta.isDirectory);
    const fileName = isDir ? `${leaf}.zip` : leaf;
    const expectedSize = !isDir && itemMeta && Number(itemMeta.size) > 0 ? Number(itemMeta.size) : 0;
    startTrackedDownload({
      url,
      fileName,
      expectedSize,
      itemKey: makeItemKey(rootName, relPath),
      isZip: isDir
    });
  }

  // Trash Screen
  async function loadTrashView() {
    state.mode = 'trash';
    state.selectedPaths.clear();
    updateSelectionBar();
    updateToolbarVisibility();
    renderRootsSidebar();
    showBanner('');

    el.itemsContainer.textContent = '';
    el.loadingState.classList.remove('is-hidden');

    try {
      const data = await apiFetch('/api/trash');
      el.loadingState.classList.add('is-hidden');
      renderFileItems(data.items || [], 'trash');
    } catch (err) {
      el.loadingState.classList.add('is-hidden');
      showBanner(`Failed to load Trash: ${err.message}`, true);
    }
  }

  async function handleRestoreTrashItem(item) {
    try {
      const res = await apiFetch('/api/trash/restore', {
        method: 'POST',
        body: { root: item.root, id: item.id }
      });
      showBanner(`Restored to ${res.root}: /${res.restoredRelPath}`);
      await loadTrashView();
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  async function handleDeleteTrashForever(item) {
    if (!window.confirm(`Permanently delete "${item.originalName}"? Disk space is freed only when .trash is emptied. This cannot be undone.`)) {
      return;
    }
    try {
      await apiFetch('/api/trash/item', {
        method: 'DELETE',
        body: { root: item.root, id: item.id }
      });
      await loadTrashView();
      await loadRoots();
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  async function handleEmptyTrash() {
    if (!window.confirm('Permanently delete all items in Trash across all drives? Disk space is freed only when .trash is emptied. This cannot be undone.')) {
      return;
    }
    try {
      await apiFetch('/api/trash/empty', {
        method: 'DELETE',
        body: {}
      });
      await loadTrashView();
      await loadRoots();
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  // Search
  let searchDebounce = null;
  async function runSearch(queryText) {
    const q = queryText.trim();
    if (!q) {
      state.searchQuery = '';
      el.searchClearBtn.classList.add('is-hidden');
      if (state.mode === 'search') {
        loadFolder(state.currentRoot, state.currentPath);
      }
      return;
    }

    state.searchQuery = q;
    el.searchClearBtn.classList.remove('is-hidden');
    state.mode = 'search';
    state.selectedPaths.clear();
    updateSelectionBar();
    updateToolbarVisibility();
    renderRootsSidebar();

    try {
      const params = new URLSearchParams({ q });
      const data = await apiFetch(`/api/search?${params.toString()}`);
      el.searchHeading.textContent = `Search Results for "${q}"`;
      const statusSuffix = data.indexing ? ' (indexing in background...)' : '';
      el.searchMeta.textContent = `${data.results.length} matches across ${data.totalIndexed} indexed items${statusSuffix}`;
      renderFileItems(data.results || [], 'search');
    } catch (err) {
      showBanner(`Search error: ${err.message}`, true);
    }
  }

  // Delete, Rename, New Folder
  async function handleDeleteItems(itemsList) {
    if (!itemsList || itemsList.length === 0) return;
    try {
      const res = await apiFetch('/api/files/delete', {
        method: 'POST',
        body: { items: itemsList }
      });
      const delCount = (res.deleted && res.deleted.length) || 0;
      if (res.errors && res.errors.length > 0) {
        const failNames = res.errors.map((e) => e.path.split('/').pop()).join(', ');
        showBanner(`Moved ${delCount} item(s) to trash. Could not move ${res.errors.length} item(s) due to Windows locks or permissions: ${failNames}`, true);
      } else {
        showBanner(`Moved ${delCount} item(s) to .trash in this folder. Disk space is freed only when .trash is emptied.`);
      }
      state.selectedPaths.clear();
      updateSelectionBar();
      if (state.mode === 'search') {
        await runSearch(el.searchInput.value);
      } else {
        await loadFolder(state.currentRoot, state.currentPath);
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  }

  function openNewFolderPrompt() {
    state.promptAction = { type: 'mkdir' };
    el.promptModalTitle.textContent = 'Create New Folder';
    el.promptInputLabel.textContent = 'Folder Name';
    el.promptInput.value = '';
    el.promptError.classList.add('is-hidden');
    el.promptModal.classList.remove('is-hidden');
    el.promptInput.focus();
  }

  function openRenamePrompt(item) {
    state.promptAction = { type: 'rename', item };
    el.promptModalTitle.textContent = `Rename "${item.name}"`;
    el.promptInputLabel.textContent = 'New Name';
    el.promptInput.value = item.name;
    el.promptError.classList.add('is-hidden');
    el.promptModal.classList.remove('is-hidden');
    el.promptInput.focus();
    el.promptInput.select();
  }

  function closePromptModal() {
    el.promptModal.classList.add('is-hidden');
    state.promptAction = null;
  }

  // Connect Folder Modal & Windows Explorer Picker
  let currentTreePath = '';
  let currentTreeParent = null;

  async function loadServerFolderTree(targetPath = '') {
    if (!el.connectBrowserList) return;
    el.connectBrowserList.textContent = 'Loading folders...';

    try {
      const query = targetPath ? `?path=${encodeURIComponent(targetPath)}` : '';
      const data = await apiFetch(`/api/system/folders${query}`);

      currentTreePath = data.currentPath || '';
      currentTreeParent = data.parentPath;

      if (el.connectBrowserCurrent) {
        el.connectBrowserCurrent.textContent = currentTreePath || 'Drives';
      }
      if (el.connectBrowserUpBtn) {
        el.connectBrowserUpBtn.disabled = (currentTreeParent === null);
      }

      el.connectBrowserList.textContent = '';
      if (!data.items || data.items.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'text-xs text-muted p-2';
        empty.textContent = 'No subfolders found.';
        el.connectBrowserList.appendChild(empty);
        return;
      }

      for (const item of data.items) {
        const row = document.createElement('button');
        row.type = 'button';
        row.className = 'connect-browser-item' + (el.connectPathInput.value === item.path ? ' is-selected' : '');

        const nameSpan = document.createElement('span');
        nameSpan.className = 'connect-browser-name';
        nameSpan.appendChild(createCategorySvg('folder'));
        const textNode = document.createTextNode(` ${item.name}`);
        nameSpan.appendChild(textNode);
        row.appendChild(nameSpan);

        const actionSpan = document.createElement('span');
        actionSpan.className = 'connect-browser-action';

        if (item.isDrive) {
          actionSpan.textContent = 'Open Drive';
          row.appendChild(actionSpan);
          row.addEventListener('click', () => {
            loadServerFolderTree(item.path);
          });
        } else {
          actionSpan.textContent = item.selectable ? 'Select' : (item.reason || 'Protected');
          row.appendChild(actionSpan);
          row.addEventListener('click', () => {
            if (item.selectable) {
              el.connectPathInput.value = item.path;
              if (!el.connectNameInput.value.trim()) {
                el.connectNameInput.value = item.name;
              }
              const prev = el.connectBrowserList.querySelector('.is-selected');
              if (prev) prev.classList.remove('is-selected');
              row.classList.add('is-selected');
              if (el.connectNotice) {
                el.connectNotice.textContent = `Selected: ${item.path}. Click "Connect Folder" to finish.`;
                el.connectNotice.classList.remove('is-hidden');
              }
            }
            loadServerFolderTree(item.path);
          });
        }

        el.connectBrowserList.appendChild(row);
      }
    } catch (err) {
      el.connectBrowserList.textContent = `Could not load drives: ${err.message}`;
    }
  }

  async function triggerWindowsExplorerDialog() {
    el.connectError.textContent = '';
    el.connectError.classList.add('is-hidden');
    if (el.connectNotice) {
      el.connectNotice.textContent = 'Windows Explorer folder dialog is open on your PC. Select a folder and click OK...';
      el.connectNotice.classList.remove('is-hidden');
    }

    if (el.connectOpenDialogBtn) {
      el.connectOpenDialogBtn.disabled = true;
      if (el.connectOpenDialogText) el.connectOpenDialogText.textContent = 'Dialog is open on PC...';
    }
    if (el.connectBrowseBtn) el.connectBrowseBtn.disabled = true;
    if (el.emptyOpenDialogBtn) el.emptyOpenDialogBtn.disabled = true;

    try {
      const res = await apiFetch('/api/roots/pick-dialog', {
        method: 'POST'
      });

      if (res.cancelled) {
        if (el.connectNotice) {
          el.connectNotice.textContent = 'Folder selection was cancelled.';
          setTimeout(() => el.connectNotice.classList.add('is-hidden'), 3000);
        }
        return;
      }

      if (res.path) {
        el.connectPathInput.value = res.path;
        if (!el.connectNameInput.value.trim() && res.name) {
          el.connectNameInput.value = res.name;
        }

        if (res.valid === false && res.warning) {
          el.connectError.textContent = res.warning;
          el.connectError.classList.remove('is-hidden');
          if (el.connectNotice) el.connectNotice.classList.add('is-hidden');
        } else {
          if (el.connectNotice) {
            el.connectNotice.textContent = `Selected: ${res.path}. Click "Connect Folder" to finish.`;
            el.connectNotice.classList.remove('is-hidden');
          }
          if (el.connectSubmitBtn) el.connectSubmitBtn.focus();
        }
      }
    } catch (err) {
      if (el.connectNotice) el.connectNotice.classList.add('is-hidden');
      el.connectError.textContent = `Could not open Windows Explorer: ${err.message}`;
      el.connectError.classList.remove('is-hidden');
    } finally {
      if (el.connectOpenDialogBtn) {
        el.connectOpenDialogBtn.disabled = false;
        if (el.connectOpenDialogText) el.connectOpenDialogText.textContent = 'Browse in Windows Explorer';
      }
      if (el.connectBrowseBtn) el.connectBrowseBtn.disabled = false;
      if (el.emptyOpenDialogBtn) el.emptyOpenDialogBtn.disabled = false;
    }
  }

  function openConnectModal() {
    if (!el.connectModal) return;
    el.connectNameInput.value = '';
    el.connectPathInput.value = '';
    el.connectError.textContent = '';
    el.connectError.classList.add('is-hidden');
    if (el.connectNotice) {
      el.connectNotice.textContent = '';
      el.connectNotice.classList.add('is-hidden');
    }
    el.connectModal.classList.remove('is-hidden');
    loadServerFolderTree('');
    el.connectPathInput.focus();
  }

  function closeConnectModal() {
    if (el.connectModal) {
      el.connectModal.classList.add('is-hidden');
    }
  }

  async function handleConnectSubmit(e) {
    e.preventDefault();
    const name = el.connectNameInput.value.trim();
    const folderPath = el.connectPathInput.value.trim();
    if (!name || !folderPath) return;

    el.connectError.textContent = '';
    el.connectError.classList.add('is-hidden');

    try {
      await apiFetch('/api/roots', {
        method: 'POST',
        body: { name, path: folderPath }
      });
      closeConnectModal();
      showBanner(`Successfully connected folder "${name}" in place.`);
      await loadRoots();
    } catch (err) {
      el.connectError.textContent = err.message || 'Could not connect folder.';
      el.connectError.classList.remove('is-hidden');
    }
  }

  // Move Folder Picker Modal
  async function openMoveDialog(itemsToMove) {
    state.moveState.items = itemsToMove;
    state.moveState.destRoot = state.currentRoot || (state.roots[0] && state.roots[0].name) || '';
    state.moveState.destPath = '';

    el.moveRootSelect.textContent = '';
    for (const r of state.roots) {
      const opt = document.createElement('option');
      opt.value = r.name;
      opt.textContent = r.name;
      if (r.name === state.moveState.destRoot) opt.selected = true;
      el.moveRootSelect.appendChild(opt);
    }

    el.moveModalTitle.textContent = `Move ${itemsToMove.length} Item(s)`;
    el.moveError.classList.add('is-hidden');
    el.moveModal.classList.remove('is-hidden');
    await loadMovePickerFolder(state.moveState.destRoot, '');
  }

  async function loadMovePickerFolder(rootName, relPath) {
    state.moveState.destRoot = rootName;
    state.moveState.destPath = relPath;

    el.moveBreadcrumbs.textContent = '';
    const rootCrumb = document.createElement('button');
    rootCrumb.type = 'button';
    rootCrumb.className = 'crumb-btn';
    rootCrumb.textContent = rootName;
    rootCrumb.addEventListener('click', () => loadMovePickerFolder(rootName, ''));
    el.moveBreadcrumbs.appendChild(rootCrumb);

    const parts = relPath ? relPath.split('/').filter(Boolean) : [];
    let acc = '';
    for (const part of parts) {
      acc = acc ? `${acc}/${part}` : part;
      const target = acc;
      const sep = document.createElement('span');
      sep.className = 'crumb-sep';
      sep.textContent = '/';
      el.moveBreadcrumbs.appendChild(sep);

      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'crumb-btn';
      b.textContent = part;
      b.addEventListener('click', () => loadMovePickerFolder(rootName, target));
      el.moveBreadcrumbs.appendChild(b);
    }

    el.moveFolderList.textContent = '';
    try {
      const q = new URLSearchParams({ root: rootName, path: relPath });
      const data = await apiFetch(`/api/files/list?${q.toString()}`);
      const folders = (data.items || []).filter((i) => i.isDirectory);
      if (folders.length === 0) {
        const emptyMsg = document.createElement('p');
        emptyMsg.className = 'text-muted';
        emptyMsg.textContent = 'No subfolders here. Click "Move Here" to move into this folder.';
        el.moveFolderList.appendChild(emptyMsg);
      } else {
        for (const folder of folders) {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'picker-folder-btn';
          btn.appendChild(createCategorySvg('folder'));
          const span = document.createElement('span');
          span.textContent = folder.name;
          btn.appendChild(span);
          btn.addEventListener('click', () => loadMovePickerFolder(rootName, folder.relPath));
          el.moveFolderList.appendChild(btn);
        }
      }
    } catch (err) {
      el.moveError.textContent = err.message;
      el.moveError.classList.remove('is-hidden');
    }
  }

  function closeMoveModal() {
    el.moveModal.classList.add('is-hidden');
    state.moveState.items = [];
  }

  function syncPreviewDownloadBar() {
    if (!el.previewDownloadBar || !el.previewDownloadBtn) return;
    const item = state.previewItem;
    if (!item || el.previewModal.classList.contains('is-hidden')) {
      el.previewDownloadBar.classList.add('is-hidden');
      el.previewDownloadBtn.disabled = false;
      el.previewDownloadBtn.textContent = 'Download';
      return;
    }

    const task = getLatestDownloadForItem(item.root, item.relPath);
    if (!task) {
      el.previewDownloadBar.classList.add('is-hidden');
      el.previewDownloadBtn.disabled = false;
      el.previewDownloadBtn.textContent = 'Download';
      return;
    }

    el.previewDownloadBar.classList.remove('is-hidden');
    el.previewDownloadStatus.textContent = getDownloadStatusText(task);
    updateDownloadProgressBarElement(el.previewDownloadProgress, task);

    if (task.status === 'downloading') {
      el.previewDownloadBtn.disabled = true;
      el.previewDownloadBtn.textContent = 'Downloading...';
      if (el.previewDownloadCancelBtn) el.previewDownloadCancelBtn.classList.remove('is-hidden');
      if (el.previewDownloadSaveBtn) el.previewDownloadSaveBtn.classList.add('is-hidden');
    } else if (task.status === 'completed' && task.blobUrl) {
      el.previewDownloadBtn.disabled = false;
      el.previewDownloadBtn.textContent = 'Download Again';
      if (el.previewDownloadCancelBtn) el.previewDownloadCancelBtn.classList.add('is-hidden');
      if (el.previewDownloadSaveBtn) el.previewDownloadSaveBtn.classList.remove('is-hidden');
    } else {
      el.previewDownloadBtn.disabled = false;
      el.previewDownloadBtn.textContent = 'Download';
      if (el.previewDownloadCancelBtn) el.previewDownloadCancelBtn.classList.add('is-hidden');
      if (el.previewDownloadSaveBtn) el.previewDownloadSaveBtn.classList.add('is-hidden');
    }
  }

  // Preview Modal
  async function openPreviewModal(item) {
    state.previewItem = item;
    el.previewModalTitle.textContent = item.name;
    const inlineParams = new URLSearchParams({ root: item.root, path: item.relPath, inline: '1' });
    const inlineUrl = `/api/files/download?${inlineParams.toString()}`;

    if (item.editableText) {
      el.previewEditBtn.classList.remove('is-hidden');
      el.previewEditBtn.onclick = () => {
        closePreviewModal(false);
        openEditorModal(item.root, item.relPath);
      };
    } else {
      el.previewEditBtn.classList.add('is-hidden');
      el.previewEditBtn.onclick = null;
    }

    el.previewBody.textContent = '';
    el.previewModal.classList.remove('is-hidden');
    syncPreviewDownloadBar();

    if (!state.previewHistoryPushed && window.history && typeof window.history.pushState === 'function') {
      try {
        window.history.pushState({ hvPreview: true }, '');
        state.previewHistoryPushed = true;
      } catch (_) {}
    }

    if (item.inlineAllowed && item.category === 'image') {
      const img = document.createElement('img');
      img.className = 'preview-media';
      img.src = inlineUrl;
      img.alt = item.name;
      el.previewBody.appendChild(img);
    } else if (item.inlineAllowed && item.category === 'video') {
      const video = document.createElement('video');
      video.className = 'preview-media';
      video.controls = true;
      video.playsInline = true;
      video.preload = 'metadata';
      video.src = inlineUrl;
      el.previewBody.appendChild(video);
    } else if (item.inlineAllowed && item.category === 'audio') {
      const audio = document.createElement('audio');
      audio.controls = true;
      audio.src = inlineUrl;
      el.previewBody.appendChild(audio);
    } else if (item.inlineAllowed && item.category === 'pdf') {
      const frame = document.createElement('iframe');
      frame.className = 'preview-frame';
      frame.src = inlineUrl;
      frame.title = item.name;
      el.previewBody.appendChild(frame);
    } else if (item.inlineAllowed && item.category === 'text') {
      const pre = document.createElement('pre');
      pre.className = 'preview-text';
      pre.textContent = 'Loading text preview...';
      el.previewBody.appendChild(pre);
      try {
        const res = await fetch(inlineUrl, { credentials: 'same-origin' });
        pre.textContent = await res.text();
      } catch (err) {
        pre.textContent = `Could not load preview: ${err.message}`;
      }
    } else {
      const card = document.createElement('div');
      card.className = 'preview-fallback-card';

      const iconWrap = document.createElement('div');
      iconWrap.className = 'preview-fallback-icon';
      iconWrap.appendChild(createCategorySvg(item.category || 'file'));
      card.appendChild(iconWrap);

      const nameEl = document.createElement('p');
      nameEl.className = 'preview-fallback-name';
      nameEl.textContent = item.name;
      card.appendChild(nameEl);

      const metaEl = document.createElement('p');
      metaEl.className = 'preview-fallback-meta';
      metaEl.textContent = `${formatBytes(item.size)} · Modified ${formatDate(item.mtimeMs)}`;
      card.appendChild(metaEl);

      const noteEl = document.createElement('p');
      noteEl.className = 'preview-fallback-note';
      noteEl.textContent = "Preview isn't available for this file format in the browser.";
      card.appendChild(noteEl);

      const dlAction = document.createElement('button');
      dlAction.type = 'button';
      dlAction.className = 'btn btn-primary';
      dlAction.textContent = 'Download File';
      dlAction.addEventListener('click', () => {
        if (state.previewItem) {
          triggerDownload(state.previewItem.root, state.previewItem.relPath, state.previewItem);
        }
      });
      card.appendChild(dlAction);

      el.previewBody.appendChild(card);
    }

    if (el.previewCloseBtn) {
      el.previewCloseBtn.focus();
    }
  }

  function closePreviewModal(fromPopState = false) {
    const mediaEls = el.previewBody.querySelectorAll('video, audio');
    for (const media of mediaEls) {
      try {
        media.pause();
        media.removeAttribute('src');
        media.load();
      } catch (_) {}
    }
    el.previewBody.textContent = '';
    el.previewModal.classList.add('is-hidden');
    if (el.previewDownloadBar) {
      el.previewDownloadBar.classList.add('is-hidden');
    }
    state.previewItem = null;

    if (!fromPopState && state.previewHistoryPushed) {
      state.previewHistoryPushed = false;
      try {
        window.history.back();
      } catch (_) {}
    }
  }

  // In-Browser Text Editor Modal
  function isEditorDirty() {
    return state.editor.open && el.editorTextarea.value !== state.editor.originalContent;
  }

  async function openEditorModal(rootName, relPath) {
    try {
      const q = new URLSearchParams({ root: rootName, path: relPath });
      const data = await apiFetch(`/api/files/text?${q.toString()}`);
      state.editor = {
        open: true,
        root: data.root,
        relPath: data.relPath,
        name: data.name,
        originalContent: data.content,
        mtimeMs: data.mtimeMs
      };
      el.editorModalTitle.textContent = data.name;
      el.editorModalMeta.textContent = `${data.root}: /${data.relPath} · ${formatBytes(data.size)}`;
      el.editorTextarea.value = data.content;
      el.editorAlert.classList.add('is-hidden');
      el.editorModal.classList.remove('is-hidden');
      el.editorTextarea.focus();
    } catch (err) {
      showBanner(`Cannot open in text editor: ${err.message}`, true);
    }
  }

  async function saveEditorChanges() {
    if (!state.editor.open) return;
    el.editorAlert.classList.add('is-hidden');
    el.editorSaveBtn.disabled = true;

    try {
      const content = el.editorTextarea.value;
      const saved = await apiFetch('/api/files/text', {
        method: 'PUT',
        body: {
          root: state.editor.root,
          path: state.editor.relPath,
          content,
          expectedMtimeMs: state.editor.mtimeMs
        }
      });
      state.editor.originalContent = content;
      state.editor.mtimeMs = saved.mtimeMs;
      el.editorModalMeta.textContent = `${saved.root}: /${saved.relPath} · ${formatBytes(saved.size)} · Saved`;
      showBanner(`Saved changes to "${state.editor.name}".`);
      if (state.mode === 'browse') {
        await loadFolder(state.currentRoot, state.currentPath);
      }
    } catch (err) {
      el.editorAlert.textContent = err.message;
      el.editorAlert.classList.remove('is-hidden');
    } finally {
      el.editorSaveBtn.disabled = false;
    }
  }

  function closeEditorModal() {
    if (isEditorDirty()) {
      if (!window.confirm('You have unsaved changes in the editor. Discard changes and close?')) {
        return;
      }
    }
    state.editor.open = false;
    el.editorModal.classList.add('is-hidden');
  }

  window.addEventListener('beforeunload', (e) => {
    if (isEditorDirty()) {
      e.preventDefault();
      e.returnValue = '';
    }
  });

  // Chunked Resumable Uploads
  function queueFilesForUpload(fileEntries) {
    if (!state.currentRoot) return;
    for (const entry of fileEntries) {
      const task = {
        id: `local-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        uploadId: null,
        file: entry.file,
        fileName: entry.file.name,
        relativePath: entry.relativePath || entry.file.webkitRelativePath || entry.file.name,
        root: state.currentRoot,
        targetFolder: state.currentPath,
        totalSize: entry.file.size,
        uploadedBytes: 0,
        status: 'queued', // 'queued' | 'uploading' | 'paused' | 'completed' | 'error' | 'cancelled'
        errorMessage: '',
        abortController: null
      };
      state.uploads.unshift(task);
    }
    renderUploadQueue();
    processUploadQueue();
  }

  let activeUploadLoop = false;
  async function processUploadQueue() {
    if (activeUploadLoop) return;
    activeUploadLoop = true;

    try {
      while (true) {
        const nextTask = state.uploads.find((t) => t.status === 'queued');
        if (!nextTask) break;
        await runSingleUploadTask(nextTask);
      }
    } finally {
      activeUploadLoop = false;
    }
  }

  async function runSingleUploadTask(task) {
    task.status = 'uploading';
    task.errorMessage = '';
    renderUploadQueue();

    try {
      if (!task.uploadId) {
        const initRes = await apiFetch('/api/uploads/init', {
          method: 'POST',
          body: {
            root: task.root,
            targetFolder: task.targetFolder,
            relativePath: task.relativePath,
            fileName: task.fileName,
            totalSize: task.totalSize
          }
        });
        task.uploadId = initRes.uploadId;
        task.uploadedBytes = initRes.uploadedBytes || 0;
      } else {
        const st = await apiFetch(`/api/uploads/${encodeURIComponent(task.uploadId)}/status`);
        task.uploadedBytes = st.uploadedBytes || 0;
      }

      while (task.uploadedBytes < task.totalSize) {
        if (task.status === 'cancelled') return;

        const end = Math.min(task.uploadedBytes + CHUNK_SIZE, task.totalSize);
        const blobSlice = task.file.slice(task.uploadedBytes, end);
        const arrayBuf = await blobSlice.arrayBuffer();

        task.abortController = new AbortController();
        const res = await fetch(`/api/uploads/${encodeURIComponent(task.uploadId)}/chunk`, {
          method: 'PATCH',
          credentials: 'same-origin',
          headers: {
            'Content-Type': 'application/octet-stream',
            'X-Chunk-Offset': String(task.uploadedBytes),
            'X-Vault-CSRF': '1',
            'X-Requested-With': 'HomeVault'
          },
          body: arrayBuf,
          signal: task.abortController.signal
        });

        const payload = await res.json().catch(() => ({}));
        if (res.status === 409 && typeof payload.uploadedBytes === 'number') {
          task.uploadedBytes = payload.uploadedBytes;
          renderUploadQueue();
          continue;
        }
        if (!res.ok) {
          const err = new Error(payload.error || `Chunk upload failed (${res.status})`);
          err.status = res.status;
          throw err;
        }

        task.uploadedBytes = payload.uploadedBytes;
        renderUploadQueue();
      }

      await apiFetch(`/api/uploads/${encodeURIComponent(task.uploadId)}/complete`, {
        method: 'POST',
        body: {}
      });

      task.status = 'completed';
      renderUploadQueue();
      if (state.mode === 'browse' && state.currentRoot === task.root) {
        await loadFolder(state.currentRoot, state.currentPath);
        await loadRoots();
      }
    } catch (err) {
      if (task.status === 'cancelled') return;
      if (err && (err.status === 413 || err.status === 400 || err.status === 404)) {
        task.status = 'error';
        task.uploadId = null;
        task.errorMessage = err.message;
      } else {
        task.status = 'paused';
        task.errorMessage = `${err.message}. Will resume automatically when connection stabilizes.`;
        scheduleAutoResume(task);
      }
      renderUploadQueue();
    }
  }

  function scheduleAutoResume(task) {
    setTimeout(() => {
      if (task.status === 'paused' && navigator.onLine !== false) {
        task.status = 'queued';
        renderUploadQueue();
        processUploadQueue();
      }
    }, 3500);
  }

  window.addEventListener('online', () => {
    let resumed = false;
    for (const t of state.uploads) {
      if (t.status === 'paused') {
        t.status = 'queued';
        resumed = true;
      }
    }
    if (resumed) {
      renderUploadQueue();
      processUploadQueue();
    }
  });

  async function cancelUploadTask(task) {
    task.status = 'cancelled';
    if (task.abortController) {
      try {
        task.abortController.abort();
      } catch (_) {}
    }
    if (task.uploadId) {
      try {
        await apiFetch(`/api/uploads/${encodeURIComponent(task.uploadId)}`, {
          method: 'DELETE'
        });
      } catch (_) {}
    }
    renderUploadQueue();
  }

  function renderUploadQueue() {
    const totalTransfers = state.downloads.length + state.uploads.length;
    if (totalTransfers === 0) {
      el.uploadPanel.classList.add('is-hidden');
      return;
    }
    el.uploadPanel.classList.remove('is-hidden');
    el.uploadList.textContent = '';

    const activeCount =
      state.downloads.filter((d) => d.status === 'downloading').length +
      state.uploads.filter((u) => u.status === 'uploading' || u.status === 'queued').length;
    if (el.uploadPanelTitle) {
      el.uploadPanelTitle.textContent = activeCount > 0 ? `Transfers (${activeCount} active)` : 'Transfers';
    }

    // Render downloads newest-first
    for (let i = state.downloads.length - 1; i >= 0; i--) {
      const task = state.downloads[i];
      const item = document.createElement('div');
      item.className = 'upload-item';

      const top = document.createElement('div');
      top.className = 'upload-item-top';

      const titleGroup = document.createElement('span');
      titleGroup.className = 'upload-item-name';
      const badge = document.createElement('span');
      badge.className = 'transfer-badge transfer-badge-download';
      badge.textContent = 'Download';
      const nameText = document.createTextNode(` ${task.fileName}`);
      titleGroup.appendChild(badge);
      titleGroup.appendChild(nameText);

      const statusSpan = document.createElement('span');
      statusSpan.className = 'upload-item-status';
      statusSpan.textContent = getDownloadStatusText(task);

      top.appendChild(titleGroup);
      top.appendChild(statusSpan);
      item.appendChild(top);

      const prog = document.createElement('progress');
      prog.className = 'upload-progress';
      updateDownloadProgressBarElement(prog, task);
      item.appendChild(prog);

      const controls = document.createElement('div');
      controls.className = 'upload-item-controls';

      if (task.status === 'downloading') {
        const cancelBtn = document.createElement('button');
        cancelBtn.type = 'button';
        cancelBtn.className = 'btn btn-ghost btn-sm';
        cancelBtn.textContent = 'Cancel';
        cancelBtn.addEventListener('click', () => cancelDownloadTask(task));
        controls.appendChild(cancelBtn);
      } else if (task.status === 'completed' && task.blobUrl) {
        const saveBtn = document.createElement('button');
        saveBtn.type = 'button';
        saveBtn.className = 'btn btn-secondary btn-sm';
        saveBtn.textContent = 'Save / Share';
        saveBtn.addEventListener('click', () => saveDownloadBlob(task, true));
        controls.appendChild(saveBtn);
      } else if (task.status === 'error' || task.status === 'cancelled') {
        const retryBtn = document.createElement('button');
        retryBtn.type = 'button';
        retryBtn.className = 'btn btn-secondary btn-sm';
        retryBtn.textContent = 'Retry';
        retryBtn.addEventListener('click', () => {
          revokeDownloadTaskBlob(task);
          state.downloads = state.downloads.filter((d) => d.id !== task.id);
          startTrackedDownload({
            url: task.url,
            fileName: task.fileName,
            expectedSize: task.totalSize,
            itemKey: task.itemKey,
            isZip: task.isZip
          });
        });
        controls.appendChild(retryBtn);
      }

      item.appendChild(controls);
      el.uploadList.appendChild(item);
    }

    // Render uploads
    for (const task of state.uploads) {
      const item = document.createElement('div');
      item.className = 'upload-item';

      const top = document.createElement('div');
      top.className = 'upload-item-top';

      const nameSpan = document.createElement('span');
      nameSpan.className = 'upload-item-name';
      const upBadge = document.createElement('span');
      upBadge.className = 'transfer-badge transfer-badge-upload';
      upBadge.textContent = 'Upload';
      nameSpan.appendChild(upBadge);
      nameSpan.appendChild(document.createTextNode(` ${task.relativePath || task.fileName}`));

      const pct = task.totalSize === 0 ? 100 : Math.floor((task.uploadedBytes / task.totalSize) * 100);
      const statusSpan = document.createElement('span');
      statusSpan.className = 'upload-item-status';
      if (task.status === 'completed') {
        statusSpan.textContent = `Completed (${formatBytes(task.totalSize)})`;
      } else if (task.status === 'cancelled') {
        statusSpan.textContent = 'Cancelled';
      } else if (task.status === 'error') {
        statusSpan.textContent = `Error: ${task.errorMessage}`;
      } else if (task.status === 'paused') {
        statusSpan.textContent = `Paused at ${pct}% (${task.errorMessage})`;
      } else {
        statusSpan.textContent = `${pct}% · ${formatBytes(task.uploadedBytes)} / ${formatBytes(task.totalSize)}`;
      }

      top.appendChild(nameSpan);
      top.appendChild(statusSpan);
      item.appendChild(top);

      const prog = document.createElement('progress');
      prog.className = 'upload-progress';
      prog.max = 100;
      prog.value = task.status === 'completed' ? 100 : pct;
      item.appendChild(prog);

      const controls = document.createElement('div');
      controls.className = 'upload-item-controls';

      if (task.status === 'paused' || task.status === 'error') {
        const retryBtn = document.createElement('button');
        retryBtn.type = 'button';
        retryBtn.className = 'btn btn-secondary btn-sm';
        retryBtn.textContent = task.uploadId ? 'Resume' : 'Retry';
        retryBtn.addEventListener('click', () => {
          task.status = 'queued';
          renderUploadQueue();
          processUploadQueue();
        });
        controls.appendChild(retryBtn);
      }

      if (task.status === 'uploading' || task.status === 'queued' || task.status === 'paused') {
        const cancelBtn = document.createElement('button');
        cancelBtn.type = 'button';
        cancelBtn.className = 'btn btn-ghost btn-sm';
        cancelBtn.textContent = 'Cancel';
        cancelBtn.addEventListener('click', () => cancelUploadTask(task));
        controls.appendChild(cancelBtn);
      }

      item.appendChild(controls);
      el.uploadList.appendChild(item);
    }
  }

  // Recursive Drag-and-Drop Folder Traversal
  async function readDroppedEntries(dataTransfer) {
    const results = [];

    async function traverseEntry(entry, prefix) {
      if (!entry) return;
      if (entry.isFile) {
        const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
        results.push({
          file,
          relativePath: prefix ? `${prefix}/${file.name}` : file.name
        });
      } else if (entry.isDirectory) {
        const reader = entry.createReader();
        const childEntries = [];
        while (true) {
          const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
          if (!batch || batch.length === 0) break;
          childEntries.push(...batch);
        }
        const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
        for (const child of childEntries) {
          await traverseEntry(child, nextPrefix);
        }
      }
    }

    if (dataTransfer.items && dataTransfer.items.length > 0) {
      const entries = [];
      for (let i = 0; i < dataTransfer.items.length; i++) {
        const item = dataTransfer.items[i];
        if (typeof item.webkitGetAsEntry === 'function') {
          const entry = item.webkitGetAsEntry();
          if (entry) entries.push(entry);
        }
      }
      if (entries.length > 0) {
        for (const entry of entries) {
          await traverseEntry(entry, '');
        }
        return results;
      }
    }

    if (dataTransfer.files && dataTransfer.files.length > 0) {
      for (let i = 0; i < dataTransfer.files.length; i++) {
        const f = dataTransfer.files[i];
        results.push({
          file: f,
          relativePath: f.webkitRelativePath || f.name
        });
      }
    }
    return results;
  }

  // Event Listeners
  function bindEvents() {
    el.themeToggleBtn.addEventListener('click', cycleTheme);

    el.loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      el.loginError.classList.add('is-hidden');
      const password = el.loginPassword.value;
      if (!password) {
        el.loginError.textContent = 'Enter your vault password.';
        el.loginError.classList.remove('is-hidden');
        return;
      }
      try {
        await apiFetch('/auth/login', {
          method: 'POST',
          body: { password }
        });
        el.loginPassword.value = '';
        await showAppScreen();
      } catch (err) {
        el.loginError.textContent = err.message;
        el.loginError.classList.remove('is-hidden');
      }
    });

    el.logoutBtn.addEventListener('click', async () => {
      try {
        await apiFetch('/auth/logout', { method: 'POST', body: {} });
      } catch (_) {}
      showLoginScreen();
    });

    el.trashNavBtn.addEventListener('click', () => {
      loadTrashView();
    });

    el.emptyTrashBtn.addEventListener('click', handleEmptyTrash);

    el.searchInput.addEventListener('input', () => {
      clearTimeout(searchDebounce);
      searchDebounce = setTimeout(() => {
        runSearch(el.searchInput.value);
      }, 200);
    });

    el.searchClearBtn.addEventListener('click', () => {
      el.searchInput.value = '';
      el.searchClearBtn.classList.add('is-hidden');
      loadFolder(state.currentRoot, state.currentPath);
    });

    el.exitSearchBtn.addEventListener('click', () => {
      el.searchInput.value = '';
      el.searchClearBtn.classList.add('is-hidden');
      loadFolder(state.currentRoot, state.currentPath);
    });

    el.uploadFilesBtn.addEventListener('click', () => el.fileUploadInput.click());
    el.uploadFolderBtn.addEventListener('click', () => el.folderUploadInput.click());

    el.fileUploadInput.addEventListener('change', () => {
      if (el.fileUploadInput.files && el.fileUploadInput.files.length > 0) {
        const list = Array.from(el.fileUploadInput.files).map((f) => ({
          file: f,
          relativePath: f.name
        }));
        queueFilesForUpload(list);
        el.fileUploadInput.value = '';
      }
    });

    el.folderUploadInput.addEventListener('change', () => {
      if (el.folderUploadInput.files && el.folderUploadInput.files.length > 0) {
        const list = Array.from(el.folderUploadInput.files).map((f) => ({
          file: f,
          relativePath: f.webkitRelativePath || f.name
        }));
        queueFilesForUpload(list);
        el.folderUploadInput.value = '';
      }
    });

    el.newFolderBtn.addEventListener('click', openNewFolderPrompt);

    el.sortSelect.addEventListener('change', () => {
      const [sBy, sDir] = el.sortSelect.value.split(':');
      state.sortBy = sBy || 'name';
      state.sortDir = sDir || 'asc';
      loadFolder(state.currentRoot, state.currentPath);
    });

    el.viewModeBtn.addEventListener('click', () => {
      state.viewMode = state.viewMode === 'list' ? 'grid' : 'list';
      localStorage.setItem('hv_view_mode', state.viewMode);
      applyViewModeButton();
    });

    // Multi-select actions
    el.selectAllCheckbox.addEventListener('change', () => {
      if (el.selectAllCheckbox.checked) {
        for (const item of state.items) state.selectedPaths.add(item.relPath);
      } else {
        state.selectedPaths.clear();
      }
      updateSelectionBar();
      renderFileItems(state.items, 'browse');
    });

    el.batchClearBtn.addEventListener('click', () => {
      state.selectedPaths.clear();
      updateSelectionBar();
      renderFileItems(state.items, 'browse');
    });

    el.batchDownloadBtn.addEventListener('click', () => {
      const paths = Array.from(state.selectedPaths);
      if (paths.length === 0) return;
      if (paths.length === 1) {
        const matched = state.items.find((it) => it.relPath === paths[0]) || null;
        triggerDownload(state.currentRoot, paths[0], matched);
      } else {
        const params = new URLSearchParams({
          root: state.currentRoot,
          paths: JSON.stringify(paths)
        });
        startTrackedDownload({
          url: `/api/files/zip?${params.toString()}`,
          fileName: `${state.currentRoot}-selection.zip`,
          expectedSize: 0,
          isZip: true
        });
      }
    });

    el.batchMoveBtn.addEventListener('click', () => {
      const list = Array.from(state.selectedPaths).map((p) => ({
        root: state.currentRoot,
        path: p
      }));
      if (list.length > 0) openMoveDialog(list);
    });

    el.batchDeleteBtn.addEventListener('click', () => {
      const list = Array.from(state.selectedPaths).map((p) => ({
        root: state.currentRoot,
        path: p
      }));
      if (list.length > 0) handleDeleteItems(list);
    });

    el.uploadClearDoneBtn.addEventListener('click', () => {
      state.uploads = state.uploads.filter(
        (t) => t.status !== 'completed' && t.status !== 'cancelled'
      );
      const remainingDownloads = [];
      for (const d of state.downloads) {
        if (d.status === 'completed' || d.status === 'cancelled' || d.status === 'handed_off' || d.status === 'error') {
          revokeDownloadTaskBlob(d);
        } else {
          remainingDownloads.push(d);
        }
      }
      state.downloads = remainingDownloads;
      renderUploadQueue();
      syncPreviewDownloadBar();
    });

    // Drag and drop
    let dragDepth = 0;
    el.mainDropzone.addEventListener('dragenter', (e) => {
      e.preventDefault();
      if (state.mode !== 'browse') return;
      dragDepth++;
      el.dropOverlay.classList.remove('is-hidden');
    });

    el.mainDropzone.addEventListener('dragover', (e) => {
      e.preventDefault();
    });

    el.mainDropzone.addEventListener('dragleave', (e) => {
      e.preventDefault();
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) {
        el.dropOverlay.classList.add('is-hidden');
      }
    });

    el.mainDropzone.addEventListener('drop', async (e) => {
      e.preventDefault();
      dragDepth = 0;
      el.dropOverlay.classList.add('is-hidden');
      if (state.mode !== 'browse') return;
      if (!state.currentRoot) {
        showBanner('Open a shared folder before uploading files.', true);
        return;
      }
      const dropped = await readDroppedEntries(e.dataTransfer);
      if (dropped.length > 0) {
        queueFilesForUpload(dropped);
      }
    });

    // Modals & Escape key
    function openExplorerConnectorModal() {
      if (!el.explorerConnectorModal) return;
      el.explorerConnectorModal.classList.remove('is-hidden');
      if (el.explorerConnectorCloseBtn) el.explorerConnectorCloseBtn.focus();
    }

    function closeExplorerConnectorModal() {
      if (!el.explorerConnectorModal) return;
      el.explorerConnectorModal.classList.add('is-hidden');
      if (el.explorerConnectorBtn) el.explorerConnectorBtn.focus();
    }

    if (el.explorerConnectorBtn) {
      el.explorerConnectorBtn.addEventListener('click', openExplorerConnectorModal);
    }
    if (el.explorerConnectorCloseBtn) {
      el.explorerConnectorCloseBtn.addEventListener('click', closeExplorerConnectorModal);
    }
    if (el.explorerConnectorModal) {
      el.explorerConnectorModal.addEventListener('click', (e) => {
        if (e.target === el.explorerConnectorModal) closeExplorerConnectorModal();
      });
    }

    if (el.folderBackBtn) {
      el.folderBackBtn.addEventListener('click', navigateFolderBack);
    }

    if (el.pinFolderBtn) {
      el.pinFolderBtn.addEventListener('click', () => {
        if (state.currentRoot) {
          togglePinFolder(state.currentRoot, state.currentPath);
        }
      });
    }

    window.addEventListener('hashchange', () => {
      if (!state.authenticated) return;
      const hashTarget = parseFolderHash(window.location.hash);
      if (hashTarget && state.roots.some((r) => r.name === hashTarget.root)) {
        if (state.currentRoot !== hashTarget.root || normalizePinPath(state.currentPath) !== hashTarget.path) {
          loadFolder(hashTarget.root, hashTarget.path);
        }
      } else if (!window.location.hash && state.currentRoot) {
        showDrivesScreen();
      }
    });

    el.previewCloseBtn.addEventListener('click', () => closePreviewModal(false));
    if (el.previewDownloadBtn) {
      el.previewDownloadBtn.addEventListener('click', () => {
        if (state.previewItem) {
          triggerDownload(state.previewItem.root, state.previewItem.relPath, state.previewItem);
        }
      });
    }
    if (el.previewDownloadCancelBtn) {
      el.previewDownloadCancelBtn.addEventListener('click', () => {
        if (!state.previewItem) return;
        const task = getLatestDownloadForItem(state.previewItem.root, state.previewItem.relPath);
        if (task) cancelDownloadTask(task);
      });
    }
    if (el.previewDownloadSaveBtn) {
      el.previewDownloadSaveBtn.addEventListener('click', () => {
        if (!state.previewItem) return;
        const task = getLatestDownloadForItem(state.previewItem.root, state.previewItem.relPath);
        if (task) saveDownloadBlob(task, true);
      });
    }
    if (el.previewModal) {
      el.previewModal.addEventListener('click', (e) => {
        if (e.target === el.previewModal) closePreviewModal(false);
      });
    }
    window.addEventListener('popstate', () => {
      if (!el.previewModal.classList.contains('is-hidden')) {
        state.previewHistoryPushed = false;
        closePreviewModal(true);
      }
    });
    el.editorSaveBtn.addEventListener('click', saveEditorChanges);
    el.editorCloseBtn.addEventListener('click', closeEditorModal);
    el.promptCancelBtn.addEventListener('click', closePromptModal);
    el.moveCancelBtn.addEventListener('click', closeMoveModal);
    if (el.connectFolderBtn) el.connectFolderBtn.addEventListener('click', openConnectModal);
    if (el.emptyConnectFolderBtn) el.emptyConnectFolderBtn.addEventListener('click', openConnectModal);
    if (el.emptyOpenDialogBtn) {
      el.emptyOpenDialogBtn.addEventListener('click', async () => {
        openConnectModal();
        await triggerWindowsExplorerDialog();
      });
    }
    if (el.connectOpenDialogBtn) el.connectOpenDialogBtn.addEventListener('click', triggerWindowsExplorerDialog);
    if (el.connectBrowseBtn) el.connectBrowseBtn.addEventListener('click', triggerWindowsExplorerDialog);
    if (el.connectBrowserUpBtn) {
      el.connectBrowserUpBtn.addEventListener('click', () => {
        if (currentTreeParent !== null) {
          loadServerFolderTree(currentTreeParent);
        }
      });
    }
    if (el.connectCancelBtn) el.connectCancelBtn.addEventListener('click', closeConnectModal);
    if (el.connectForm) el.connectForm.addEventListener('submit', handleConnectSubmit);

    el.promptForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (!state.promptAction) return;
      const val = el.promptInput.value.trim();
      if (!val) return;
      el.promptError.classList.add('is-hidden');

      try {
        if (state.promptAction.type === 'mkdir') {
          await apiFetch('/api/files/mkdir', {
            method: 'POST',
            body: {
              root: state.currentRoot,
              parentPath: state.currentPath,
              name: val
            }
          });
          closePromptModal();
          await loadFolder(state.currentRoot, state.currentPath);
        } else if (state.promptAction.type === 'rename') {
          const item = state.promptAction.item;
          await apiFetch('/api/files/rename', {
            method: 'POST',
            body: {
              root: item.root,
              path: item.relPath,
              newName: val
            }
          });
          closePromptModal();
          if (state.mode === 'search') {
            await runSearch(el.searchInput.value);
          } else {
            await loadFolder(state.currentRoot, state.currentPath);
          }
        }
      } catch (err) {
        el.promptError.textContent = err.message;
        el.promptError.classList.remove('is-hidden');
      }
    });

    el.moveRootSelect.addEventListener('change', () => {
      loadMovePickerFolder(el.moveRootSelect.value, '');
    });

    el.moveConfirmBtn.addEventListener('click', async () => {
      el.moveError.classList.add('is-hidden');
      try {
        await apiFetch('/api/files/move', {
          method: 'POST',
          body: {
            items: state.moveState.items,
            destRoot: state.moveState.destRoot,
            destFolderPath: state.moveState.destPath
          }
        });
        closeMoveModal();
        showBanner('Moved item(s) to selected folder.');
        if (state.mode === 'search') {
          await runSearch(el.searchInput.value);
        } else {
          await loadFolder(state.currentRoot, state.currentPath);
          await loadRoots();
        }
      } catch (err) {
        el.moveError.textContent = err.message;
        el.moveError.classList.remove('is-hidden');
      }
    });

    document.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (el.searchInput) {
          el.searchInput.focus();
          el.searchInput.select();
        }
      } else if (e.key === 'Escape') {
        if (!el.previewModal.classList.contains('is-hidden')) closePreviewModal();
        else if (!el.promptModal.classList.contains('is-hidden')) closePromptModal();
        else if (!el.moveModal.classList.contains('is-hidden')) closeMoveModal();
        else if (!el.editorModal.classList.contains('is-hidden')) closeEditorModal();
        else if (el.explorerConnectorModal && !el.explorerConnectorModal.classList.contains('is-hidden')) closeExplorerConnectorModal();
      }
    });
  }

  async function init() {
    applySavedTheme();
    bindEvents();

    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('/sw.js').catch(() => {});
    }

    try {
      const session = await apiFetch('/auth/session');
      if (session && session.authenticated) {
        await showAppScreen();
      } else {
        showLoginScreen();
      }
    } catch (_) {
      showLoginScreen();
    }
  }

  init();
})();
