import React, { useEffect, useState, useCallback } from "react";
import {
  DesktopState,
  EntryInfo,
  ListingResult,
  SessionInfoResponse
} from "./types";

function formatBytes(bytes: number): string {
  if (bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, idx);
  return `${val.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
}

function formatDate(iso: string): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

export function App(): React.ReactElement {
  const isWailsDesktop = Boolean(window.go?.main?.App);

  const [activeTab, setActiveTab] = useState<"desktop" | "vault">(
    isWailsDesktop ? "desktop" : "vault"
  );

  // Desktop management state (only populated when running inside Wails desktop window)
  const [desktopState, setDesktopState] = useState<DesktopState | null>(null);
  const [storageInput, setStorageInput] = useState<string>("");
  const [currentOwnerPass, setCurrentOwnerPass] = useState<string>("");
  const [newOwnerPass, setNewOwnerPass] = useState<string>("");
  const [confirmOwnerPass, setConfirmOwnerPass] = useState<string>("");
  const [portInput, setPortInput] = useState<number>(8420);
  const [allowLanInput, setAllowLanInput] = useState<boolean>(false);
  const [desktopMessage, setDesktopMessage] = useState<{
    type: "error" | "success";
    text: string;
  } | null>(null);
  const [desktopBusy, setDesktopBusy] = useState<boolean>(false);

  // Browser Vault client state
  const [sessionInfo, setSessionInfo] = useState<SessionInfoResponse | null>(null);
  const [csrfToken, setCsrfToken] = useState<string>("");
  const [loginPassword, setLoginPassword] = useState<string>("");
  const [vaultMessage, setVaultMessage] = useState<{
    type: "error" | "success";
    text: string;
  } | null>(null);

  const [currentDir, setCurrentDir] = useState<string>("");
  const [listing, setListing] = useState<ListingResult | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [newFolderName, setNewFolderName] = useState<string>("");
  const [uploadProgress, setUploadProgress] = useState<number | null>(null);
  const [uploadStatusText, setUploadStatusText] = useState<string>("");
  const [activeModal, setActiveModal] = useState<"privacy" | "terms" | null>(null);

  // Resolve base URL for REST calls:
  // In a regular browser, "" (same origin) is used.
  // Inside Wails desktop window, if the HTTP server is running, use serverStatus.localUrl.
  const apiBaseUrl =
    isWailsDesktop && desktopState?.serverStatus?.running
      ? desktopState.serverStatus.localUrl
      : "";

  const refreshDesktopState = useCallback(async () => {
    if (!window.go?.main?.App) return;
    try {
      const st = await window.go.main.App.GetDesktopState();
      setDesktopState(st);
      setStorageInput((prev) => (prev === "" ? st.storageDir : prev));
      setPortInput(st.port);
      setAllowLanInput(st.allowLan);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setDesktopMessage({ type: "error", text: msg });
    }
  }, []);

  const fetchFiles = useCallback(
    async (dirPath: string) => {
      try {
        const q = dirPath ? `?dir=${encodeURIComponent(dirPath)}` : "";
        const resp = await fetch(`${apiBaseUrl}/api/v1/files${q}`, {
          credentials: "include"
        });
        if (resp.status === 401) {
          setSessionInfo((prev) => (prev ? { ...prev, authenticated: false } : null));
          return;
        }
        const data = await resp.json();
        if (!resp.ok) {
          setVaultMessage({
            type: "error",
            text: data.error || "Failed to load directory contents."
          });
          return;
        }
        setListing(data as ListingResult);
        setCurrentDir((data as ListingResult).currentDir || "");
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        setVaultMessage({
          type: "error",
          text: `Could not reach HomeVault file service: ${msg}`
        });
      }
    },
    [apiBaseUrl]
  );

  const checkSession = useCallback(async () => {
    if (isWailsDesktop && !desktopState?.serverStatus?.running) {
      return;
    }
    try {
      const resp = await fetch(`${apiBaseUrl}/api/v1/session`, {
        credentials: "include"
      });
      if (!resp.ok) return;
      const info = (await resp.json()) as SessionInfoResponse;
      setSessionInfo(info);
      if (info.csrfToken) {
        setCsrfToken(info.csrfToken);
      }
      if (info.authenticated) {
        await fetchFiles(currentDir);
      }
    } catch {
      // Server may not be started yet when in desktop window
    }
  }, [apiBaseUrl, currentDir, desktopState?.serverStatus?.running, fetchFiles, isWailsDesktop]);

  useEffect(() => {
    if (isWailsDesktop) {
      void refreshDesktopState();
    }
  }, [isWailsDesktop, refreshDesktopState]);

  useEffect(() => {
    if (activeTab === "vault") {
      void checkSession();
    }
  }, [activeTab, checkSession]);

  // --- Desktop Control Actions ---

  const handleBrowseFolder = async () => {
    if (!window.go?.main?.App) return;
    setDesktopMessage(null);
    try {
      const picked = await window.go.main.App.PickStorageDirectory();
      if (picked) {
        setStorageInput(picked);
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setDesktopMessage({ type: "error", text: msg });
    }
  };

  const handleSaveStorageDir = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!window.go?.main?.App) return;
    setDesktopMessage(null);
    setDesktopBusy(true);
    try {
      const st = await window.go.main.App.SetStorageDirectory(storageInput);
      setDesktopState(st);
      setStorageInput(st.storageDir);
      setDesktopMessage({
        type: "success",
        text: `Dedicated storage directory saved: ${st.storageDir}`
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setDesktopMessage({ type: "error", text: msg });
    } finally {
      setDesktopBusy(false);
    }
  };

  const handleSaveOwnerPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!window.go?.main?.App) return;
    setDesktopMessage(null);
    if (newOwnerPass !== confirmOwnerPass) {
      setDesktopMessage({
        type: "error",
        text: "New password and confirmation do not match."
      });
      return;
    }
    setDesktopBusy(true);
    try {
      const st = await window.go.main.App.SetupOwnerPassword(
        currentOwnerPass,
        newOwnerPass
      );
      setDesktopState(st);
      setCurrentOwnerPass("");
      setNewOwnerPass("");
      setConfirmOwnerPass("");
      setDesktopMessage({
        type: "success",
        text: "Owner password saved with Argon2id hashing."
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setDesktopMessage({ type: "error", text: msg });
    } finally {
      setDesktopBusy(false);
    }
  };

  const handleToggleServer = async () => {
    if (!window.go?.main?.App || !desktopState) return;
    setDesktopMessage(null);
    setDesktopBusy(true);
    try {
      const st = desktopState.serverStatus.running
        ? await window.go.main.App.StopServer()
        : await window.go.main.App.StartServer();
      setDesktopState(st);
      setDesktopMessage({
        type: "success",
        text: st.serverStatus.running
          ? `Server started at ${st.serverStatus.localUrl}`
          : "Server stopped cleanly."
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setDesktopMessage({ type: "error", text: msg });
    } finally {
      setDesktopBusy(false);
    }
  };

  const handleSaveNetworkMode = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!window.go?.main?.App) return;
    setDesktopMessage(null);
    setDesktopBusy(true);
    try {
      const st = await window.go.main.App.SetNetworkMode(allowLanInput, portInput);
      setDesktopState(st);
      setDesktopMessage({
        type: "success",
        text: st.allowLan
          ? "Trusted Home Network (LAN) access enabled."
          : "Network mode set to Localhost Only (127.0.0.1)."
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setDesktopMessage({ type: "error", text: msg });
    } finally {
      setDesktopBusy(false);
    }
  };

  const handleCopyText = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setDesktopMessage({ type: "success", text: `Copied to clipboard: ${text}` });
    } catch {
      setDesktopMessage({ type: "error", text: "Could not copy to clipboard." });
    }
  };

  // --- Browser Vault Actions ---

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setVaultMessage(null);
    try {
      const resp = await fetch(`${apiBaseUrl}/api/v1/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({ password: loginPassword })
      });
      const data = await resp.json();
      if (!resp.ok) {
        setVaultMessage({
          type: "error",
          text: data.error || "Login failed."
        });
        return;
      }
      setLoginPassword("");
      setCsrfToken(data.csrfToken || "");
      setSessionInfo((prev) =>
        prev
          ? { ...prev, authenticated: true, csrfToken: data.csrfToken }
          : {
              authenticated: true,
              ownerReady: true,
              allowLan: false,
              maxUploadBytes: 0,
              backupNotice: "",
              csrfToken: data.csrfToken
            }
      );
      await fetchFiles("");
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setVaultMessage({ type: "error", text: `Login request failed: ${msg}` });
    }
  };

  const handleLogout = async () => {
    setVaultMessage(null);
    try {
      await fetch(`${apiBaseUrl}/api/v1/logout`, {
        method: "POST",
        headers: { "X-CSRF-Token": csrfToken },
        credentials: "include"
      });
      setSessionInfo((prev) => (prev ? { ...prev, authenticated: false } : null));
      setListing(null);
      setCsrfToken("");
    } catch {
      // Ignore logout error
    }
  };

  const handleCreateSubfolder = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newFolderName.trim()) return;
    setVaultMessage(null);
    try {
      const resp = await fetch(`${apiBaseUrl}/api/v1/folders`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken
        },
        credentials: "include",
        body: JSON.stringify({
          parentDir: currentDir,
          name: newFolderName.trim()
        })
      });
      const data = await resp.json();
      if (!resp.ok) {
        setVaultMessage({
          type: "error",
          text: data.error || "Could not create subfolder."
        });
        return;
      }
      setNewFolderName("");
      setVaultMessage({
        type: "success",
        text: `Created subfolder "${data.name}".`
      });
      await fetchFiles(currentDir);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setVaultMessage({ type: "error", text: msg });
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    if (!files || files.length === 0) return;

    setVaultMessage(null);
    setUploadProgress(0);

    const formData = new FormData();
    for (let i = 0; i < files.length; i++) {
      formData.append("file", files[i]);
    }

    const q = currentDir ? `?dir=${encodeURIComponent(currentDir)}` : "";
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `${apiBaseUrl}/api/v1/upload${q}`, true);
    xhr.withCredentials = true;
    xhr.setRequestHeader("X-CSRF-Token", csrfToken);

    xhr.upload.onprogress = (evt) => {
      if (evt.lengthComputable) {
        const pct = Math.round((evt.loaded / evt.total) * 100);
        setUploadProgress(pct);
        setUploadStatusText(
          `Uploading (${pct}%): ${formatBytes(evt.loaded)} of ${formatBytes(evt.total)}`
        );
      }
    };

    xhr.onload = () => {
      setUploadProgress(null);
      setUploadStatusText("");
      e.target.value = "";
      try {
        const resp = JSON.parse(xhr.responseText || "{}");
        if (xhr.status >= 200 && xhr.status < 300) {
          const count = Array.isArray(resp.uploaded) ? resp.uploaded.length : 1;
          setVaultMessage({
            type: "success",
            text: `Uploaded ${count} file(s) safely with SHA-256 verification.`
          });
          void fetchFiles(currentDir);
        } else {
          setVaultMessage({
            type: "error",
            text: resp.error || `Upload rejected (HTTP ${xhr.status}).`
          });
        }
      } catch {
        setVaultMessage({
          type: "error",
          text: `Upload failed with status ${xhr.status}.`
        });
      }
    };

    xhr.onerror = () => {
      setUploadProgress(null);
      setUploadStatusText("");
      e.target.value = "";
      setVaultMessage({
        type: "error",
        text: "Upload stream was interrupted. Any incomplete staging data was cleaned up automatically."
      });
    };

    xhr.send(formData);
  };

  const filteredEntries: EntryInfo[] = (listing?.entries || []).filter((item) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      item.name.toLowerCase().includes(q) ||
      (item.extension && item.extension.toLowerCase().includes(q))
    );
  });

  const breadcrumbSegments = currentDir ? currentDir.split("/") : [];

  return (
    <div className="app-shell">
      <header className="top-header">
        <div className="brand-block">
          <div className="brand-mark">HV</div>
          <div>
            <h1 className="brand-title">HomeVault</h1>
            <p className="brand-subtitle">
              Dedicated Local-Network File Storage for Windows 10 &amp; Windows 11 (x64)
            </p>
          </div>
        </div>

        {isWailsDesktop && (
          <nav className="nav-tabs" aria-label="Application Views">
            <button
              type="button"
              className={`btn ${activeTab === "desktop" ? "btn-active-tab" : "btn-secondary"}`}
              onClick={() => setActiveTab("desktop")}
            >
              Host Setup &amp; Server Controls
            </button>
            <button
              type="button"
              className={`btn ${activeTab === "vault" ? "btn-active-tab" : "btn-secondary"}`}
              onClick={() => setActiveTab("vault")}
            >
              Vault File Browser
            </button>
          </nav>
        )}
      </header>

      <div className="backup-banner" role="note">
        <strong>Backup Notice:</strong> HomeVault stores files in one dedicated folder on the host computer. It does not provide hardware redundancy or cloud backup. Always keep separate backups of important files.
      </div>

      {/* DESKTOP MANAGEMENT VIEW */}
      {isWailsDesktop && activeTab === "desktop" && (
        <>
          {desktopMessage && (
            <div
              className={`alert-box ${
                desktopMessage.type === "error" ? "alert-error" : "alert-success"
              }`}
              role="alert"
            >
              {desktopMessage.text}
            </div>
          )}

          <div className="grid-two">
            {/* Step 1: Dedicated Storage Directory */}
            <section className="card">
              <div className="card-header">
                <h2 className="card-title">1. Dedicated Storage Directory</h2>
                <span
                  className={`status-badge ${
                    desktopState?.storageDir ? "badge-ok" : "badge-warn"
                  }`}
                >
                  {desktopState?.storageDir ? "Configured" : "Required"}
                </span>
              </div>
              <p className="form-hint">
                Choose a dedicated folder created specifically for HomeVault (for example,{" "}
                <code>D:\HomeVault_Storage</code>). Entire drives (<code>C:\</code>,{" "}
                <code>D:\</code>), system directories, and personal folders (Documents, Desktop,
                Downloads, Pictures, OneDrive) are blocked automatically.
              </p>

              <form onSubmit={handleSaveStorageDir} className="form-group">
                <label className="form-label" htmlFor="storage-dir-input">
                  Dedicated Folder Path
                </label>
                <div className="input-row">
                  <input
                    id="storage-dir-input"
                    type="text"
                    className="input-field"
                    value={storageInput}
                    onChange={(e) => setStorageInput(e.target.value)}
                    placeholder="e.g. D:\HomeVault_Storage"
                  />
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={handleBrowseFolder}
                    disabled={desktopBusy}
                  >
                    Browse Folder...
                  </button>
                </div>
                <div>
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={desktopBusy || !storageInput.trim()}
                  >
                    Save Dedicated Directory
                  </button>
                </div>
              </form>
            </section>

            {/* Step 2: Single-Owner Authentication */}
            <section className="card">
              <div className="card-header">
                <h2 className="card-title">2. Owner Login Password</h2>
                <span
                  className={`status-badge ${
                    desktopState?.ownerConfigured ? "badge-ok" : "badge-warn"
                  }`}
                >
                  {desktopState?.ownerConfigured ? "Password Set" : "Required"}
                </span>
              </div>
              <p className="form-hint">
                Every browser session must sign in with your owner password. Passwords are
                salted and hashed with Argon2id in{" "}
                <code>%LOCALAPPDATA%\HomeVault\config.json</code>.
              </p>

              <form onSubmit={handleSaveOwnerPassword} className="form-group">
                {desktopState?.ownerConfigured && (
                  <div className="form-group">
                    <label className="form-label" htmlFor="curr-owner-pass">
                      Current Owner Password
                    </label>
                    <input
                      id="curr-owner-pass"
                      type="password"
                      className="input-field"
                      value={currentOwnerPass}
                      onChange={(e) => setCurrentOwnerPass(e.target.value)}
                      required
                    />
                  </div>
                )}
                <div className="form-group">
                  <label className="form-label" htmlFor="new-owner-pass">
                    New Owner Password (minimum 8 characters)
                  </label>
                  <input
                    id="new-owner-pass"
                    type="password"
                    className="input-field"
                    value={newOwnerPass}
                    onChange={(e) => setNewOwnerPass(e.target.value)}
                    minLength={8}
                    required
                  />
                </div>
                <div className="form-group">
                  <label className="form-label" htmlFor="confirm-owner-pass">
                    Confirm Owner Password
                  </label>
                  <input
                    id="confirm-owner-pass"
                    type="password"
                    className="input-field"
                    value={confirmOwnerPass}
                    onChange={(e) => setConfirmOwnerPass(e.target.value)}
                    minLength={8}
                    required
                  />
                </div>
                <div>
                  <button type="submit" className="btn btn-primary" disabled={desktopBusy}>
                    {desktopState?.ownerConfigured
                      ? "Update Owner Password"
                      : "Create Owner Login"}
                  </button>
                </div>
              </form>
            </section>
          </div>

          <div className="grid-two">
            {/* Step 3: Server Lifecycle & Connection Info */}
            <section className="card">
              <div className="card-header">
                <h2 className="card-title">3. File Service Status &amp; Controls</h2>
                <span
                  className={`status-badge ${
                    desktopState?.serverStatus?.running ? "badge-ok" : "badge-stopped"
                  }`}
                >
                  {desktopState?.serverStatus?.running ? "Running" : "Stopped"}
                </span>
              </div>
              <p className="form-hint">
                Start or stop the embedded file server at any time. Stopping the server closes
                active listeners and signs out all browser sessions.
              </p>

              <div className="input-row">
                <button
                  type="button"
                  className={`btn ${
                    desktopState?.serverStatus?.running ? "btn-danger" : "btn-primary"
                  }`}
                  onClick={handleToggleServer}
                  disabled={
                    desktopBusy ||
                    (!desktopState?.serverStatus?.running &&
                      (!desktopState?.storageDir || !desktopState?.ownerConfigured))
                  }
                >
                  {desktopState?.serverStatus?.running
                    ? "Stop File Server"
                    : "Start File Server"}
                </button>

                {desktopState?.serverStatus?.running && (
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => setActiveTab("vault")}
                  >
                    Open Vault Browser Tab
                  </button>
                )}
              </div>

              <div className="form-group">
                <span className="form-label">Active Connection Addresses</span>
                <div className="url-list">
                  <div className="url-item">
                    <span>
                      Localhost:{" "}
                      <strong>
                        {desktopState?.serverStatus?.localUrl || "http://127.0.0.1:8420"}
                      </strong>
                    </span>
                    <div className="input-row">
                      <button
                        type="button"
                        className="btn btn-secondary"
                        onClick={() =>
                          handleCopyText(
                            desktopState?.serverStatus?.localUrl || "http://127.0.0.1:8420"
                          )
                        }
                      >
                        Copy
                      </button>
                      {desktopState?.serverStatus?.running && (
                        <button
                          type="button"
                          className="btn btn-secondary"
                          onClick={() =>
                            window.go?.main?.App?.OpenInBrowser(
                              desktopState.serverStatus.localUrl
                            )
                          }
                        >
                          Launch in Browser
                        </button>
                      )}
                    </div>
                  </div>

                  {desktopState?.allowLan &&
                    (desktopState?.serverStatus?.lanUrls || []).map((lanUrl) => (
                      <div key={lanUrl} className="url-item">
                        <span>
                          Home Network (LAN): <strong>{lanUrl}</strong>
                        </span>
                        <button
                          type="button"
                          className="btn btn-secondary"
                          onClick={() => handleCopyText(lanUrl)}
                        >
                          Copy
                        </button>
                      </div>
                    ))}
                </div>
              </div>
            </section>

            {/* Step 4: Network Scope & Trusted Home LAN Opt-In */}
            <section className="card">
              <div className="card-header">
                <h2 className="card-title">4. Network Binding &amp; Home LAN Opt-In</h2>
                <span
                  className={`status-badge ${
                    desktopState?.allowLan ? "badge-warn" : "badge-ok"
                  }`}
                >
                  {desktopState?.allowLan ? "Home LAN Enabled" : "Localhost Only"}
                </span>
              </div>
              <p className="form-hint">
                By default, HomeVault binds only to <code>127.0.0.1</code> so no other device can
                connect. Enable Trusted Home-Network (LAN) access only when connected to your own
                private home Wi-Fi or router. HomeVault never uses UPnP or opens public internet
                ports.
              </p>

              <form onSubmit={handleSaveNetworkMode} className="form-group">
                <label className="form-label" htmlFor="port-input">
                  Listening Port (1024 to 65535)
                </label>
                <input
                  id="port-input"
                  type="number"
                  className="input-field"
                  min={1024}
                  max={65535}
                  value={portInput}
                  onChange={(e) => setPortInput(Number(e.target.value))}
                />

                <label
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
                    gap: "10px",
                    marginTop: "8px",
                    cursor: "pointer"
                  }}
                >
                  <input
                    type="checkbox"
                    checked={allowLanInput}
                    onChange={(e) => setAllowLanInput(e.target.checked)}
                    style={{ marginTop: "4px" }}
                  />
                  <span className="form-hint" style={{ color: "var(--text-primary)" }}>
                    <strong>Opt-In: Allow Trusted Home Network (LAN) Access.</strong> Allows
                    devices on private RFC 1918 home networks (192.168.x.x, 10.x.x.x,
                    172.16-31.x.x) to access the login screen.
                  </span>
                </label>

                <div style={{ marginTop: "8px" }}>
                  <button type="submit" className="btn btn-primary" disabled={desktopBusy}>
                    Save Network Settings
                  </button>
                </div>
              </form>
            </section>
          </div>
        </>
      )}

      {/* VAULT BROWSER VIEW */}
      {(!isWailsDesktop || activeTab === "vault") && (
        <>
          {vaultMessage && (
            <div
              className={`alert-box ${
                vaultMessage.type === "error" ? "alert-error" : "alert-success"
              }`}
              role="alert"
            >
              {vaultMessage.text}
            </div>
          )}

          {isWailsDesktop && !desktopState?.serverStatus?.running ? (
            <section className="card">
              <h2 className="card-title">File Server Is Currently Stopped</h2>
              <p className="form-hint">
                Start the file server from the Host Setup &amp; Server Controls tab to sign in,
                upload, browse, and download files.
              </p>
              <div>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => setActiveTab("desktop")}
                >
                  Go to Host Setup &amp; Server Controls
                </button>
              </div>
            </section>
          ) : !sessionInfo?.authenticated ? (
            <section className="card" style={{ maxWidth: "460px", margin: "20px auto", width: "100%" }}>
              <div className="card-header">
                <h2 className="card-title">Sign In to HomeVault</h2>
                <span className="status-badge badge-stopped">Locked</span>
              </div>
              <p className="form-hint">
                Enter the owner password configured on the host Windows computer to access the
                dedicated storage vault.
              </p>
              <form onSubmit={handleLogin} className="form-group">
                <label className="form-label" htmlFor="vault-login-password">
                  Owner Password
                </label>
                <input
                  id="vault-login-password"
                  type="password"
                  className="input-field"
                  value={loginPassword}
                  onChange={(e) => setLoginPassword(e.target.value)}
                  required
                  autoFocus
                />
                <div style={{ marginTop: "8px" }}>
                  <button type="submit" className="btn btn-primary" style={{ width: "100%" }}>
                    Unlock Vault
                  </button>
                </div>
              </form>
            </section>
          ) : (
            <>
              {/* Storage Summary Strip */}
              <div className="stats-strip">
                <div className="stat-box">
                  <div className="stat-label">Total Stored</div>
                  <div className="stat-value">
                    {formatBytes(listing?.stats?.totalBytes || 0)}
                  </div>
                </div>
                <div className="stat-box">
                  <div className="stat-label">Files / Folders</div>
                  <div className="stat-value">
                    {listing?.stats?.totalFiles || 0} / {listing?.stats?.totalDirs || 0}
                  </div>
                </div>
                <div className="stat-box">
                  <div className="stat-label">Documents &amp; Images</div>
                  <div className="stat-value">
                    {formatBytes(
                      (listing?.stats?.byCategory?.documents || 0) +
                        (listing?.stats?.byCategory?.images || 0)
                    )}
                  </div>
                </div>
                <div className="stat-box">
                  <div className="stat-label">Media &amp; Archives</div>
                  <div className="stat-value">
                    {formatBytes(
                      (listing?.stats?.byCategory?.media || 0) +
                        (listing?.stats?.byCategory?.archives || 0)
                    )}
                  </div>
                </div>
              </div>

              {/* Upload & Subfolder Controls */}
              <div className="grid-two">
                <section className="card">
                  <div className="card-header">
                    <h2 className="card-title">Upload Files to Current Folder</h2>
                    <span className="status-badge badge-ok">No Overwrite</span>
                  </div>
                  <p className="form-hint">
                    Files stream in 64 KB chunks via staging files. Existing files with the same
                    name are never overwritten and return a clear conflict notice.
                  </p>
                  <div className="form-group">
                    <label className="form-label" htmlFor="vault-file-input">
                      Select File(s) to Upload
                    </label>
                    <input
                      id="vault-file-input"
                      type="file"
                      multiple
                      className="input-field"
                      onChange={handleFileUpload}
                      disabled={uploadProgress !== null}
                    />
                  </div>
                  {uploadProgress !== null && (
                    <div className="form-group">
                      <span className="form-hint">{uploadStatusText}</span>
                      <div className="progress-track">
                        <div
                          className="progress-fill"
                          style={{ width: `${uploadProgress}%` }}
                        />
                      </div>
                    </div>
                  )}
                </section>

                <section className="card">
                  <div className="card-header">
                    <h2 className="card-title">Create Subfolder &amp; Session</h2>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={handleLogout}
                    >
                      Sign Out
                    </button>
                  </div>
                  <form onSubmit={handleCreateSubfolder} className="form-group">
                    <label className="form-label" htmlFor="new-folder-input">
                      New Subfolder Name
                    </label>
                    <div className="input-row">
                      <input
                        id="new-folder-input"
                        type="text"
                        className="input-field"
                        placeholder="e.g. Semester_Notes"
                        value={newFolderName}
                        onChange={(e) => setNewFolderName(e.target.value)}
                      />
                      <button
                        type="submit"
                        className="btn btn-primary"
                        disabled={!newFolderName.trim()}
                      >
                        Create Folder
                      </button>
                    </div>
                  </form>
                </section>
              </div>

              {/* File & Folder Browser Card */}
              <section className="card">
                <div className="card-header">
                  <div className="breadcrumbs" aria-label="Folder Navigation">
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={() => void fetchFiles("")}
                    >
                      Vault Root
                    </button>
                    {breadcrumbSegments.map((seg, idx) => {
                      const targetRel = breadcrumbSegments.slice(0, idx + 1).join("/");
                      return (
                        <React.Fragment key={targetRel}>
                          <span className="crumb-sep">/</span>
                          <button
                            type="button"
                            className="btn btn-secondary"
                            onClick={() => void fetchFiles(targetRel)}
                          >
                            {seg}
                          </button>
                        </React.Fragment>
                      );
                    })}
                  </div>

                  <div className="input-row">
                    <input
                      type="search"
                      className="input-field"
                      placeholder="Filter by file name or extension..."
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      aria-label="Filter files by name or extension"
                    />
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={() => void fetchFiles(currentDir)}
                    >
                      Refresh
                    </button>
                  </div>
                </div>

                <div className="file-table-wrapper">
                  <table className="file-table">
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Type</th>
                        <th>Size</th>
                        <th>Modified</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredEntries.length === 0 ? (
                        <tr>
                          <td colSpan={5} style={{ textAlign: "center", padding: "24px" }}>
                            No files or subfolders in this location.
                          </td>
                        </tr>
                      ) : (
                        filteredEntries.map((entry) => (
                          <tr key={entry.relPath}>
                            <td>
                              {entry.isDir ? (
                                <button
                                  type="button"
                                  className="link-btn"
                                  style={{
                                    fontSize: "0.95rem",
                                    fontWeight: 600,
                                    color: "#38bdf8"
                                  }}
                                  onClick={() => void fetchFiles(entry.relPath)}
                                >
                                  {entry.name}/
                                </button>
                              ) : (
                                <span>{entry.name}</span>
                              )}
                            </td>
                            <td>
                              <span className="type-tag">
                                {entry.isDir
                                  ? "FOLDER"
                                  : (entry.extension || "FILE").toUpperCase()}
                              </span>
                            </td>
                            <td>{entry.isDir ? "-" : formatBytes(entry.size)}</td>
                            <td>{formatDate(entry.modTime)}</td>
                            <td>
                              {entry.isDir ? (
                                <button
                                  type="button"
                                  className="btn btn-secondary"
                                  onClick={() => void fetchFiles(entry.relPath)}
                                >
                                  Open Folder
                                </button>
                              ) : (
                                <a
                                  className="btn btn-primary"
                                  href={`${apiBaseUrl}/api/v1/download?path=${encodeURIComponent(
                                    entry.relPath
                                  )}`}
                                  download={entry.name}
                                >
                                  Download
                                </a>
                              )}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            </>
          )}
        </>
      )}

      <footer className="footer-bar">
        <span>HomeVault v0.1.0 (Windows 10 / 11 x64 Local Storage Service)</span>
        <div className="footer-links">
          <button
            type="button"
            className="link-btn"
            onClick={() => setActiveModal("privacy")}
          >
            Privacy Policy
          </button>
          <button
            type="button"
            className="link-btn"
            onClick={() => setActiveModal("terms")}
          >
            Terms and Conditions
          </button>
        </div>
      </footer>

      {activeModal === "privacy" && (
        <div className="modal-backdrop" onClick={() => setActiveModal(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="card-header">
              <h2 className="card-title">Privacy Policy</h2>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setActiveModal(null)}
              >
                Close
              </button>
            </div>
            <p className="form-hint">
              HomeVault runs entirely on your local Windows computer. It collects zero telemetry,
              sends zero analytics to external servers, and stores all configuration and files
              strictly on your own hardware.
            </p>
            <p className="form-hint">
              Authentication credentials are salted and hashed locally using Argon2id inside{" "}
              <code>%LOCALAPPDATA%\HomeVault\config.json</code>. Browser sessions use local
              HttpOnly cookies that expire automatically or when the server stops.
            </p>
          </div>
        </div>
      )}

      {activeModal === "terms" && (
        <div className="modal-backdrop" onClick={() => setActiveModal(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="card-header">
              <h2 className="card-title">Terms and Conditions &amp; Backup Disclaimer</h2>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setActiveModal(null)}
              >
                Close
              </button>
            </div>
            <p className="form-hint">
              1. <strong>Not a Backup Guarantee:</strong> HomeVault stores uploaded files inside a
              single user-selected folder on the host computer. Hardware failure, operating system
              damage, or accidental deletion outside the app can cause data loss. Maintain
              independent backups of all important files.
            </p>
            <p className="form-hint">
              2. <strong>Local Network Security:</strong> By default, HomeVault listens only on
              localhost (127.0.0.1). Enabling Trusted Home-Network (LAN) mode makes the login
              interface reachable by other devices connected to the same local network. Use a
              strong owner password before enabling LAN access.
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
