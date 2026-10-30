# HomeVault Project Plan (`PLAN.md`)

## 1. Product Definition

**HomeVault** is a self-contained, single-owner Windows desktop application (`windows/amd64`) that turns an existing Windows 10 or Windows 11 laptop into a personal local-network file vault.

### Core Product Principles
1. **Normal Windows Desktop Experience**: Packaged as a versioned Windows installer (`HomeVault-Setup-v0.1.0-amd64.exe`). The target laptop requires zero terminal use, zero Python/Node/Go installations, and zero developer tools.
2. **Dual Interface in One Binary**:
   - **Desktop Control Window (Wails v2 + WebView2 + React/TypeScript)**: Manages initial onboarding, dedicated storage folder selection via native OS folder dialog, single-owner password setup, server start/stop controls, explicit network binding toggle (`127.0.0.1` localhost default vs. trusted Home LAN opt-in), and copyable connection URLs.
   - **Browser Vault Client (Embedded React/TypeScript served over HTTP)**: Provides authenticated browser access for uploading files with bounded-memory streaming and live progress, browsing folders, creating subfolders, viewing storage statistics, and downloading files byte-for-byte.
3. **Strict Storage & Network Safety**:
   - Never uses an entire drive (`C:\`, `D:\`), Windows system folders, or existing personal folders (`Desktop`, `Documents`, `Downloads`, `Pictures`, `Music`, `Videos`, `OneDrive`, or the user profile root).
   - Stores configuration and Argon2id password hashes in `%LOCALAPPDATA%\HomeVault\config.json` (outside the shared storage folder).
   - Binds to `127.0.0.1` by default; requires an explicit owner opt-in to bind to private RFC 1918 LAN IPv4 addresses (`192.168.x.x`, `10.x.x.x`, `172.16.0.0/12`).
   - Never modifies router settings (no UPnP/NAT-PMP), never silently alters Windows Firewall rules, never deletes files in v1, and never overwrites existing files (rejects duplicates with `409 Conflict`).
   - **Explicit Non-Backup Warning**: HomeVault stores files in a single folder on one computer; it is not a redundant backup system.

---

## 2. Target Platform & Compatibility Scope

- **Target OS & Architecture**: Windows 10 (`x64`) and Windows 11 (`x64`) (`GOOS=windows GOARCH=amd64`).
- **Out of Scope**: 32-bit (`x86`) Windows and native `ARM64` builds are not promised or targeted.
- **Minimum Supported OS Builds**:
  - **Windows 10 x64**: Version 1809 (Build 17763) minimum architectural baseline; developed and tested on **Microsoft Windows 10 Home Single Language x64, Version 22H2 (Build 19045)**.
  - **Windows 11 x64**: Version 21H2 (Build 22000) and later.
- **Demonstrated vs. Planned Compatibility**:
  - Automated tests and builds on the development machine demonstrate behavior on `Windows 10 Home Single Language x64 (Build 19045)` with WebView2 `156.0.4314.50`.
  - Compatibility on the target old laptop and on Windows 11 x64 remains **planned / pending manual verification** until the installer is executed and verified on those machines.
- **WebView2 Runtime Handling**:
  - Windows 11 includes Microsoft Edge WebView2 pre-installed.
  - Many Windows 10 systems have WebView2 installed via Windows Update or Edge, but clean offline Windows 10 installations may not.
  - The installer detects WebView2 via standard registry keys (`HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}` and `HKCU\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`).
  - **Online vs. Offline Provisioning**: The default NSIS WebView2 bootstrapper requires internet access if WebView2 is missing. Before downloading anything, the installer explains to the user that Microsoft WebView2 Runtime is required and asks permission. For offline Windows 10 target machines, our packaging script and deployment guide support placing the standalone Evergreen WebView2 offline installer (`MicrosoftEdgeWebView2RuntimeInstallerX64.exe`) alongside the setup executable so installation works with zero internet access.

---

## 3. Architecture & Exact Dependency Versions

### Workspace-Local Toolchain (Pinned, Official Sources, Verified SHA-256)
All build tools missing from the host are installed strictly inside `.toolchain/` in this workspace:
- **Go Compiler**: `go1.27.3` (`go1.27.3.windows-amd64.zip` from `https://go.dev/dl/`)
  - Official SHA-256: `f26081f438319757f8a1b46d7d0b2c5ec7583d4038e485e0aa725cfde7885fff`
- **Wails v2 CLI**: `github.com/wailsapp/wails/v2/cmd/wails@v2.17.0` (compiled locally into `.toolchain/gopath/bin/wails.exe`)
- **NSIS Portable**: `nsis-3.11.zip` from official SourceForge release (`https://downloads.sourceforge.net/project/nsis/NSIS%203/3.11/nsis-3.11.zip`), verified by SHA-256 checksum after download and extracted to `.toolchain/nsis-3.11/`.
- **Host Node.js & npm (Already Present)**: `Node.js v26.12.1`, `npm 11.20.0`.

### Backend Dependencies (`go.mod` / `go.sum`)
- `github.com/wailsapp/wails/v2 v2.17.0` (Desktop shell & WebView2 bridge)
- `golang.org/x/crypto v0.58.0` (`argon2.IDKey` password hashing)
- Go Standard Library (`net/http`, `crypto/rand`, `crypto/subtle`, `crypto/sha256`, `path/filepath`, `os`, `io`, `embed`, `encoding/json`)

### Frontend Dependencies (`frontend/package.json` / `frontend/package-lock.json`, Exact Pinned Versions, 0 `npm audit` vulnerabilities)
- `react`: `18.3.1`
- `react-dom`: `18.3.1`
- `typescript`: `5.9.3`
- `vite`: `8.3.5` (updated from `5.4.21` to resolve `esbuild` advisory `GHSA-67mh-4wv8-2f99`; `npm audit` verified `0 vulnerabilities`)
- `@vitejs/plugin-react`: `6.1.2`
- `@types/react`: `18.3.28`
- `@types/react-dom`: `18.3.7`

---

## 4. Security & Storage Design Decisions

1. **Dedicated Storage Path Validation (`internal/storage/guard.go`)**:
   - Resolves absolute path and evaluates symlinks (`filepath.EvalSymlinks`).
   - Rejects drive roots (`C:\`, `D:\`, etc.), system directories (`Windows`, `Program Files`, `Program Files (x86)`, `ProgramData`, `AppData`, `$Recycle.Bin`, `System Volume Information`), the user home root (`%USERPROFILE%`), and personal folders (`Desktop`, `Documents`, `Downloads`, `Pictures`, `Music`, `Videos`, `OneDrive`, `Favorites`, `Saved Games`).
   - Rejects paths inside the application install directory or workspace source directory.
2. **Path Traversal & Symlink Escape Defense**:
   - Every relative path inside the vault is normalized, checked for illegal path segments (`..`), joined to the canonical vault root, and verified via `filepath.EvalSymlinks` (on existing parent/target paths) so that resolved paths always reside strictly inside the canonical vault root.
3. **Duplicate Rejection & No Deletion**:
   - No `DELETE` endpoints or file deletion functions exist in v1.
   - Uploads acquire an in-process per-path lock and open the destination with `os.O_WRONLY | os.O_CREATE | os.O_EXCL` after staging. If a file or folder of the same name already exists, the server returns `409 Conflict` with a clear message and leaves the existing file untouched.
4. **Bounded-Memory Streaming & Interrupted Upload Cleanup**:
   - Uploads stream through `http.MaxBytesReader` and `multipart.Reader` using a fixed `64 KB` buffer (`io.CopyBuffer`) into `<vault>/.homevault_staging/upload-<random>.part`.
   - The `.homevault_staging` folder is hidden from vault listings and blocked from direct user access.
   - If a client disconnects mid-upload, exceeds the size limit, or encounters an I/O error (such as full disk), the `.part` file is closed and removed via `defer`, leaving zero partial files in the vault.
   - On server startup, any orphaned `.part` files in `.homevault_staging` from an unexpected power loss are automatically purged.
5. **Single-Owner Authentication, Sessions & CSRF**:
   - Owner password hashed with `Argon2id` (`time=3`, `memory=64*1024` KiB, `threads=4`, `keyLen=32`, 16-byte random salt).
   - Sessions use 256-bit cryptographically random tokens stored in memory with sliding TTL (12 hours), `HttpOnly`, `SameSite=Strict` cookies, and per-session `X-CSRF-Token` validation on all state-mutating requests (`POST`).
   - Login endpoint enforces per-IP rate limiting (max 5 failed attempts per 5 minutes).

---

## 5. Implementation Milestones & Acceptance Tests

### Milestone 1: Smallest End-to-End Desktop & Localhost Slice
- **Scope**:
  - Workspace toolchain setup (`.toolchain/go`, `.toolchain/nsis`, `wails`).
  - Core Go packages: config manager, Argon2id auth, storage path guard, localhost HTTP file service (`127.0.0.1`), bounded-memory upload/list/download, Wails desktop app bindings, and React/TS UI.
- **Acceptance Tests**:
  - Automated test: configure dedicated storage directory, set owner password, start server on `127.0.0.1`, log in with owner password, upload dummy file, list files, and download file verifying byte-for-byte SHA-256 identity.
  - Desktop binary (`HomeVault.exe`) compiles cleanly with embedded frontend assets.

### Milestone 2: Trusted-LAN Opt-In & Responsive Browser Client
- **Scope**:
  - Explicit LAN opt-in toggle in desktop UI (binding to private RFC 1918 LAN IPv4 addresses only when opted in, with private-IP enforcement middleware).
  - Subfolder creation and breadcrumb navigation inside the vault.
  - Responsive browser client with multi-file upload queue, live XHR upload progress bar, clear duplicate-file (`409`) error messages, storage summary, and graceful server stop/restart.
- **Acceptance Tests**:
  - Automated tests verifying `127.0.0.1` default binding, LAN opt-in configuration, rejection of non-RFC1918 public source IPs (`403 Forbidden`), CSRF enforcement on `POST` routes, duplicate rejection (`409 Conflict`), and subfolder creation/listing.

### Milestone 3: Automated Failure, Security, and Resilience Test Suite
- **Scope**:
  - Comprehensive Go test suite using `t.TempDir()` and dummy payloads.
- **Acceptance Tests**:
  - Unauthenticated access rejection (`401`) on list, upload, download, and folder creation.
  - Brute-force login rate-limit rejection (`429 Too Many Requests`).
  - Forbidden storage directory rejection (drive roots, `Documents`, `Desktop`, `Downloads`, user profile root).
  - Path traversal (`../`, `..\`, URL-encoded `%2e%2e`) and symlink/junction escape rejection (`400`/`403`).
  - Duplicate upload rejection (`409`) preserving original file bytes unchanged.
  - Interrupted upload mid-stream cleanup (verifying no partial file exists in target folder or staging folder).
  - Upload size limit enforcement (`413RequestEntityTooLarge`) and simulated disk-full / write-quota error handling.
  - Restart persistence (stopping server, reloading config & vault from disk, verifying owner login and stored files persist across restarts) and clean shutdown.

### Milestone 4: Versioned Windows Installer & Deployment Guide
- **Scope**:
  - Custom NSIS installer script (`HomeVault-Setup-v0.1.0-amd64.exe`) with per-user installation (`%LOCALAPPDATA%\Programs\HomeVault`), WebView2 detection + explained prompt + offline installer support, upgrade-in-place behavior, and uninstaller that preserves user config and vault storage files.
  - `DEPLOYMENT.md` covering installation on the old laptop, WebView2 online vs. offline setup, Windows SmartScreen explanation + SHA-256 verification, firewall notes for LAN opt-in, backup disclaimer, and the pending manual verification checklist.
- **Acceptance Tests**:
  - Installer executable built and verified with SHA-256 checksum and measured file size / process memory recorded in `HANDOFF.md`.

---

## 6. Build, Test, and Package Commands

All commands run from `d:\home vault` using PowerShell with the workspace-local toolchain in `PATH`:

```powershell
# 1. Activate workspace-local toolchain in current PowerShell session
$env:PATH = "d:\home vault\.toolchain\go\bin;d:\home vault\.toolchain\gopath\bin;d:\home vault\.toolchain\nsis-3.11;$env:PATH"
$env:GOPATH = "d:\home vault\.toolchain\gopath"

# 2. Run all automated Go unit, integration, and security tests
go test -v -race ./...

# 3. Build and type-check the React/TypeScript frontend
Push-Location frontend
npm ci
npm run build
Pop-Location

# 4. Build standalone Windows desktop executable and versioned NSIS installer
wails build -platform windows/amd64
makensis.exe "d:\home vault\build\windows\installer\homevault-installer.nsi"
```
