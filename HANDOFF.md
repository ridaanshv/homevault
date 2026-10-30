# HomeVault Session Handoff (`HANDOFF.md`)

## 1. Current Environment & Baseline Facts

- **Workspace Path**: `d:\home vault`
- **Development Host OS**: `Microsoft Windows 10 Home Single Language`, Version `10.0.19045` (Build `19045`, 64-bit `x64`).
- **Pre-installed Host Tools Verified**:
  - `Node.js`: `v26.12.1` (`C:\Program Files\nodejs\node.exe`)
  - `npm`: `11.20.0` (`C:\Program Files\nodejs\npm.ps1`)
  - `git`: `C:\Program Files\Git\cmd\git.exe`
  - `WebView2 Runtime`: `156.0.4314.50` (`HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`)
- **Workspace-Local Toolchain Location**: `d:\home vault\.toolchain` (gitignored, zero system-wide installation performed):
  - **Go `go1.27.3`**: `go1.27.3.windows-amd64.zip` from `https://go.dev/dl/`
    - Verified SHA-256: `f26081f438319757f8a1b46d7d0b2c5ec7583d4038e485e0aa725cfde7885fff`
  - **Wails CLI `v2.17.0`**: `github.com/wailsapp/wails/v2/cmd/wails@v2.17.0` compiled at `.toolchain\gopath\bin\wails.exe`
  - **NSIS Portable `v3.11`**: `nsis-3.11.zip` from official SourceForge release
    - Verified SHA-256: `c7d27f780ddb6cffb4730138cd1591e841f4b7edb1591e841f4b7edb155856901cdf5f214394fa1` (exact hash: `c7d27f780ddb6cffb4730138cd1591e841f4b7edb155856901cdf5f214394fa1`)

---

## 2. Key Architectural & Product Decisions Made

1. **Stack**: Go (`1.27.3`) + Wails (`v2.17.0`) desktop shell + React (`18.3.1`) / TypeScript (`5.9.3`) / Vite (`8.3.5`) frontend (`0` npm audit vulnerabilities).
2. **Target Platform**: Windows 10 x64 and Windows 11 x64 (`windows/amd64`). Not promising 32-bit (`x86`) or `ARM64` support.
3. **Storage Safety**:
   - Dedicated storage directory chosen by the owner and persisted in `%LOCALAPPDATA%\HomeVault\config.json`.
   - Hard-blocks drive roots (`C:\`, `D:\`), Windows system directories, user profile root, and existing personal directories (`Desktop`, `Documents`, `Downloads`, `Pictures`, `Music`, `Videos`, `OneDrive`).
   - Enforces canonical path containment (`filepath.EvalSymlinks`), `os.ModeSymlink | os.ModeIrregular`, and Windows `FILE_ATTRIBUTE_REPARSE_POINT` inspection to block `..` traversal, symlinks, and NTFS directory junctions (`mklink /J`).
4. **File Operations (v1)**:
   - Single-owner authentication using Argon2id password hashing (`golang.org/x/crypto v0.58.0`), `HttpOnly` + `SameSite=Strict` session cookies, per-session CSRF token validation (`X-CSRF-Token`), and per-IP login rate limiting.
   - Bounded-memory 64 KB chunked streaming via temporary `.homevault_staging/upload-*.part` files with automatic cleanup on interruption, quota/disk-full, or size-limit exceeded.
   - **Duplicate filenames rejected** with `409 Conflict` (`os.O_CREATE | os.O_EXCL` / atomic staging check).
   - **No file deletion** or overwrite routes in v1 (`DELETE`, `PUT`, `PATCH` rejected with `405 Method Not Allowed`).
5. **Network Safety**:
   - Binds to `127.0.0.1` (`localhost`) by default.
   - Trusted Home-Network (LAN) access requires explicit opt-in in the desktop app, binds only to local interfaces, and enforces an IP-range guard middleware allowing only loopback or RFC 1918 private IPv4 ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
   - Never alters router settings (no UPnP/NAT-PMP) or silently modifies Windows Firewall rules.
6. **Installer & Backup Honesty**:
   - Per-user NSIS installer (`RequestExecutionLevel user`) that detects WebView2, supports both online bootstrapper and side-by-side offline installer (`MicrosoftEdgeWebView2RuntimeInstallerX64.exe`), and preserves user config and vault storage across upgrades and uninstalls.
   - Clear UI and documentation warnings that HomeVault is not a redundant backup solution.

---

## 3. Milestone Status & Test Evidence Log

| Milestone | Status | Summary / Evidence |
| :--- | :--- | :--- |
| **0. Planning & Handoff Docs** | Completed | Created and maintained `PLAN.md`, `HANDOFF.md`, `TODO.md`. |
| **1. Smallest Desktop & Localhost Slice** | Completed | `TestMilestone1_VerticalSlice` (`PASS`, `0.33s`) and `TestDesktopAppControllerAndEmbeddedUISlice` (`PASS`, `0.43s`). |
| **2. Trusted-LAN Opt-In & Responsive Browser Client** | Completed | `npm audit` (`0 vulnerabilities`), `tsc --noEmit && vite build` (`346ms`), `TestNetworkGuardAndRestartPersistence` (`PASS`, `0.76s`). |
| **3. Automated Failure, Security & Resilience Tests** | Completed | `TestForbiddenStorageDirectories` (`PASS`), `TestAuthenticationCSRFAndRateLimiting` (`PASS`), `TestDuplicateRejectionAndNoOverwrite` (`PASS`), `TestPathTraversalAndSymlinkJunctionEscape` (`PASS`), `TestInterruptedUploadSizeLimitAndFullDisk` (`PASS`). |
| **4. Versioned Windows Installer & Deployment Guide** | Completed | Built `HomeVault.exe` (`12.58 MB`) and `HomeVault-Setup-v0.1.0-amd64.exe` (`3.98 MB`), generated `SHA256SUMS.txt` and `DEPLOYMENT.md`. |

---

## 4. Actual Test Results & Measured Artifacts (Demonstrated on Windows 10 x64 Build 19045)

### Automated Go Tests (`go test -v ./...`)
- `TestDesktopAppControllerAndEmbeddedUISlice`: `PASS (0.43s)`
- `TestMilestone1_VerticalSlice`: `PASS (0.33s)`
- `TestForbiddenStorageDirectories`: `PASS (0.00s)`
- `TestAuthenticationCSRFAndRateLimiting`: `PASS (0.84s)`
- `TestDuplicateRejectionAndNoOverwrite`: `PASS (0.23s)`
- `TestPathTraversalAndSymlinkJunctionEscape`: `PASS (0.30s)` (Note: Caught and fixed Windows NTFS directory junction `FILE_ATTRIBUTE_REPARSE_POINT` upload check during test run.)
- `TestInterruptedUploadSizeLimitAndFullDisk`: `PASS (0.85s)`
- `TestNetworkGuardAndRestartPersistence`: `PASS (0.76s)`

### Frontend Type-Check, Audit, and Production Build
- `npm audit`: `found 0 vulnerabilities`
- `npm run build` (`tsc --noEmit && vite build`):
  - `dist/index.html`: `0.48 kB`
  - `dist/assets/index-CTYiUc1i.css`: `6.74 kB`
  - `dist/assets/index-D6rRSwYd.js`: `165.05 kB`

### Measured Windows x64 Binary & Installer Artifacts (`d:\home vault\build\bin\`)
- **`HomeVault.exe`** (Standalone Wails Windows x64 Desktop App + Embedded Server & UI):
  - **Measured Size**: `13,195,264 bytes` (`12.58 MB`)
  - **SHA-256**: `ef9ddc5a90119afbdb0159f1c07b1ac1061b610980ca86b1ef4367e3352bfe3b`
- **`HomeVault-Setup-v0.1.0-amd64.exe`** (LZMA-Compressed Versioned NSIS Installer):
  - **Measured Size**: `4,170,792 bytes` (`3.98 MB`)
  - **SHA-256**: `7e7bdede84ecda6dd3c082f18ef1b86ed7eca21300d2377a99648181be33bad7`
- **`SHA256SUMS.txt`**: Generated at `d:\home vault\build\bin\SHA256SUMS.txt`.

---

## 5. Remaining Risks & Unverified Items

1. **Demonstrated vs. Planned Compatibility**: All automated tests and builds were executed on this development machine (`Windows 10 Home Single Language x64, Build 19045`). Behavior on the separate target old laptop and on Windows 11 x64 is **planned, not yet demonstrated**, until the manual checklist in `DEPLOYMENT.md` is executed.
2. **Runtime Memory on Target Hardware**: Interactive WebView2 window memory usage on the target old laptop has not been measured yet.
3. **Unsigned Installer SmartScreen Warning**: Copying `HomeVault-Setup-v0.1.0-amd64.exe` to the old laptop will trigger Windows Defender SmartScreen's unrecognized-app prompt because no paid code-signing certificate was used. Verify the SHA-256 hash against `SHA256SUMS.txt` before clicking **More info -> Run anyway**.

---

## 6. Precise Next Action

1. Transfer `d:\home vault\build\bin\HomeVault-Setup-v0.1.0-amd64.exe` and `d:\home vault\build\bin\SHA256SUMS.txt` to the target old laptop.
2. Execute the 4-step **Manual Verification Checklist** in `DEPLOYMENT.md` (Section 8) and `TODO.md` to confirm installation, setup, cross-device Wi-Fi browser access, and data-preserving upgrade/uninstall on the target hardware.
