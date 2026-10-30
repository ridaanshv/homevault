# HomeVault Task & Acceptance Tracker (`TODO.md`)

## Milestone 0: Project Governance & Documentation
- [x] Create `PLAN.md` with product definition, architecture, pinned dependency versions, milestones, and build/test commands.
- [x] Create `HANDOFF.md` with baseline environment facts, decisions, test log, risks, and next action.
- [x] Create `TODO.md` tracking implementation checkpoints and automated vs. manual verification.

## Milestone 1: Smallest Desktop Slice & Localhost Core
- [x] Provision workspace-local portable Go (`go1.27.3`) in `.toolchain/go` and verify official SHA-256 checksum (`f26081f438319757f8a1b46d7d0b2c5ec7583d4038e485e0aa725cfde7885fff`).
- [x] Provision workspace-local portable NSIS (`3.11`) in `.toolchain/nsis-3.11` and record verified SHA-256 checksum (`c7d27f780ddb6cffb4730138cd1591e841f4b7edb155856901cdf5f214394fa1`).
- [x] Build workspace-local `wails.exe` (`v2.17.0`) into `.toolchain/gopath/bin/wails.exe`.
- [x] Initialize `go.mod` / `go.sum` and `frontend/package.json` / `frontend/package-lock.json` with exact pinned versions (`0` npm audit vulnerabilities).
- [x] Implement `internal/config`: atomic config load/save in `%LOCALAPPDATA%\HomeVault\config.json` (with custom path override for isolated tests).
- [x] Implement `internal/storage`: dedicated storage path validator (blocking drive roots, system dirs, user profile root, and personal folders) + canonical path/symlink/junction guard + bounded-memory streaming upload/list/download + duplicate rejection (`409`).
- [x] Implement `internal/auth`: Argon2id owner password hashing, session manager (`HttpOnly`, `SameSite=Strict`), CSRF tokens, and per-IP login rate limiter.
- [x] Implement `internal/server`: HTTP file service binding to `127.0.0.1` by default, serving embedded browser client and `/api/v1/*` endpoints with clean shutdown.
- [x] Implement Wails desktop management shell (`main.go`, `app.go`) and React/TypeScript dual-mode UI (Desktop Control Window + Browser Vault Client).
- [x] Run Milestone 1 automated acceptance test (`TestMilestone1_VerticalSlice` & `TestDesktopAppControllerAndEmbeddedUISlice`): launch slice, select dedicated storage, create owner login, start server on `127.0.0.1`, authenticate, upload dummy file, and download verifying byte-identical SHA-256.

## Milestone 2: Trusted-LAN Opt-In & Responsive Browser Client
- [x] Implement explicit Trusted Home-Network (LAN) opt-in in config, server binding, and desktop UI with plain-language explanation and RFC 1918 private IP discovery/guard middleware.
- [x] Implement subfolder creation (`POST /api/v1/folders`), breadcrumb navigation, filename search/filter, and storage usage breakdown in the browser UI.
- [x] Implement XHR upload progress bar, multi-file queue, clear duplicate rejection error display, and backup disclaimer banner.
- [x] Verify Milestone 2 acceptance tests (localhost default vs. LAN opt-in, public IP rejection, CSRF validation, subfolder operations).

## Milestone 3: Automated Security, Failure & Resilience Tests
- [x] Automated test: Forbidden storage directory rejection (drive roots `C:\`/`D:\`, `Desktop`, `Documents`, `Downloads`, user home root) (`TestForbiddenStorageDirectories` - PASS).
- [x] Automated test: Unauthenticated access rejection (`401`), `DELETE` rejection (`405`), CSRF check (`403`), and brute-force rate limit (`429`) (`TestAuthenticationCSRFAndRateLimiting` - PASS).
- [x] Automated test: Path traversal (`../`, `..\`, encoded `%2e%2e`) and symlink/NTFS junction escape rejection (`400`/`403`) (`TestPathTraversalAndSymlinkJunctionEscape` - PASS).
- [x] Automated test: Duplicate filename upload rejection (`409 Conflict`) preserving existing file bytes (`TestDuplicateRejectionAndNoOverwrite` - PASS).
- [x] Automated test: Interrupted mid-stream upload cleanup (zero `.part` or partial files left behind) (`TestInterruptedUploadSizeLimitAndFullDisk` - PASS).
- [x] Automated test: Upload size limit (`413`) and simulated full-disk / write-quota error handling (`507`) (`TestInterruptedUploadSizeLimitAndFullDisk` - PASS).
- [x] Automated test: Restart persistence (config, password hash, and uploaded files survive server stop + restart) and clean shutdown (`TestNetworkGuardAndRestartPersistence` - PASS).

## Milestone 4: Versioned Windows Installer & Deployment Guide
- [x] Create custom NSIS installer configuration (`build/windows/installer/homevault-installer.nsi`) with WebView2 registry detection, user-explained runtime prompt, offline WebView2 installer support, per-user privileges (`RequestExecutionLevel user`), and data-preserving upgrade/uninstall.
- [x] Build `HomeVault.exe` (`12.58 MB`) and `HomeVault-Setup-v0.1.0-amd64.exe` (`3.98 MB`), record actual file sizes, and generate `build/bin/SHA256SUMS.txt`.
- [x] Write `DEPLOYMENT.md` covering Windows 10/11 build requirements, WebView2 online vs. offline installation, SmartScreen explanation, firewall behavior, backup warning, and manual test checklist.
- [x] Commit all code, manifests, lockfiles, and updated `PLAN.md`, `HANDOFF.md`, and `TODO.md` to git.

## Manual Verification Checklist (Pending Execution on Target Hardware)
- [ ] **Pending (Manual)**: Run `HomeVault-Setup-v0.1.0-amd64.exe` on the target old laptop and verify installation completes without terminal/dev tools.
- [ ] **Pending (Manual)**: Launch HomeVault from Start Menu/Desktop shortcut on the old laptop, select a dedicated folder, create owner password, and verify localhost upload/download.
- [ ] **Pending (Manual)**: Enable Trusted Home-Network (LAN) mode on the old laptop, open the displayed `http://192.168.x.x:8420` URL from a second device (phone or second laptop) on the same Wi-Fi, log in, upload a file, and download it.
- [ ] **Pending (Manual)**: Test installer upgrade or uninstall on the old laptop and verify stored vault files remain intact.
