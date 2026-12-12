# Home Vault

Home Vault is a personal, single-user file transfer and light management web server designed for an always-on Windows 10/11 laptop accessed privately over Tailscale.

## First-Run Setup Wizard (Server vs Client)

Run the setup wizard in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

The wizard prompts you to choose the role for this computer:

### Option 1: SERVER (This PC holds the files)
Select this on your always-on home Windows laptop:
1. Installs project dependencies (`npm install`).
2. Prompts you to set your vault password (`npm run set-password`).
3. Opens the native Windows folder picker to choose existing folders to share in place. Nothing is copied or moved.
4. Detects your Tailscale HTTPS address (`tailscale serve --bg 3000`) and saves `BASE_URL` in `.env`.
5. Registers the Windows Scheduled Task to run Home Vault automatically at boot without desktop login.

### Option 2: CLIENT (This PC opens files from the server PC)
Select this on your secondary PCs:
1. Prompts for your server address (validates that it starts with `https://`).
2. Creates a desktop shortcut (`Home Vault`) that launches the server in a dedicated app-style window (`msedge --app=https://...` or Chrome).
3. Reminds you to keep Tailscale connected on that PC.

### Mobile Devices (Phones & Tablets)
Phones and tablets are always clients:
1. Connect your iPhone or Android phone to your Tailscale network.
2. Open your server HTTPS address in Safari or Chrome and enter your password.
3. Tap **Add to Home Screen** (iOS Safari) or **Install App** (Android Chrome) to install the PWA.

---

## One-Click Role Switcher (Home Vault Role)

Home Vault includes a local desktop app named **Home Vault Role** with a desktop shortcut (`Home Vault Role.lnk`). It lets you switch this PC between SERVER and CLIENT role with a single click.

To launch the role switcher:
- Double-click the **Home Vault Role** shortcut on your Desktop, or
- Double-click `role-switcher.bat`, or
- Run `powershell -ExecutionPolicy Bypass -File .\role-switcher.ps1`

### What the Switcher Shows
The window displays the current role:
- **SERVER**: Detected when the `HomeVault` scheduled task is enabled or `http://127.0.0.1:3000/health` returns ok.
- **CLIENT**: Detected when the background task is disabled and the local server is inactive.
- The last chosen role and server address are saved in `role.json` outside any shared folder.

### Making this PC the SERVER
Click **Make this PC the SERVER**:
1. Checks for administrator permissions and self-elevates if needed.
2. If Home Vault was never configured, runs the setup flow (password setup, shared folder picker, Tailscale detection, task installer).
3. If already configured, enables and starts the `HomeVault` background task, starts `tailscale serve --bg 3000`, verifies `http://127.0.0.1:3000/health` returns ok, and displays the HTTPS address.

### Making this PC a CLIENT
Click **Make this PC a CLIENT**:
1. Displays a confirmation notice: *"Other devices will lose access to this PC's files until you switch back."*
2. Stops and disables the `HomeVault` background task and stops the node process.
3. Runs `tailscale serve reset` so nothing is exposed over the network from this PC.
4. Prompts for the server's `https://` address (pre-filled from `role.json`), strictly verifying it starts with `https://`.
5. Creates or updates the `Home Vault.lnk` desktop shortcut to open the remote server in a dedicated app-style browser window (`--app=https://...`), then opens it.

### Safety Guarantees
- **No data loss:** Switching roles never deletes, moves, or copies user files. Your `.env` file, password hash, and shared folders list are completely preserved so you can switch back at any time.
- **Idempotent:** Clicking the same role repeatedly performs no harmful actions.
- **No web endpoint:** Role switching can only be performed locally on the computer through the desktop switcher app. Web API attempts to switch roles or unauthenticated requests are strictly rejected with 404 or 403.

---

## Step-by-Step Server Setup (Alternative Manual Path)

### 1. Install Node.js
Download and install the Windows 64-bit LTS installer (Node 18 or newer) from `https://nodejs.org`.

### 2. Install Project Dependencies
Open PowerShell in this folder (`D:\home vault`) and run:

```powershell
npm install
```

### 3. Set Your Vault Password
Run the password setup script and type a password of at least 12 characters twice:

```powershell
npm run set-password
```

This creates `.env` (if not already present), stores an `scrypt` salt and hash in `PASSWORD_HASH`, and automatically generates a 64-character hex `SESSION_SECRET`.

### 4. Choose Shared Folders In Place
Run the share manager script on the server PC:

```powershell
powershell -ExecutionPolicy Bypass -File .\manage-shares.ps1
```

This opens an interactive menu with a native Windows folder picker to add or remove folders. Folders are shared in place: files remain at their original location and nothing is copied or duplicated. Removing a share only stops sharing it in Home Vault and never deletes any files.

Alternatively, you can edit `STORAGE_ROOTS` directly in `.env`:

```ini
STORAGE_ROOTS=Files=D:\VaultFiles;Drive=G:\My Drive
DATA_DIR=D:\HomeVaultData
```

Drive roots (`C:\`, `D:\`), user home directories (`C:\Users\<user>`), Windows, Program Files, and the Home Vault app folder are strictly forbidden from being shared. Removing a share only stops sharing it in Home Vault and never touches any files on disk.

#### Server-Only Share Admin Page (`http://127.0.0.1:3001`)
In addition to `manage-shares.ps1`, Home Vault runs a dedicated, server-only Share Admin listener bound exclusively to `127.0.0.1` on `ADMIN_PORT` (default `3001`; set `ADMIN_ENABLED=false` in `.env` to disable it):
- **How to open it:** On the server PC only, open `http://127.0.0.1:3001` in your browser (or click the convenience **Add folder** button on the Drives screen when browsing `http://127.0.0.1:3000` locally on the server PC).
- **Network topology is the security boundary:** The separate loopback-only listener port (`127.0.0.1:3001`)—**not** hiding the button on the main page—is the security boundary. The main server on port `3000` has **no** admin routes (`/admin` and `/admin-api` on port `3000` return `404`), and the admin listener rejects any non-loopback `Host`/`Origin` header or any proxied/forwarded request (`X-Forwarded-*`, `Forwarded`, `Tailscale-*`).
- **Critical rule:** **Never run `tailscale serve` or `tailscale funnel` for the admin port (`3001`).** Only port `3000` should ever be proxied by `tailscale serve`.
- **Startup log & automatic check:** At server startup, Home Vault prints a one-line message (`Home Vault Admin (server-only) listening on http://127.0.0.1:3001`) and runs a read-only `tailscale serve status` check, logging a warning if `ADMIN_PORT` ever appears in the Tailscale Serve configuration.

### 5. Run the Windows Auto-Start Installer
Open **PowerShell as Administrator** in this folder and run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\install-windows.ps1
```

This script is idempotent. It configures Windows power settings on AC power (disables sleep/hibernate and sets lid-close to do nothing) and registers the `HomeVault` Windows Scheduled Task to run at boot without requiring a desktop login (`S4U`), restart automatically on failure, and run on battery.

### 6. Set Up Tailscale HTTPS
1. Install Tailscale on the Windows laptop and sign in.
2. Right-click the Tailscale tray icon and enable **Run unattended** so Tailscale stays connected across reboots.
3. In the Tailscale Admin Console (`https://login.tailscale.com/admin/dns`), enable **MagicDNS** and click **Enable HTTPS** under HTTPS Certificates.
4. On the laptop, open PowerShell and expose port `3000` over Tailscale HTTPS:

```powershell
tailscale serve --bg 3000
```

Tailscale prints your private HTTPS URL: `https://<laptop-name>.<tailnet-name>.ts.net`.

### 7. Open on Phone and Install the PWA
1. Install Tailscale on your iPhone or Android phone and sign in to the same tailnet.
2. Open `https://<laptop-name>.<tailnet-name>.ts.net` in your mobile browser and sign in with your password.
3. Install the app to your home screen:
   - **Android (Chrome):** Tap the browser menu and select **Install app** or **Add to Home screen**.
   - **iOS (Safari):** Tap the **Share** button at the bottom of Safari and tap **Add to Home Screen**.
   - **Desktop (Edge/Chrome):** Click the install icon in the address bar.

## Google Drive for Desktop Setup (No API, No OAuth)

Home Vault supports Google Drive by reading the local drive mounted by **Google Drive for desktop**:
1. Install **Google Drive for desktop** on the Windows laptop and sign in to your Google account.
2. Open Google Drive preferences and confirm the drive letter (by default `G:\`, with files inside `G:\My Drive`).
3. For reliable offline access on the laptop, right-click the folders you want mirrored locally and select **Available offline** (or switch Google Drive preferences to **Mirror files**).
4. Add `Drive=G:\My Drive` to `STORAGE_ROOTS` in `.env` and run `.\update.ps1`.

## Updating Home Vault

When updating dependencies or applying changes, run:

```powershell
.\update.ps1
```

## Dependencies Used

All runtime dependencies are restricted to the allowed list:
- `express` (v4): HTTP server and routing on `127.0.0.1`.
- `helmet`: Strict Content Security Policy, `X-Content-Type-Options: nosniff`, and frame protections.
- `cookie-session`: Signed, `HttpOnly`, `Secure`, `SameSite=Lax` 7-day session cookies bound to a fingerprint of `PASSWORD_HASH`.
- `express-rate-limit`: Per-IP (5 failures / 15 min) and global (20 failures / hour) brute-force protection on `/auth/login`.
- `busboy`: Streaming multipart chunk fallback parser alongside raw binary chunk uploads.
- `archiver`: Streaming folder and multi-item `.zip` downloads with zero temporary archive files on disk.
- `sharp`: Used by `scripts/generate-icons.js` to generate the static PNG favicon and PWA icons.
- `dotenv`: Loads configuration from `.env`.

## Assumptions and Design Decisions

1. **Loopback + Tailscale Serve Architecture:** The server binds exclusively to `127.0.0.1` (`PORT=3000` by default) with `trust proxy = 1`. TLS termination is handled by `tailscale serve --bg 3000`.
2. **Trash Isolation per Root:** Each configured root in `STORAGE_ROOTS` maintains its own hidden `.trash` directory (`<root>\.trash`) so deleting and restoring large files is an instant same-volume rename without cross-drive copying. Disk space is freed only when the user explicitly empties the Trash.
3. **Outside-Root Application Data:** Audit logs (`<DATA_DIR>\logs\audit.jsonl`), application logs (`<DATA_DIR>\logs\app.log`), and upload temporary `.part` files (`<DATA_DIR>\upload-staging`) are stored strictly outside `STORAGE_ROOTS`. Startup validation refuses to launch if `DATA_DIR` overlaps with any storage root.
4. **In-Place Shared Folders:** Folders are shared directly from their original location on disk. Home Vault never copies, duplicates, or moves files when sharing or browsing folders. Uploading is strictly for sending copies of files from a remote device (such as your phone) into an open shared folder.
5. **Shared Folder Controls:** Modifying shared folders is done on the host PC via `manage-shares.ps1` or through the authenticated session in the web UI. System paths, user root profiles, and whole drive letters are forbidden to protect the host operating system.
