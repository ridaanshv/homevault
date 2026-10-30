# HomeVault Deployment & Operations Guide (`DEPLOYMENT.md`)

## 1. Platform Support & Minimum OS Builds

- **Supported Target Architecture**: 64-bit x64 (`windows/amd64` only). 32-bit (`x86`) and native `ARM64` Windows builds are not targeted or promised.
- **Minimum Supported OS Builds**:
  - **Windows 10 (64-bit)**: Version 1809 (Build 17763) minimum architectural baseline; built and tested on **Windows 10 Home Single Language x64, Version 22H2 (Build 19045)**.
  - **Windows 11 (64-bit)**: Version 21H2 (Build 22000) and all newer releases (22H2, 23H2, 24H2).
- **Zero Developer Dependencies on Target Laptop**:
  - The finished application (`HomeVault.exe`) and its installer (`HomeVault-Setup-v0.1.0-amd64.exe`) are compiled native binaries with the frontend embedded inside the executable.
  - The target old laptop **does not need** Go, Node.js, npm, Python, Git, terminal commands, or developer tools.

---

## 2. Important Backup Warning

> **HomeVault is NOT a backup guarantee.**
> HomeVault stores uploaded files inside a single user-selected folder on the host laptop. If the laptop's storage drive fails, is damaged, or files are deleted outside HomeVault in Windows Explorer, those files can be lost. Always maintain separate backups (such as an external drive or off-site copy) of critical files.

---

## 3. WebView2 Runtime: Detection, Online Setup, and Offline Option

HomeVault uses the **Microsoft Edge WebView2 Runtime** to render its native Windows desktop management window without bundling a 150 MB copy of Chromium.

### How the Installer Detects WebView2
During setup, `HomeVault-Setup-v0.1.0-amd64.exe` inspects the Windows Registry for the WebView2 Runtime client key (`{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`):
- **Windows 11**: Includes WebView2 pre-installed by Microsoft. The installer detects it automatically and proceeds without downloading anything.
- **Updated Windows 10**: Most Windows 10 machines with Microsoft Edge or Office already have WebView2 installed. The installer detects it and proceeds immediately.

### If WebView2 Is Missing on an Older Windows 10 Machine
If WebView2 is not detected, the installer **stops and explains this before downloading or installing anything**:

1. **Online Setup (When the old laptop has internet access during installation)**:
   - The installer displays a prompt explaining that Microsoft Edge WebView2 Runtime is required and asks your permission to download and run Microsoft's official WebView2 Evergreen Bootstrapper (`MicrosoftEdgeWebview2Setup.exe`).
   - Do not use the online bootstrapper if the target machine has no internet connection.

2. **Offline Setup (When the old laptop has NO internet access)**:
   - On a computer with internet access, download the official **Microsoft Edge WebView2 Evergreen Standalone Installer (x64)** from Microsoft (`MicrosoftEdgeWebView2RuntimeInstallerX64.exe`).
   - Place `MicrosoftEdgeWebView2RuntimeInstallerX64.exe` in the **exact same folder** as `HomeVault-Setup-v0.1.0-amd64.exe` (for example, on a USB flash drive).
   - When you run `HomeVault-Setup-v0.1.0-amd64.exe`, it automatically detects the side-by-side `MicrosoftEdgeWebView2RuntimeInstallerX64.exe` file, explains that it will use the local offline installer, and installs WebView2 without needing internet access.

---

## 4. Application Privileges, Code Signing, and Windows SmartScreen

### User-Level Privileges (`RequestExecutionLevel user`)
- The installer runs with standard user privileges and installs application files to `%LOCALAPPDATA%\Programs\HomeVault`.
- Administrator elevation is not required to install, launch, or use HomeVault (unless the offline/online Microsoft WebView2 runtime installer itself needs to be provisioned for the first time).

### Unsigned Binary & Windows Defender SmartScreen
- Commercial Windows code-signing certificates cost several hundred dollars per year. Because this project uses zero paid certificates, `HomeVault-Setup-v0.1.0-amd64.exe` and `HomeVault.exe` are unsigned.
- When you copy the installer to your old laptop and double-click it, **Windows Defender SmartScreen** may show a blue window stating *"Windows protected your PC / Microsoft Defender SmartScreen prevented an unrecognized app from starting."*
- **How to verify safely before running**:
  1. On the old laptop, open PowerShell or Command Prompt and verify the SHA-256 checksum matches `SHA256SUMS.txt` generated on your development PC:
     ```powershell
     Get-FileHash .\HomeVault-Setup-v0.1.0-amd64.exe -Algorithm SHA256
     ```
  2. Once confirmed, click **More info** and then **Run anyway** in the SmartScreen dialog.

---

## 5. Step-by-Step Installation & First Launch on the Old Laptop

1. Copy `HomeVault-Setup-v0.1.0-amd64.exe` (and `SHA256SUMS.txt`) to the old laptop.
2. Double-click `HomeVault-Setup-v0.1.0-amd64.exe` and follow the wizard.
   - Creates a **Desktop shortcut** (`HomeVault`) and **Start Menu shortcut** (`HomeVault`).
   - Does **not** add itself to Windows automatic startup on boot.
3. Launch **HomeVault**:
   - **Step 1 (Dedicated Storage Directory)**: Click **Browse Folder...** (or type a path such as `D:\HomeVault_Storage`) and click **Save Dedicated Directory**.
     - *Safety rule*: Drive roots (`C:\`, `D:\`), Windows system folders, your user profile root, and existing personal folders (`Documents`, `Desktop`, `Downloads`, `Pictures`, `Music`, `Videos`, `OneDrive`) are automatically rejected.
   - **Step 2 (Owner Login Password)**: Enter and confirm a strong owner password (at least 8 characters) and click **Create Owner Login**.
   - **Step 3 (Start Server)**: Click **Start File Server**. By default, the server binds strictly to `127.0.0.1:8420` (localhost only).

---

## 6. Enabling Trusted Home-Network (LAN) Access for Other Devices

1. In the **HomeVault** desktop window on the old laptop, locate **Section 4: Network Binding & Home LAN Opt-In**.
2. Check **Opt-In: Allow Trusted Home Network (LAN) Access** and click **Save Network Settings**.
3. **Windows Defender Firewall Note**:
   - HomeVault **never** changes Windows Firewall rules or router settings silently, and **never** uses UPnP or opens public internet ports.
   - The first time you enable LAN access and start the server, Windows Defender Firewall may display its standard prompt asking whether to allow `HomeVault.exe` to communicate on networks. Check **Private networks (such as my home or work network)**, leave *Public networks* unchecked, and click **Allow access**.
4. Copy the displayed **Home Network (LAN)** address (for example, `http://192.168.1.25:8420`) from Section 3 of the desktop window.
5. On another phone, tablet, or laptop connected to the **same home Wi-Fi/LAN**, open a web browser, navigate to that URL, sign in with your owner password, and upload or download files.

---

## 7. Upgrade and Uninstall Behavior

- **Upgrading**: Running a newer `HomeVault-Setup-*.exe` installer replaces `HomeVault.exe` inside `%LOCALAPPDATA%\Programs\HomeVault` while preserving `%LOCALAPPDATA%\HomeVault\config.json` and leaving your dedicated storage folder untouched.
- **Uninstalling**: Open Windows **Settings -> Apps -> Installed apps** (or run `%LOCALAPPDATA%\Programs\HomeVault\Uninstall-HomeVault.exe`). The uninstaller removes `HomeVault.exe` and its shortcuts, while **strictly preserving your dedicated storage folder and all stored files**.

---

## 8. Manual Verification Checklist (Target Hardware & Cross-Device)

The automated test suite verifies backend logic, security boundaries, and binary packaging on the development machine (`Windows 10 Home Single Language x64, Build 19045`). Complete the manual checks below on your target hardware before treating deployment as verified:

- [ ] **Pending (Manual - Old Laptop Install)**: Copy `HomeVault-Setup-v0.1.0-amd64.exe` to the old laptop, verify its SHA-256 hash matches `SHA256SUMS.txt`, and run the installer without any terminal or developer tools.
- [ ] **Pending (Manual - Old Laptop Setup & Localhost Slice)**: Launch HomeVault from the Desktop or Start Menu shortcut, verify selecting `Documents` or `C:\` is blocked, select a dedicated folder (e.g., `C:\HomeVault_Storage` or `D:\HomeVault_Storage`), create the owner password, start the server on `127.0.0.1`, upload a test file, and download it.
- [ ] **Pending (Manual - Cross-Device Home Wi-Fi Access)**: Toggle **Allow Trusted Home Network (LAN) Access** in the desktop app, open the displayed `http://192.168.x.x:8420` address on a second device (phone or second laptop) on the same Wi-Fi, sign in with the owner password, upload a file, verify duplicate upload is rejected with a clear message, and download the file.
- [ ] **Pending (Manual - Upgrade / Uninstall Data Preservation)**: Run the uninstaller (or re-run the installer) on the old laptop and confirm that all uploaded files in the dedicated storage folder remain intact.
