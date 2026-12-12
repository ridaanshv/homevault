Home Vault Explorer Connector
=============================

Adds "Home Vault" directly into the Windows File Explorer sidebar
(next to iCloud Drive and OneDrive, above This PC) and Open/Save As dialogs
without requiring Administrator privileges on client PCs.

Quick Setup (Windows 10 / 11)
-----------------------------
1. Right-click "HomeVault-Explorer-Connector.zip" -> Properties -> check
   "Unblock" (if shown) -> click Apply / OK. (Prevents Windows SmartScreen /
   Mark-of-the-Web prompts.)
2. Extract all files from the ZIP archive into a temporary folder.
3. Double-click "Install-HomeVault-Explorer.bat".
   - If connecting from a remote Tailscale PC and prompted for credentials,
     sign in with username: YOUR-PC\HomeVaultSMB (and the SMB password set
     via setup-host-smb.ps1 on the host PC).

What It Does
------------
- On the host PC: Pins Home Vault directly to C:\HomeVaultMount
  (containing live NTFS junctions to your shared STORAGE_ROOTS folders).
- On remote Tailscale PCs: Checks Tailscale reachability on TCP 445 and maps
  the first free drive letter (preferring V:, then W:-Z:, then descending)
  persistently to \\your-host.ts.net\HomeVault, pinning Home Vault
  to that drive.
- Copies homevault.ico to %LOCALAPPDATA%\HomeVault\homevault.ico so you can
  safely delete the extracted folder afterward.
- Keeps your Windows Desktop clean (sidebar and Open/Save dialogs only).

Uninstall
---------
Double-click "Uninstall-HomeVault-Explorer.bat" at any time to cleanly remove
the sidebar entry, icon cache, and whichever drive letter is mapped to the
Home Vault SMB share.
