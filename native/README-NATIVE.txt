FLOCK 5.0.0 - Native Rust Encrypted Folders & Vault (Win32)
===========================================================

WHAT THIS IS
  A lightweight single-executable Windows app (flock.exe) built in native Rust
  against raw Win32/COM APIs (no WebView, ~5-7 MB RAM, light liquid-glass UI).

HOW IT WORKS
  - Openable Protected Folders: Folders stay openable in Windows File Explorer
    (no ACL Access-Denied lockout), while real files inside remain AES-256-GCM
    encrypted in %LOCALAPPDATA%\FLOCK\sealed\.
  - Explorer View-Area Overlay: Opening a protected folder in Explorer covers
    ONLY Explorer's active folder pane (SHELLDLL_DefView) with an animated
    frosted glass lock screen. Tabs, toolbar, address bar, and sidebar remain
    accessible.
  - Dual Gate:
    * Main passcode: unlocks and restores that same folder right inside
      File Explorer with a configurable idle auto-lock timer (default: 15s).
    * Alternate (Decoy) passcode: leaves protected folders locked on disk and
      opens the light FLOCK app into a separate files & notes workspace.
  - System Tray Guard: Closing the main window [X] hides FLOCK to the system
    tray so background Explorer view protection remains active. Use "Quit FLOCK"
    in Settings or the tray menu to stop the guard completely.

CLI COMMANDS (use `Start-Process -Wait` or redirected Process in PowerShell)
  flock                               launch light liquid-glass GUI + tray guard
  flock --guard                       start minimized to tray (background guard)
  flock folder seal <dir> -p <pw>     encrypt folder + register view overlay
  flock folder unseal <dir> -p <pw>   decrypt folder back onto disk
  flock folder release <dir> -p <pw>  decrypt permanently and remove from FLOCK
  flock folder sync-guard -p <pw>     clear legacy deny ACLs + sync guard.idx
  flock folder status -p <pw>         show protected folders and seal state
  flock gate test -p <pw>             test MAIN / DECOY / DENIED gate routing
  flock reset-all [<dir>]             remove legacy NTFS locks & guard index
  flock selftest / version
