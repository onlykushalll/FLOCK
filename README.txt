================================================================================
 FLOCK - Folder Lock
 Read this first. 5 minutes. Really.
================================================================================

WHAT THIS IS
------------
FLOCK locks folders on this PC with a real NTFS DENY rule. While a folder is
locked, nothing running under any normal account can open it - not Explorer,
not cmd, not PowerShell, not other users, not OneDrive. The folder also gets
a padlock icon in Explorer. Unlocking requires the FLOCK password.

The lock lives in the file system itself, not in some app you have to keep
running. There is NO background process. FLOCK only acts when you ask it to.

WHAT TO DO DAILY
----------------
Lock a folder:
    Right-click Start > Terminal (or PowerShell) and run:
    powershell -NoProfile -ExecutionPolicy Bypass -File "C:\PATH\TO\FLOCK\bin\flock.ps1" lock -Path "C:\path\to\folder" -Prompt

    Hmm - actually the password is only needed for UNLOCK. Locking just works.

Unlock a folder:
    powershell -NoProfile -ExecutionPolicy Bypass -File "C:\...\bin\flock.ps1" unlock -Path "C:\path\to\folder" -Prompt
    (it asks for your FLOCK password, then unlocks)

    By default the folder AUTO-RELOCKS after the configured number of minutes
    (default 15). If you want it to stay unlocked: add -Permanent.

See status:
    powershell ... -File "...\flock.ps1" status

THE EASY WAY
------------
The FLOCK Control Room web app (the page that installed this) does all of
the above with buttons. Keep using that; these commands are the manual
fallback if you ever need them.

SAFETY RAILS BUILT IN
---------------------
- FLOCK refuses to lock drive roots, C:\Windows, Program Files, your whole
  user profile, your whole Desktop, or the FLOCK folder itself.
- Locking folders inside OneDrive requires explicit acknowledgment (see
  SECURITY-NOTES.txt for why).
- Every lock/unlock attempt - including FAILED password attempts - is
  recorded in logs\audit.jsonl.
- A full DACL backup of each vault is saved before first lock; the
  "repair" command restores it.
- Uninstall refuses to run while any vault is still locked.

RECOVERY - IF SOMETHING GOES WRONG
----------------------------------
If a folder is stuck locked (should not happen, but):
    powershell ... -File "...\flock.ps1" unlock -Path "C:\stuck\folder" -Prompt
If the password is lost:
    You are the OWNER of the folder. As owner you can always fix the ACL:
      icacls "C:\stuck\folder" /remove:d *S-1-1-0
    (This is by design - see SECURITY-NOTES.txt. It is also exactly why
     FLOCK is honest about being a privacy gate, not a vault.)
Repair from DACL backup:
    powershell ... -File "...\flock.ps1" repair -Path "C:\stuck\folder"

FILES
-----
  bin\flock.ps1        the agent (everything happens here)
  assets\lock.ico      padlock icon shown on locked folders
  config\              config, vault registry, DACL backups, integrity manifest
  logs\audit.jsonl     append-only audit trail
  uninstall.ps1        removes config/logs/tasks (unlocks everything first)

FLOCK is free to use and modify. Read SECURITY-NOTES.txt before trusting it
with anything important.
