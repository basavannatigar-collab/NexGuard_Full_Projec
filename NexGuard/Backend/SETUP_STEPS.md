# NexGuard - how to run (Windows, VS Code)

Folder layout:  NexGuard\Backend  +  NexGuard\Frontend   (the backend serves the frontend)

## One-time setup
1. Python 3.12 (python.org). Python 3.14 cannot install yara-python.
2. VS Code terminal opened in the Backend folder:
   py -3.12 -m venv venv
   venv\Scripts\activate
   pip install -r requirements.txt
   python test_backend.py      (must end with ALL GOOD)
   python test_improvements.py (must end with OK)
   python -m unittest test_feeds (all feed parsing tests pass without network)
   python test_url_matrix.py (writes the offline scanner audit report)
   python feeds\update_feeds.py

## Every day
Recommended: run `..\start_nexguard.bat` from `Backend` (or `.\start_nexguard.bat` from `NexGuard`) to start the server.

Manual terminals:
Terminal (Backend folder):  venv\Scripts\activate   then   python main.py
Browser:  http://127.0.0.1:8000     (Ctrl+F5 after changing frontend files)

## Check
http://127.0.0.1:8000/api/health  -> YARA, APK, QR and reputation-provider availability; yara_error null when ready

## Connect Gmail so OTP email can send

The sender is `nexguardworkspace@gmail.com`. NexGuard logs in to Gmail SMTP with an App Password stored only in `Backend/.env`.

1. Sign in to that Gmail account.
2. Turn on 2-Step Verification: https://myaccount.google.com/signinoptions/two-step-verification
3. Create an App Password named NexGuard: https://myaccount.google.com/apppasswords
4. In `NexGuard\Backend`, copy `.env.example` to `.env`.
5. Paste the 16-character App Password as `SMTP_APP`. Leave `SMTP_USER=nexguardworkspace@gmail.com`.
6. Restart the server. Open http://127.0.0.1:8000/api/health and check `mail.configured` is true. `mail.user` shows a masked address. The App Password never appears there.

Password reset, email-verified registration, and signed-in account deletion use this sender. Support and complaint submissions also send a plain-text copy to `SMTP_NOTIFY_TO` (default `nexguardworkspace@gmail.com`); notification failures do not undo saved submissions.

## Optional
Google Safe Browsing:  $env:GSB_API_KEY="your_key"   before   python main.py   (never put the key in code)

## Windows ACL hardening (`nexguard.db` and `.env`)
Lock local database and secret files from other Windows users on the same machine (run in `NexGuard\Backend`):
```powershell
icacls "nexguard.db" /inheritance:r /grant:r "${env:USERNAME}:(F)" "BUILTIN\Administrators:(F)" "NT AUTHORITY\SYSTEM:(F)"
if (Test-Path ".env") { icacls ".env" /inheritance:r /grant:r "${env:USERNAME}:(F)" "BUILTIN\Administrators:(F)" "NT AUTHORITY\SYSTEM:(F)" }
```
