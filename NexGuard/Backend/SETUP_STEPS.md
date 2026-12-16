# NexGuard - how to run (Windows, VS Code)

Folder layout:  NexGuard\Backend  +  NexGuard\Frontend   (the backend serves the frontend)

## One-time setup
1. Python 3.12 (python.org). Python 3.14 cannot install yara-python.
2. ClamAV installed. In ONE admin PowerShell, run once (so admin is never needed again):
   icacls "C:\Program Files\ClamAV\database" /grant "${env:USERNAME}:(OI)(CI)M"
3. In clamd.conf: TCPSocket 3310 / TCPAddr 127.0.0.1 / MaxFileSize 700M / MaxScanSize 700M / StreamMaxLength 700M
4. VS Code terminal opened in the Backend folder:
   py -3.12 -m venv venv
   venv\Scripts\activate
   pip install -r requirements.txt
   python test_backend.py      (must end with ALL GOOD)
   python test_extra.py        (must end with ALL GOOD)
   python test_improvements.py (must end with OK)
   python feeds\update_feeds.py

## Every day
Recommended: run `..\start_nexguard.bat` from `Backend` (or `.\start_nexguard.bat` from `NexGuard`) to start ClamAV (if installed) and the server automatically.

Manual terminals:
Terminal 1:  cd "C:\Program Files\ClamAV"   then   .\clamd.exe      (keep open; run .\freshclam.exe weekly, then restart clamd)
Terminal 2 (Backend folder):  venv\Scripts\activate   then   python main.py
Browser:  http://127.0.0.1:8000     (Ctrl+F5 after changing frontend files)

## Check
http://127.0.0.1:8000/api/health  -> clamav, yara, apk_permissions, qr_decoder status; yara_error null

## Optional
Google Safe Browsing:  $env:GSB_API_KEY="your_key"   before   python main.py   (never put the key in code)
