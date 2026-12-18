"""Keep tests away from deployment credentials and persistent databases."""
import atexit
import os
import tempfile
from pathlib import Path

_temporary = tempfile.TemporaryDirectory(prefix="nexguard-offline-tests-")
atexit.register(_temporary.cleanup)
_root = Path(_temporary.name)

# Empty values also prevent Backend/.env from restoring live credentials.
for _key in (
    "DATABASE_URL", "VERCEL", "EMAIL_PROVIDER", "SMTP_USER", "SMTP_APP",
    "BREVO_API_KEY", "RESEND_API_KEY", "METADEFENDER_API_KEY",
    "GSB_API_KEY", "GOOGLE_WEB_RISK_API_KEY", "PHISHTANK_API_KEY",
    "MALWAREBAZAAR_AUTH_KEY", "ABUSECH_AUTH_KEY", "VIRUSTOTAL_API_KEY",
    "OTX_API_KEY", "ABUSEIPDB_API_KEY", "URLSCAN_API_KEY",
    "HYBRID_ANALYSIS_API_KEY", "NEXGUARD_ADMIN_TOKEN",
):
    os.environ[_key] = ""
os.environ["NEXGUARD_DB"] = str(_root / "test.sqlite3")
os.environ["NEXGUARD_BLOCKLIST"] = str(_root / "blocklist.txt")
os.environ["NEXGUARD_FEED_SNAPSHOT"] = str(_root / "missing-snapshot.json")
os.environ["NEXGUARD_DEPLOYMENT_MODE"] = "local_backend"
os.environ["NEXGUARD_PERSISTENCE_MODE"] = "sqlite_local"
