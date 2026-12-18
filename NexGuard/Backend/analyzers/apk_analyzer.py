"""APK manifest permissions, metadata, and signing certificate fingerprint. APKs are only read, never installed or run."""
import hashlib
import struct
import xml.etree.ElementTree as ET
import zipfile
from .apk_manifest import read_manifest
from .apk_signing import signing_fingerprints

try:
    try:
        from androguard.core.apk import APK
    except ImportError:
        from androguard.core.bytecodes.apk import APK
    AVAILABLE = True
except Exception:
    AVAILABLE = False

try:
    from cryptography import x509
    X509_AVAILABLE = True
except Exception:
    x509 = None
    X509_AVAILABLE = False

SENSITIVE = {
    "android.permission.CAMERA": ("medium", "Can use the camera"),
    "android.permission.RECORD_AUDIO": ("medium", "Can record sound with the microphone"),
    "android.permission.READ_SMS": ("medium", "Can read your text messages"),
    "android.permission.SEND_SMS": ("medium", "Can send text messages (may cost money)"),
    "android.permission.RECEIVE_SMS": ("high", "Can intercept incoming SMS messages"),
    "android.permission.READ_CONTACTS": ("medium", "Can read your contacts"),
    "android.permission.READ_CALL_LOG": ("medium", "Can read call history"),
    "android.permission.ACCESS_FINE_LOCATION": ("medium", "Can know your exact location"),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("high", "Can request installation of other apps"),
    "android.permission.SYSTEM_ALERT_WINDOW": ("high", "Can draw overlays on top of other apps"),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("high", "Requests Accessibility Service control"),
    "android.permission.WRITE_SETTINGS": ("medium", "Can modify system settings"),
}


def _cert_info(package):
    """Extract signing certificate SHA-256 fingerprint without trusting publisher identity."""
    der_list = []
    for getter in ("get_certificates_der_v3", "get_certificates_der_v2", "get_certificates"):
        fn = getattr(package, getter, None)
        if not fn:
            continue
        try:
            items = fn() or []
            for item in items:
                if isinstance(item, (bytes, bytearray)) and item:
                    der_list.append(bytes(item))
                elif hasattr(item, "dump"):
                    der_list.append(item.dump())
            if der_list:
                break
        except Exception:
            continue
    if not der_list:
        return None, None, False
    cert_sha = hashlib.sha256(der_list[0]).hexdigest()
    subject = None
    is_debug = False
    if X509_AVAILABLE:
        try:
            cert = x509.load_der_x509_certificate(der_list[0])
            subject = cert.subject.rfc4514_string()[:200]
            if "android debug" in subject.lower():
                is_debug = True
        except Exception:
            pass
    return cert_sha, subject, is_debug


ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _manifest_signals(package):
    counts = {
        "manifest_parsed": False,
        "debuggable": False,
        "exported_activities": 0,
        "exported_services": 0,
        "exported_receivers": 0,
        "exported_providers": 0,
        "exported_total": 0,
    }
    try:
        root = package.get_android_manifest_xml()
    except Exception:
        return counts
    if root is None:
        return counts

    counts["manifest_parsed"] = True
    app = root.find("application")
    if app is None:
        return counts

    counts["debuggable"] = (app.get(f"{ANDROID_NS}debuggable") or "").strip().lower() == "true"
    tag_map = {
        "activity": "exported_activities",
        "activity-alias": "exported_activities",
        "service": "exported_services",
        "receiver": "exported_receivers",
        "provider": "exported_providers",
    }
    for tag, key in tag_map.items():
        for elem in app.findall(tag):
            exported_attr = elem.get(f"{ANDROID_NS}exported")
            has_intent = elem.find("intent-filter") is not None
            is_exported = (
                exported_attr.strip().lower() == "true"
                if exported_attr is not None
                else has_intent
            )
            if is_exported:
                counts[key] += 1
    counts["exported_total"] = (
        counts["exported_activities"]
        + counts["exported_services"]
        + counts["exported_receivers"]
        + counts["exported_providers"]
    )
    return counts


def apk_analyze_basic(path):
    """Hosted inspection uses bounded stdlib parsing and never installs an APK."""
    try:
        metadata, perms = read_manifest(path)
        with zipfile.ZipFile(path) as archive:
            metadata["v1_signature_block_present"] = any(
                i.filename.upper().startswith("META-INF/") and
                i.filename.upper().endswith((".RSA", ".DSA", ".EC"))
                for i in archive.infolist()
            )
        signing = signing_fingerprints(path)
        if signing:
            metadata["cert_sha256"] = ", ".join(signing["sha256"])
            metadata["cert_signature_scheme"] = signing["scheme"]
        else:
            metadata["cert_sha256"] = "Unavailable (signature not verified)"
        indicators = []
        for permission in perms:
            if permission in SENSITIVE:
                severity, title = SENSITIVE[permission]
                indicators.append({"type": "apk_risk" if severity == "high" else "sensitive_permissions",
                                   "severity": severity, "title": title,
                                   "evidence": f"{permission} (static permission signal)."})
        if metadata["debuggable"]:
            indicators.append({"type": "apk_risk", "severity": "medium", "title": "APK is marked debuggable",
                               "evidence": "Manifest declares android:debuggable=true."})
        return {"indicators": indicators, "metadata": metadata, "error": None}
    except (ValueError, OSError, zipfile.BadZipFile, UnicodeError, OverflowError, struct.error, ET.ParseError):
        return {"indicators": [], "metadata": None, "error": "APK manifest could not be read within safety limits."}


def apk_analyze(path):
    if not AVAILABLE:
        return {"indicators": [], "metadata": None, "error": None}
    try:
        package = APK(path)
        perms = package.get_permissions() or []

        def safe_value(value):
            if value is None:
                return "Unknown"
            if isinstance(value, bytes):
                value = value.decode("utf-8", errors="replace")
            return str(value).strip()[:300] or "Unknown"

        cert_sha, cert_subject, is_debug_cert = _cert_info(package)
        manifest_info = _manifest_signals(package)
        metadata = {
            "package_name": safe_value(package.get_package()),
            "app_name": safe_value(package.get_app_name()),
            "version_name": safe_value(package.get_androidversion_name()),
            "version_code": safe_value(package.get_androidversion_code()),
            "min_sdk": safe_value(package.get_min_sdk_version()),
            "target_sdk": safe_value(package.get_target_sdk_version()),
            "requested_permissions": len(perms),
            "cert_sha256": cert_sha or "Not present / unreadable",
            "cert_subject": cert_subject or "Unavailable",
            **manifest_info,
        }
    except Exception as e:
        return {"indicators": [], "metadata": None, "error": f"Could not read APK: {e}"}

    indicators = []
    for p in perms:
        if p in SENSITIVE:
            sev, title = SENSITIVE[p]
            typ = "apk_risk" if sev == "high" else "sensitive_permissions"
            indicators.append({
                "type": typ, "severity": sev, "title": title,
                "evidence": f"{p} (static permission signal; legitimate apps may also request this).",
            })
    if is_debug_cert:
        indicators.append({
            "type": "apk_risk", "severity": "medium",
            "title": "Signed with Android Debug certificate",
            "evidence": f"Certificate subject '{cert_subject}' is a static signal indicating a debug key rather than a release signing key.",
        })
    if manifest_info["debuggable"]:
        indicators.append({
            "type": "apk_risk", "severity": "medium",
            "title": "APK is marked debuggable",
            "evidence": "Manifest sets android:debuggable=true. Static signal only; debugging builds should not be distributed as release apps.",
        })
    if manifest_info["exported_providers"] > 0:
        indicators.append({
            "type": "apk_risk", "severity": "medium",
            "title": "APK exposes exported ContentProvider(s)",
            "evidence": f"{manifest_info['exported_providers']} exported provider(s) can be queried by other apps if unprotected. Static signal only; does not prove maliciousness.",
        })
    return {"indicators": indicators, "metadata": metadata, "error": None}
