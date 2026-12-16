"""YARA bridge. Needs `pip install yara-python` and rules.yar next to main.py. Rules are compiled ONCE at start."""
import os
ERROR = None
_RULES = None
try:
    import yara
    _PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules.yar")
    if os.path.exists(_PATH):
        _RULES = yara.compile(filepath=_PATH)
    else:
        ERROR = "rules.yar not found"
except ImportError:
    ERROR = "yara-python is not installed"
except Exception as e:                      # syntax error inside rules.yar shows up here
    ERROR = f"rules.yar could not be compiled: {e}"
AVAILABLE = _RULES is not None


def yara_scan(path):
    if not AVAILABLE:
        return {"indicators": [], "error": None, "ran": False, "engine_status": "unavailable"}
    try:
        hits = _RULES.match(path, timeout=60)
    except Exception as e:
        timed_out = "timeout" in str(e).lower()
        return {"indicators": [], "error": "YARA scan timed out." if timed_out else f"YARA failed: {e}",
                "ran": False, "engine_status": "timed_out" if timed_out else "failed", "timed_out": timed_out}
    return {"indicators": [{"type": "yara_match", "severity": "medium", "title": f"Rule matched: {m.rule}",
                            "evidence": m.meta.get("description", "")} for m in hits],
            "error": None, "ran": True, "engine_status": "completed"}
