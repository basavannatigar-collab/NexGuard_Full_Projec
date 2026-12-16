"""ClamAV bridge (FAST path = clamd daemon, fallback = clamscan.exe).

clamscan.exe reloads the whole virus database on EVERY scan (10-60 s). clamd keeps it in memory, so a scan
takes well under a second for normal files. Start clamd once; this module finds it automatically.
Env vars (all optional): CLAMD_HOST, CLAMD_PORT (default 127.0.0.1:3310), CLAMD_SOCKET (unix socket path),
CLAMSCAN_PATH, CLAM_TIMEOUT (seconds, default 300).
"""
import os, shutil, socket, struct, subprocess

CLAMD_HOST = os.environ.get("CLAMD_HOST", "127.0.0.1")
CLAMD_PORT = int(os.environ.get("CLAMD_PORT", "3310"))
CLAMD_SOCKET = os.environ.get("CLAMD_SOCKET", "")
TIMEOUT = int(os.environ.get("CLAM_TIMEOUT", "300"))


def _find_clamscan():
    p = os.environ.get("CLAMSCAN_PATH") or shutil.which("clamscan")
    if p:
        return p
    for c in (r"C:\Program Files\ClamAV\clamscan.exe", r"C:\ClamAV\clamscan.exe",
              r"C:\Program Files (x86)\ClamAV\clamscan.exe"):
        if os.path.exists(c):
            return c
    return None


CLAMSCAN = _find_clamscan()


def _connect(timeout, connect_timeout=3):
    if CLAMD_SOCKET and hasattr(socket, "AF_UNIX"):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(CLAMD_SOCKET)
        return s
    s = socket.create_connection((CLAMD_HOST, CLAMD_PORT), timeout=connect_timeout)
    s.settimeout(timeout)
    return s


def _read_reply(s):
    data = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
        if data.endswith(b"\0") or data.endswith(b"\n"):
            break
    return data.rstrip(b"\0\n").decode("utf-8", "replace").strip()


def _command(cmd, timeout=5, connect_timeout=3):
    s = _connect(timeout, connect_timeout=connect_timeout)
    try:
        s.sendall(b"z" + cmd + b"\0")
        return _read_reply(s)
    finally:
        s.close()


def clamd_up():
    try:
        return _command(b"PING", timeout=0.5, connect_timeout=0.5) == "PONG"
    except Exception:
        return False


def _instream(path):
    s = _connect(TIMEOUT)
    try:
        s.sendall(b"zINSTREAM\0")
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                s.sendall(struct.pack("!I", len(chunk)) + chunk)
        s.sendall(struct.pack("!I", 0))
        return _read_reply(s)
    finally:
        s.close()


def _clamd_scan(path):
    reply = _command(b"SCAN " + os.path.abspath(path).encode("utf-8"), TIMEOUT)   # clamd reads the file itself
    if reply.endswith("ERROR"):                    # e.g. clamd cannot read that folder -> stream the bytes instead
        reply = _instream(path)
    return reply


def status():
    d = clamd_up()
    return {"clamd": d, "clamscan": CLAMSCAN, "mode": "clamd" if d else ("clamscan" if CLAMSCAN else "off")}


def _result(reply):
    if reply.endswith("OK"):
        return {"indicators": [], "error": None, "ran": True, "engine_status": "completed"}
    if reply.endswith("FOUND"):
        sig = reply.rsplit(":", 1)[-1].replace("FOUND", "").strip()
        return {"indicators": [{"type": "clamav_detection", "severity": "high",
                                "title": "ClamAV found a known threat", "evidence": f"Signature: {sig}"}],
                "error": None, "ran": True, "engine_status": "completed"}
    return {"indicators": [], "error": f"ClamAV problem: {reply[:200] or 'empty reply'}", "ran": False, "engine_status": "failed"}


def clam_scan(path):
    """Returns indicators + 'ran' (True only when ClamAV really finished and gave an answer)."""
    try:
        if clamd_up():
            return _result(_clamd_scan(path))
    except (socket.timeout, TimeoutError) as e:
        err = f"clamd timed out: {e}"
        if not CLAMSCAN:
            return {"indicators": [], "error": err, "ran": False, "engine_status": "timed_out", "timed_out": True}
    except Exception as e:
        err = f"clamd failed: {e}"
        if not CLAMSCAN:
            return {"indicators": [], "error": err, "ran": False, "engine_status": "failed"}
    if not CLAMSCAN:
        return {"indicators": [], "error": None, "ran": False, "engine_status": "unavailable"}
    try:
        r = subprocess.run([CLAMSCAN, "--no-summary", path], capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return {"indicators": [], "error": "ClamAV scan timed out.", "ran": False, "engine_status": "timed_out", "timed_out": True}
    except Exception as e:
        return {"indicators": [], "error": f"ClamAV failed: {e}", "ran": False, "engine_status": "failed"}
    if r.returncode == 0:
        return {"indicators": [], "error": None, "ran": True, "engine_status": "completed"}
    if r.returncode == 1:
        return _result(r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "FOUND")
    return {"indicators": [], "error": "ClamAV problem: " + (r.stderr.strip()[:200] or "unknown (is the virus database installed?)"),
            "ran": False, "engine_status": "failed"}
