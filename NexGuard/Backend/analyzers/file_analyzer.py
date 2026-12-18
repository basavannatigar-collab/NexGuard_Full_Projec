"""Static file inspection: SHA-256, magic-byte mismatch, double extension, bounded archive inspection, and Office macro checks."""
import gzip, hashlib, io, os, re, tarfile, time, zipfile

try:
    from oletools.olevba import VBA_Parser
    OLETOOLS_AVAILABLE = True
except ImportError:
    VBA_Parser = None
    OLETOOLS_AVAILABLE = False

MAGIC = {"PDF": b"%PDF", "ZIP": b"PK\x03\x04", "EXE": b"MZ", "PNG": b"\x89PNG", "JPG": b"\xff\xd8\xff",
         "GIF": b"GIF8", "RAR": b"Rar!", "7Z": b"7z\xbc\xaf", "ELF": b"\x7fELF", "BMP": b"BM",
         "GZ": b"\x1f\x8b", "RTF": b"{\\rtf", "OLE": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"}
EXPECTED = {"pdf": "PDF", "png": "PNG", "jpg": "JPG", "jpeg": "JPG", "gif": "GIF", "zip": "ZIP", "apk": "ZIP",
            "docx": "ZIP", "xlsx": "ZIP", "pptx": "ZIP", "docm": "ZIP", "xlsm": "ZIP", "pptm": "ZIP", "jar": "ZIP",
            "exe": "EXE", "dll": "EXE", "scr": "EXE", "rar": "RAR", "7z": "7Z", "bmp": "BMP",
            "gz": "GZ", "rtf": "RTF", "webp": "WEBP", "tar": "TAR",
            "doc": "OLE", "xls": "OLE", "ppt": "OLE", "msi": "OLE"}
DOC_THEN_PROGRAM = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp3|mp4)\.(exe|scr|bat|cmd|js|vbs|jar|msi|ps1|apk)$", re.I)

HOSTED_RUNTIME = os.environ.get("VERCEL", "").strip().lower() in ("1", "true", "yes", "on")
ARCHIVE_MAX_ENTRIES = int(os.environ.get("ARCHIVE_MAX_ENTRIES", "500" if HOSTED_RUNTIME else "2000"))
ARCHIVE_MAX_UNCOMPRESSED_BYTES = int(os.environ.get("ARCHIVE_MAX_UNCOMPRESSED_MB", "64" if HOSTED_RUNTIME else "2048")) * 1024 * 1024
ARCHIVE_MAX_RATIO = int(os.environ.get("ARCHIVE_MAX_RATIO", "50" if HOSTED_RUNTIME else "100"))
ARCHIVE_RATIO_MIN_BYTES = 10 * 1024 * 1024
ARCHIVE_MAX_DEPTH = int(os.environ.get("ARCHIVE_MAX_DEPTH", "1" if HOSTED_RUNTIME else "2"))
ARCHIVE_SCAN_SECONDS = float(os.environ.get("ARCHIVE_SCAN_SECONDS", "2.0" if HOSTED_RUNTIME else "5.0"))
ARCHIVE_NESTED_MAX_BYTES = int(os.environ.get("ARCHIVE_NESTED_MAX_MB", "4" if HOSTED_RUNTIME else "16")) * 1024 * 1024

ARCHIVE_EXT = {"zip", "jar", "tar", "gz", "rar", "7z"}
ZIP_NESTED_EXT = (".zip", ".tar", ".tgz", ".gz")
UNSUPPORTED_NESTED_EXT = (".rar", ".7z", ".iso")
ZIP_EXEC_EXT = (".exe", ".scr", ".bat", ".cmd", ".vbs", ".ps1", ".js", ".msi", ".dll", ".hta")
MACRO_TRIGGER_BYTES = (b"autoopen", b"auto_open", b"document_open", b"workbook_open", b"wscript.shell", b"powershell", b"createobject")
OFFICE_ZIP_EXT = {"docx", "xlsx", "pptx", "docm", "xlsm", "pptm"}
OFFICE_OLE_EXT = {"doc", "xls", "ppt"}


def get_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def real_type(path):
    with open(path, "rb") as f:
        head = f.read(262)
    for name, sig in MAGIC.items():
        if head.startswith(sig):
            return name
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return "WEBP"
    if head[257:262] == b"ustar":
        return "TAR"
    return None


def _archive_limits():
    return {
        "max_entries": int(os.environ.get("ARCHIVE_MAX_ENTRIES", str(ARCHIVE_MAX_ENTRIES))),
        "max_uncompressed": int(os.environ.get("ARCHIVE_MAX_UNCOMPRESSED_MB", str(ARCHIVE_MAX_UNCOMPRESSED_BYTES // (1024 * 1024)))) * 1024 * 1024,
        "max_ratio": int(os.environ.get("ARCHIVE_MAX_RATIO", str(ARCHIVE_MAX_RATIO))),
        "ratio_min_bytes": ARCHIVE_RATIO_MIN_BYTES,
        "max_depth": int(os.environ.get("ARCHIVE_MAX_DEPTH", str(ARCHIVE_MAX_DEPTH))),
        "scan_seconds": float(os.environ.get("ARCHIVE_SCAN_SECONDS", str(ARCHIVE_SCAN_SECONDS))),
        "nested_max_bytes": int(os.environ.get("ARCHIVE_NESTED_MAX_MB", str(ARCHIVE_NESTED_MAX_BYTES // (1024 * 1024)))) * 1024 * 1024,
    }


def _has_traversal(member_name):
    norm = (member_name or "").replace("\\", "/")
    return norm.startswith("/") or ".." in norm.split("/")


def _inspect_tar_stream(fileobj_or_path, ext, deadline, depth, stats, found, limits, compressed_size=0):
    """Inspect TAR/TAR.GZ headers without extracting any files to disk."""
    open_kwargs = {"name": fileobj_or_path, "mode": "r:*"} if isinstance(fileobj_or_path, str) else {"fileobj": fileobj_or_path, "mode": "r:*"}
    with tarfile.open(**open_kwargs) as tf:
        for member in tf:
            if time.monotonic() > deadline:
                stats["timed_out"] = True
                stats["stop_deep_scan"] = True
                return
            stats["entries"] += 1
            if stats["entries"] > limits["max_entries"]:
                stats["limit_exceeded"] = "entry_count"
                stats["stop_deep_scan"] = True
                return
            stats["uncompressed"] += max(0, int(member.size))
            if stats["uncompressed"] > limits["max_uncompressed"]:
                stats["limit_exceeded"] = "uncompressed_size"
                stats["stop_deep_scan"] = True
                return
            if (compressed_size > 0 and stats["uncompressed"] >= limits["ratio_min_bytes"]
                    and (stats["uncompressed"] / compressed_size) > limits["max_ratio"]):
                stats["high_ratio"] = True
                stats["stop_deep_scan"] = True
                return
            if _has_traversal(member.name):
                stats["traversal"] = True
            low = (member.name or "").lower()
            if low.endswith(ZIP_EXEC_EXT):
                stats["execs"].append(os.path.basename(member.name)[:60])
            if low.endswith(UNSUPPORTED_NESTED_EXT):
                stats["unsupported_nested"].append(os.path.basename(member.name)[:60])
            if member.isfile() and low.endswith(ZIP_NESTED_EXT):
                if depth >= limits["max_depth"]:
                    stats["depth_exceeded"] = True
                    stats["stop_deep_scan"] = True
                    return
                if member.size <= limits["nested_max_bytes"]:
                    extracted = tf.extractfile(member)
                    if extracted is not None:
                        nested_bytes = extracted.read(limits["nested_max_bytes"] + 1)
                        if len(nested_bytes) > limits["nested_max_bytes"]:
                            stats["nested_too_large"] = True
                        else:
                            nested_ext = os.path.splitext(low)[1].lstrip(".")
                            _dispatch_nested_bytes(nested_bytes, nested_ext, deadline, depth + 1, stats, found, limits)
                            if stats["stop_deep_scan"]:
                                return
                else:
                    stats["nested_too_large"] = True


def _inspect_zip_stream(fileobj_or_path, ext, deadline, depth, stats, found, limits, compressed_size=0):
    """Inspect ZIP/OOXML/APK headers in-memory without extracting files to disk."""
    with zipfile.ZipFile(fileobj_or_path, "r") as zf:
        infos = zf.infolist()
        for info in infos:
            if time.monotonic() > deadline:
                stats["timed_out"] = True
                stats["stop_deep_scan"] = True
                return
            stats["entries"] += 1
            if stats["entries"] > limits["max_entries"]:
                stats["limit_exceeded"] = "entry_count"
                stats["stop_deep_scan"] = True
                return
            stats["uncompressed"] += max(0, int(info.file_size))
            if stats["uncompressed"] > limits["max_uncompressed"]:
                stats["limit_exceeded"] = "uncompressed_size"
                stats["stop_deep_scan"] = True
                return
            if ((info.compress_size > 0 and info.file_size >= limits["ratio_min_bytes"]
                    and (info.file_size / info.compress_size) > limits["max_ratio"])
                    or (compressed_size > 0 and stats["uncompressed"] >= limits["ratio_min_bytes"]
                        and (stats["uncompressed"] / compressed_size) > limits["max_ratio"])):
                stats["high_ratio"] = True
                stats["stop_deep_scan"] = True
                return
                return
            if info.flag_bits & 0x1:
                stats["encrypted"] += 1
            fname = info.filename or ""
            if _has_traversal(fname):
                stats["traversal"] = True
            low = fname.lower()
            if ext in ("zip", "jar", "tar", "gz") and low.endswith(ZIP_EXEC_EXT):
                stats["execs"].append(os.path.basename(fname)[:60])
            if ext in ("zip", "jar", "tar", "gz") and low.endswith(UNSUPPORTED_NESTED_EXT):
                stats["unsupported_nested"].append(os.path.basename(fname)[:60])
            if ext in OFFICE_ZIP_EXT and low.endswith("vbaproject.bin"):
                stats["vba_members"].append((zf, info))
            if ext in ("zip", "jar", "tar", "gz") and not info.is_dir() and low.endswith(ZIP_NESTED_EXT):
                if info.flag_bits & 0x1:
                    continue
                if depth >= limits["max_depth"]:
                    stats["depth_exceeded"] = True
                    stats["stop_deep_scan"] = True
                    return
                if info.compress_size <= limits["nested_max_bytes"] and info.file_size <= limits["nested_max_bytes"]:
                    with zf.open(info.filename) as member_f:
                        raw = member_f.read(limits["nested_max_bytes"] + 1)
                    if len(raw) > limits["nested_max_bytes"]:
                        stats["nested_too_large"] = True
                    else:
                        nested_ext = os.path.splitext(low)[1].lstrip(".")
                        _dispatch_nested_bytes(raw, nested_ext, deadline, depth + 1, stats, found, limits)
                        if stats["stop_deep_scan"]:
                            return
                else:
                    stats["nested_too_large"] = True


def _dispatch_nested_bytes(raw, nested_ext, deadline, depth, stats, found, limits):
    buf = io.BytesIO(raw)
    try:
        if nested_ext == "zip":
            _inspect_zip_stream(buf, "zip", deadline, depth, stats, found, limits, compressed_size=len(raw))
        else:
            _inspect_tar_stream(buf, nested_ext, deadline, depth, stats, found, limits, compressed_size=len(raw))
    except Exception:
        stats["nested_unreadable"] = True


def _inspect_archive_bounded(path, ext, kind):
    """Run bounded archive metadata inspection before deeper scanning."""
    if ext in ("rar", "7z") or kind in ("RAR", "7Z"):
        return [], {
            "status": "unavailable",
            "detail": f"Static header inspection for .{ext or kind.lower()} archives is unavailable without external unpackers.",
            "stop_deep_scan": False,
        }

    is_zip = (kind == "ZIP") or (kind is None and (ext in ("zip", "jar", "apk") or ext in OFFICE_ZIP_EXT))
    is_tar_or_gz = kind in ("TAR", "GZ") or (kind is None and ext in ("tar", "gz"))
    if not is_zip and not is_tar_or_gz:
        return [], {"status": "not_applicable", "detail": None, "stop_deep_scan": False}

    limits = _archive_limits()
    stats = {
        "entries": 0, "uncompressed": 0, "encrypted": 0, "traversal": False,
        "high_ratio": False, "limit_exceeded": None, "depth_exceeded": False,
        "timed_out": False, "stop_deep_scan": False, "nested_too_large": False,
        "nested_unreadable": False, "execs": [], "unsupported_nested": [], "vba_members": [],
    }
    found = []
    deadline = time.monotonic() + limits["scan_seconds"]
    try:
        outer_size = os.path.getsize(path)
    except OSError:
        outer_size = 0

    try:
        if is_zip:
            _inspect_zip_stream(path, ext, deadline, 1, stats, found, limits, compressed_size=outer_size)
        else:
            try:
                _inspect_tar_stream(path, ext, deadline, 1, stats, found, limits, compressed_size=outer_size)
            except tarfile.ReadError:
                # Plain single-file .gz (not a tar archive): verify bounded header only
                if ext == "gz" or kind == "GZ":
                    with gzip.GzipFile(path, "rb") as gz:
                        chunk = gz.read(1024 * 64)
                        stats["entries"] = 1
                        stats["uncompressed"] = len(chunk)
                else:
                    raise
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError):
        found.append({
            "type": "suspicious_archive", "severity": "medium",
            "title": "Malformed or unreadable archive structure",
            "evidence": f"The .{ext} container could not be parsed cleanly without extraction.",
        })
        return found, {
            "status": "failed",
            "detail": f"Could not parse .{ext} archive structure; treat malformed containers cautiously.",
            "stop_deep_scan": False,
        }

    if stats["timed_out"]:
        found.append({
            "type": "suspicious_archive", "severity": "medium",
            "title": "Archive inspection exceeded time limit",
            "evidence": f"Header inspection stopped after {limits['scan_seconds']:g}s; deeper file scanning was skipped.",
        })
        return found, {
            "status": "timed_out",
            "detail": f"Stopped after {limits['scan_seconds']:g}s limit; deeper scanning was skipped.",
            "stop_deep_scan": True,
        }

    if stats["limit_exceeded"] == "entry_count":
        found.append({
            "type": "suspicious_archive", "severity": "high",
            "title": "Excessive archive entry count",
            "evidence": f"Archive exceeded {limits['max_entries']} entries; deeper scanning was skipped to prevent resource exhaustion.",
        })
    if stats["limit_exceeded"] == "uncompressed_size" or stats["high_ratio"]:
        found.append({
            "type": "suspicious_archive", "severity": "high",
            "title": "Archive decompression size or ratio warning",
            "evidence": "Declared uncompressed size or compression ratio exceeds safe limits (zip-bomb indicator); deeper scanning was skipped.",
        })
    if stats["depth_exceeded"]:
        found.append({
            "type": "suspicious_archive", "severity": "high",
            "title": "Archive nesting depth exceeded",
            "evidence": f"Nested archives exceed maximum depth ({limits['max_depth']}); deeper scanning was skipped.",
        })
    if stats["traversal"]:
        found.append({
            "type": "suspicious_archive", "severity": "high",
            "title": "Archive path-traversal entry detected",
            "evidence": "An archive entry contains '..' or an absolute path that could escape extraction folders.",
        })
    if stats["encrypted"]:
        found.append({
            "type": "suspicious_archive", "severity": "medium",
            "title": "Encrypted archive entries",
            "evidence": f"{stats['encrypted']} entry(ies) are password-protected and cannot be inspected statically.",
        })
    if stats["execs"]:
        found.append({
            "type": "suspicious_archive", "severity": "medium",
            "title": "Archive contains executable or script files",
            "evidence": "Found runnable member(s): " + ", ".join(stats["execs"][:4]),
        })
    if stats["unsupported_nested"] or stats["nested_too_large"]:
        found.append({
            "type": "suspicious_archive", "severity": "medium",
            "title": "Uninspected nested archive inside container",
            "evidence": "A nested archive was oversized or in an unsupported format (.rar/.7z/.iso) for in-memory inspection.",
        })
    if stats["nested_unreadable"]:
        found.append({
            "type": "suspicious_archive", "severity": "medium",
            "title": "Unreadable nested archive inside container",
            "evidence": "A nested archive inside this container was malformed or unreadable.",
        })

    # Inspect OOXML vbaProject.bin in-memory while zip is closed later: store bytes flag in stats
    vba_auto_exec = False
    if stats["vba_members"]:
        try:
            with zipfile.ZipFile(path, "r") as zf:
                for _, info in stats["vba_members"][:2]:
                    if info.file_size <= 2 * 1024 * 1024:
                        with zf.open(info.filename) as vba_f:
                            raw = vba_f.read(2 * 1024 * 1024 + 1).lower()
                        if len(raw) <= 2 * 1024 * 1024 and any(tok in raw for tok in MACRO_TRIGGER_BYTES):
                            vba_auto_exec = True
                            break
        except Exception:
            pass
    stats["has_vba"] = bool(stats["vba_members"])
    stats["vba_auto_exec"] = vba_auto_exec

    if found:
        detail = f"Inspected {stats['entries']} entry(ies) in-memory without disk extraction and flagged {len(found)} warning(s)."
        if stats["stop_deep_scan"]:
            detail += " Deeper scanning was skipped due to archive safety limits."
        return found, {"status": "warning_found", "detail": detail, "stop_deep_scan": stats["stop_deep_scan"], "stats": stats}

    return [], {
        "status": "completed",
        "detail": f"Inspected {stats['entries']} entry(ies) within depth {limits['max_depth']}, size, and time bounds without extraction.",
        "stop_deep_scan": False,
        "stats": stats,
    }


def _inspect_office_macros(path, ext, archive_info):
    """Run static Office macro inspection; never execute macros or launch Office."""
    is_ooxml = ext in OFFICE_ZIP_EXT
    is_legacy = ext in OFFICE_OLE_EXT or ext == "rtf"
    if not is_ooxml and not is_legacy:
        return [], {"status": "not_applicable", "detail": None}

    if OLETOOLS_AVAILABLE:
        try:
            parser = VBA_Parser(path)
            try:
                if parser.detect_vba_macros():
                    suspicious = [kw for kw, _ in (parser.analyze_macros() or []) if kw in ("AutoExec", "Suspicious")]
                    ind = {
                        "type": "office_macro",
                        "severity": "high" if suspicious else "medium",
                        "title": "Office document contains VBA macros",
                        "evidence": "Static parser (oletools) detected VBA macros" + (f" ({', '.join(sorted(set(suspicious)))})" if suspicious else "") + ".",
                    }
                    return [ind], {"status": "warning_found", "detail": ind["evidence"]}
                return [], {"status": "completed", "detail": "Static parser (oletools) found no VBA macros."}
            finally:
                parser.close()
        except Exception as e:
            return [], {"status": "failed", "detail": f"Office macro parser failed to inspect this document: {str(e)[:120]}"}

    if is_ooxml:
        arch_status = archive_info.get("status")
        if arch_status == "failed":
            return [], {"status": "failed", "detail": "OOXML container could not be parsed for macro storage."}
        if arch_status == "timed_out":
            return [], {"status": "timed_out", "detail": "OOXML macro inspection stopped because archive inspection timed out."}
        stats = archive_info.get("stats") or {}
        if stats.get("has_vba"):
            auto_exec = bool(stats.get("vba_auto_exec"))
            ind = {
                "type": "office_macro",
                "severity": "high" if auto_exec else "medium",
                "title": "Office document contains VBA macros" + (" with auto-exec triggers" if auto_exec else ""),
                "evidence": "Found embedded vbaProject.bin macro storage in OOXML package (oletools not installed for full VBA decompilation).",
            }
            return [ind], {"status": "warning_found", "detail": ind["evidence"]}
        if archive_info.get("stop_deep_scan"):
            return [], {"status": "not_run", "detail": "OOXML macro inspection stopped early due to archive safety limits."}
        return [], {"status": "completed", "detail": "No vbaProject.bin macro storage found in OOXML package (oletools not installed for legacy/XLM parsing)."}

    # Legacy OLE2 (.doc/.xls/.ppt) or .rtf without oletools cannot be reliably parsed statically
    return [], {
        "status": "unavailable",
        "detail": f"Static macro parser (oletools) is not installed; .{ext} macro inspection could not run.",
    }


def analyze_file(path, original_name=None, sha256=None):
    name = original_name or os.path.basename(path)
    ext = os.path.splitext(name)[1].lstrip(".").lower()
    kind, want, found = real_type(path), EXPECTED.get(ext), []
    if want and kind and kind != want:
        found.append({"type": "extension_mismatch", "severity": "high", "title": "File type does not match its name",
                      "evidence": f"The name says .{ext}, but the contents look like {kind}."})
    if DOC_THEN_PROGRAM.search(name):
        found.append({"type": "extension_mismatch", "severity": "high", "title": "Double extension",
                      "evidence": "A document-like name that really ends as a program (for example invoice.pdf.exe)."})

    archive_findings, archive_info = _inspect_archive_bounded(path, ext, kind)
    found.extend(archive_findings)
    macro_findings, macro_info = _inspect_office_macros(path, ext, archive_info)
    found.extend(macro_findings)

    return {
        "sha256": sha256 or get_sha256(path),
        "real_type": kind,
        "indicators": found,
        "error": None,
        "archive": {k: v for k, v in archive_info.items() if k != "stats"},
        "macro": macro_info,
    }
