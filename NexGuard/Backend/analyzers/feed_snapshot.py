"""Read a bounded, operator-generated index of licensed URL feed fingerprints."""
import hashlib
import json
import os
import time

PATH = os.environ.get('NEXGUARD_FEED_SNAPSHOT', os.path.join(
    os.path.dirname(os.path.dirname(__file__)), 'feeds', 'hosted_snapshot.json'))
MAX_BYTES = 3_000_000
MAX_AGE_SECONDS = 7 * 86400
SOURCES = {'urlhaus', 'phishtank', 'openphish', 'phishing_database'}
_cached = (None, None)


def fingerprint(normalized_url):
    return hashlib.sha256(normalized_url.encode('utf-8')).hexdigest()


def load():
    global _cached
    try:
        stat = os.stat(PATH)
        stamp = (PATH, stat.st_mtime_ns, stat.st_size)
        if stat.st_size > MAX_BYTES:
            return None
        if _cached[0] != stamp:
            with open(PATH, 'rb') as handle:
                raw = handle.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                return None
            data = json.loads(raw)
            if not isinstance(data, dict) or data.get('version') != 1:
                return None
            entries = data.get('sources')
            if not isinstance(entries, dict) or not entries or not set(entries).issubset(SOURCES):
                return None
            clean = {}
            for name, entry in entries.items():
                if not isinstance(entry, dict) or not isinstance(entry.get('hashes'), list):
                    return None
                hashes = entry['hashes']
                if len(hashes) > 40000 or any(not isinstance(h, str) or len(h) != 64 or
                        any(c not in '0123456789abcdef' for c in h) for h in hashes):
                    return None
                clean[name] = (float(entry['fetched_at']), frozenset(hashes))
            _cached = (stamp, clean)
        now = time.time()
        # Stale or future-dated snapshots do not establish current coverage.
        return {name: hashes for name, (fetched, hashes) in _cached[1].items()
                if 0 <= now - fetched <= MAX_AGE_SECONDS} or None
    except (OSError, ValueError, TypeError, KeyError):
        return None


def match(normalized_url):
    digest = fingerprint(normalized_url)
    return [name for name, hashes in (load() or {}).items() if digest in hashes]


def oldest_fetched_at():
    active = load()
    return min((_cached[1][name][0] for name in active), default=None) if active else None
