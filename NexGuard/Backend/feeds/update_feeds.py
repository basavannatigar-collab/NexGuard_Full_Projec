"""Refresh NexGuard's local URL blocklist from public threat feeds.

Run from Backend with: python feeds/update_feeds.py
URLhaus is optional and requires a free abuse.ch Auth-Key in ABUSECH_AUTH_KEY.
Submitted NexGuard URLs are never sent by this updater; it only downloads feeds.
"""
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "blocklist.txt")
ABUSECH_AUTH_KEY = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
PHISHTANK_API_KEY = os.environ.get("PHISHTANK_API_KEY", "").strip()
MAX_FEED_BYTES = 100 * 1024 * 1024
MAX_URLHAUS_BYTES = 8 * 1024 * 1024
PHISHING_DATABASE_URL = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt"
FEEDS = {
    "OpenPhish (phishing)": "https://openphish.com/feed.txt",
    "Phishing.Database (phishing)": PHISHING_DATABASE_URL,
}
URLHAUS_RECENT_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"


def _read_bounded(response, limit):
    chunks, total = [], 0
    while True:
        chunk = response.read(min(64 * 1024, limit + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ValueError("feed response exceeded the configured size limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _fetch_text_feed(name, url, opener=urllib.request.urlopen):
    req = urllib.request.Request(url, headers={"User-Agent": "NexGuard-student-project/1.0"})
    with opener(req, timeout=30) as response:
        raw = _read_bounded(response, MAX_FEED_BYTES)
    return {line.strip() for line in raw.decode("utf-8", "ignore").splitlines()
            if line.strip().lower().startswith(("http://", "https://"))}


def _fetch_urlhaus(auth_key, opener=urllib.request.urlopen):
    if not auth_key:
        raise RuntimeError("no ABUSECH_AUTH_KEY configured")
    req = urllib.request.Request(
        URLHAUS_RECENT_URL,
        headers={"User-Agent": "NexGuard-student-project/1.0", "Auth-Key": auth_key},
    )
    with opener(req, timeout=30) as response:
        payload = json.loads(_read_bounded(response, MAX_URLHAUS_BYTES).decode("utf-8"))
    if not isinstance(payload, dict) or payload.get("query_status") not in ("ok", "no_results"):
        raise ValueError("URLhaus returned an unexpected response")
    records = payload.get("urls", [])
    if not isinstance(records, list):
        raise ValueError("URLhaus returned an invalid URL list")
    return {record["url"].strip() for record in records
            if isinstance(record, dict) and isinstance(record.get("url"), str)
            and record["url"].strip().lower().startswith(("http://", "https://"))}


def _fetch_phishtank(key, opener=urllib.request.urlopen):
    from urllib.parse import quote
    url = "https://data.phishtank.com/data/" + quote(key, safe="") + "/online-valid.json"
    req = urllib.request.Request(url, headers={"User-Agent": "NexGuard-feed-updater/1.0"})
    with opener(req, timeout=30) as response:
        records = json.loads(_read_bounded(response, MAX_FEED_BYTES).decode("utf-8"))
    if not isinstance(records, list):
        raise ValueError("Invalid PhishTank feed")
    return {r["url"].strip() for r in records if isinstance(r, dict) and r.get("verified") == "yes"
            and r.get("online") == "yes" and isinstance(r.get("url"), str)
            and r["url"].strip().lower().startswith(("http://", "https://"))}


def refresh(opener=urllib.request.urlopen, output_path=OUT, auth_key=ABUSECH_AUTH_KEY, phishtank_key=PHISHTANK_API_KEY):
    lines, successes = set(), 0
    for name, url in FEEDS.items():
        if name.startswith("OpenPhish") and os.environ.get("NEXGUARD_OPENPHISH_WRITTEN_PERMISSION") != "1":
            print("SKIP OpenPhish: written permission for detection use is not configured")
            continue
        try:
            got = _fetch_text_feed(name, url, opener=opener)
            lines.update(got)
            successes += 1
            print(f"OK   {name}: {len(got)} links")
        except Exception as exc:
            print(f"FAIL {name}: {type(exc).__name__}")
    if phishtank_key:
        try:
            got = _fetch_phishtank(phishtank_key, opener=opener)
            lines.update(got)
            successes += 1
            print(f"OK   PhishTank: {len(got)} links")
        except Exception as exc:
            print(f"FAIL PhishTank: {type(exc).__name__}")
    if auth_key:
        try:
            got = _fetch_urlhaus(auth_key, opener=opener)
            lines.update(got)
            successes += 1
            print(f"OK   URLhaus (malware URLs): {len(got)} links")
        except Exception as exc:
            print(f"FAIL URLhaus (malware URLs): {type(exc).__name__}")
    else:
        print("SKIP URLhaus (malware URLs): set ABUSECH_AUTH_KEY to enable its free community API")

    if not successes:
        raise RuntimeError("No feed could be downloaded - blocklist.txt was NOT changed.")
    tmp = output_path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("# generated by update_feeds.py\n" + "\n".join(sorted(lines)) + "\n")
        os.replace(tmp, output_path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    print(f"Saved {len(lines)} links to {output_path}")
    return len(lines)


if __name__ == "__main__":
    try:
        refresh()
    except Exception as exc:
        sys.exit(str(exc))
