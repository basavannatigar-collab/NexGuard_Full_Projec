"""Link checks. The link is NEVER visited. Two layers:
 1) warning signs in the link's shape (heuristics)
 2) reputation: local blocklist file feeds/blocklist.txt (filled by feeds/update_feeds.py) and, optionally,
    Google Safe Browsing, PhishTank, and RDAP domain age when the user explicitly opts in.
"""
from datetime import datetime, timezone
import json, os, re, socket, time, urllib.error, urllib.request
from urllib.parse import urlencode, urlparse
from .providers import result as provider_result
from . import feed_snapshot
from .providers import guard

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BLOCKLIST_PATH = os.environ.get("NEXGUARD_BLOCKLIST", os.path.join(BASE, "feeds", "blocklist.txt"))
GSB_KEY = os.environ.get("GSB_API_KEY", "").strip()
PHISHTANK_KEY = os.environ.get("PHISHTANK_API_KEY", "").strip()
PHISHTANK_USER_AGENT = os.environ.get("PHISHTANK_USER_AGENT", "phishtank/nexguard").strip() or "phishtank/nexguard"


def _gsb_key():
    if "GSB_API_KEY" in os.environ:
        return os.environ["GSB_API_KEY"].strip()
    return GSB_KEY.strip()


def _phishtank_key():
    if "PHISHTANK_API_KEY" in os.environ:
        return os.environ["PHISHTANK_API_KEY"].strip()
    return PHISHTANK_KEY.strip()


def _phishtank_user_agent():
    if "PHISHTANK_USER_AGENT" in os.environ:
        return os.environ["PHISHTANK_USER_AGENT"].strip() or "phishtank/nexguard"
    return PHISHTANK_USER_AGENT

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "ow.ly",
              "buff.ly", "tiny.cc", "rebrand.ly", "s.id", "v.gd", "t.ly"}
RISKY_TLD = re.compile(r"\.(zip|mov|tk|ml|ga|cf|gq|xyz|top|click|work|rest|icu|buzz|cam|monster|online)$")
TWO_LEVEL = {"co.in", "co.uk", "com.au", "org.in", "net.in", "gov.in", "ac.in", "edu.in", "nic.in", "res.in",
             "com.br", "co.jp", "co.za", "com.cn", "co.nz", "com.sg"}
# brand word -> the real domains of that brand
BRANDS = {
    "paypal": {"paypal.com", "paypal.me"}, "google": {"google.com", "google.co.in", "googleapis.com", "gstatic.com",
    "googleusercontent.com", "googlevideo.com", "goo.gl"}, "amazon": {"amazon.com", "amazon.in", "amazonaws.com", "amazon.co.uk"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "office.com", "windows.net"}, "apple": {"apple.com", "icloud.com"},
    "facebook": {"facebook.com", "fb.com"}, "instagram": {"instagram.com"}, "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "netflix": {"netflix.com"}, "paytm": {"paytm.com"}, "phonepe": {"phonepe.com"}, "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"},
    "hdfcbank": {"hdfcbank.com"}, "icicibank": {"icicibank.com"}, "flipkart": {"flipkart.com"}, "irctc": {"irctc.co.in"},
}
WORDS = ("login", "verify", "secure", "wallet", "kyc", "signin", "password",
         "account-update", "account-verify", "verify-account", "password-reset", "reset-password")
KEYWORD_GROUPS = {
    "INVESTMENT": ("invest", "profit", "double", "forex", "trading", "bonus", "crypto", "mining", "returns", "guaranteed"),
    "JOB SCAM": ("job", "earn", "work-from-home", "vacancy", "telegram", "parttime", "daily-payment"),
    "GIVEAWAY / SHOPPING": ("free", "gift", "winner", "giveaway", "iphone", "prize", "coupon", "lottery", "offer-claim"),
    "LOAN FRAUD": ("loan", "instant-approval", "credit-score", "no-credit-check", "quick-money"),
    "FAKE SUPPORT": ("customercare", "customer-care", "helpline", "tollfree", "toll-free", "care-number"),
}
_LEET = str.maketrans("0135", "oles")
RDAP_CACHE_TTL_SECONDS = 24 * 3600
RDAP_NEW_DOMAIN_DAYS = 30
PROVIDER_RESPONSE_MAX_BYTES = 1024 * 1024
PROVIDER_RESPONSE_CHUNK_BYTES = 64 * 1024
_rdap_cache = {}


def _read_bounded_response(response, max_bytes=PROVIDER_RESPONSE_MAX_BYTES,
                           chunk_bytes=PROVIDER_RESPONSE_CHUNK_BYTES):
    """Read a provider response in bounded chunks and reject bodies over the cap."""
    if max_bytes < 0 or chunk_bytes <= 0:
        raise ValueError("Invalid provider response read limit")
    chunks = []
    total = 0
    while True:
        read_size = min(chunk_bytes, max_bytes + 1 - total)
        chunk = response.read(read_size)
        if not chunk:
            break
        if not isinstance(chunk, (bytes, bytearray)):
            raise ValueError("Invalid provider response body")
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("Provider response exceeded size limit")
        chunks.append(bytes(chunk))
    return b"".join(chunks)


def registrable(host):
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def normalize(url):
    u = urlparse(url)
    return f"{(u.hostname or '').lower()}{u.path.rstrip('/')}{'?' + u.query if u.query else ''}"


def _domain_parts(host, reg):
    """Only inspect the registrable domain and its first subdomain."""
    parts = host.split(".")
    registered_parts = reg.split(".")
    eligible = [registered_parts[0]]
    if len(parts) > len(registered_parts):
        eligible.append(parts[0])
    return eligible


def _has_keyword(part, keyword):
    tokens = [t for t in re.split(r"[^a-z0-9]+", part.lower()) if t]
    phrase = keyword.split("-")
    if any(tokens[i:i + len(phrase)] == phrase for i in range(len(tokens) - len(phrase) + 1)):
        return True
    compact_keyword = keyword.replace("-", "")
    if keyword == "free":
        return False  # Do not match ordinary names such as freelancer.
    if compact_keyword in "".join(tokens):
        return True
    if keyword == "loan" and any("loan" in token for token in tokens):
        return True
    return keyword == "invest" and any(token.startswith("invest") for token in tokens)


# ---------- blocklist (reloaded automatically when the file changes) ----------
_bl = {"mtime": None, "hosts": set(), "urls": set()}


def _load_blocklist():
    try:
        m = os.path.getmtime(BLOCKLIST_PATH)
    except OSError:
        _bl.update(mtime=None, hosts=set(), urls=set())
        return False
    if m != _bl["mtime"]:
        try:
            hosts, urls = set(), set()
            with open(BLOCKLIST_PATH, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if "://" not in line:
                        line = "http://" + line
                    p = urlparse(line)
                    if not p.hostname:
                        continue
                    if p.path in ("", "/") and not p.query:
                        hosts.add(p.hostname.lower())
                    else:
                        urls.add(normalize(line))
            _bl.update(mtime=m, hosts=hosts, urls=urls)
        except OSError:
            _bl.update(mtime=None, hosts=set(), urls=set())
            return False
    return True


def _gsb(url):
    gsb_key = _gsb_key()
    query = urlencode({"urls": url, "key": gsb_key})
    req = urllib.request.Request("https://safebrowsing.googleapis.com/v5/urls:search?" + query,
                                 headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=4) as r:
        payload = json.loads(_read_bounded_response(r).decode("utf-8"))
        threats = payload.get("threats", [])
        if not isinstance(threats, list) or any(
                not isinstance(match, dict) or not isinstance(match.get("threatTypes", []), list)
                for match in threats):
            raise ValueError("Invalid Safe Browsing response")
        duration = re.fullmatch(r"(\d{1,9})(?:\.(\d{1,9}))?s", str(payload.get("cacheDuration", "")))
        seconds = float(duration.group(1) + "." + (duration.group(2) or "0")) if duration else 0
        return {"hits": [t for match in threats for t in match.get("threatTypes", []) if isinstance(t, str)],
                "cache_seconds": seconds}


def _phishtank(url):
    """Look up a URL via PhishTank's documented API; this sends the URL to PhishTank."""
    pt_key = _phishtank_key()
    fields = {"url": url, "format": "json"}
    if pt_key:
        fields["app_key"] = pt_key
    body = urlencode(fields).encode("ascii")
    req = urllib.request.Request(
        "https://checkurl.phishtank.com/checkurl/", data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": _phishtank_user_agent()})
    with urllib.request.urlopen(req, timeout=5) as response:
        payload = json.loads(_read_bounded_response(response).decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Invalid PhishTank response payload")
    meta = payload.get("meta") if isinstance(payload.get("meta"), dict) else {}
    if payload.get("errortext") or str(meta.get("status", "")).lower() == "error":
        raise ValueError(str(payload.get("errortext") or "PhishTank API returned an error"))
    result = payload.get("results")
    if not isinstance(result, dict):
        raise ValueError("Missing PhishTank results object")
    # Only treat a community-confirmed, currently valid entry as a positive match.
    return bool(result.get("in_database") is True
                and str(result.get("verified", "")).lower() in ("y", "yes", "true")
                and str(result.get("valid", "")).lower() in ("y", "yes", "true")), result


def _rdap_domain_age(reg):
    """Return registration age, timestamp, and whether the value came from cache."""
    now = time.time()
    cached = _rdap_cache.get(reg)
    if cached and (now - cached["fetched_at"]) < RDAP_CACHE_TTL_SECONDS:
        return cached["age_days"], cached["registered_at"], True

    req = urllib.request.Request(
        f"https://rdap.org/domain/{reg}",
        headers={"Accept": "application/rdap+json, application/json", "User-Agent": "NexGuard/1.0 (Academic RDAP lookup)"},
    )
    with urllib.request.urlopen(req, timeout=3) as response:
        payload = json.loads(_read_bounded_response(response).decode("utf-8"))
    registered_at = None
    for ev in payload.get("events", []) or []:
        if str(ev.get("eventAction", "")).lower() == "registration" and ev.get("eventDate"):
            registered_at = str(ev["eventDate"])
            break
    age_days = None
    if registered_at:
        dt = datetime.fromisoformat(registered_at.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        age_days = max(0, int((datetime.now(timezone.utc) - dt).total_seconds() // 86400))
    if len(_rdap_cache) >= 1000:
        _rdap_cache.clear()
    _rdap_cache[reg] = {"fetched_at": now, "age_days": age_days, "registered_at": registered_at}
    return age_days, registered_at, False


def blocklist_status():
    loaded = _load_blocklist()
    mtime = _bl["mtime"]
    snapshot = feed_snapshot.load() or {}
    if snapshot:
        mtime = max(mtime or 0, feed_snapshot.oldest_fetched_at() or 0)
    age = max(0.0, (time.time() - mtime) / 86400) if mtime is not None else None
    return {"loaded": loaded or bool(snapshot), "count": len(_bl["hosts"]) + len(_bl["urls"]) + sum(map(len, snapshot.values())),
            "snapshot_sources": sorted(snapshot),
            "age_days": round(age, 2) if age is not None else None, "mtime": mtime}


def sources():
    blocklist = blocklist_status()
    return {"blocklist": blocklist["loaded"], "blocklist_count": blocklist["count"],
            "blocklist_age_days": blocklist["age_days"], "safe_browsing": bool(_gsb_key()),
            "phishtank": bool(_phishtank_key()), "rdap": True}


def _scrub_provider_keys(text):
    out = str(text or "")
    for secret in (_gsb_key(), _phishtank_key(), GSB_KEY, PHISHTANK_KEY):
        if secret:
            out = out.replace(secret, "[REDACTED]")
    return out


def analyze_url(url, allow_external_lookups=False, store=None):
    allow_external_lookups = allow_external_lookups is True
    u = urlparse(url)
    host = (u.hostname or "").lower()
    if u.scheme not in ("http", "https") or not host:
        return {"indicators": [], "error": "Only http and https links are allowed", "ran": False,
                "sources": [], "pipeline_steps": [], "source_statuses": {}}
    found = []
    step_warnings = {"url_parsing": [], "feature_extraction": [], "domain_lookalike": [],
                     "https_domain_age": [], "threat_feed": []}

    def add(sev, title, why, typ="suspicious_url", step="feature_extraction", source=None):
        item = {"type": typ, "severity": sev, "title": title, "evidence": why}
        if source:
            item["source"] = source
        found.append(item)
        if step in step_warnings:
            step_warnings[step].append(title)

    # ---- layer 2 first: reputation ----
    checked, notes = [], []
    text_blocklist_loaded = _load_blocklist()
    snapshot = feed_snapshot.load() or {}
    blocklist_loaded = text_blocklist_loaded or bool(snapshot)
    blocklist_hit = False
    if blocklist_loaded:
        checked.append("blocklist")
        snapshot_hits = feed_snapshot.match(normalize(url)) if snapshot else []
        if (text_blocklist_loaded and (host in _bl["hosts"] or normalize(url) in _bl["urls"])) or snapshot_hits:
            blocklist_hit = True
            add("high", "Listed as a known malicious or phishing link",
                "Found in the local threat blocklist." + (" Snapshot source: " + ", ".join(snapshot_hits) + "." if snapshot_hits else ""), "known_bad_url",
                step="threat_feed", source="Local Threat Blocklist")

    sent_providers = set()
    gsb_key = _gsb_key()
    gsb_state = "not_run" if not allow_external_lookups else "unavailable"
    gsb_hit = False
    if gsb_key and allow_external_lookups:
        try:
            gsb, gsb_cached = guard.run('safe_browsing', url, lambda: _gsb(url), store,
                                        ttl=lambda value: value.get("cache_seconds", 0) if isinstance(value, dict) else 0)
            if not gsb_cached:
                sent_providers.add("safe_browsing")
            hits = gsb.get("hits", []) if isinstance(gsb, dict) else gsb
            checked.append("safe_browsing")
            gsb_state = "cached" if gsb_cached else "completed"
            if hits:
                gsb_hit = True
                add("high", "Google Safe Browsing lists this link",
                    "Threat type: " + ", ".join(sorted(set(hits))), "known_bad_url",
                    step="threat_feed", source="Google Safe Browsing")
        except guard.LookupStopped as e:
            if e.attempted:
                sent_providers.add("safe_browsing")
            gsb_state = e.status
            notes.append("Safe Browsing lookup did not run: " + e.status + ".")
        except (socket.timeout, TimeoutError) as e:
            gsb_state = "timed_out"
            notes.append(f"Safe Browsing lookup timed out: {_scrub_provider_keys(e)}")
        except Exception as e:
            if "timed out" in str(e).lower():
                gsb_state = "timed_out"
            else:
                gsb_state = "failed"
            notes.append(f"Safe Browsing lookup failed: {_scrub_provider_keys(e)}")

    phishtank_key = _phishtank_key()
    phishtank_state = "not_run" if not allow_external_lookups else "unavailable"
    phishtank_hit = False
    if phishtank_key and allow_external_lookups:
        try:
            phish_match, phish_cached = guard.run('phishtank', url, lambda: _phishtank(url)[0], store)
            if not phish_cached:
                sent_providers.add("phishtank")
            checked.append("phishtank")
            phishtank_state = "cached" if phish_cached else "completed"
            if phish_match:
                phishtank_hit = True
                add("high", "PhishTank lists this URL as verified phishing",
                    "PhishTank's community database marks the URL as verified and currently valid.",
                    "known_bad_url", step="threat_feed", source="PhishTank")
        except guard.LookupStopped as e:
            if e.attempted:
                sent_providers.add("phishtank")
            phishtank_state = e.status
            notes.append("PhishTank lookup did not run: " + e.status + ".")
        except urllib.error.HTTPError as e:
            phishtank_state = "failed"
            notes.append("PhishTank rate limit reached (HTTP 509)." if e.code == 509 else f"PhishTank HTTP {e.code}")
        except (socket.timeout, TimeoutError):
            phishtank_state = "timed_out"
            notes.append("PhishTank lookup timed out.")
        except Exception as e:
            phishtank_state = "timed_out" if "timed out" in str(e).lower() else "failed"
            notes.append(f"PhishTank lookup failed: {_scrub_provider_keys(e)}")

    # ---- layer 1: shape of the link ----
    reg = registrable(host)
    labels = [t for t in re.split(r"[.\-_]", host) if t]
    domain_parts = _domain_parts(host, reg)
    generic_keyword = any(_has_keyword(part, word) for part in domain_parts for word in WORDS)
    category_matches = [category for category, words in KEYWORD_GROUPS.items()
                        if any(_has_keyword(part, word) for part in domain_parts for word in words)]
    domain_keyword = generic_keyword or bool(category_matches)
    raw_ip = bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))

    domain_age_state = "unavailable" if raw_ip else ("not_run" if not allow_external_lookups else "unavailable")
    domain_age_days = None
    domain_age_hit = False
    rdap_missing_date = False
    domain_age_cached = False
    if not raw_ip and allow_external_lookups:
        try:
            age_result, guard_cached = guard.run('rdap', reg, lambda: _rdap_domain_age(reg), store)
            domain_age_days, _, domain_age_cached = age_result
            if not guard_cached and not domain_age_cached:
                sent_providers.add("rdap")
            domain_age_cached = domain_age_cached or guard_cached
            if domain_age_days is not None:
                domain_age_state = "cached" if domain_age_cached else "completed"
                if domain_age_days < RDAP_NEW_DOMAIN_DAYS:
                    domain_age_hit = True
                    add("medium", "Newly registered domain",
                        f"Domain '{reg}' was registered {domain_age_days} day(s) ago according to RDAP. Newly created domains are often used in short-lived scams.",
                        step="https_domain_age", source="RDAP Domain Registration")
            else:
                rdap_missing_date = True
                domain_age_state = "unavailable"
        except guard.LookupStopped as e:
            if e.attempted:
                sent_providers.add("rdap")
            domain_age_state = e.status
            notes.append("RDAP lookup did not run: " + e.status + ".")
        except (socket.timeout, TimeoutError):
            domain_age_state = "timed_out"
            notes.append("RDAP domain-age lookup timed out.")
        except Exception as e:
            domain_age_state = "timed_out" if "timed out" in str(e).lower() else "failed"
            notes.append(f"RDAP lookup failed: {_scrub_provider_keys(e)}")

    if u.scheme == "http":
        add("medium", "Link is not encrypted (HTTP)",
            "Anything typed on this page can be seen by others.", step="https_domain_age")
    if raw_ip:
        add("high", "Numbers instead of a name",
            "Real websites rarely use a raw IP address.", step="domain_lookalike")
    if "@" in u.netloc:
        add("high", "Contains @ before the site name",
            "The real destination is hidden after the @.", step="url_parsing")
    if "xn--" in host:
        add("high", "Look-alike characters",
            "The name can imitate a trusted brand.", step="domain_lookalike")
    if host in SHORTENERS:
        add("medium", "Shortened link",
            "You cannot see where it really leads.", step="domain_lookalike")
    if RISKY_TLD.search(host) and (u.scheme != "https" or domain_keyword or raw_ip):
        add("medium", "Risky domain ending",
            "Often used by short-lived scam sites.", step="domain_lookalike")
    # brand imitation: the brand word is in the name but the real domain is not the brand's
    for brand, real in BRANDS.items():
        if reg in real or any(reg.endswith("." + r) for r in real):
            continue
        # Normalize common visual substitutions before testing exact brand tokens.
        # In particular, "rn" is often used to imitate a lowercase "m" (e.g. arnazon).
        lookalike_host = host.translate(_LEET).replace("rn", "m").replace("vv", "w")
        exact = any(t.translate(_LEET).replace("rn", "m").replace("vv", "w") == brand for t in labels)
        inside = len(brand) >= 6 and brand in lookalike_host.replace(".", "").replace("-", "")
        if exact or inside:
            add("high" if exact else "medium", f"May imitate {brand.title()}",
                f"The name contains '{brand}' but the real site is not {sorted(real)[0]}.", step="domain_lookalike")
            break
    else:
        pth = (u.path + "?" + u.query).lower()
        for brand, real in BRANDS.items():
            if len(brand) >= 5 and brand in pth and reg not in real:
                add("medium", f"{brand.title()} name used in the page path",
                    "Scam links often hide a brand name after the real site.", step="domain_lookalike")
                break
    if generic_keyword:
        add("medium", "Alarming words in the site name",
            "Words like login or verify are used to look official.", step="domain_lookalike")
    for category in category_matches:
        add("medium", f"{category.title()} wording in the site name",
            f"The domain contains wording commonly used in {category.lower()} scams.", step="domain_lookalike")
    if host.count(".") > 3:
        add("medium", "Too many sub-parts",
            "Long chains of dots hide the real site name.", step="feature_extraction")
    if len(url) > 150:
        add("medium", "Very long link",
            "Long links can hide the real destination.", step="feature_extraction")
    if u.port and u.port not in (80, 443):
        add("medium", "Unusual port number",
            "Normal websites rarely need a custom port.", step="feature_extraction")
    if re.search(r"[?&](url|redirect|redirect_uri|next|goto|link|target)=https?", u.query, re.I):
        add("medium", "Link hides another link",
            "The address passes visitors on to a different website.", step="feature_extraction")

    if step_warnings["threat_feed"]:
        threat_step_status = "warning_found"
        threat_step_summary = f"Matched {len(step_warnings['threat_feed'])} threat-feed entry."
    elif not blocklist_loaded and "timed_out" in (gsb_state, phishtank_state) and "completed" not in (gsb_state, phishtank_state):
        threat_step_status = "timed_out"
        threat_step_summary = "External reputation lookup timed out and local threat feed is unavailable."
    elif not blocklist_loaded and gsb_state in ("unavailable", "not_run", "failed") and phishtank_state in ("unavailable", "not_run", "failed"):
        threat_step_status = "unavailable"
        threat_step_summary = "No reputation source completed: the local threat feed is unavailable and external checks are not configured, were not consented to, or failed."
    else:
        threat_step_status = "completed"
        threat_step_summary = f"Checked {', '.join(checked)} with no known threat match."

    if domain_age_state == "completed":
        age_note = f"RDAP reports domain age of {domain_age_days} day(s)."
    elif domain_age_state == "not_run":
        age_note = "RDAP domain-age lookup was not run (external lookup consent unchecked)."
    elif raw_ip:
        age_note = "Domain-age lookup is not applicable to raw IP addresses."
    elif rdap_missing_date:
        age_note = "RDAP lookup returned no domain registration date."
    elif domain_age_state == "timed_out":
        age_note = "RDAP domain-age lookup timed out."
    elif domain_age_cached:
        age_note = "Domain-age result came from cached RDAP data; no RDAP request was made for this scan."
    else:
        age_note = "RDAP domain-age lookup could not be completed."

    https_prefix = (
        "Unencrypted HTTP connection detected."
        if u.scheme == "http"
        else "Uses HTTPS encryption (note: scammers can also use HTTPS)."
    )
    if u.scheme == "http" or domain_age_hit:
        https_age_status = "warning_found"
    elif domain_age_state in ("timed_out", "failed", "not_run", "unavailable"):
        https_age_status = domain_age_state
    else:
        https_age_status = "completed"

    pipeline_steps = [
        {
            "id": "url_parsing",
            "name": "URL parsing & normalization",
            "status": "warning_found" if step_warnings["url_parsing"] else "completed",
            "summary": "Parsed scheme, host, and path without visiting the site."
            if not step_warnings["url_parsing"]
            else f"Normalized URL and flagged: {', '.join(step_warnings['url_parsing'])}.",
        },
        {
            "id": "feature_extraction",
            "name": "URL feature extraction",
            "status": "warning_found" if step_warnings["feature_extraction"] else "completed",
            "summary": "No structural anomalies found in length, subdomains, port, or redirect parameters."
            if not step_warnings["feature_extraction"]
            else f"Found {len(step_warnings['feature_extraction'])} structural warning(s): {', '.join(step_warnings['feature_extraction'])}.",
        },
        {
            "id": "domain_lookalike",
            "name": "Domain & lookalike checks",
            "status": "warning_found" if step_warnings["domain_lookalike"] else "completed",
            "summary": "No brand imitation, punycode, raw IP, or scam-keyword patterns found."
            if not step_warnings["domain_lookalike"]
            else f"Flagged lookalike/domain risk: {', '.join(step_warnings['domain_lookalike'])}.",
        },
        {
            "id": "https_domain_age",
            "name": "HTTPS & domain-age checks",
            "status": https_age_status,
            "summary": f"{https_prefix} {age_note}",
        },
        {
            "id": "threat_feed",
            "name": "Threat-feed lookup",
            "status": threat_step_status,
            "summary": threat_step_summary,
        },
    ]

    reputation_ran = bool(checked)
    external_ran = []
    external_cached = []
    if gsb_state == "completed":
        external_ran.append("Google Safe Browsing")
    elif gsb_state == "cached":
        external_cached.append("Google Safe Browsing")
    if phishtank_state == "completed":
        external_ran.append("PhishTank")
    elif phishtank_state == "cached":
        external_cached.append("PhishTank")
    if domain_age_state == "completed":
        external_ran.append("Domain Age / RDAP")
    elif domain_age_state == "cached":
        external_cached.append("Domain Age / RDAP")
    local_ran = ["URL Structure & Lookalike Checks"] + (["Local Threat Feed"] if blocklist_loaded else [])
    configured_ext = {"safe_browsing": bool(gsb_key), "phishtank": bool(phishtank_key), "rdap": not raw_ip}
    provider_results = []
    for provider, legacy_status, data_sent in (
        ("safe_browsing", "warning_found" if gsb_hit else gsb_state, "url"),
        ("phishtank", "warning_found" if phishtank_hit else phishtank_state, "url"),
        ("rdap", "warning_found" if domain_age_hit else domain_age_state, "domain"),
    ):
        normalized_status = {
            "completed": "ok", "warning_found": "ok", "cached": "ok",
            "unavailable": "not_configured", "not_run": "skipped_no_consent" if not allow_external_lookups else "not_run",
        }.get(legacy_status, legacy_status if legacy_status in {"failed", "timed_out", "rate_limited", "quota_exhausted"} else "failed")
        verdict = "match" if legacy_status == "warning_found" else (
            "context" if provider == "rdap" and legacy_status in ("completed", "cached") else
            "no_match" if legacy_status in ("completed", "cached") else "unknown"
        )
        provider_results.append(provider_result(
            provider, normalized_status, verdict=verdict,
            summary={"safe_browsing": "Google Safe Browsing URL reputation lookup.",
                     "phishtank": "PhishTank URL reputation lookup.",
                     "rdap": "Domain registration metadata lookup."}[provider],
            data_sent=data_sent if provider in sent_providers else "none",
            cached={"safe_browsing": gsb_state, "phishtank": phishtank_state,
                    "rdap": domain_age_state}[provider] == "cached",
        ))
    if not allow_external_lookups:
        ext_summary = (
            "External lookups were not run because external lookup consent was off. "
            + ("Local URL heuristics and the local threat feed still ran." if blocklist_loaded
               else "Local URL heuristics still ran (local threat feed is unavailable).")
        )
    elif external_ran or external_cached:
        parts = []
        if external_ran:
            parts.append(f"External providers that ran: {', '.join(external_ran)}.")
        if external_cached:
            parts.append(f"Cached provider results used (no request this scan): {', '.join(external_cached)}.")
        ext_summary = " ".join(parts)
    else:
        ext_summary = (
            "External consent was granted, but no external provider could complete a lookup "
            "(API keys may be unconfigured, or RDAP/provider requests failed or timed out). "
            + ("Local URL heuristics and the local threat feed still ran." if blocklist_loaded
               else "Local URL heuristics still ran.")
        )
    prioritized = sorted(
        found,
        key=lambda item: (
            0 if item.get("type") == "known_bad_url" else 1,
            {"high": 0, "medium": 1, "low": 2}.get(item.get("severity"), 3),
        ),
    )
    heuristics_hit = bool(
        step_warnings["url_parsing"]
        or step_warnings["feature_extraction"]
        or step_warnings["domain_lookalike"]
        or u.scheme == "http"
    )
    return {
        "indicators": prioritized[:4],
        "error": "; ".join(notes) or None,
        "ran": reputation_ran,
        "sources": checked,
        "pipeline_steps": pipeline_steps,
        "external_lookups": {
            "consented": allow_external_lookups,
            "configured": configured_ext,
            "ran": external_ran,
            "cached": external_cached,
            "local_ran": local_ran,
            "summary": ext_summary,
            "provider_results": provider_results,
            "statuses": {
                "safe_browsing": "warning_found" if gsb_hit else gsb_state,
                "phishtank": "warning_found" if phishtank_hit else phishtank_state,
                "domain_age": "warning_found" if domain_age_hit else domain_age_state,
            },
        },
        "source_statuses": {
            "blocklist": "completed" if blocklist_loaded else "unavailable",
            "safe_browsing": gsb_state,
            "phishtank": phishtank_state,
            "domain_age": domain_age_state,
            "domain_age_cached": domain_age_cached,
            "domain_age_days": domain_age_days,
            "domain_age_raw_ip": raw_ip,
            "domain_age_missing_date": rdap_missing_date,
            "blocklist_hit": blocklist_hit,
            "gsb_hit": gsb_hit,
            "phishtank_hit": phishtank_hit,
            "domain_age_hit": domain_age_hit,
            "heuristics_hit": heuristics_hit,
        },
    }
