"""Link checks. The link is NEVER visited. Two layers:
 1) warning signs in the link's shape (heuristics)
 2) reputation: local blocklist file feeds/blocklist.txt (filled by feeds/update_feeds.py) and, optionally,
    Google Safe Browsing, PhishTank, and RDAP domain age when the user explicitly opts in.
"""
from datetime import datetime, timezone
import json, os, re, socket, time, urllib.error, urllib.request
from urllib.parse import urlencode, urlparse

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BLOCKLIST_PATH = os.environ.get("NEXGUARD_BLOCKLIST", os.path.join(BASE, "feeds", "blocklist.txt"))
GSB_KEY = os.environ.get("GSB_API_KEY", "")
PHISHTANK_KEY = os.environ.get("PHISHTANK_API_KEY", "").strip()
PHISHTANK_USER_AGENT = os.environ.get("PHISHTANK_USER_AGENT", "phishtank/nexguard").strip() or "phishtank/nexguard"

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
WORDS = ("login", "verify", "secure", "wallet", "kyc", "signin", "password")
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
_rdap_cache = {}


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
    body = json.dumps({"client": {"clientId": "nexguard", "clientVersion": "1.0"},
                       "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                                                      "POTENTIALLY_HARMFUL_APPLICATION"],
                                      "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                                      "threatEntries": [{"url": url}]}}).encode()
    req = urllib.request.Request("https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + GSB_KEY,
                                 data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=4) as r:
        return [m.get("threatType", "") for m in json.loads(r.read().decode()).get("matches", [])]


def _phishtank(url):
    """Look up a URL via PhishTank's documented API; this sends the URL to PhishTank."""
    fields = {"url": url, "format": "json"}
    if PHISHTANK_KEY:
        fields["app_key"] = PHISHTANK_KEY
    body = urlencode(fields).encode("ascii")
    req = urllib.request.Request(
        "https://checkurl.phishtank.com/checkurl/", data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": PHISHTANK_USER_AGENT})
    with urllib.request.urlopen(req, timeout=5) as response:
        payload = json.loads(response.read().decode("utf-8"))
    result = payload.get("results", {}) if isinstance(payload, dict) else {}
    # Only treat a community-confirmed, currently valid entry as a positive match.
    return bool(result.get("in_database") is True
                and str(result.get("verified", "")).lower() in ("y", "yes", "true")
                and str(result.get("valid", "")).lower() in ("y", "yes", "true")), result


def _rdap_domain_age(reg):
    """Look up domain registration age via public RDAP JSON with a 24h in-memory cache."""
    now = time.time()
    cached = _rdap_cache.get(reg)
    if cached and (now - cached["fetched_at"]) < RDAP_CACHE_TTL_SECONDS:
        return cached["age_days"], cached["registered_at"]

    req = urllib.request.Request(
        f"https://rdap.org/domain/{reg}",
        headers={"Accept": "application/rdap+json, application/json", "User-Agent": "NexGuard/1.0 (Academic RDAP lookup)"},
    )
    with urllib.request.urlopen(req, timeout=3) as response:
        payload = json.loads(response.read().decode("utf-8"))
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
    return age_days, registered_at


def blocklist_status():
    loaded = _load_blocklist()
    mtime = _bl["mtime"]
    age = max(0.0, (time.time() - mtime) / 86400) if mtime is not None else None
    return {"loaded": loaded, "count": len(_bl["hosts"]) + len(_bl["urls"]),
            "age_days": round(age, 2) if age is not None else None, "mtime": mtime}


def sources():
    blocklist = blocklist_status()
    return {"blocklist": blocklist["loaded"], "blocklist_count": blocklist["count"],
            "blocklist_age_days": blocklist["age_days"], "safe_browsing": bool(GSB_KEY),
            "phishtank": bool(PHISHTANK_KEY), "rdap": True}


def _scrub_provider_keys(text):
    out = str(text or "")
    for secret in (GSB_KEY, PHISHTANK_KEY):
        if secret:
            out = out.replace(secret, "[REDACTED]")
    return out


def analyze_url(url, allow_external_lookups=False):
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
    blocklist_loaded = _load_blocklist()
    blocklist_hit = False
    if blocklist_loaded:
        checked.append("blocklist")
        if host in _bl["hosts"] or normalize(url) in _bl["urls"]:
            blocklist_hit = True
            add("high", "Listed as a known malicious or phishing link",
                "Found in the local threat blocklist.", "known_bad_url",
                step="threat_feed", source="Local Threat Blocklist")

    gsb_state = "not_run" if GSB_KEY and not allow_external_lookups else "unavailable"
    gsb_hit = False
    if GSB_KEY and allow_external_lookups:
        try:
            hits = _gsb(url)
            checked.append("safe_browsing")
            gsb_state = "completed"
            if hits:
                gsb_hit = True
                add("high", "Google Safe Browsing lists this link",
                    "Threat type: " + ", ".join(sorted(set(hits))), "known_bad_url",
                    step="threat_feed", source="Google Safe Browsing")
        except (socket.timeout, TimeoutError) as e:
            gsb_state = "timed_out"
            notes.append(f"Safe Browsing lookup timed out: {e}")
        except Exception as e:
            if "timed out" in str(e).lower():
                gsb_state = "timed_out"
            else:
                gsb_state = "failed"
            notes.append(f"Safe Browsing lookup failed: {_scrub_provider_keys(e)}")

    phishtank_state = "not_run" if PHISHTANK_KEY and not allow_external_lookups else "unavailable"
    phishtank_hit = False
    if PHISHTANK_KEY and allow_external_lookups:
        try:
            phish_match, _ = _phishtank(url)
            checked.append("phishtank")
            phishtank_state = "completed"
            if phish_match:
                phishtank_hit = True
                add("high", "PhishTank lists this URL as verified phishing",
                    "PhishTank's community database marks the URL as verified and currently valid.",
                    "known_bad_url", step="threat_feed", source="PhishTank")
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
    if not raw_ip and allow_external_lookups:
        try:
            domain_age_days, _ = _rdap_domain_age(reg)
            if domain_age_days is not None:
                domain_age_state = "completed"
                if domain_age_days < RDAP_NEW_DOMAIN_DAYS:
                    domain_age_hit = True
                    add("medium", "Newly registered domain",
                        f"Domain '{reg}' was registered {domain_age_days} day(s) ago according to RDAP. Newly created domains are often used in short-lived scams.",
                        step="https_domain_age", source="RDAP Domain Registration")
            else:
                domain_age_state = "unavailable"
        except (socket.timeout, TimeoutError):
            domain_age_state = "timed_out"
            notes.append("RDAP domain-age lookup timed out.")
        except Exception as e:
            domain_age_state = "timed_out" if "timed out" in str(e).lower() else "failed"
            notes.append(f"RDAP lookup failed: {e}")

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
        exact = any(t.translate(_LEET) == brand for t in labels)
        inside = len(brand) >= 6 and brand in host.translate(_LEET).replace(".", "").replace("-", "")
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
    else:
        age_note = "RDAP domain-age lookup could not be completed."

    https_prefix = (
        "Unencrypted HTTP connection detected."
        if u.scheme == "http"
        else "Uses HTTPS encryption (note: scammers can also use HTTPS)."
    )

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
            "status": "warning_found" if (u.scheme == "http" or domain_age_hit) else "completed",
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
    return {
        "indicators": found[:4],
        "error": "; ".join(notes) or None,
        "ran": reputation_ran,
        "sources": checked,
        "pipeline_steps": pipeline_steps,
        "source_statuses": {
            "blocklist": "completed" if blocklist_loaded else "unavailable",
            "safe_browsing": gsb_state,
            "phishtank": phishtank_state,
            "domain_age": domain_age_state,
            "domain_age_days": domain_age_days,
            "blocklist_hit": blocklist_hit,
            "gsb_hit": gsb_hit,
            "phishtank_hit": phishtank_hit,
            "domain_age_hit": domain_age_hit,
        },
    }
