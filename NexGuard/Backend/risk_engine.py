"""Turns findings into LOW / MEDIUM / HIGH / CRITICAL (points from the synopsis)."""
POINTS = {
    "extension_mismatch": 25,
    "suspicious_archive": 25,
    "office_macro": 25,
    "yara_match": 25,
    "suspicious_url": 20,
    "sensitive_permissions": 15,
    "apk_risk": 20,
    "known_bad_url": 100,  # a link found in a threat feed is always CRITICAL
}
ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

SOURCE_LABELS = {
    "clamav_detection": "ClamAV Signature Engine",
    "yara_match": "YARA Pattern Rules",
    "extension_mismatch": "File Structure Analyzer",
    "suspicious_archive": "Archive Safety Analyzer",
    "office_macro": "Office Macro Analyzer",
    "sensitive_permissions": "APK Permission Analyzer",
    "apk_risk": "APK Static Analyzer",
    "known_bad_url": "Threat Feed / Reputation",
    "suspicious_url": "URL Heuristic Analyzer",
}

CONFIDENCE_LABELS = {
    "clamav_detection": "High",
    "known_bad_url": "High",
    "extension_mismatch": "High",
    "suspicious_archive": "High",
    "office_macro": "Medium",
    "yara_match": "Medium",
    "sensitive_permissions": "Medium",
    "apk_risk": "Medium",
    "suspicious_url": "Medium",
}


def compute_risk(indicators):
    score = sum(POINTS.get(k, 0) for k in {i["type"] for i in indicators})
    level = "LOW" if score <= 30 else "MEDIUM" if score <= 60 else "HIGH" if score <= 80 else "CRITICAL"
    # OUR rule (discuss with guide): any single "high" finding means at least MEDIUM,
    # and a ClamAV detection means at least HIGH. Without this, one disguised program would still be LOW.
    if any(i.get("severity") == "high" for i in indicators) and level == "LOW":
        level = "MEDIUM"
    if any(i["type"] == "clamav_detection" for i in indicators) and ORDER.index(level) < 2:
        level = "HIGH"
    if level == "MEDIUM" and score < 31:
        score = 31          # keep the number consistent with the level
    if level == "HIGH" and score < 61:
        score = 61
    return {"score": score, "level": level}


def build_why_breakdown(indicators, risk=None):
    """Return a structured, plain-language breakdown for every finding."""
    if risk is None:
        risk = compute_risk(indicators)
    seen_types = set()
    items = []
    for ind in indicators:
        typ = ind.get("type", "unknown")
        sev = str(ind.get("severity") or "low").lower()
        source = ind.get("source") or SOURCE_LABELS.get(typ, "NexGuard Analyzer")
        confidence = ind.get("confidence") or ("High" if sev == "high" else CONFIDENCE_LABELS.get(typ, "Low"))
        base_points = POINTS.get(typ, 0)
        if typ not in seen_types:
            seen_types.add(typ)
            contribution = base_points
            note = f"+{contribution} points" if contribution else "Severity rule"
        else:
            contribution = 0
            note = f"Included in {typ.replace('_', ' ')} category (+{base_points} already counted)"
        if typ == "clamav_detection" and contribution == 0:
            note = "Elevates overall risk to at least HIGH"
        items.append({
            "type": typ,
            "severity": sev,
            "title": ind.get("title", "Finding"),
            "evidence": ind.get("evidence", ""),
            "source": source,
            "confidence": confidence,
            "score_contribution": contribution,
            "contribution_note": note,
        })
    return {
        "score": risk["score"],
        "level": risk["level"],
        "findings": items,
    }
