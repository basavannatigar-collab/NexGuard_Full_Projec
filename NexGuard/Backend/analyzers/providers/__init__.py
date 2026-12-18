"""Shared result contract for optional external reputation providers.

Adapters must use these states and must never translate an unavailable or
failed lookup into a clean/no-threat verdict.
"""

from __future__ import annotations

from typing import Any

STATUSES = frozenset({
    "ok", "not_configured", "skipped_no_consent", "rate_limited",
    "quota_exhausted", "timed_out", "failed", "not_run",
})
NEGATIVE_VERDICT_STATUSES = frozenset(STATUSES - {"ok"})


def result(provider: str, status: str, *, verdict: str = "unknown",
           summary: str = "", details: Any = None, latency_ms: int | None = None,
           data_sent: str = "none", cached: bool = False) -> dict[str, Any]:
    """Return a stable sanitized result; failures can never become no-match."""
    if status not in STATUSES:
        raise ValueError(f"Unsupported provider status: {status}")
    if status in NEGATIVE_VERDICT_STATUSES:
        verdict = "unknown"
    if verdict not in {"unknown", "match", "no_match", "context"}:
        raise ValueError("Unsupported provider verdict")
    if status != "ok" and verdict != "unknown":
        raise ValueError("Unavailable provider results cannot carry a verdict")
    safe_provider = str(provider).strip()[:64]
    if not safe_provider:
        raise ValueError("Provider name is required")
    return {
        "provider": safe_provider,
        "status": status,
        "verdict": verdict,
        "summary": str(summary)[:500],
        "details": details,
        "latency_ms": max(0, int(latency_ms)) if latency_ms is not None else None,
        "data_sent": str(data_sent)[:40],
        "cached": cached is True,
    }
