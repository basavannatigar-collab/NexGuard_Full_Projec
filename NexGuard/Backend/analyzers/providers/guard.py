"""Durable local budgets and consent-scoped cache for legacy lookups."""
import hashlib
import time
import urllib.error

from .reputation import expires

LIMITS = {'circl_hashlookup': (30, 1000), 'malwarebazaar': (10, 300),
          'safe_browsing': (30, 1000), 'phishtank': (10, 200), 'rdap': (15, 300)}


class LookupStopped(Exception):
    def __init__(self, status, attempted=False):
        self.status = status
        self.attempted = attempted
        super().__init__(status)


def run(provider, value, callback, store, ttl=None):
    """Call only after consent has been checked by the caller."""
    if store is None:
        # External calls require durable budgets and deduplication, including
        # when a caller invokes an analyzer directly.
        raise LookupStopped('not_run')
    digest = hashlib.sha256(value.encode('utf-8')).hexdigest()
    scope = 'consented_v2' if ttl else 'consented'
    cached = store.get_provider_cache(provider, scope, digest)
    if cached is not None:
        return cached['value'], True
    if store.get_provider_cache(provider, 'circuit', 'global'):
        raise LookupStopped('failed')
    if store.rate_limit_exceeded('legacy_claim_' + provider, digest, 1, 20):
        raise LookupStopped('not_run')
    minute, day = LIMITS[provider]
    if store.rate_limit_exceeded('legacy_min_' + provider, 'global', minute, 60):
        raise LookupStopped('rate_limited')
    if store.rate_limit_exceeded('legacy_day_' + provider, 'global', day, 86400):
        raise LookupStopped('quota_exhausted')
    for attempt in range(2):
        try:
            value_out = callback()
            seconds = ttl(value_out) if ttl else 1800
            if seconds > 0:
                store.put_provider_cache(provider, scope, digest, {'value': value_out}, expires(seconds))
            return value_out, False
        except urllib.error.HTTPError as exc:
            if attempt == 0 and exc.code in (500, 502, 503, 504):
                time.sleep(0.2)
                continue
            status = 'rate_limited' if exc.code in (429, 509) else 'failed'
        except (TimeoutError, urllib.error.URLError) as exc:
            status = 'timed_out' if isinstance(exc, TimeoutError) or isinstance(getattr(exc, 'reason', None), TimeoutError) else 'failed'
        except (ValueError, OSError):
            status = 'failed'
        store.put_provider_cache(provider, 'circuit', 'global', {'paused': True}, expires(30))
        raise LookupStopped(status, attempted=True)
