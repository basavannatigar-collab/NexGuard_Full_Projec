"""Read-only, consent-gated reputation lookups with durable budgets and caching."""
import hashlib
import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from . import result

KEYS = {'virustotal': 'VIRUSTOTAL_API_KEY', 'web_risk': 'GOOGLE_WEB_RISK_API_KEY',
        'otx': 'OTX_API_KEY', 'abuseipdb': 'ABUSEIPDB_API_KEY', 'urlscan': 'URLSCAN_API_KEY',
        'meta_hash': 'METADEFENDER_API_KEY', 'meta_url': 'METADEFENDER_API_KEY',
        'hybrid_hash': 'HYBRID_ANALYSIS_API_KEY'}
LIMITS = {'virustotal': (4, 500), 'web_risk': (30, 1000), 'otx': (30, 500),
          'abuseipdb': (30, 900), 'urlscan': (10, 100), 'meta_hash': (3, 50), 'meta_url': (3, 50),
          'hybrid_hash': (3, 50)}
MAX_RESPONSE = 256 * 1024


def expires(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(timespec='seconds')


def configuration():
    return {name: {'configured': bool(os.environ.get(env, '').strip()),
                   'local_per_minute': LIMITS[name][0], 'local_per_day': LIMITS[name][1]}
            for name, env in KEYS.items()}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request_json(url, headers, timeout, data=None):
    req = urllib.request.Request(url, data=data, headers={'Accept': 'application/json', 'User-Agent': 'NexGuard/1.0', **headers})
    deadline = time.monotonic() + timeout
    for attempt in range(2):
        try:
            with urllib.request.build_opener(NoRedirect).open(req, timeout=max(0.1, deadline - time.monotonic())) as response:
                raw = response.read(MAX_RESPONSE + 1)
            break
        except urllib.error.HTTPError as exc:
            delay = 0.2 if exc.code in (500, 502, 503, 504) else 0
            if exc.code == 429:
                try:
                    delay = float(exc.headers.get('Retry-After', '0'))
                except (AttributeError, ValueError):
                    delay = 0
            if attempt or not 0 < delay <= 1 or time.monotonic() + delay + 0.1 >= deadline:
                raise
            time.sleep(delay)
    if len(raw) > MAX_RESPONSE:
        raise ValueError('Response too large')
    body = json.loads(raw)
    if not isinstance(body, (dict, list)):
        raise ValueError('Invalid response')
    return body


def _lookup(name, value, key, timeout):
    q = urllib.parse.quote(value, safe='')
    if name == 'hybrid_hash':
        data = urllib.parse.urlencode({'hash': value}).encode('ascii')
        rows = request_json('https://www.hybrid-analysis.com/api/v2/search/hash',
                            {'api-key': key, 'User-Agent': 'Falcon Sandbox',
                             'Content-Type': 'application/x-www-form-urlencoded'}, timeout, data=data)
        if not isinstance(rows, list):
            raise ValueError('Invalid hash search')
        verdicts = {str(row.get('verdict', '')).lower() for row in rows if isinstance(row, dict)}
        return ('match' if 'malicious' in verdicts else 'context' if 'suspicious' in verdicts else
                'no_match' if not rows else 'context', 'Hybrid Analysis historical hash search; no file was submitted.')
    if name == 'meta_hash':
        body = request_json('https://api.metadefender.com/v4/hash/' + q, {'apikey': key}, timeout)
        scan = body.get('scan_results') or {}
        if scan.get('progress_percentage') != 100 or not isinstance(scan.get('total_avs'), int) or scan['total_avs'] < 1:
            raise ValueError('Incomplete report')
        code = scan.get('scan_all_result_i')
        if code not in (0, 1, 2):
            raise ValueError('Unusable report')
        return ('match' if code == 1 else 'context' if code == 2 else 'no_match', 'MetaDefender historical hash report.')
    if name == 'meta_url':
        body = request_json('https://api.metadefender.com/v4/url/' + q, {'apikey': key}, timeout)
        count = (body.get('lookup_results') or {}).get('detected_by')
        if not isinstance(count, int) or count < 0:
            raise ValueError('Invalid URL lookup')
        return ('match' if count else 'no_match', 'MetaDefender URL reputation lookup.')
    if name == 'virustotal':
        body = request_json('https://www.virustotal.com/api/v3/files/' + q, {'x-apikey': key}, timeout)
        stats = body['data']['attributes']['last_analysis_stats']
        if not isinstance(stats, dict) or not any(isinstance(v, int) and v > 0 for v in stats.values()):
            raise ValueError('No analysis available')
        return ('match' if stats.get('malicious', 0) > 0 else 'context' if stats.get('suspicious', 0) > 0 else 'no_match', 'VirusTotal file hash analysis.')
    if name == 'web_risk':
        query = urllib.parse.urlencode([('uri', value), ('threatTypes', 'MALWARE'), ('threatTypes', 'SOCIAL_ENGINEERING'), ('key', key)])
        body = request_json('https://webrisk.googleapis.com/v1/uris:search?' + query, {}, timeout)
        return ('match' if body.get('threat') else 'no_match', 'Google Web Risk URL lookup.')
    if name == 'otx':
        body = request_json('https://otx.alienvault.com/api/v1/indicators/domain/' + q + '/general', {'X-OTX-API-KEY': key}, timeout)
        info = body.get('pulse_info')
        if not isinstance(info, dict) or not isinstance(info.get('count'), int):
            raise ValueError('Invalid pulse response')
        return ('context' if info['count'] > 0 else 'no_match', 'OTX community domain pulse references are contextual.')
    if name == 'abuseipdb':
        query = urllib.parse.urlencode({'ipAddress': value, 'maxAgeInDays': 90})
        body = request_json('https://api.abuseipdb.com/api/v2/check?' + query, {'Key': key}, timeout)
        score = body['data']['abuseConfidenceScore']
        if not isinstance(score, int) or not 0 <= score <= 100:
            raise ValueError('Invalid confidence')
        return ('context' if score > 0 else 'no_match', f'AbuseIPDB reported confidence {score}/100 for this IP.')
    if name == 'urlscan':
        # Search historical public scans by domain. No URL is submitted for a new scan.
        query = urllib.parse.urlencode({'q': 'page.domain:"' + value + '" AND date:>now-30d', 'size': 10})
        body = request_json('https://urlscan.io/api/v1/search/?' + query, {'API-Key': key}, timeout)
        rows = body.get('results')
        if not isinstance(rows, list):
            raise ValueError('Invalid search result')
        return ('context' if rows else 'no_match', 'Historical urlscan domain results; not a new scan or a verdict.')
    raise ValueError('Unsupported provider')


def lookup(name, value, *, consent, store, deadline=None):
    if consent is not True:
        return result(name, 'skipped_no_consent', summary='External lookup was not authorized.')
    key = os.environ.get(KEYS[name], '').strip()
    if not key:
        return result(name, 'not_configured', summary='Provider is not configured.')
    digest = hashlib.sha256(value.encode()).hexdigest()
    cached = store.get_provider_cache(name, 'consented', digest)
    if cached:
        return {**cached, 'cached': True, 'data_sent': 'none'}
    if store.get_provider_cache(name, 'circuit', 'global'):
        return result(name, 'failed', summary='Provider temporarily paused after failures.')
    if store.rate_limit_exceeded('provider_claim_' + name, digest, 1, 20):
        return result(name, 'not_run', summary='An identical lookup is already in progress or was recently attempted.')
    minute, day = LIMITS[name]
    if store.rate_limit_exceeded('provider_min_' + name, 'global', minute, 60):
        return result(name, 'rate_limited', summary='NexGuard minute budget reached.')
    if store.rate_limit_exceeded('provider_day_' + name, 'global', day, 86400):
        return result(name, 'quota_exhausted', summary='NexGuard daily budget reached.')
    timeout = min(3.0, max(0, (deadline or time.monotonic() + 3) - time.monotonic()))
    if timeout < 0.1:
        return result(name, 'timed_out', summary='Scan time budget reached.')
    start = time.monotonic()
    sent = {'virustotal': 'sha256', 'web_risk': 'url', 'otx': 'domain', 'abuseipdb': 'ip', 'urlscan': 'domain',
            'meta_hash': 'sha256', 'meta_url': 'url', 'hybrid_hash': 'sha256'}[name]
    try:
        verdict, summary = _lookup(name, value, key, timeout)
        answer = result(name, 'ok', verdict=verdict, summary=summary, data_sent=sent,
                        latency_ms=int((time.monotonic() - start) * 1000))
        store.put_provider_cache(name, 'consented', digest, answer, expires(1800))
        return answer
    except urllib.error.HTTPError as exc:
        if exc.code == 404 and name in ('virustotal', 'meta_hash'):
            answer = result(name, 'ok', verdict='no_match', summary='No historical hash report exists.', data_sent=sent)
            store.put_provider_cache(name, 'consented', digest, answer, expires(1800))
            return answer
        status = 'rate_limited' if exc.code == 429 else 'failed'
    except (TimeoutError, urllib.error.URLError) as exc:
        status = 'timed_out' if isinstance(exc, TimeoutError) or isinstance(getattr(exc, 'reason', None), TimeoutError) else 'failed'
    except (ValueError, KeyError, TypeError, AttributeError, OSError):
        status = 'failed'
    store.put_provider_cache(name, 'circuit', 'global', {'paused': True}, expires(30))
    return result(name, status, summary='Provider lookup did not complete.', data_sent=sent)


def url_lookups(url, host, *, consent, store):
    deadline = time.monotonic() + 12
    try:
        ipaddress.ip_address(host)
        names = [('web_risk', url), ('abuseipdb', host), ('meta_url', url)]
    except ValueError:
        names = [('web_risk', url), ('meta_url', url)]
        if re.fullmatch(r'[a-zA-Z0-9.-]{1,253}', host):
            names.extend([('otx', host), ('urlscan', host)])
    return [lookup(name, value, consent=consent, store=store, deadline=deadline) for name, value in names]
