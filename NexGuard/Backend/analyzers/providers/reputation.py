"""Read-only, consent-gated reputation lookups with durable budgets and caching."""
import base64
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

KEYS = {'virustotal': 'VIRUSTOTAL_API_KEY', 'vt_url': 'VIRUSTOTAL_API_KEY', 'web_risk': 'GOOGLE_WEB_RISK_API_KEY',
        'otx': 'OTX_API_KEY', 'abuseipdb': 'ABUSEIPDB_API_KEY', 'urlscan': 'URLSCAN_API_KEY',
        'meta_hash': 'METADEFENDER_API_KEY', 'meta_url': 'METADEFENDER_API_KEY',
        'hybrid_hash': 'HYBRID_ANALYSIS_API_KEY'}
LIMITS = {'virustotal': (4, 500), 'vt_url': (4, 500), 'web_risk': (30, 1000), 'otx': (30, 500),
          'abuseipdb': (30, 900), 'urlscan': (10, 100), 'meta_hash': (3, 50), 'meta_url': (3, 50),
          'hybrid_hash': (3, 50)}
MAX_RESPONSE = 1024 * 1024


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


def _safe_label(text, limit=60):
    return ' '.join(str(text or '').split())[:limit]


def _lookup(name, value, key, timeout):
    q = urllib.parse.quote(value, safe='')
    if name == 'hybrid_hash':
        query = urllib.parse.urlencode({'hash': value})
        payload = request_json('https://hybrid-analysis.com/api/v2/search/hash?' + query,
                               {'api-key': key, 'User-Agent': 'Falcon Sandbox'}, timeout)
        if isinstance(payload, dict) and isinstance(payload.get('reports'), list):
            rows = payload['reports']
        elif isinstance(payload, list):
            rows = payload
        else:
            raise ValueError('Invalid hash search')
        dict_rows = [row for row in rows if isinstance(row, dict)]
        verdicts = {str(row.get('verdict', '')).lower() for row in dict_rows}
        verdict = ('match' if 'malicious' in verdicts else 'context' if 'suspicious' in verdicts else
                   'no_match' if not rows else 'context')
        if not dict_rows:
            return verdict, 'Hybrid Analysis: no historical report found for this SHA-256; no file was submitted.'
        families = sorted({_safe_label(row.get('vx_family'), 40) for row in dict_rows if row.get('vx_family')})[:3]
        scores = [int(row['threat_score']) for row in dict_rows if isinstance(row.get('threat_score'), (int, float))]
        parts = [f'Hybrid Analysis: {len(dict_rows)} historical report(s)']
        if verdict == 'match':
            parts[0] += ' marked malicious'
        elif 'suspicious' in verdicts:
            parts[0] += ' marked suspicious'
        if scores:
            parts.append(f'highest threat score {max(scores)}/100')
        if families:
            parts.append('family: ' + ', '.join(families))
        return verdict, '; '.join(parts) + '. No file was submitted.'
    if name == 'meta_hash':
        body = request_json('https://api.metadefender.com/v4/hash/' + q, {'apikey': key}, timeout)
        scan = body.get('scan_results') or {}
        total = scan.get('total_avs')
        progress = scan.get('progress_percentage')
        if (progress is not None and progress != 100) or not isinstance(total, int) or total < 1:
            raise ValueError('Incomplete report')
        code = scan.get('scan_all_result_i')
        if code not in (0, 1, 2):
            raise ValueError('Unusable report')
        detected = scan.get('total_detected_avs')
        detected_str = f'{detected}/{total}' if isinstance(detected, int) else f'{total} checked'
        details = scan.get('scan_details') if isinstance(scan.get('scan_details'), dict) else {}
        flagged_rows = []
        clean_engines = []
        for engine, info in sorted(details.items()):
            if not isinstance(info, dict):
                continue
            eng_name = _safe_label(engine, 32)
            found = _safe_label(info.get('threat_found'), 60)
            if found:
                flagged_rows.append({'engine': eng_name, 'result': found, 'category': 'malicious'})
            elif eng_name:
                clean_engines.append(eng_name)
        hits = [f"{r['engine']} ({r['result'][:40]})" for r in flagged_rows[:4]]
        threat_name = _safe_label(body.get('threat_name'), 60)
        family = _safe_label(body.get('malware_family'), 40)
        if family.lower() in ('unknown', 'none', 'n/a'):
            family = ''
        mtypes = body.get('malware_type')
        type_list = [_safe_label(t, 24) for t in mtypes[:5] if t] if isinstance(mtypes, list) else []
        det_count = detected if isinstance(detected, int) else len(flagged_rows)
        structured = {
            'threat_label': threat_name,
            'categories': type_list,
            'families': [family] if family else [],
            'counts': {'malicious': det_count, 'suspicious': 0, 'undetected': max(0, total - det_count), 'total': total},
            'flagged': flagged_rows[:80],
            'clean': clean_engines[:80],
        }
        if code == 1:
            msg = f'MetaDefender: {detected_str} antivirus engine(s) flagged this file.'
            if threat_name:
                msg += f' Threat: {threat_name}.'
            if type_list:
                msg += ' Type: ' + ', '.join(type_list) + '.'
            if family:
                msg += f' Family: {family}.'
            if hits:
                msg += ' Flagged by: ' + ', '.join(hits) + '.'
            return 'match', msg, structured
        if code == 2:
            return 'context', f'MetaDefender: suspicious historical result ({detected_str} engines).', structured
        return 'no_match', f'MetaDefender: 0/{total} engines flagged this file.', structured
    if name == 'meta_url':
        body = request_json('https://api.metadefender.com/v4/url/' + q, {'apikey': key}, timeout)
        count = (body.get('lookup_results') or {}).get('detected_by')
        if not isinstance(count, int) or count < 0:
            raise ValueError('Invalid URL lookup')
        if count:
            return 'match', f'MetaDefender: {count} security source(s) flagged this URL.'
        return 'no_match', 'MetaDefender: 0 security sources flagged this URL.'
    if name == 'virustotal':
        body = request_json('https://www.virustotal.com/api/v3/files/' + q, {'x-apikey': key}, timeout)
        attrs = body['data']['attributes']
        stats = attrs['last_analysis_stats']
        if not isinstance(stats, dict) or not any(isinstance(v, int) and v > 0 for v in stats.values()):
            raise ValueError('No analysis available')
        malicious = stats.get('malicious', 0) if isinstance(stats.get('malicious'), int) else 0
        suspicious = stats.get('suspicious', 0) if isinstance(stats.get('suspicious'), int) else 0
        undetected = stats.get('undetected', 0) if isinstance(stats.get('undetected'), int) else 0
        total = sum(v for v in stats.values() if isinstance(v, int))
        ptc = attrs.get('popular_threat_classification') if isinstance(attrs.get('popular_threat_classification'), dict) else {}
        label = _safe_label(ptc.get('suggested_threat_label'), 60)
        categories = [_safe_label(x.get('value'), 24) for x in (ptc.get('popular_threat_category') or [])[:6]
                      if isinstance(x, dict) and x.get('value')]
        families = [_safe_label(x.get('value'), 24) for x in (ptc.get('popular_threat_name') or [])[:6]
                    if isinstance(x, dict) and x.get('value')]
        results = attrs.get('last_analysis_results') if isinstance(attrs.get('last_analysis_results'), dict) else {}
        flagged_rows = []
        clean_engines = []
        other_rows = []
        other_labels = {
            'timeout': 'Timeout',
            'confirmed-timeout': 'Timeout',
            'type-unsupported': 'Unable to process file type',
            'failure': 'Scan failed',
        }
        for engine, info in sorted(results.items()):
            if not isinstance(info, dict):
                continue
            eng_name = _safe_label(engine, 32)
            cat = str(info.get('category') or '').lower()
            if cat in ('malicious', 'suspicious'):
                rname = _safe_label(info.get('result'), 60) or cat.title()
                flagged_rows.append({'engine': eng_name, 'result': rname, 'category': cat})
            elif cat in ('undetected', 'harmless') and eng_name:
                clean_engines.append(eng_name)
            elif eng_name:
                other_rows.append({'engine': eng_name, 'result': other_labels.get(cat, '—'), 'category': cat or 'other'})
        structured = {
            'threat_label': label,
            'categories': categories,
            'families': families,
            'counts': {'malicious': malicious, 'suspicious': suspicious, 'undetected': undetected, 'total': total},
            'flagged': flagged_rows[:100],
            'clean': clean_engines[:100],
            'other': other_rows[:60],
        }
        if malicious > 0:
            msg = f'VirusTotal: {malicious}/{total} security engines flagged this file as malicious'
            if suspicious > 0:
                msg += f' ({suspicious} suspicious)'
            msg += '.'
            if label:
                msg += f' Threat label: {label}.'
            hits = [f"{r['engine']} ({r['result'][:40]})" for r in flagged_rows if r['category'] == 'malicious'][:4]
            if hits:
                msg += ' Flagged by: ' + ', '.join(hits) + '.'
            return 'match', msg, structured
        if suspicious > 0:
            return 'context', f'VirusTotal: 0/{total} engines marked malicious, {suspicious}/{total} marked suspicious.', structured
        return 'no_match', f'VirusTotal: 0/{total} security engines flagged this file.', structured
    if name == 'vt_url':
        url_id = base64.urlsafe_b64encode(value.encode('utf-8')).decode('ascii').rstrip('=')
        body = request_json('https://www.virustotal.com/api/v3/urls/' + url_id, {'x-apikey': key}, timeout)
        attrs = body['data']['attributes']
        stats = attrs['last_analysis_stats']
        if not isinstance(stats, dict) or not any(isinstance(v, int) and v > 0 for v in stats.values()):
            raise ValueError('No analysis available')
        malicious = stats.get('malicious', 0) if isinstance(stats.get('malicious'), int) else 0
        suspicious = stats.get('suspicious', 0) if isinstance(stats.get('suspicious'), int) else 0
        undetected = stats.get('undetected', 0) if isinstance(stats.get('undetected'), int) else 0
        total = sum(v for v in stats.values() if isinstance(v, int))
        results = attrs.get('last_analysis_results') if isinstance(attrs.get('last_analysis_results'), dict) else {}
        flagged_rows, clean_engines = [], []
        for engine, info in sorted(results.items()):
            if not isinstance(info, dict):
                continue
            eng_name = _safe_label(engine, 32)
            cat = str(info.get('category') or '').lower()
            if cat in ('malicious', 'suspicious'):
                flagged_rows.append({'engine': eng_name, 'result': _safe_label(info.get('result'), 60) or cat.title(), 'category': cat})
            elif cat in ('undetected', 'harmless') and eng_name:
                clean_engines.append(eng_name)
        structured = {
            'threat_label': '', 'categories': [], 'families': [],
            'counts': {'malicious': malicious, 'suspicious': suspicious, 'undetected': undetected, 'total': total},
            'flagged': flagged_rows[:100], 'clean': clean_engines[:100], 'other': [],
        }
        if malicious > 0:
            return 'match', f'VirusTotal: {malicious}/{total} security engines flagged this URL as malicious.', structured
        if suspicious > 0:
            return 'context', f'VirusTotal: 0/{total} engines marked malicious, {suspicious}/{total} suspicious.', structured
        return 'no_match', f'VirusTotal: 0/{total} security engines flagged this URL.', structured
    if name == 'web_risk':
        query = urllib.parse.urlencode([('uri', value), ('threatTypes', 'MALWARE'), ('threatTypes', 'SOCIAL_ENGINEERING'), ('key', key)])
        body = request_json('https://webrisk.googleapis.com/v1/uris:search?' + query, {}, timeout)
        threat = body.get('threat')
        if threat:
            types = threat.get('threatTypes') if isinstance(threat, dict) else None
            if isinstance(types, list) and types:
                pretty = ', '.join(_safe_label(t, 32).replace('_', ' ').lower() for t in types[:4])
                return 'match', f'Google Web Risk flagged this URL for: {pretty}.'
            return 'match', 'Google Web Risk flagged this URL as unsafe.'
        return 'no_match', 'Google Web Risk: no threat match found for this URL.'
    if name == 'otx':
        body = request_json('https://otx.alienvault.com/api/v1/indicators/domain/' + q + '/general', {'X-OTX-API-KEY': key}, timeout)
        info = body.get('pulse_info')
        if not isinstance(info, dict) or not isinstance(info.get('count'), int):
            raise ValueError('Invalid pulse response')
        count = info['count']
        if count > 0:
            return 'context', f'AlienVault OTX: {count} community threat report(s) mention this domain (context only).'
        return 'no_match', 'AlienVault OTX: 0 community threat reports mention this domain.'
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
        if rows:
            return 'context', f'urlscan.io: {len(rows)} historical public scan(s) found for this domain (not a new scan or verdict).'
        return 'no_match', 'urlscan.io: no historical public scans found in the last 30 days.'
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
    timeout = min(6.0, max(0, (deadline or time.monotonic() + 6) - time.monotonic()))
    if timeout < 0.1:
        return result(name, 'timed_out', summary='Scan time budget reached.')
    start = time.monotonic()
    sent = {'virustotal': 'sha256', 'vt_url': 'url', 'web_risk': 'url', 'otx': 'domain', 'abuseipdb': 'ip', 'urlscan': 'domain',
            'meta_hash': 'sha256', 'meta_url': 'url', 'hybrid_hash': 'sha256'}[name]
    try:
        looked = _lookup(name, value, key, timeout)
        if len(looked) == 3:
            verdict, summary, details = looked
        else:
            verdict, summary = looked
            details = None
        answer = result(name, 'ok', verdict=verdict, summary=summary, details=details, data_sent=sent,
                        latency_ms=int((time.monotonic() - start) * 1000))
        store.put_provider_cache(name, 'consented', digest, answer, expires(1800))
        return answer
    except urllib.error.HTTPError as exc:
        if exc.code == 404 and name in ('virustotal', 'vt_url', 'meta_hash'):
            summary = 'No historical URL report exists.' if name == 'vt_url' else 'No historical hash report exists.'
            answer = result(name, 'ok', verdict='no_match', summary=summary, data_sent=sent)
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
    from concurrent.futures import ThreadPoolExecutor
    deadline = time.monotonic() + 8
    try:
        ipaddress.ip_address(host)
        names = [('vt_url', url), ('abuseipdb', host), ('meta_url', url)]
    except ValueError:
        names = [('vt_url', url), ('meta_url', url)]
        if re.fullmatch(r'[a-zA-Z0-9.-]{1,253}', host):
            names.append(('otx', host))
    with ThreadPoolExecutor(max_workers=len(names)) as pool:
        return list(pool.map(lambda pair: lookup(pair[0], pair[1], consent=consent, store=store, deadline=deadline), names))
