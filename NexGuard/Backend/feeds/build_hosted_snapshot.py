"""Build an optional hosted index locally after reviewing source terms.

No submitted user data is read or sent. The output contains URL fingerprints only.
"""
import argparse
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyzers.feed_snapshot import fingerprint, MAX_BYTES
from analyzers.url_analyzer import normalize
from feeds import update_feeds


def build(sources, output):
    entries = {}
    if 'openphish' in sources and os.environ.get('NEXGUARD_OPENPHISH_WRITTEN_PERMISSION') != '1':
        raise ValueError('OpenPhish requires written permission for hosted detection')
    for source in sorted(set(sources)):
        if source == 'openphish':
            urls = update_feeds._fetch_text_feed(source, 'https://openphish.com/feed.txt')
        elif source == 'urlhaus':
            urls = update_feeds._fetch_urlhaus(os.environ.get('ABUSECH_AUTH_KEY', '').strip())
        elif source == 'phishtank':
            key = os.environ.get('PHISHTANK_API_KEY', '').strip()
            if not key:
                raise ValueError('PHISHTANK_API_KEY is required')
            urls = update_feeds._fetch_phishtank(key)
        elif source == 'phishing_database':
            urls = update_feeds._fetch_text_feed(source, update_feeds.PHISHING_DATABASE_URL)
        else:
            raise ValueError('Unknown source')
        hashes = set()
        for url in urls:
            try:
                normalized = normalize(url)
                if normalized:
                    hashes.add(fingerprint(normalized))
            except ValueError:
                continue
        if not hashes:
            raise ValueError('Feed returned no usable records')
        entries[source] = {'fetched_at': time.time(), 'hashes': sorted(hashes)[:12000],
                           'truncated': len(hashes) > 12000}
    raw = json.dumps({'version': 1, 'sources': entries}, separators=(',', ':')).encode()
    if len(raw) > MAX_BYTES:
        raise ValueError('Snapshot exceeds size limit')
    target = Path(output)
    temp = target.with_suffix('.tmp')
    try:
        temp.write_bytes(raw)
        temp.replace(target)
    finally:
        temp.unlink(missing_ok=True)
    return {name: len(data['hashes']) for name, data in entries.items()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', action='append', choices=['openphish', 'urlhaus', 'phishtank', 'phishing_database'], required=True)
    parser.add_argument('--acknowledge-source-terms', action='store_true', required=True)
    parser.add_argument('--output', default=str(Path(__file__).with_name('hosted_snapshot.json')))
    args = parser.parse_args()
    try:
        print('Snapshot records:', build(args.source, args.output))
    except Exception as exc:
        sys.exit('Snapshot not updated: ' + type(exc).__name__)
