"""Optional metadata-only refresh for the public, pinned prose evaluation set."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from urllib.parse import quote
from urllib.request import Request, urlopen

DATA = Path(__file__).resolve().parents[1] / 'benchmarks/accuracy'
# New sets require a public-package review before looking up names.
PUBLIC_SET = 'e02525cb9c29daa3bb0c7024fe62a3fd717f2356462782bafed52ceeac47cea9'


def fetch(pair):
    ecosystem, name = pair
    key = quote(name, safe='@')
    if ecosystem == 'npm':
        url = f'https://registry.npmjs.org/{key}'
        field = 'versions'
    else:
        url = f'https://pypi.org/pypi/{key}/json'
        field = 'releases'
    with urlopen(Request(url, headers={'Accept': 'application/json'}), timeout=12) as stream:
        raw = stream.read(16 * 1024 * 1024 + 1)
    if len(raw) > 16 * 1024 * 1024:
        raise ValueError('oversized registry response')
    doc = json.loads(raw)
    meta = doc['info'] if ecosystem == 'PyPI' else doc
    if meta['name'].lower() != name or not isinstance(doc[field], dict) or not doc[field]:
        raise ValueError('unexpected registry response')
    return {'name': name, 'ecosystem': ecosystem, 'url': url,
            'response_sha256': hashlib.sha256(raw).hexdigest(),
            'versions': sorted(k for k, value in doc[field].items() if value)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    raw = (DATA / 'prose.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != PUBLIC_SET:
        raise SystemExit('unreviewed public data')
    pairs = sorted({(r['ecosystem'], r['name']) for r in json.loads(raw)})
    with ThreadPoolExecutor(max_workers=3) as pool:
        rows = list(pool.map(fetch, pairs))
    data = {'prose_sha256': PUBLIC_SET, 'retrieved_utc': datetime.now(timezone.utc).isoformat(),
            'packages': rows}
    with args.out.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(data, stream, indent=2)
        stream.write('\n')
    print('registry metadata:', len(rows))


if __name__ == '__main__':
    main()
