"""Measure how much the version prefilter reduces candidate counts on public packages.

Two sweeps per package against the live API: one package-wide, one with the
exact version. Prints JSON so the numbers in docs/validation can be re-derived.
Nothing here writes snapshots; it only counts candidates.

    PYTHONPATH=src .venv/Scripts/python.exe tools/prefilter_ab.py
"""

from datetime import datetime, timezone
import json
import urllib.request

BASE = 'https://api.osv.dev/v1/querybatch'

# Public, deliberately stale versions: the point is to include packages that
# really are affected by many advisories, not to make the ratio look good.
TARGETS = (
    ('npm', 'lodash', '4.17.20'),
    ('npm', 'express', '4.17.1'),
    ('npm', 'axios', '0.21.1'),
    ('npm', 'minimist', '1.2.0'),
    ('npm', 'node-fetch', '2.6.0'),
    ('PyPI', 'pyyaml', '5.4'),
    ('PyPI', 'django', '3.2.0'),
    ('PyPI', 'tensorflow', '2.8.0'),
)


def query(queries: list[dict]) -> list[dict]:
    request = urllib.request.Request(
        BASE, method='POST', data=json.dumps({'queries': queries}).encode(),
        headers={'Content-Type': 'application/json', 'User-Agent': 'sbom-scanner/0.1.0'})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read())['results']


def ids(result: dict) -> set[str]:
    return {item['id'] for item in result.get('vulns', []) if isinstance(item.get('id'), str)}


def main() -> None:
    rows = []
    for ecosystem, name, version in TARGETS:
        package = {'package': {'ecosystem': ecosystem, 'name': name}}
        wide, narrow = query([package, dict(package, version=version)])
        whole, exact = ids(wide), ids(narrow)
        rows.append({
            'package': f'{ecosystem}:{name}@{version}',
            'package_scope': len(whole),
            'version_scope': len(exact),
            'removed': len(whole) - len(exact),
            'subset': exact <= whole,
            'single_digit': len(exact) < 10,
        })
    report = {
        'checked_at': datetime.now(timezone.utc).isoformat(),
        'api': BASE,
        'packages': len(rows),
        'single_digit_count': sum(row['single_digit'] for row in rows),
        'removed_share': round(1 - sum(r['version_scope'] for r in rows) / max(1, sum(r['package_scope'] for r in rows)), 4),
        'all_subsets': all(row['subset'] for row in rows),
        'rows': rows,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if not report['all_subsets']:
        raise SystemExit('version scope returned an advisory the package sweep did not')


if __name__ == '__main__':
    main()
