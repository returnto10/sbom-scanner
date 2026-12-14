"""Explicit online smoke check with public packages only; no private inputs.

Checks four things the unit tests can only simulate:
1. real network requests reach OSV and return `complete` (no silent partial);
2. a second run refreshes candidates but reuses every unchanged detail (no GET);
3. the saved manifest replays offline with network sockets blocked;
4. version prefilter keeps every package-wide finding it should, and is labelled.

Each scope uses its own store so both cold runs are actually cold.
"""

from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import socket

from sbom_scanner.judge.ranges import judge
from sbom_scanner.models import Component, Ecosystem, Source
from sbom_scanner.vulndb.osv import OsvClient, http_transport, load_result, save_result
from sbom_scanner.vulndb.snapshot import SnapshotStore

COMPONENT = Component(Ecosystem.NPM, 'lodash', '4.17.20', Source.PUBLIC)
ROOT = Path(__file__).resolve().parents[1] / 'data/osv-smoke'


def candidates_of(store: SnapshotStore, result) -> set[str]:
    seen = set()
    for key in result.query_snapshots:
        for entry in json.loads(store.get(key).raw).get('results', []):
            for item in entry.get('vulns', []):
                if isinstance(item, dict) and isinstance(item.get('id'), str):
                    seen.add(item['id'])
    return seen


def replay_offline(store: SnapshotStore, component: Component, manifest: str):
    """Prove the manifest is self-contained: any socket use during replay fails."""
    original = socket.socket

    def blocked(*args, **kwargs):
        raise AssertionError('offline replay attempted a network connection')

    socket.socket = blocked
    try:
        replayed = load_result(store, manifest)
        by_id = {}
        for key in replayed.advisory_snapshots:
            advisory = json.loads(store.get(key).raw)
            by_id[advisory['id']] = judge(component, advisory).assessment.verdict.value
    finally:
        socket.socket = original
    return replayed, by_id


def measure(scope: str) -> dict:
    root = ROOT / scope
    shutil.rmtree(root, ignore_errors=True)
    store = SnapshotStore(root)
    calls = Counter()

    def counted(method, path, payload, timeout):
        calls[method] += 1
        return http_transport(method, path, payload, timeout)

    client = OsvClient(store, transport=counted, timeout=10, attempts=2, max_pages=3,
                       max_candidates=100, scope=scope)

    first = client.fetch(COMPONENT)
    first_calls = Counter(calls)
    candidates = candidates_of(store, first)
    replayed, by_id = replay_offline(store, COMPONENT, save_result(store, first))

    calls.clear()
    second = client.fetch(COMPONENT)
    second_calls = Counter(calls)
    reusable = second.advisory_snapshots == first.advisory_snapshots

    return {
        'scope': first.scope,
        'notes': list(first.notes),
        'candidates': len(candidates),
        'candidate_ids': sorted(candidates),
        'details': len(first.advisory_snapshots),
        'first_status': first.status,
        'first_requests': dict(first_calls),
        'second_status': second.status,
        'second_requests': dict(second_calls),
        'details_unchanged_between_runs': reusable,
        'cache_reused_without_detail_get': reusable and second_calls.get('GET', 0) == 0,
        'offline_manifest_equal': first == replayed,
        'offline_verdicts': dict(Counter(by_id.values())),
        'affected_ids': sorted(k for k, v in by_id.items() if v == 'affected'),
        'diagnostics': sorted(set(first.diagnostics + second.diagnostics)),
    }


def main() -> None:
    package_run = measure('package')
    version_run = measure('version')
    report = {
        'checked_at': datetime.now(timezone.utc).isoformat(),
        'package': 'npm:lodash@4.17.20',
        'package_scope': package_run,
        'version_scope': version_run,
        'candidates_removed_by_prefilter': package_run['candidates'] - version_run['candidates'],
        'prefilter_is_subset': set(version_run['candidate_ids']) <= set(package_run['candidate_ids']),
        'affected_set_unchanged': version_run['affected_ids'] == package_run['affected_ids'],
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))

    for name, run in (('package', package_run), ('version', version_run)):
        if run['first_status'] != 'complete' or run['second_status'] != 'complete':
            raise SystemExit(f'{name} scope: OSV fetch was not complete')
        if not run['offline_manifest_equal']:
            raise SystemExit(f'{name} scope: offline replay diverged from the live result')
        if not run['cache_reused_without_detail_get']:
            raise SystemExit(f'{name} scope: unchanged details were fetched again')
        if run['details'] != run['candidates']:
            raise SystemExit(f'{name} scope: details do not cover every candidate')
    if version_run['scope'] != 'version' or version_run['notes']:
        raise SystemExit('version scope did not actually prefilter')
    if not report['prefilter_is_subset']:
        raise SystemExit('version prefilter returned candidates outside the package sweep')
    if not report['affected_set_unchanged']:
        raise SystemExit('version prefilter changed the affected set on this package')


if __name__ == '__main__':
    main()
