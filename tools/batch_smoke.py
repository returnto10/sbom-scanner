"""Compare per-component, batched, and batched+concurrent sweeps on real packages.

All runs are cold (separate stores) so request counts and elapsed time are
comparable. Asserts that batching/concurrency change the cost and nothing
about the conclusions.

    PYTHONPATH=src .venv/Scripts/python.exe tools/batch_smoke.py
"""

from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import time
from urllib.error import HTTPError

from sbom_scanner.models import Component, Ecosystem, Source
from sbom_scanner.vulndb.osv import OsvClient, http_transport
from sbom_scanner.vulndb.snapshot import SnapshotStore

ROOT = Path(__file__).resolve().parents[1] / 'data/batch-smoke'

# Public, stale versions so most of them really do have candidates.
TARGETS = (
    ('lodash', '4.17.20'),
    ('express', '4.17.1'),
    ('axios', '0.21.1'),
    ('minimist', '1.2.0'),
    ('node-fetch', '2.6.0'),
    ('qs', '6.5.2'),
    ('debug', '2.6.8'),
    ('tar', '4.4.8'),
    ('underscore', '1.8.3'),
    ('moment', '2.19.3'),
    # 一个重复组件：真实 lockfile 里常见，串行会重复查询
    ('lodash', '4.17.20'),
)

COMPONENTS = tuple(Component(Ecosystem.NPM, name, version, Source.PUBLIC) for name, version in TARGETS)


def advisory_ids(store: SnapshotStore, result) -> list[str]:
    """Candidates per component come from its own details.

    After batching, `query_snapshots` points at a response shared by every
    query in the batch, so it can no longer attribute candidates to one
    component. `advisory_snapshots` still can.
    """
    return sorted(json.loads(store.get(key).raw)['id'] for key in result.advisory_snapshots)


def run(name: str, *, batched: bool, workers: int) -> dict:
    root = ROOT / name
    shutil.rmtree(root, ignore_errors=True)
    store = SnapshotStore(root)
    calls = Counter()

    def counted(method, path, payload, timeout):
        calls[method] += 1
        try:
            return http_transport(method, path, payload, timeout)
        except HTTPError as exc:
            if exc.code == 429:
                calls['429'] += 1
            raise

    client = OsvClient(store, transport=counted, timeout=15, attempts=2, workers=workers)
    started = time.monotonic()
    if batched:
        results = client.fetch_many(COMPONENTS)
    else:
        results = tuple(client.fetch(component) for component in COMPONENTS)
    elapsed = round(time.monotonic() - started, 1)
    ids = [advisory_ids(store, result) for result in results]
    return {
        'elapsed_seconds': elapsed,
        'requests': dict(calls),
        'statuses': sorted({result.status for result in results}),
        'scopes': sorted({result.scope for result in results}),
        'candidates': [len(item) for item in ids],
        'candidate_ids': ids,
        'detail_refs': sum(len(result.advisory_snapshots) for result in results),
        'distinct_details': len({key for result in results for key in result.advisory_snapshots}),
    }


def main() -> None:
    serial = run('serial', batched=False, workers=1)
    batched = run('batched', batched=True, workers=1)
    concurrent = run('concurrent', batched=True, workers=8)
    report = {
        'checked_at': datetime.now(timezone.utc).isoformat(),
        'components': len(COMPONENTS),
        'distinct_packages': len({(c.name, c.version) for c in COMPONENTS}),
        'serial': serial,
        'batched': batched,
        'concurrent': concurrent,
        'candidates_per_component': concurrent['candidates'],
        'candidates_total': sum(concurrent['candidates']),
        'detail_requests': concurrent['requests'].get('GET', 0),
        'detail_refs': concurrent['detail_refs'],
        'distinct_details': concurrent['distinct_details'],
        'same_candidate_sets': serial['candidate_ids'] == batched['candidate_ids'] == concurrent['candidate_ids'],
        'post_saved': serial['requests'].get('POST', 0) - concurrent['requests'].get('POST', 0),
        'wall_clock_speedup': round(serial['elapsed_seconds'] / max(concurrent['elapsed_seconds'], 0.1), 1),
        'throttled_responses': sum(run_['requests'].get('429', 0) for run_ in (serial, batched, concurrent)),
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))

    if not report['same_candidate_sets']:
        raise SystemExit('batching or concurrency changed the candidate sets')
    for name, run_ in (('serial', serial), ('batched', batched), ('concurrent', concurrent)):
        if run_['statuses'] != ['complete']:
            raise SystemExit(f'{name}: not complete: {run_["statuses"]}')
        if run_['requests'].get('GET', 0) != run_['distinct_details']:
            raise SystemExit(f'{name}: detail requests do not match distinct details')
    if concurrent['requests'].get('POST', 0) != 1:
        raise SystemExit('concurrent run used more than one candidate request')
    if serial['requests'].get('POST', 0) != len(COMPONENTS):
        raise SystemExit('serial run did not use one request per component')
    if concurrent['elapsed_seconds'] >= batched['elapsed_seconds']:
        raise SystemExit('concurrency did not reduce wall clock time')


if __name__ == '__main__':
    main()
