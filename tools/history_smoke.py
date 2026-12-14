"""D3 smoke: one scan history, written by the CLI, read by the API.

Everything here runs against a real PostgreSQL schema and the real scanner;
nothing is mocked except the OSV network calls the scanner makes. The script:

  1. creates a throwaway schema and migrates it to the current version
  2. scans the same lockfile twice, into two evidence directories, recording
     both runs with ``scan --record`` — same input, two ids, two rows
  3. starts the real API against that schema and pages the history
  4. asks for a diff with no ``against``: the API must pick the earlier run of
     the same input, and must say ``no_previous_run`` for the first one
  5. asks for a diff against an explicit scan, itself, a stranger, a bad id
  6. lists the same history through the CLI and compares the rows
  7. scans again with that stored row as ``--baseline-scan``

The evidence is the returned JSON, not this docstring: every step records the
status code and the fields that decide the claim.

    python tools/history_smoke.py --dsn postgresql://... --out docs/validation/d3-history-smoke.json
"""

from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

LOCKFILE = """{
  "name": "d3-demo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {"name": "d3-demo", "version": "1.0.0"},
    "node_modules/lodash": {"version": "4.17.20", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"},
    "node_modules/minimist": {"version": "1.2.5", "resolved": "https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz"}
  }
}
"""

# The same project one release later: minimist is gone. A diff against the
# first run must say "component removed", not "fixed".
LOCKFILE_V2 = """{
  "name": "d3-demo",
  "version": "1.0.1",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {"name": "d3-demo", "version": "1.0.1"},
    "node_modules/lodash": {"version": "4.17.20", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}
  }
}
"""


def call(base, method, path, timeout=300.0):
    request = Request(base + path, method=method)
    started = time.monotonic()
    try:
        with urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read().decode('utf-8')), time.monotonic() - started
    except HTTPError as exc:
        raw = exc.read()
        try:
            body = json.loads(raw.decode('utf-8'))
        except ValueError:
            body = {'raw': raw.decode('utf-8', 'replace')}
        return exc.code, body, time.monotonic() - started


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def run_cli(argv, *, env, cwd, timeout=600):
    started = time.monotonic()
    completed = subprocess.run([sys.executable, '-m', 'sbom_scanner', *argv], cwd=str(cwd),
                               env=env, capture_output=True, text=True, timeout=timeout)
    return completed.returncode, completed.stdout, completed.stderr, time.monotonic() - started


class Evidence:
    def __init__(self) -> None:
        self.steps = []

    def add(self, name: str, ok: bool, detail: dict) -> None:
        self.steps.append({'name': name, 'ok': bool(ok), 'detail': detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}")
        if not ok:
            print(json.dumps(detail, indent=2, ensure_ascii=False)[:2000])

    @property
    def ok(self) -> bool:
        return all(step['ok'] for step in self.steps)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog='history-smoke', description=__doc__.splitlines()[0])
    parser.add_argument('--dsn', default=os.environ.get('SBOM_DSN'), required=False,
                        help='PostgreSQL DSN (default: SBOM_DSN)')
    parser.add_argument('--out', help='write the evidence JSON here')
    parser.add_argument('--keep', action='store_true', help='keep the throwaway schema')
    parser.add_argument('--port', type=int, default=0, help='API port (default: any free port)')
    args = parser.parse_args(argv)
    if not args.dsn:
        print('error: --dsn or SBOM_DSN is required', file=sys.stderr)
        return 2
    return _run(args)


def _run(args) -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
    from contextlib import closing as _closing
    import psycopg
    from sbom_scanner.storage import Storage

    evidence = Evidence()
    schema = 'd3_' + os.urandom(4).hex()
    with _closing(psycopg.connect(args.dsn, autocommit=True)) as conn:
        conn.execute(f'create schema {schema}')
    joiner = '&' if '?' in args.dsn else '?'
    dsn = f'{args.dsn}{joiner}options=-csearch_path%3D{schema}'

    store = Storage(dsn)
    applied = store.migrate()
    evidence.add('migrations applied to a fresh schema', '0003' in applied,
                 {'applied': applied})

    root = Path(tempfile.mkdtemp(prefix='d3-smoke-'))
    lock = root / 'package-lock.json'
    lock.write_text(LOCKFILE, encoding='utf-8')
    input_sha = hashlib.sha256(lock.read_bytes()).hexdigest()
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / 'src'),
               SBOM_DSN=dsn)

    # -- the CLI writes the history ------------------------------------
    runs = {}
    for label in ('first', 'second'):
        code, out, err, seconds = run_cli(
            ['scan', str(lock), '--public', '--store', str(root / f'store-{label}'), '--record'],
            env=env, cwd=root)
        recorded = [line for line in out.splitlines() if line.startswith('入库')]
        scan_id = recorded[0].split('scan ', 1)[1].split('（', 1)[0] if recorded else None
        runs[label] = {'exit_code': code, 'scan_id': scan_id, 'seconds': round(seconds, 2)}
        evidence.add(f'cli scan {label} is recorded',
                     code in (0, 1, 2) and scan_id is not None,
                     {'exit_code': code, 'scan_id': scan_id, 'stdout_tail': out.splitlines()[-3:],
                      'stderr': err.strip()[:400]})
    first, second = runs['first']['scan_id'], runs['second']['scan_id']
    evidence.add('the two runs share the input but not the id',
                 bool(first and second and first != second),
                 {'first': first, 'second': second, 'input_sha256': input_sha})

    # -- the API reads the same history --------------------------------
    port = args.port or free_port()
    api = subprocess.Popen(
        [sys.executable, '-m', 'sbom_scanner.api', '--dsn', dsn,
         '--store', str(root / 'store-first'), '--port', str(port), '--no-migrate'],
        cwd=str(Path(__file__).resolve().parents[1]), env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    base = f'http://127.0.0.1:{port}'
    try:
        for _ in range(120):
            try:
                if call(base, 'GET', '/healthz', timeout=2)[0] == 200:
                    break
            except OSError:
                time.sleep(0.25)
        else:
            evidence.add('api is listening', False, {'port': port})
            raise SystemExit(1)
        evidence.add('api is listening', True, {'port': port, 'database': dsn.split('@')[-1]})

        status, page, _ = call(base, 'GET', '/v1/scans')
        ids = [row['id'] for row in page.get('scans', [])]
        evidence.add('history lists both runs, newest first', status == 200 and ids == [second, first],
                     {'status': status, 'ids': ids, 'limit': page.get('limit'),
                      'next_cursor': page.get('next_cursor'), 'filters': page.get('filters')})

        status, filtered, _ = call(base, 'GET', f'/v1/scans?input_sha256={input_sha}')
        evidence.add('history filters by input',
                     status == 200 and {row['input']['sha256'] for row in filtered['scans']} == {input_sha},
                     {'status': status, 'rows': len(filtered.get('scans', [])),
                      'filters': filtered.get('filters')})

        status, small, _ = call(base, 'GET', '/v1/scans?limit=1')
        cursor = small.get('next_cursor')
        status2, rest, _ = call(base, 'GET', f'/v1/scans?limit=1&cursor={cursor}')
        evidence.add('history pages with a cursor and no repeats',
                     status == 200 and status2 == 200 and cursor
                     and [row['id'] for row in small['scans']] == [second]
                     and [row['id'] for row in rest['scans']] == [first],
                     {'first_page': [row['id'] for row in small.get('scans', [])],
                      'second_page': [row['id'] for row in rest.get('scans', [])],
                      'next_cursor_after': rest.get('next_cursor')})

        status, default_diff, seconds = call(base, 'GET', f'/v1/scans/{second}/diff')
        diff = default_diff.get('diff') or {}
        evidence.add('a diff defaults to the earlier run of the same input',
                     status == 200 and default_diff.get('selection') == 'previous'
                     and (default_diff.get('baseline') or {}).get('id') == first,
                     {'status': status, 'seconds': round(seconds, 2),
                      'selection': default_diff.get('selection'),
                      'baseline': (default_diff.get('baseline') or {}).get('id'),
                      'comparable': diff.get('comparable'),
                      'verdict_changed': diff.get('verdict_changed'),
                      'counts': diff.get('counts'),
                      'changes': (diff.get('changes') or [])[:5]})

        status, alone, _ = call(base, 'GET', f'/v1/scans/{first}/diff')
        evidence.add('the first run has no previous baseline and says so',
                     status == 200 and alone.get('diff') is None
                     and alone.get('reason') == 'no_previous_run',
                     {'status': status, 'reason': alone.get('reason'),
                      'diff': alone.get('diff'), 'baseline': alone.get('baseline')})

        status, explicit, _ = call(base, 'GET', f'/v1/scans/{second}/diff?against={first}')
        evidence.add('a diff accepts an explicit baseline',
                     status == 200 and explicit.get('selection') == 'explicit'
                     and (explicit.get('diff') or {}).get('baseline', {}).get('id') == first,
                     {'status': status, 'selection': explicit.get('selection'),
                      'baseline': (explicit.get('diff') or {}).get('baseline')})

        refusals = {}
        for query, wanted in ((f'?against={second}', 400), ('?against=' + '0' * 64, 404),
                              ('?against=nonsense', 400), ('', None)):
            path = f'/v1/scans/{second}/diff{query}' if query else f'/v1/scans/{"0" * 64}/diff'
            status, body, _ = call(base, 'GET', path)
            refusals[query or 'missing scan'] = {'status': status,
                                                 'code': (body.get('error') or {}).get('code')}
        evidence.add('bad diffs are refused with stable codes',
                     refusals[f'?against={second}']['code'] == 'baseline_is_current'
                     and refusals['?against=' + '0' * 64]['code'] == 'baseline_not_found'
                     and refusals['?against=nonsense']['code'] == 'invalid_against'
                     and refusals['missing scan']['code'] == 'scan_not_found',
                     refusals)

        # -- the CLI reads the same rows ---------------------------------
        code, out, err, _ = run_cli(['history', '--dsn', dsn], env=env, cwd=root)
        listed = [line for line in out.splitlines() if line[:4].isdigit()]
        evidence.add('the cli lists the same rows as the api',
                     code == 0 and len(listed) == 2 and second[:12] in out and first[:12] in out,
                     {'exit_code': code, 'rows': listed, 'stderr': err.strip()[:400]})

        json_path = root / 'history.json'
        code, _, err, _ = run_cli(['history', '--dsn', dsn, '--json', str(json_path),
                                   '--quiet'], env=env, cwd=root)
        exported = json.loads(json_path.read_text(encoding='utf-8'))
        evidence.add('the cli exports the same entry shape for stored rows',
                     code == 0 and exported.get('source') == 'postgres'
                     and [entry['scan_id'] for entry in exported['entries']] == [second, first]
                     and set(exported['entries'][0]) >= {'scan_id', 'generated_at', 'mode', 'tool',
                                                          'coverage', 'scope', 'public', 'input',
                                                          'manifest', 'store', 'counts'},
                     {'exit_code': code, 'source': exported.get('source'),
                      'next_cursor': exported.get('next_cursor'),
                      'entry_keys': sorted(exported['entries'][0]) if exported.get('entries') else []})

        # -- a real change: the same project, one dependency dropped ------
        variant = root / 'package-lock.v2.json'
        variant.write_text(LOCKFILE_V2, encoding='utf-8')
        code, out, err, seconds = run_cli(
            ['scan', str(variant), '--public', '--store', str(root / 'store-variant'),
             '--record'], env=env, cwd=root)
        recorded = [line for line in out.splitlines() if line.startswith('入库')]
        later = recorded[0].split('scan ', 1)[1].split('（', 1)[0] if recorded else None
        status, moved, _ = call(base, 'GET', f'/v1/scans/{later}/diff?against={first}')
        counts = (moved.get('diff') or {}).get('counts') or {}
        evidence.add('a dropped dependency is explained, not guessed',
                     status == 200 and later and counts.get('component_removed', 0) > 0
                     and (moved.get('diff') or {}).get('input_changed') is True,
                     {'status': status, 'variant_scan': later, 'seconds': round(seconds, 2),
                      'input_changed': (moved.get('diff') or {}).get('input_changed'),
                      'removed': counts.get('component_removed'),
                      'still_affected': counts.get('still_affected'),
                      'changes': [(item['kind'], item['component'])
                                  for item in (moved.get('diff') or {}).get('changes', [])[:4]]})

        # -- the CLI uses a stored row as a baseline ---------------------
        code, out, err, seconds = run_cli(
            ['scan', str(lock), '--public', '--store', str(root / 'store-third'),
             '--baseline-scan', first], env=env, cwd=root)
        baseline_lines = [line for line in out.splitlines() if line.startswith('基线')]
        evidence.add('the cli can take a stored scan as its baseline',
                     code in (0, 1, 2) and baseline_lines and first[:12] in baseline_lines[0],
                     {'exit_code': code, 'seconds': round(seconds, 2),
                      'baseline_line': baseline_lines[0] if baseline_lines else None,
                      'change_lines': [line for line in out.splitlines() if line.startswith('变化')],
                      'stderr': err.strip()[:400]})
        rows = store.list_scans(limit=10)['scans']
        evidence.add('a run without --record stays out of the history',
                     len(rows) == 3,
                     {'rows': len(rows), 'ids': [row['id'] for row in rows],
                      'recorded_by_this_script': 3})
    finally:
        api.terminate()
        try:
            api.wait(10)
        except subprocess.TimeoutExpired:
            api.kill()

    payload = {
        'schema': 'sbom.d3-evidence/v1',
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'database': {'schema': schema, 'migrations': applied},
        'input': {'name': lock.name, 'sha256': input_sha},
        'scans': {'first': first, 'second': second},
        'steps': evidence.steps,
        'ok': evidence.ok,
    }
    if args.out:
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(payload, indent=2, ensure_ascii=False)
        prefix = json.dumps(str(root), ensure_ascii=False)[1:-1]
        target.write_text(serialized.replace(prefix, '<TEMP>') + '\n', encoding='utf-8')
        print(f'evidence: {target}')

    if not args.keep:
        with _closing(psycopg.connect(args.dsn, autocommit=True)) as conn:
            conn.execute(f'drop schema {schema} cascade')
    return 0 if evidence.ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
