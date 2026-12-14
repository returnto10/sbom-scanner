"""D1 smoke: drive the local API end to end and record what it actually answered.

Assumes a server is already running (``python -m sbom_scanner.api``). Writes one
JSON file with every request, its status and the stable error code, plus the
downloaded reports, so the validation note can quote real output instead of a
description of it.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

IDEMPOTENCY = 'd1-demo-key-1'


def call(base: str, method: str, path: str, body: bytes | None = None,
         headers: dict | None = None, timeout: float = 300.0):
    request = Request(base + path, data=body, method=method, headers=headers or {})
    started = time.monotonic()
    try:
        with urlopen(request, timeout=timeout) as response:
            return response.status, dict(response.headers), response.read(), time.monotonic() - started
    except HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read(), time.monotonic() - started


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='exercise the D1 API')
    parser.add_argument('--base', default='http://127.0.0.1:8765')
    parser.add_argument('--lockfile', required=True)
    parser.add_argument('--out', required=True, help='evidence JSON')
    parser.add_argument('--html', help='where to save the downloaded HTML report')
    parser.add_argument('--report', help='where to save the downloaded JSON report')
    args = parser.parse_args(argv)

    lock = Path(args.lockfile).read_text(encoding='utf-8')
    steps: list[dict] = []

    def record(name: str, status: int, headers: dict, raw: bytes, elapsed: float, **extra):
        body_text = raw.decode('utf-8', 'replace')
        entry = {'step': name, 'status': status, 'elapsed_ms': round(elapsed * 1000, 1),
                 'content_type': headers.get('Content-Type', ''), **extra}
        try:
            parsed = json.loads(body_text)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict) and 'error' in parsed:
            entry['error_code'] = parsed['error'].get('code')
        if isinstance(parsed, dict) and 'id' in parsed:
            entry['id'] = parsed['id']
        if isinstance(parsed, dict) and 'idempotent_replay' in parsed:
            entry['idempotent_replay'] = parsed['idempotent_replay']
        if isinstance(parsed, dict) and 'counts' in parsed:
            entry['counts'] = parsed['counts']
            entry['exit_code'] = parsed.get('exit_code')
            entry['coverage'] = parsed.get('coverage')
        steps.append(entry)
        return parsed

    # 1. health
    status, headers, raw, took = call(args.base, 'GET', '/healthz')
    record('healthz', status, headers, raw, took)

    # 2. submit with an idempotency key
    payload = json.dumps({'name': Path(args.lockfile).name, 'content': lock,
                          'public': True}).encode()
    status, headers, raw, took = call(args.base, 'POST', '/v1/scans', payload,
                                      {'Content-Type': 'application/json',
                                       'Idempotency-Key': IDEMPOTENCY})
    created = record('submit', status, headers, raw, took,
                     location=headers.get('Location', ''))
    if status != 201 or not created:
        print(json.dumps(steps, indent=2, ensure_ascii=False))
        print('submission failed, stopping', file=sys.stderr)
        return 1
    scan_id = created['id']

    # 3. read the summary back
    status, headers, raw, took = call(args.base, 'GET', f'/v1/scans/{scan_id}')
    record('get_summary', status, headers, raw, took)

    # 4. download both formats
    status, headers, raw, took = call(args.base, 'GET', f'/v1/scans/{scan_id}/report')
    record('download_json', status, headers, raw, took)
    if args.report and status == 200:
        Path(args.report).parent.mkdir(parents=True, exist_ok=True)
        Path(args.report).write_bytes(raw)

    status, headers, raw, took = call(args.base, 'GET', f'/v1/scans/{scan_id}/report?format=html')
    record('download_html', status, headers, raw, took)
    if args.html and status == 200:
        Path(args.html).parent.mkdir(parents=True, exist_ok=True)
        Path(args.html).write_bytes(raw)

    # 5. the same key with the same body must not scan again
    status, headers, raw, took = call(args.base, 'POST', '/v1/scans', payload,
                                      {'Content-Type': 'application/json',
                                       'Idempotency-Key': IDEMPOTENCY})
    record('replay_same_body', status, headers, raw, took)

    # 6. the same key with a different body must be refused
    other = json.dumps({'name': 'package-lock.json', 'content': lock + '\n',
                        'public': True}).encode()
    status, headers, raw, took = call(args.base, 'POST', '/v1/scans', other,
                                      {'Content-Type': 'application/json',
                                       'Idempotency-Key': IDEMPOTENCY})
    record('replay_other_body', status, headers, raw, took)

    # 7. input errors are refused before any scan
    status, headers, raw, took = call(args.base, 'POST', '/v1/scans',
                                      json.dumps({'name': '../x', 'content': 'x'}).encode(),
                                      {'Content-Type': 'application/json'})
    record('invalid_name', status, headers, raw, took)

    status, headers, raw, took = call(args.base, 'POST', '/v1/scans',
                                      json.dumps({'name': 'package-lock.json',
                                                  'content': 'not a lockfile'}).encode(),
                                      {'Content-Type': 'application/json'})
    record('unparseable_input', status, headers, raw, took)

    # 8. unknown id and wrong method
    status, headers, raw, took = call(args.base, 'GET', '/v1/scans/' + 'f' * 64)
    record('unknown_scan', status, headers, raw, took)

    status, headers, raw, took = call(args.base, 'DELETE', '/v1/scans')
    record('wrong_method', status, headers, raw, took, allow=headers.get('Allow', ''))

    evidence = {'base': args.base, 'lockfile': args.lockfile, 'scan_id': scan_id,
                'steps': steps}
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + '\n',
                              encoding='utf-8')
    for step in steps:
        print(f"{step['step']:<18} {step['status']:<4} {step.get('error_code', '')}"
              f" {'replay' if step.get('idempotent_replay') else ''}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
