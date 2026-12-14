"""D2 smoke: drive the job queue end to end, including killing a worker.

It starts and kills real worker processes against the real database, so the
evidence is not a description of the lease design but an observation of it:

  * a worker is killed mid-scan; the job stays ``running`` under a dead owner
  * once the lease expires another worker reclaims it and finishes exactly once
  * a cancelled job never runs, a timed-out job retries and then fails

The API server must already be running. Workers are spawned from here with the
same interpreter, so ``-m sbom_scanner.worker`` is exercised as users run it.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

TERMINAL = ('succeeded', 'failed', 'cancelled')


def call(base, method, path, body=None, headers=None, timeout=300.0):
    request = Request(base + path, data=body, method=method, headers=headers or {})
    started = time.monotonic()
    try:
        with urlopen(request, timeout=timeout) as response:
            return response.status, dict(response.headers), response.read(), time.monotonic() - started
    except HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read(), time.monotonic() - started


def poll(base, job_id, wanted, timeout=90.0, interval=0.3):
    """Wait until the job reaches one of ``wanted``; return (state, payload)."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        _, _, raw, _ = call(base, 'GET', f'/v1/jobs/{job_id}')
        payload = json.loads(raw.decode('utf-8'))
        last = payload.get('state')
        if last in wanted:
            return last, payload
        time.sleep(interval)
    return last, None


def spawn_worker(args, *, lease, once=True, timeout=300):
    argv = [sys.executable, '-m', 'sbom_scanner.worker', '--dsn', args.dsn,
            '--store', args.store, '--lease', str(lease), '--poll', '0.2',
            '--timeout', str(timeout)]
    if once:
        argv.append('--once')
    return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def run_worker(args, *, lease, timeout=300):
    done = subprocess.run(
        [sys.executable, '-m', 'sbom_scanner.worker', '--dsn', args.dsn,
         '--store', args.store, '--lease', str(lease), '--once',
         '--poll', '0.2', '--timeout', str(timeout)],
        capture_output=True, text=True, timeout=timeout + 120)
    return done.returncode, done.stderr.strip()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='exercise the D2 job queue')
    parser.add_argument('--base', default='http://127.0.0.1:8765')
    parser.add_argument('--dsn', required=True)
    parser.add_argument('--lockfile', required=True)
    parser.add_argument('--store', default='data/d2-store')
    parser.add_argument('--out', required=True, help='evidence JSON')
    parser.add_argument('--lease', type=int, default=5, help='short lease, so a reclaim is observable')
    args = parser.parse_args(argv)

    lock = Path(args.lockfile).read_text(encoding='utf-8')
    steps: list[dict] = []

    # Baseline, so the final counts are this run's delta rather than history.
    import psycopg
    with psycopg.connect(args.dsn) as conn:
        before = {'jobs': conn.execute('select count(*) from jobs').fetchone()[0],
                  'scans': conn.execute('select count(*) from scans').fetchone()[0]}

    def note(step, **detail):
        steps.append({'step': step, **detail})
        print(f'{step:<28} {json.dumps(detail, ensure_ascii=False)[:110]}', flush=True)

    def enqueue(**body):
        payload = json.dumps(body).encode()
        status, headers, raw, took = call(args.base, 'POST', '/v1/jobs', payload,
                                          {'Content-Type': 'application/json'})
        answer = json.loads(raw.decode('utf-8'))
        return status, answer, round(took * 1000, 1), headers.get('Location', '')

    # 1. a queued job answers 202 and names nothing that is not settled yet
    status, job, took, location = enqueue(name='package-lock.json', content=lock, public=True)
    note('submit_job', status=status, state=job.get('state'), location=location, elapsed_ms=took)

    # 2. a worker claims it, and is killed while the scan is still running
    doomed = spawn_worker(args, lease=args.lease)
    state, running = poll(args.base, job['id'], ('running',), timeout=20)
    note('worker_claimed', state=state, attempts=(running or {}).get('attempts'),
         pid=doomed.pid)
    doomed.kill()
    doomed.wait(timeout=30)
    _, _, raw, _ = call(args.base, 'GET', f'/v1/jobs/{job["id"]}')
    after_kill = json.loads(raw.decode('utf-8'))
    note('worker_killed', killed_pid=doomed.pid, state=after_kill.get('state'),
         attempts=after_kill.get('attempts'), scan_id=after_kill.get('scan_id'))

    # 3. after the lease runs out, another worker finishes the job exactly once
    time.sleep(args.lease + 1.5)
    code, log = run_worker(args, lease=args.lease)
    state, recovered = poll(args.base, job['id'], TERMINAL, timeout=120)
    note('recovered_by_second_worker', state=state, exit_code=code,
         scan_id=(recovered or {}).get('scan_id'), attempts=(recovered or {}).get('attempts'),
         worker_log=log[-300:])

    # 4. the result is readable through the ordinary scan endpoint
    scan_id = (recovered or {}).get('scan_id')
    if scan_id:
        status, _, raw, took = call(args.base, 'GET', f'/v1/scans/{scan_id}')
        summary = json.loads(raw.decode('utf-8'))
        note('read_scan', status=status, affected=summary.get('counts', {}).get('affected'),
             exit_code=summary.get('exit_code'), elapsed_ms=round(took * 1000, 1))

    # 5. a cancelled queued job never reaches a worker
    status, cancellable, _, _ = enqueue(name='package-lock.json', content=lock + '\n', public=True)
    status, _, raw, took = call(args.base, 'POST', f'/v1/jobs/{cancellable["id"]}/cancel', b'{}')
    cancelled = json.loads(raw.decode('utf-8'))
    worker_code, _log = run_worker(args, lease=args.lease)
    state_after, _payload = poll(args.base, cancellable['id'], ('cancelled',), timeout=5)
    note('cancel_queued', cancel_status=status, state=cancelled.get('state'),
         worker_exit=worker_code, state_after_worker=state_after,
         elapsed_ms=round(took * 1000, 1))

    # 6. a scan that outruns its budget retries, then fails
    status, slow, _, _ = enqueue(name='package-lock.json', content=lock + '\n\n',
                                 public=True, timeout_seconds=1, max_attempts=2)
    run_worker(args, lease=args.lease)
    state, first_try = poll(args.base, slow['id'], ('queued', 'failed'), timeout=60)
    note('timeout_first_attempt', state=state, attempts=(first_try or {}).get('attempts'),
         error=((first_try or {}).get('error') or {}).get('code'))
    time.sleep(2.5)  # let the backoff pass
    run_worker(args, lease=args.lease)
    state, second_try = poll(args.base, slow['id'], ('failed', 'queued'), timeout=60)
    note('timeout_exhausted', state=state, attempts=(second_try or {}).get('attempts'),
         error=((second_try or {}).get('error') or {}).get('code'))

    # 7. two workers, two jobs, no duplication
    # two different but equally valid bodies: same verdict, different fingerprint
    left = enqueue(name='package-lock.json', content=lock + ' ', public=True)[1]
    right = enqueue(name='package-lock.json', content=lock + '  ', public=True)[1]
    first, second = spawn_worker(args, lease=args.lease), spawn_worker(args, lease=args.lease)
    for proc in (first, second):
        proc.wait(timeout=180)
    note('two_workers', left=poll(args.base, left['id'], TERMINAL, timeout=60)[0],
         right=poll(args.base, right['id'], TERMINAL, timeout=60)[0],
         left_scan=poll(args.base, left['id'], TERMINAL, timeout=1)[1].get('scan_id'),
         right_scan=poll(args.base, right['id'], TERMINAL, timeout=1)[1].get('scan_id'))

    # 8. a repository source is cloned and read before scanning
    with tempfile.TemporaryDirectory(prefix='d2-repo-') as tmp:
        repo = Path(tmp) / 'repo'
        repo.mkdir()
        (repo / 'package-lock.json').write_text(lock, encoding='utf-8')
        subprocess.run(['git', 'init', '--quiet', str(repo)], check=True)
        subprocess.run(['git', '-C', str(repo), 'add', '.'], check=True)
        subprocess.run(['git', '-C', str(repo), '-c', 'user.email=t@example.com',
                        '-c', 'user.name=t', 'commit', '--quiet', '-m', 'seed'], check=True)
        url = 'file:///' + str(repo).replace('\\', '/').lstrip('/')
        status, git_job, took, _ = enqueue(repo={'url': url, 'path': 'package-lock.json'},
                                           public=True)
        note('submit_repo_job', status=status, source=git_job.get('source'),
             input_name=git_job.get('input_name'))
        run_worker(args, lease=args.lease)
        state, done = poll(args.base, git_job['id'], TERMINAL, timeout=180)
        note('repo_job_scanned', state=state, scan_id=(done or {}).get('scan_id'),
             error=((done or {}).get('error') or {}).get('code'))

    # 9. what the database says, as this run's delta, so the counts are checkable
    with psycopg.connect(args.dsn) as conn:
        jobs = {row[0]: row[1] for row in conn.execute(
            'select state, count(*) from jobs group by state').fetchall()}
        after = {'jobs': conn.execute('select count(*) from jobs').fetchone()[0],
                 'scans': conn.execute('select count(*) from scans').fetchone()[0]}
        linked = conn.execute('select count(*) from jobs where scan_id is not null').fetchone()[0]
    note('database', jobs_by_state=jobs,
         jobs_this_run=after['jobs'] - before['jobs'],
         scans_this_run=after['scans'] - before['scans'],
         jobs_with_scan=linked)

    evidence = {'base': args.base, 'lease_seconds': args.lease, 'steps': steps,
                'job_id': job['id'], 'scan_id': scan_id}
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + '\n',
                              encoding='utf-8')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
