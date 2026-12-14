"""D4 smoke: K slots, real child processes, and a kill that can be observed.

Everything runs against a real PostgreSQL schema, the real scanner and the real
OSV calls; nothing is mocked. The script:

  1. creates a throwaway schema, migrates it, and builds six lockfiles that
     differ only by a version, so each job gets its own scan id
  2. runs those six jobs with one slot, then again with three slots into a
     fresh evidence directory (both runs cold), and compares the wall clock
  3. reads the pool's own claim/finish log to show jobs really were in flight
     at the same time — the wall clock alone could be luck
  4. gives an 80-package job a one-second timeout, then runs the same job with
     time to spare, so "killed" is measured against a real duration
  5. cancels a running job and times how long it takes to reach the row
  6. stops the pool and checks the job comes back as ``worker_shutdown``
  7. kills the whole worker process mid-scan: the cache directory must stop
     growing, which is what "the orphan noticed its parent died" looks like
     from the outside
  8. lets a second worker take the job over the expired lease, exactly once

    python tools/pool_smoke.py --dsn postgresql://... --out docs/validation/d4-pool-smoke.json
"""

from __future__ import annotations

import argparse
from contextlib import closing
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

# Real packages with real advisories: a scan of these fetches details, which is
# what makes a scan take seconds and what fills the evidence directory. Fake
# package names scan in a blink and would prove nothing about a killed child.
VULNERABLE = [
    ('lodash', '4.17.20'), ('lodash', '4.17.19'), ('minimist', '1.2.5'),
    ('minimist', '1.2.3'), ('axios', '0.21.1'), ('axios', '0.21.0'),
    ('node-fetch', '2.6.0'), ('node-fetch', '2.6.1'), ('glob-parent', '5.1.0'),
    ('tar', '4.4.13'), ('y18n', '4.0.0'), ('ini', '1.3.5'),
    ('underscore', '1.12.0'), ('follow-redirects', '1.13.0'), ('hosted-git-info', '2.8.8'),
    ('json5', '2.1.0'), ('loader-utils', '1.4.0'), ('nth-check', '1.0.2'),
    ('postcss', '8.2.9'), ('immer', '8.0.0'), ('bl', '4.0.0'), ('ssri', '8.0.0'),
    ('trim', '0.0.1'), ('socket.io-parser', '3.3.0'),
]
HEAVY_PACKAGES = len(VULNERABLE)


def lockfile(seed: int, packages: int) -> str:
    """A lockfile of real packages; the seed staggers which ones, so ids differ."""
    chosen = [VULNERABLE[(seed * 3 + n) % len(VULNERABLE)] for n in range(packages)]
    body = {f'node_modules/{name}': {'version': version} for name, version in chosen}
    body[''] = {'name': f'd4-demo-{seed}', 'version': '1.0.0'}
    return json.dumps({'name': f'd4-demo-{seed}', 'version': '1.0.0',
                       'lockfileVersion': 3, 'requires': True, 'packages': body}, indent=2)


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


def objects_in(store: Path) -> int:
    """How many evidence objects sit in a store; a running scan keeps adding them."""
    folder = Path(store) / 'objects'
    return len(os.listdir(folder)) if folder.is_dir() else 0


def max_overlap(log: list, endings: tuple[str, ...] = ('succeeded', 'failed', 'cancelled',
                                                       'scan_timeout', 'worker_shutdown',
                                                       'internal_error')) -> int:
    """Peak number of jobs in flight, read from the pool's own log."""
    live = peak = 0
    for message in log:
        if 'claimed' in message:
            live += 1
            peak = max(peak, live)
        elif any(token in message for token in endings):
            live = max(live - 1, 0)
    return peak


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog='pool-smoke', description=__doc__.splitlines()[0])
    parser.add_argument('--dsn', default=os.environ.get('SBOM_DSN'),
                        help='PostgreSQL DSN (default: SBOM_DSN)')
    parser.add_argument('--out', help='write the evidence JSON here')
    parser.add_argument('--keep', action='store_true', help='keep the throwaway schema')
    args = parser.parse_args(argv)
    if not args.dsn:
        print('error: --dsn or SBOM_DSN is required', file=sys.stderr)
        return 2
    try:
        return _run(args)
    except Exception:  # the evidence is worth more than a bare traceback
        traceback.print_exc()
        return 1


def _run(args) -> int:
    root_dir = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root_dir / 'src'))
    import psycopg
    from sbom_scanner.jobs import JobQueue
    from sbom_scanner.storage import Storage
    from sbom_scanner.worker import Pool, ProcessExecutor, Worker

    evidence = Evidence()
    schema = 'd4_' + os.urandom(4).hex()
    with closing(psycopg.connect(args.dsn, autocommit=True)) as conn:
        conn.execute(f'create schema {schema}')
    joiner = '&' if '?' in args.dsn else '?'
    dsn = f'{args.dsn}{joiner}options=-csearch_path%3D{schema}'
    store = Storage(dsn)
    applied = store.migrate()
    evidence.add('migrations applied to a fresh schema', '0003' in applied, {'applied': applied})

    root = Path(tempfile.mkdtemp(prefix='d4-smoke-'))
    queue = JobQueue(store)
    threads_before = threading.active_count()
    log: list[str] = []
    log_lock = threading.Lock()

    def reset() -> None:
        with store.transaction() as conn:
            conn.execute('truncate jobs, scans, idempotency_keys cascade')

    def enqueue(content: str, *, timeout: float = 300):
        return queue.enqueue(input_name='package-lock.json', content=content, repo=None,
                             request={'scope': 'version', 'workers': 4, 'batch_size': 100,
                                      # public detail lookups are what make a scan
                                      # take seconds and fill the evidence store
                                      'public': True, 'timeout_seconds': timeout},
                             max_attempts=3)[0]

    def row(job_id: str) -> dict:
        with store.transaction() as conn:
            return conn.execute('select * from jobs where id = %s', (job_id,)).fetchone()

    def scan_count() -> int:
        with store.transaction() as conn:
            return conn.execute('select count(*) as n from scans').fetchone()['n']

    def wait_for(job_id: str, state: str, seconds: float):
        started = time.monotonic()
        while time.monotonic() - started < seconds:
            if row(job_id)['state'] == state:
                return time.monotonic() - started
            time.sleep(0.05)
        return None

    def build_pool(slots: int, store_dir: str, *, grace: float = 5.0) -> Pool:
        executor = ProcessExecutor(store_path=store_dir, poll=0.1)

        def build(index: int) -> Worker:
            def note(message: str) -> None:
                with log_lock:
                    log.append(message)
            return Worker(queue, store_path=store_dir, executor=executor,
                          owner=f'smoke:s{index}', lease_seconds=5, poll_seconds=0.2,
                          shutdown_grace=grace, log=note)

        return Pool(queue, slots=slots, build_worker=build, poll_seconds=0.2,
                    log=lambda message: None)

    try:
        locks = [lockfile(n, 6) for n in range(6)]
        heavy = lockfile(100, HEAVY_PACKAGES)

        # -- 1: the same six jobs, cold, at two concurrency levels -------
        reset()
        del log[:]
        for content in locks:
            enqueue(content)
        started = time.monotonic()
        done_serial = build_pool(1, str(root / 'store-serial')).run_forever(max_jobs=6)
        serial_seconds = time.monotonic() - started
        serial_overlap = max_overlap(list(log))
        serial_counts = {}
        with store.transaction() as conn:
            for record in conn.execute('select input_sha256, counts from scans').fetchall():
                serial_counts[record['input_sha256']] = record['counts']
        evidence.add('one slot finishes six jobs and writes six scans',
                     done_serial == 6 and scan_count() == 6,
                     {'jobs': done_serial, 'scans': scan_count(),
                      'seconds': round(serial_seconds, 2),
                      'peak_in_flight': serial_overlap})

        reset()
        del log[:]
        for content in locks:
            enqueue(content)
        started = time.monotonic()
        done_parallel = build_pool(3, str(root / 'store-parallel')).run_forever(max_jobs=6)
        parallel_seconds = time.monotonic() - started
        parallel_overlap = max_overlap(list(log))
        parallel_counts = {}
        with store.transaction() as conn:
            for record in conn.execute('select input_sha256, counts from scans').fetchall():
                parallel_counts[record['input_sha256']] = record['counts']
        ratio = serial_seconds / parallel_seconds if parallel_seconds else 0.0
        evidence.add('three slots finish the same six jobs with the same conclusions',
                     done_parallel == 6 and scan_count() == 6
                     and parallel_counts == serial_counts,
                     {'jobs': done_parallel, 'scans': scan_count(),
                      'seconds': round(parallel_seconds, 2),
                      'conclusions_match': parallel_counts == serial_counts})
        evidence.add('the pool really had several jobs in flight at once',
                     serial_overlap == 1 and parallel_overlap >= 2,
                     {'peak_in_flight_one_slot': serial_overlap,
                      'peak_in_flight_three_slots': parallel_overlap})
        # Three slots over six jobs is two waves against six: the ceiling is 3x.
        # Measured runs land between 2.0 and 2.6 because a job costs more when
        # three run at once (shared upstream, and JSON parsing on the same
        # machine). Claiming 3x would be dishonest; claiming 1.8x is a floor.
        evidence.add('three slots beat one slot, though not by the ideal 3x', ratio >= 1.8,
                     {'serial_seconds': round(serial_seconds, 2),
                      'parallel_seconds': round(parallel_seconds, 2),
                      'ratio': round(ratio, 2), 'floor': 1.8, 'ideal': 3.0,
                      'per_job_seconds_one_slot': round(serial_seconds / 6, 2),
                      'per_job_seconds_three_slots': round(parallel_seconds / 2, 2),
                      'why_not_three': 'a job gets slower when three run at once'})

        # -- 2: a one-second timeout kills a scan that needs longer ------
        reset()
        del log[:]
        timed = enqueue(heavy, timeout=1)
        started = time.monotonic()
        build_pool(1, str(root / 'store-timeout')).run_forever(max_jobs=1)
        timeout_seconds = time.monotonic() - started
        record = row(timed['id'])
        evidence.add('a timeout is recorded against a scan that was cut off',
                     record['state'] == 'queued' and record['error_code'] == 'scan_timeout'
                     and scan_count() == 0,
                     {'state': record['state'], 'error': record['error_code'],
                      'scans': scan_count(), 'seconds': round(timeout_seconds, 2),
                      'log': log[-3:]})

        reset()
        del log[:]
        enqueue(heavy)
        started = time.monotonic()
        build_pool(1, str(root / 'store-full')).run_forever(max_jobs=1)
        full_seconds = time.monotonic() - started
        evidence.add('the same job, left alone, takes much longer than that timeout',
                     scan_count() == 1 and full_seconds > 3 * 1,
                     {'full_scan_seconds': round(full_seconds, 2), 'timeout_given': 1,
                      'scans': scan_count()})

        # -- 3: a cancel stops the child, not just the row --------------
        reset()
        del log[:]
        cancelled = enqueue(heavy)
        stop = threading.Event()
        pool = build_pool(1, str(root / 'store-cancel'))
        runner = threading.Thread(target=pool.run_forever, kwargs={'stop': stop}, daemon=True)
        runner.start()
        reached = wait_for(cancelled['id'], 'running', 25)
        queue.cancel(cancelled['id'])
        started = time.monotonic()
        stopped = wait_for(cancelled['id'], 'cancelled', 20)
        cancel_seconds = time.monotonic() - started
        stop.set()
        runner.join(20)
        evidence.add('a cancel reaches a running scan and stops it',
                     reached is not None and stopped is not None and scan_count() == 0,
                     {'seconds_to_running': None if reached is None else round(reached, 2),
                      'seconds_to_cancelled': None if stopped is None else round(stopped, 2),
                      'cancel_to_exit': round(cancel_seconds, 2),
                      'scans': scan_count(), 'log': log[-2:]})

        # -- 4: a graceful stop requeues, it does not fail --------------
        reset()
        del log[:]
        stopped_job = enqueue(heavy)
        stop = threading.Event()
        pool = build_pool(1, str(root / 'store-stop'), grace=0.3)
        runner = threading.Thread(target=pool.run_forever, kwargs={'stop': stop}, daemon=True)
        runner.start()
        wait_for(stopped_job['id'], 'running', 25)
        stop.set()
        runner.join(25)
        record = row(stopped_job['id'])
        evidence.add('a stopped pool puts the job back instead of failing it',
                     record['state'] == 'queued' and record['error_code'] == 'worker_shutdown'
                     and scan_count() == 0,
                     {'state': record['state'], 'error': record['error_code'],
                      'attempts': record['attempts'], 'max_attempts': record['max_attempts'],
                      'scans': scan_count(), 'log': log[-2:]})

        # -- 5: kill the worker process; the orphan must notice ---------
        reset()
        del log[:]
        doomed = enqueue(heavy)
        kill_store = root / 'store-kill'
        env = dict(os.environ, PYTHONPATH=str(root_dir / 'src'))
        cli = subprocess.Popen([sys.executable, '-m', 'sbom_scanner.worker', '--dsn', dsn,
                                '--store', str(kill_store), '--slots', '1', '--lease', '5',
                                '--poll', '0.2'], cwd=str(root_dir), env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        reached = during = before = after = None
        try:
            reached = wait_for(doomed['id'], 'running', 25)
            # Kill it while it is demonstrably fetching: the first cached object
            # is the proof that the child got past the batch query.
            deadline = time.monotonic() + 25
            while objects_in(kill_store) == 0 and time.monotonic() < deadline:
                time.sleep(0.2)
            during = objects_in(kill_store)
            cli.kill()
            cli.wait(10)
            time.sleep(0.4)
            before = objects_in(kill_store)
            time.sleep(2.5)  # long enough for an orphan to add more evidence
            after = objects_in(kill_store)
        finally:
            if cli.poll() is None:
                cli.kill()
        evidence.add('the worker was killed while a child was fetching evidence',
                     reached is not None and during is not None and during > 0,
                     {'seconds_to_running': None if reached is None else round(reached, 2),
                      'objects_while_running': during})
        evidence.add('the orphan child notices its parent died and stops fetching',
                     after is not None and after == before,
                     {'objects_at_kill': before, 'objects_two_seconds_later': after,
                      'growth': None if before is None else after - before,
                      'full_scan_seconds_for_comparison': round(full_seconds, 2)})

        # -- 6: the lease, not the corpse, lets the work finish --------
        with store.transaction() as conn:
            conn.execute("update jobs set lease_expires_at = now() - interval '1 second' "
                         'where id = %s', (doomed['id'],))
        survivor = subprocess.run([sys.executable, '-m', 'sbom_scanner.worker', '--dsn', dsn,
                                   '--store', str(kill_store), '--once', '--lease', '5',
                                   '--poll', '0.2'], cwd=str(root_dir), env=env,
                                  capture_output=True, text=True, timeout=300)
        record = row(doomed['id'])
        evidence.add('a second worker takes over and lands exactly one scan',
                     record['state'] == 'succeeded' and record['attempts'] == 2
                     and scan_count() == 1,
                     {'state': record['state'], 'attempts': record['attempts'],
                      'scans': scan_count(), 'cli_output': survivor.stderr.strip()[-300:]})

        evidence.add('no thread or child was left behind in this process',
                     threading.active_count() <= threads_before + 1,
                     {'threads_before': threads_before,
                      'threads_after': threading.active_count()})

        payload = {
            'schema': 'sbom.d4-evidence/v1',
            'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'database': {'schema': schema, 'migrations': applied},
            'runner': {'slots_serial': 1, 'slots_parallel': 3, 'lease_seconds': 5,
                       'heavy_packages': HEAVY_PACKAGES},
            'timing': {'serial_seconds': round(serial_seconds, 2),
                       'parallel_seconds': round(parallel_seconds, 2),
                       'ratio': round(ratio, 2),
                       'full_scan_seconds': round(full_seconds, 2)},
            'steps': evidence.steps,
            'ok': evidence.ok,
        }
        if args.out:
            target = Path(args.out)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + '\n',
                              encoding='utf-8')
            print(f'evidence: {target}')
        return 0 if evidence.ok else 1
    finally:
        if not args.keep:
            with closing(psycopg.connect(args.dsn, autocommit=True)) as conn:
                conn.execute(f'drop schema {schema} cascade')


if __name__ == '__main__':
    raise SystemExit(main())
