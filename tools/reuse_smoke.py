"""D4-P2 smoke: does reusing the child actually remove the start-up cost?

Everything here is real — a throwaway PostgreSQL schema, the real scanner, the
real OSV calls, the real child command — and the question is narrow: what does a
job pay for a fresh interpreter, and what does it pay when the child is already
warm? The script answers it three ways so the answer does not depend on one
measurement agreeing with itself:

  1. spawn → ``{"ready": true}`` for the real command, three times
  2. the same three jobs, run twice: once with a child per job, once with one
     child for all three, into a cold evidence directory each time
  3. the pool's own log, which now names the child that ran each job: one pid
     for three jobs, or three pids

Then it checks the things reuse could quietly break: the second scan in the same
process must reach the same conclusions as a cold one, a timed-out job must not
leave a child for the next job, and killing the worker must still stop the
orphan mid-scan.

    python tools/reuse_smoke.py --dsn postgresql://... --out docs/validation/d4-reuse-smoke.json
"""

from __future__ import annotations

import argparse
from contextlib import closing
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

# Real packages with real advisories, so a scan takes long enough that the
# difference between starting one process and starting three is visible against
# it rather than being the only thing being measured.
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
PACKAGES_PER_JOB = 8

CHILD_PID = re.compile(r'\(child (\d+)\)')


def lockfile(seed: int, packages: int) -> str:
    chosen = [VULNERABLE[(seed * 3 + n) % len(VULNERABLE)] for n in range(packages)]
    body = {f'node_modules/{name}': {'version': version} for name, version in chosen}
    body[''] = {'name': f'p2-demo-{seed}', 'version': '1.0.0'}
    return json.dumps({'name': f'p2-demo-{seed}', 'version': '1.0.0',
                       'lockfileVersion': 3, 'requires': True, 'packages': body}, indent=2)


def empty_lockfile(seed: int) -> str:
    """A job that does no work at all: whatever it costs is the protocol."""
    name = f'p2-empty-{seed}'
    return json.dumps({'name': name, 'version': '1.0.0', 'lockfileVersion': 3,
                       'packages': {'': {'name': name, 'version': '1.0.0'}}})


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
    folder = Path(store) / 'objects'
    return len(os.listdir(folder)) if folder.is_dir() else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog='reuse-smoke', description=__doc__.splitlines()[0])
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
    except Exception:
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
    schema = 'p2_' + os.urandom(4).hex()
    with closing(psycopg.connect(args.dsn, autocommit=True)) as conn:
        conn.execute(f'create schema {schema}')
    joiner = '&' if '?' in args.dsn else '?'
    dsn = f'{args.dsn}{joiner}options=-csearch_path%3D{schema}'
    store = Storage(dsn)
    store.migrate()
    root = Path(tempfile.mkdtemp(prefix='p2-smoke-'))
    queue = JobQueue(store)
    threads_before = threading.active_count()
    log: list[str] = []
    log_lock = threading.Lock()

    def reset() -> None:
        with store.transaction() as conn:
            conn.execute('truncate jobs, scans, idempotency_keys cascade')

    def enqueue(content: str, *, timeout: float = 300, public: bool = True):
        return queue.enqueue(input_name='package-lock.json', content=content, repo=None,
                             request={'scope': 'version', 'workers': 4, 'batch_size': 100,
                                      'public': public, 'timeout_seconds': timeout},
                             max_attempts=3)[0]

    def row(job_id: str) -> dict:
        with store.transaction() as conn:
            return conn.execute('select * from jobs where id = %s', (job_id,)).fetchone()

    def conclusions() -> dict:
        with store.transaction() as conn:
            rows = conn.execute('select input_sha256, verdict_digest, counts from scans'
                                ).fetchall()
        return {r['input_sha256']: (r['verdict_digest'], r['counts']) for r in rows}

    def wait_for(job_id: str, state: str, seconds: float):
        started = time.monotonic()
        while time.monotonic() - started < seconds:
            if row(job_id)['state'] == state:
                return time.monotonic() - started
            time.sleep(0.05)
        return None

    def build_pool(store_dir: str, *, slots: int = 1, reuse: bool, grace: float = 5.0) -> Pool:
        executor = ProcessExecutor(store_path=store_dir, poll=0.1, reuse=reuse)

        def build(index: int) -> Worker:
            def note(message: str) -> None:
                with log_lock:
                    log.append(message)
            return Worker(queue, store_path=store_dir, executor=executor,
                          owner=f'smoke:s{index}', lease_seconds=5, poll_seconds=0.2,
                          shutdown_grace=grace, log=note)

        return Pool(queue, slots=slots, build_worker=build, poll_seconds=0.2,
                    log=lambda message: None)

    def run_jobs(locks: list[str], store_dir: str, *, reuse: bool,
                 public: bool = True) -> tuple[float, list[str]]:
        reset()
        del log[:]
        for content in locks:
            enqueue(content, public=public)
        started = time.monotonic()
        done = build_pool(store_dir, reuse=reuse).run_forever(max_jobs=len(locks))
        seconds = time.monotonic() - started
        assert done == len(locks), f'only {done} of {len(locks)} jobs finished'
        pids = [pid for message in list(log) for pid in CHILD_PID.findall(message)]
        return seconds, pids

    try:
        # -- 1: what a cold start costs, measured on the real command ----
        stub = ProcessExecutor(store_path=str(root / 'store-ready'))
        starts = []
        for _ in range(3):
            began = time.monotonic()
            child = subprocess.Popen(stub.default_command(), stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, text=True, encoding='utf-8',
                                     bufsize=1)
            try:
                hello = json.loads(child.stdout.readline())
                starts.append(time.monotonic() - began)
            finally:
                child.stdin.close()
                child.wait(10)
                child.stdout.close()
        evidence.add('a real child says "ready" in about a second', hello.get('ready') is True,
                     {'seconds': [round(value, 2) for value in starts],
                      'median': round(sorted(starts)[1], 2)})
        start_cost = sorted(starts)[1]

        # -- 2: a job that does no work isolates the start-up cost -------
        empties = [empty_lockfile(seed) for seed in range(3)]
        empty_cold, _ = run_jobs(empties, str(root / 'store-empty'), reuse=False, public=False)
        empty_warm, _ = run_jobs(empties, str(root / 'store-empty'), reuse=True, public=False)
        floor_saving = (empty_cold - empty_warm) / len(empties)
        empty_per_start = (empty_cold - empty_warm) / (len(empties) - 1)
        evidence.add('on a job with no work, a cold child costs a start and a warm one does not',
                     empty_cold > empty_warm
                     and 0.5 * start_cost <= empty_per_start <= 1.6 * start_cost,
                     {'jobs': len(empties),
                      'cold_seconds': round(empty_cold, 2),
                      'warm_seconds': round(empty_warm, 2),
                      'cold_per_job_seconds': round(empty_cold / len(empties), 2),
                      'warm_per_job_seconds': round(empty_warm / len(empties), 2),
                      'saving_per_avoided_start': round(empty_per_start, 3),
                      'saving_per_job_measured': round(floor_saving, 2),
                      'start_cost_measured_directly': round(start_cost, 2)})

        # -- 3: the same real jobs, one child or one per job -------------
        # The store is warmed first and then shared by both runs, so the two runs
        # differ in exactly one thing: whether the child was reused.
        locks = [lockfile(seed, PACKAGES_PER_JOB) for seed in range(4)]
        run_jobs(locks, str(root / 'store-warm-cache'), reuse=False)  # warm the evidence cache
        cold_seconds, cold_pids = run_jobs(locks, str(root / 'store-warm-cache'), reuse=False)
        cold = conclusions()
        warm_seconds, warm_pids = run_jobs(locks, str(root / 'store-warm-cache'), reuse=True)
        warm = conclusions()
        evidence.add('four jobs, a child each: one pid per job',
                     len(cold_pids) == len(locks) and len(set(cold_pids)) == len(locks),
                     {'pids': cold_pids, 'seconds': round(cold_seconds, 2)})
        evidence.add('the same four jobs on one child: one pid, four jobs',
                     len(warm_pids) == len(locks) and len(set(warm_pids)) == 1,
                     {'pids': warm_pids, 'seconds': round(warm_seconds, 2)})

        saving = (cold_seconds - warm_seconds) / len(locks)
        per_start = (cold_seconds - warm_seconds) / (len(locks) - 1)
        evidence.add('reuse removes all but the first start-up, and the two estimates agree',
                     cold_seconds > warm_seconds
                     and 0.4 * start_cost <= per_start <= 1.6 * start_cost,
                     {'cold_seconds': round(cold_seconds, 2),
                      'warm_seconds': round(warm_seconds, 2),
                      'cold_per_job_seconds': round(cold_seconds / len(locks), 2),
                      'warm_per_job_seconds': round(warm_seconds / len(locks), 2),
                      'saving_per_avoided_start': round(per_start, 3),
                      'saving_per_job_measured': round(saving, 2),
                      'saving_on_an_empty_job': round(floor_saving, 2),
                      'start_cost_measured_directly': round(start_cost, 2),
                      'ratio': round(cold_seconds / warm_seconds, 2),
                      'share_of_a_job': round(saving / (cold_seconds / len(locks)), 2)})
        evidence.add('a warmed child reaches the same conclusions as a cold one',
                     cold == warm and len(cold) == len(locks),
                     {'inputs': len(cold), 'conclusions_match': cold == warm,
                      'verdicts': {key[:8]: value[1] for key, value in warm.items()}})

        # -- 4: a killed child must not be handed the next job ----------
        reset()
        del log[:]
        doomed = enqueue(locks[0], timeout=1)
        follow_up = enqueue(locks[1])
        started = time.monotonic()
        build_pool(str(root / 'store-kill-job'), reuse=True).run_forever(max_jobs=2)
        killed_seconds = time.monotonic() - started
        pids = [pid for message in list(log) for pid in CHILD_PID.findall(message)]
        first, second = row(doomed['id']), row(follow_up['id'])
        evidence.add('a job that timed out gets a fresh child, and the next job still runs',
                     first['state'] == 'queued' and first['error_code'] == 'scan_timeout'
                     and second['state'] == 'succeeded' and len(pids) == 1,
                     {'timed_out': {'state': first['state'], 'error': first['error_code']},
                      'next': {'state': second['state']},
                      'pids_of_successful_jobs': pids,
                      'seconds': round(killed_seconds, 2),
                      'note': 'one pid here means the survivor ran on its own child'})

        # -- 5: the orphan guard survives reuse -------------------------
        reset()
        del log[:]
        victim = enqueue(locks[2])
        kill_store = root / 'store-orphan'
        env = dict(os.environ, PYTHONPATH=str(root_dir / 'src'))
        cli = subprocess.Popen([sys.executable, '-m', 'sbom_scanner.worker', '--dsn', dsn,
                                '--store', str(kill_store), '--slots', '1', '--lease', '5',
                                '--poll', '0.2'], cwd=str(root_dir), env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        reached = during = before = after = None
        try:
            reached = wait_for(victim['id'], 'running', 25)
            deadline = time.monotonic() + 25
            while objects_in(kill_store) == 0 and time.monotonic() < deadline:
                time.sleep(0.2)
            during = objects_in(kill_store)
            cli.kill()
            cli.wait(10)
            time.sleep(0.4)
            before = objects_in(kill_store)
            time.sleep(2.5)
            after = objects_in(kill_store)
        finally:
            if cli.poll() is None:
                cli.kill()
        evidence.add('killing the worker still stops the reused child mid-scan',
                     reached is not None and during and during > 0 and after == before,
                     {'seconds_to_running': None if reached is None else round(reached, 2),
                      'objects_while_running': during, 'objects_at_kill': before,
                      'objects_two_seconds_later': after})

        # -- 6: nothing was left running -------------------------------
        evidence.add('no reader thread outlived the pools that made it',
                     threading.active_count() <= threads_before + 1,
                     {'threads_before': threads_before,
                      'threads_after': threading.active_count()})

        payload = {
            'schema': 'sbom.d4-p2-evidence/v1',
            'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            'database': {'schema': schema},
            'runner': {'slots': 1, 'lease_seconds': 5, 'packages_per_job': PACKAGES_PER_JOB,
                       'jobs': len(locks), 'empty_jobs': len(empties)},
            'timing': {'start_seconds': [round(value, 2) for value in starts],
                       'empty_cold_seconds': round(empty_cold, 2),
                       'empty_warm_seconds': round(empty_warm, 2),
                       'empty_saving_per_job': round(floor_saving, 2),
                       'cold_seconds': round(cold_seconds, 2),
                       'warm_seconds': round(warm_seconds, 2),
                       'saving_per_job_seconds': round(saving, 2)},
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
