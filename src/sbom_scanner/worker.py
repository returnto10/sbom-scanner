"""Worker: claim a job, run the scan under a lease, write back only if still owner.

The worker is deliberately dumb about its own liveness: it asks the database
whether it still holds the lease instead of assuming that it does. That is why
pausing the process, unplugging the network or killing it mid-scan cannot
produce two results for one job — the second worker bumps ``lease_token`` and
the first one's writes match zero rows.

Two executors, one lease
------------------------
``LocalExecutor`` runs the scan in a daemon thread. A Python thread cannot be
killed, so an overdue scan is abandoned rather than terminated: it keeps running
until it returns, but it can never write, because the lease it would need has
already been taken away by ``fail()``.

``ProcessExecutor`` runs the scan in a child process and keeps the lease in the
parent. The child never touches the database: it reads a job file, scans, writes
a result file. The parent renews the lease, and kills the child on timeout, on
cancel and on shutdown. Two things become true that were not true before: a
timeout really frees the machine, and a cancel takes effect during the scan
instead of after it.

``Pool`` puts K of these side by side. Concurrency is a property of the queue
(``FOR UPDATE SKIP LOCKED``), not of this module: a slot is one more consumer.

One child, many jobs
--------------------
Starting a Python process to import the scanner costs about a second. On a small
lockfile the scan itself is a couple of seconds, so paying that per job was a
visible slice of every job. The child therefore serves jobs instead of taking
one: it announces ``{"ready": true}``, then reads one envelope per line from
stdin, writes that job's result file, and answers with a receipt naming the job
it just finished. The parent only reuses a child after a clean receipt — a
timeout, a cancel, a lost lease or a payload that does not match the input kills
it, and the next job gets a fresh one.

Only the receipt travels through the pipe. The payload can be hundreds of
kilobytes and a pipe that nobody drains is a deadlock, which is why the result
still comes back through a file.
"""

from pathlib import Path
import argparse
import hashlib
import json
import os
import queue
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback

from sbom_scanner.collector import git as git_collector
from sbom_scanner.jobs import JobQueue, LeaseLost
from sbom_scanner.report.html import render_html
from sbom_scanner.scanner import PublicPolicy, ScanConfig, ScanError, scan_input
from sbom_scanner.storage import Storage, StorageError
from sbom_scanner.vulndb.osv import OsvClient
from sbom_scanner.vulndb.snapshot import SnapshotStore

DEFAULT_LEASE_SECONDS = 60
DEFAULT_TIMEOUT_SECONDS = 300
DEFAULT_POLL_SECONDS = 2.0
DEFAULT_SLOTS = 2
DEFAULT_SHUTDOWN_GRACE = 20.0
# Booting a child means importing this scanner; a minute is generous even on a
# cold filesystem, and finite so a broken environment fails fast instead of
# sitting in a timeout that blames the scan.
DEFAULT_STARTUP_SECONDS = 60.0

SCAN_ID = re.compile(r'^[0-9a-f]{64}$')

CLOSED = object()  # the child's stdout ended: it is gone, not merely quiet


class TimedOut(RuntimeError):
    """The scan ran past its deadline."""


class Cancelled(RuntimeError):
    """Someone asked the job to stop; the work is discarded, not recorded."""


class ShuttingDown(RuntimeError):
    """The worker is going away and is not going to finish this scan."""


class ChildFailure(RuntimeError):
    """The child reported a stable code of its own; the parent records it as-is."""

    def __init__(self, code: str, detail: str = '') -> None:
        self.code = code
        self.detail = detail
        super().__init__(code)


class PayloadReport:
    """What the parent gets back from a child: a payload, and the HTML it rendered.

    ``insert_scan`` only needs ``payload()``, and ``complete()`` needs the HTML
    the child already produced. Keeping the two together means the parent never
    has to rebuild a ``ScanReport`` it did not compute. ``child_pid`` is not
    part of the report — it is the answer to "did this job get a warm child or a
    cold one", which the log should not have to guess.
    """

    def __init__(self, payload: dict, html: str | None, child_pid: int | None = None) -> None:
        self._payload = payload
        self.rendered_html = html
        self.child_pid = child_pid

    def payload(self) -> dict:
        return self._payload


class Heartbeat(threading.Thread):
    """Renews the lease while the scan runs; records what it learned."""

    def __init__(self, queue: JobQueue, job_id: str, token: int, lease_seconds: int,
                 interval: float) -> None:
        super().__init__(daemon=True, name=f'heartbeat-{job_id[:8]}')
        self.queue = queue
        self.job_id = job_id
        self.token = token
        self.lease_seconds = lease_seconds
        self.interval = interval
        self.lost = False
        self.cancelled = False
        self.beats = 0
        self._stop = threading.Event()

    def run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                if not self.queue.heartbeat(self.job_id, self.token, self.lease_seconds):
                    self.lost = True
                    return
                self.beats += 1
                if self.queue.cancel_requested(self.job_id):
                    self.cancelled = True
                    return
            except StorageError:
                # A database blip is not proof of losing the lease: keep trying,
                # and let the fenced write decide. Claiming otherwise would throw
                # away good work on a one-second network hiccup.
                continue

    def stop(self) -> None:
        self._stop.set()
        self.join(timeout=5)


class Worker:
    def __init__(self, queue: JobQueue, *, runner=None, renderer=render_html,
                 store_path: str = 'data/osv-cache', owner: str | None = None,
                 lease_seconds: int = DEFAULT_LEASE_SECONDS,
                 poll_seconds: float = DEFAULT_POLL_SECONDS,
                 default_timeout: int = DEFAULT_TIMEOUT_SECONDS, log=None,
                 executor=None, shutdown_grace: float = DEFAULT_SHUTDOWN_GRACE) -> None:
        self.queue = queue
        self.runner = runner or run_job
        self.renderer = renderer
        self.store_path = store_path
        self.owner = owner or default_owner()
        self.lease_seconds = lease_seconds
        self.poll_seconds = poll_seconds
        self.default_timeout = default_timeout
        self.log = log or (lambda message: print(message, file=sys.stderr, flush=True))
        # Local by default: the tests and the single-process loop keep the old
        # behaviour, and the CLI asks for the process executor explicitly.
        self.executor = executor or LocalExecutor(self.runner, self.store_path)
        self.shutdown_grace = shutdown_grace

    # -- one job --------------------------------------------------------
    def run_once(self, stop: threading.Event | None = None) -> str:
        """Claim and process at most one job; return what happened."""
        if stop is not None and stop.is_set():
            return 'idle'  # shutting down: do not take on new work
        job = self.queue.claim(self.owner, self.lease_seconds)
        if job is None:
            return 'idle'
        return self.process(job, stop=stop)

    def process(self, job: dict, stop: threading.Event | None = None) -> str:
        job_id, token = job['id'], job['lease_token']
        timeout = float((job['request'] or {}).get('timeout_seconds') or self.default_timeout)
        beat = Heartbeat(self.queue, job_id, token, self.lease_seconds,
                         max(self.lease_seconds / 3.0, 0.2))
        beat.start()
        self.log(f'claimed {job_id} attempt {job["attempts"]}/{job["max_attempts"]} '
                 f'{job["input_name"] or "(repo)"}')
        try:
            report = self.executor.execute(job, timeout, beat, stop=stop,
                                           grace=self.shutdown_grace)
            if beat.lost:
                self.log(f'{job_id}: lease lost while scanning, result discarded')
                return 'stale'
            if beat.cancelled or self.queue.cancel_requested(job_id):
                self.queue.cancelled(job_id, token)
                self.log(f'{job_id}: cancelled')
                return 'cancelled'
            html = self._render(report)
            finished = self.queue.complete(job_id, token, report, html=html)
            child = getattr(report, 'child_pid', None)
            self.log(f'{job_id}: succeeded -> {finished["scan_id"]}'
                     + (f' (child {child})' if child else ''))
            return 'succeeded'
        except Cancelled:
            self.queue.cancelled(job_id, token)
            self.log(f'{job_id}: cancelled mid-scan, the child was stopped')
            return 'cancelled'
        except ShuttingDown:
            return self._fail(job, 'worker_shutdown', 'the worker stopped during the scan')
        except TimedOut:
            return self._fail(job, 'scan_timeout', f'scan exceeded {timeout}s')
        except ChildFailure as exc:
            return self._fail(job, exc.code, exc.detail)
        except git_collector.GitError as exc:
            return self._fail(job, exc.code, exc.detail)
        except ScanError as exc:
            return self._fail(job, getattr(exc, 'code', 'scan_failed'), str(exc))
        except LeaseLost:
            self.log(f'{job_id}: lease lost before the write, result discarded')
            return 'stale'
        except StorageError as exc:
            # The database is the queue itself; a failure here is not the job's
            # fault and nothing can be recorded about it. Leave the lease to
            # expire so the job is retried by whoever claims it next.
            self.log(f'{job_id}: storage error {exc.code}, leaving the lease to expire')
            return 'stale'
        except Exception as exc:  # a bug in the runner must not kill the loop
            return self._fail(job, 'internal_error', f'{type(exc).__name__}: {exc}')
        finally:
            beat.stop()

    def _fail(self, job: dict, code: str, detail: str) -> str:
        try:
            after = self.queue.fail(job['id'], job['lease_token'], code, detail)
        except LeaseLost:
            self.log(f'{job["id"]}: lease lost before recording {code}, result discarded')
            return 'stale'
        self.log(f'{job["id"]}: {code} -> {after["state"]} '
                 f'(attempt {after["attempts"]}/{after["max_attempts"]})')
        return 'retry' if after['state'] == 'queued' else 'failed'

    def _render(self, report) -> str:
        """A child renders its own HTML; a local report has to be rendered here."""
        html = getattr(report, 'rendered_html', None)
        return self.renderer(report) if html is None else html

    def close(self) -> None:
        """Let whatever the executor is holding leave. A slot calls this when it stops."""
        close = getattr(self.executor, 'close', None)
        if close is not None:
            close()

    # -- the loop -------------------------------------------------------
    def run_forever(self, stop: threading.Event | None = None, max_jobs: int | None = None) -> int:
        """One slot of the pool. A single worker is still a worker."""
        return Pool(self.queue, slots=1, build_worker=lambda index: self,
                    poll_seconds=self.poll_seconds, log=self.log
                    ).run_forever(stop=stop, max_jobs=max_jobs)


class Pool:
    """K slots, each a claim-run-write loop of its own, in one process.

    Concurrency lives in the queue: ``FOR UPDATE SKIP LOCKED`` is what makes K
    consumers pick K jobs instead of waiting behind one. Nothing here relaxes
    the fence — a slot that loses its lease still cannot write.
    """

    def __init__(self, queue: JobQueue, *, build_worker, slots: int = DEFAULT_SLOTS,
                 poll_seconds: float = DEFAULT_POLL_SECONDS, sweep_every: int = 15,
                 log=None) -> None:
        if not 1 <= slots <= 16:
            raise ValueError('slots must be between 1 and 16')
        self.queue = queue
        self.build_worker = build_worker
        self.slots = slots
        self.poll_seconds = poll_seconds
        self.sweep_every = sweep_every
        self.log = log or (lambda message: print(message, file=sys.stderr, flush=True))
        self._lock = threading.Lock()
        self.done = 0

    def run_forever(self, stop: threading.Event | None = None,
                    max_jobs: int | None = None) -> int:
        stop = stop or threading.Event()
        threads = [threading.Thread(target=self._slot, args=(index, stop, max_jobs),
                                    daemon=True, name=f'pool-slot-{index}')
                   for index in range(self.slots)]
        for thread in threads:
            thread.start()
        try:
            while any(thread.is_alive() for thread in threads):
                for thread in threads:
                    thread.join(0.2)
        except KeyboardInterrupt:
            stop.set()  # every slot stops claiming; running jobs get the grace period
            for thread in threads:
                thread.join(30)
            raise
        return self.done

    def _slot(self, index: int, stop: threading.Event, max_jobs: int | None) -> None:
        worker = self.build_worker(index)
        sweeps = 0
        try:
            while not stop.is_set():
                try:
                    outcome = worker.run_once(stop=stop)
                except StorageError as exc:
                    # The queue is unreachable; that is not a reason to kill the slot.
                    self.log(f'slot {index}: storage error {exc.code}, backing off')
                    stop.wait(min(self.poll_seconds * 4, 10.0))
                    continue
                except Exception as exc:  # noqa: BLE001 - one slot must not take the pool down
                    self.log(f'slot {index}: {type(exc).__name__}: {exc}')
                    stop.wait(self.poll_seconds)
                    continue
                if outcome == 'idle':
                    sweeps += 1
                    # One slot sweeps for the whole process: the sweep is idempotent,
                    # but K copies of it would only add contention.
                    if index == 0 and self.sweep_every and sweeps % self.sweep_every == 0:
                        try:
                            self.queue.sweep()
                        except StorageError:
                            pass
                    # Jitter, so slots that went idle together do not wake together.
                    stop.wait(self.poll_seconds * random.uniform(0.75, 1.25))
                    continue
                with self._lock:
                    self.done += 1
                    done = self.done
                if max_jobs is not None and done >= max_jobs:
                    stop.set()
                    break
        finally:
            # A slot owns whatever its executor spawned; leaving it to the garbage
            # collector would let an idle child outlive the pool that fed it.
            try:
                worker.close()
            except Exception as exc:  # noqa: BLE001 - stopping a slot is best effort
                self.log(f'slot {index}: close: {type(exc).__name__}: {exc}')


def default_owner() -> str:
    return f'{socket.gethostname()}:{os.getpid()}'


def run_job(job: dict, store_path: str, work_dir: str | None = None):
    """The production runner: same scan_input path as the CLI and the API."""
    request = job['request'] or {}
    config = ScanConfig(
        scope=request.get('scope', 'version'),
        workers=int(request.get('workers', 8)),
        batch_size=int(request.get('batch_size', 100)),
        policy=PublicPolicy(mode='all' if request.get('public') else 'none'),
    )
    store = SnapshotStore(Path(store_path))
    client = OsvClient(store, scope=config.scope, workers=config.workers,
                       batch_size=config.batch_size)
    if not job.get('repo'):
        return scan_input(job['content'], job['input_name'], store=store, config=config,
                          client=client, store_path=store_path)
    if work_dir is not None:
        # The parent owns this directory, so a killed child leaves nothing behind.
        return _scan_repo(job, Path(work_dir), store, config, client, store_path)
    with tempfile.TemporaryDirectory(prefix='sbom-git-') as tmp:
        return _scan_repo(job, Path(tmp), store, config, client, store_path)


def _scan_repo(job, work: Path, store, config, client, store_path: str):
    token = git_collector.worker_token(job['repo'].get('url') or '')
    name, content = git_collector.materialize(job['repo'], work, token=token)
    return scan_input(content, name, store=store, config=config,
                      client=client, store_path=store_path)


def _child_job(job: dict) -> dict:
    """Only what the child needs: no lease bookkeeping leaves this process."""
    return {'id': job['id'], 'input_name': job.get('input_name'),
            'content': job.get('content'), 'repo': job.get('repo'),
            'request': job.get('request') or {}}


def _check_payload(payload, job: dict) -> None:
    """Reject a result that could not have come from this job.

    The child is another process: it could have read the wrong file, or been
    handed a stale one. The scan id must be well formed, and for a lockfile the
    digest in the report must match the bytes we handed over.
    """
    if not isinstance(payload, dict):
        raise ChildFailure('internal_error', 'the child returned no payload')
    scan, info = payload.get('scan'), payload.get('input')
    if not isinstance(scan, dict) or not isinstance(info, dict):
        raise ChildFailure('internal_error', 'the child returned an incomplete payload')
    if not SCAN_ID.match(str(scan.get('id', ''))):
        raise ChildFailure('internal_error', 'the child returned an invalid scan id')
    if job.get('content') is not None:
        expected = hashlib.sha256(job['content'].encode('utf-8')).hexdigest()
        if info.get('sha256') != expected:
            raise ChildFailure('internal_error', 'the child scanned a different input')


def _check_receipt(line: str, job_id: str) -> None:
    """The child said it finished *this* job, and said it in the agreed shape.

    A reused child is the reason this exists: with one job per process, a result
    could only belong to the job that started it. Now a stale receipt, or a
    result file from the previous job, has to be ruled out on purpose.
    """
    try:
        receipt = json.loads(line)
    except ValueError:
        raise ChildFailure('internal_error',
                           f'the child said something that is not a receipt: {line.strip()[:80]}'
                           ) from None
    if not isinstance(receipt, dict) or str(receipt.get('id')) != str(job_id):
        raise ChildFailure('internal_error', 'the child acknowledged a different job')


def _terminate(child) -> None:
    try:
        child.kill()
    except OSError:
        pass
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _close_stdin(child) -> None:
    try:
        if child.stdin is not None:
            child.stdin.close()
    except (OSError, ValueError):
        pass


def _close_stdout(child) -> None:
    """Release the pipe as well as the process.

    A worker runs for days: leaving two descriptors per discarded child to the
    garbage collector is how a long-lived process runs out of them. Closing the
    stream under the reader thread makes its ``for line`` end early, which it
    already treats as "the child is gone".
    """
    try:
        if child.stdout is not None:
            child.stdout.close()
    except (OSError, ValueError):
        pass


class LocalExecutor:
    """Run the scan here, in a daemon thread.

    A timeout can only abandon the thread: it keeps running until it returns,
    and it must still lose the race to write, because the lease has already been
    taken away. Shutdown cannot interrupt it either; it ends when the scan ends.
    """

    name = 'local'

    def __init__(self, run, store_path: str) -> None:
        self.run = run
        self.store_path = store_path

    def execute(self, job: dict, timeout: float, beat: Heartbeat,
                stop: threading.Event | None = None, grace: float = 0.0):
        box: dict = {}

        def target():
            try:
                box['report'] = self.run(job, self.store_path)
            except BaseException as exc:  # noqa: BLE001 - re-raised in the caller
                box['error'] = exc

        thread = threading.Thread(target=target, daemon=True, name=f'scan-{job["id"][:8]}')
        thread.start()
        thread.join(timeout)
        if thread.is_alive():
            raise TimedOut()
        if 'error' in box:
            raise box['error']
        return box['report']

    def close(self) -> None:
        """Nothing to release: an abandoned thread is released by the OS at exit."""


class Child:
    """A live scan process, fed one job at a time.

    Its stdout carries nothing but small JSON lines, so a reader thread is the
    only thing that can wait on it without blocking the poll loop (``select``
    does not work on a Windows pipe). The reader also turns EOF into a sentinel,
    which is how the parent learns that a child died in the middle of a scan.
    """

    def __init__(self, proc) -> None:
        self.proc = proc
        self._lines: queue.Queue = queue.Queue()
        threading.Thread(target=self._read, daemon=True,
                         name=f'child-out-{proc.pid}').start()

    def _read(self) -> None:
        try:
            for line in self.proc.stdout:
                self._lines.put(line)
        except (OSError, ValueError):
            pass
        finally:
            self._lines.put(CLOSED)

    def await_line(self, timeout: float):
        """The next line; ``CLOSED`` once it is gone; ``None`` on a quiet tick."""
        try:
            return self._lines.get(timeout=timeout)
        except queue.Empty:
            return None

    def send(self, envelope: dict) -> None:
        try:
            self.proc.stdin.write(json.dumps(envelope) + '\n')
            self.proc.stdin.flush()
        except (OSError, ValueError) as exc:
            raise ChildFailure('internal_error', f'cannot reach the child: {exc}') from None

    def exit_code(self) -> int | None:
        try:
            return self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            return None

    def stop(self, grace: float = 5.0) -> None:
        """Close the pipe and let it leave on its own; kill it if it will not."""
        _close_stdin(self.proc)
        try:
            self.proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            _terminate(self.proc)
        _close_stdout(self.proc)


class ProcessExecutor:
    """Run the scan in a child process; keep the lease, and the kill switch, here.

    The child reads a job file, scans, writes a result file, and never opens a
    database connection. That is the point: there is exactly one writer per job,
    and it is the parent, which is also the only holder of the lease token.

    A child is kept for the next job, so the import cost is paid once per slot
    rather than once per job. Reuse is a privilege, not a default: anything other
    than a clean receipt discards the child. The child belongs to the calling
    thread because a slot is a thread and one child must never be handed two jobs
    at once; ``close()`` is what a slot calls when it stops.
    """

    name = 'process'

    def __init__(self, store_path: str = 'data/osv-cache', *, python: str | None = None,
                 command_builder=None, poll: float = 0.25, max_job_workers: int = 0,
                 reuse: bool = True, startup_seconds: float = DEFAULT_STARTUP_SECONDS) -> None:
        self.store_path = store_path
        self.python = python or sys.executable
        self.command_builder = command_builder or self.default_command
        self.poll = max(min(poll, 0.5), 0.05)
        self.max_job_workers = max_job_workers
        self.reuse = reuse
        self.startup_seconds = startup_seconds
        self._local = threading.local()

    def default_command(self) -> list[str]:
        command = [self.python, '-m', 'sbom_scanner.worker', '--serve',
                   '--store', self.store_path]
        if self.max_job_workers:
            command += ['--max-job-workers', str(self.max_job_workers)]
        return command

    # -- one job --------------------------------------------------------
    def execute(self, job: dict, timeout: float, beat: Heartbeat,
                stop: threading.Event | None = None, grace: float = 0.0):
        child = self._child()
        work = Path(tempfile.mkdtemp(prefix='sbom-job-'))
        try:
            job_path, result_path = work / 'job.json', work / 'result.json'
            job_path.write_text(json.dumps(_child_job(job)), encoding='utf-8')
            # The id in the envelope and in the receipt is a fence of its own: a
            # result file left over from an earlier job can never be mistaken
            # for this one's, even before the payload is checked.
            child.send({'id': job['id'], 'job': str(job_path), 'out': str(result_path),
                        'work': str(work)})
            self._supervise(child, job['id'], timeout, beat, stop, grace)
            report = self._collect(job, result_path, child.proc.pid)
            if not self.reuse:
                self._stop(child)
            return report
        except BaseException:
            # A killed, hung-up or lying child is not a child to hand the next
            # job to. Nothing is left running behind the caller's back.
            self._discard(child)
            raise
        finally:
            shutil.rmtree(work, ignore_errors=True)

    # -- the child, per thread ------------------------------------------
    def _child(self) -> Child:
        child = getattr(self._local, 'child', None)
        if child is not None and child.proc.poll() is None:
            return child
        self._local.child = None
        return self._spawn()

    def _spawn(self) -> Child:
        try:
            proc = subprocess.Popen(self.command_builder(), stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, text=True, encoding='utf-8',
                                    bufsize=1)
        except OSError as exc:
            raise ChildFailure('internal_error', f'cannot start the child: {exc}') from None
        child = Child(proc)
        self._local.child = child
        try:
            self._handshake(child)
        except BaseException:
            self._discard(child)
            raise
        return child

    def _handshake(self, child: Child) -> None:
        """Wait for "ready" before the clock starts: imports are not scan time."""
        line = child.await_line(self.startup_seconds)
        if line is CLOSED:
            raise ChildFailure('internal_error',
                               f'the child exited {child.exit_code()} before it was ready')
        if line is None:
            raise ChildFailure('internal_error',
                               f'the child did not start within {self.startup_seconds}s')
        try:
            hello = json.loads(line)
        except ValueError:
            hello = None
        if not isinstance(hello, dict) or hello.get('ready') is not True:
            raise ChildFailure('internal_error',
                               f'the child did not say it was ready: {line.strip()[:80]}')

    def _supervise(self, child: Child, job_id: str, timeout: float, beat: Heartbeat,
                   stop: threading.Event | None, grace: float) -> None:
        deadline = time.monotonic() + timeout
        stopping_at = None
        while True:
            if beat.lost:
                raise LeaseLost()
            if beat.cancelled:
                raise Cancelled()
            if stop is not None and stop.is_set():
                if stopping_at is None:
                    stopping_at = time.monotonic()
                elif time.monotonic() - stopping_at >= grace:
                    raise ShuttingDown()
            if time.monotonic() >= deadline:
                raise TimedOut()
            line = child.await_line(self.poll)
            if line is CLOSED:
                raise ChildFailure('internal_error',
                                   f'the child exited {child.exit_code()} without a receipt')
            if line is None:
                continue
            _check_receipt(line, job_id)
            return

    def _collect(self, job: dict, result_path: Path, pid: int | None = None):
        try:
            body = json.loads(result_path.read_text(encoding='utf-8'))
        except (OSError, ValueError, UnicodeError):
            raise ChildFailure(
                'internal_error', 'the child reported done but left no usable result') from None
        if not isinstance(body, dict):
            raise ChildFailure('internal_error', 'the child did not write an object')
        if body.get('ok') is not True:
            code = body.get('code')
            detail = body.get('detail')
            raise ChildFailure(code if isinstance(code, str) and code else 'internal_error',
                               detail if isinstance(detail, str) else '')
        payload = body.get('payload')
        _check_payload(payload, job)
        html = body.get('html')
        return PayloadReport(payload, html if isinstance(html, str) else None, pid)

    # -- letting go -----------------------------------------------------
    def _stop(self, child: Child) -> None:
        """Say goodbye instead of killing: close the pipe, the child exits 0."""
        if getattr(self._local, 'child', None) is child:
            self._local.child = None
        child.stop()

    def _discard(self, child: Child) -> None:
        if getattr(self._local, 'child', None) is child:
            self._local.child = None
        if child.proc.poll() is None:
            _terminate(child.proc)
        _close_stdin(child.proc)
        _close_stdout(child.proc)

    def close(self) -> None:
        child = getattr(self._local, 'child', None)
        self._local.child = None
        if child is not None:
            child.stop()


def _watch_parent() -> None:
    """Exit when the parent closes our stdin: it died and nobody will read us.

    Without this, a killed parent leaves an orphan that keeps scanning and
    burning OSV requests while its lease quietly expires and someone redoes the
    work. The parent holds the write end of this pipe and never writes to it, so
    the only thing this read can ever see is EOF.
    """
    stream = sys.stdin
    if stream is None or stream.closed:
        return

    def watch() -> None:
        try:
            while stream.read(1):
                pass
        except (OSError, ValueError):
            pass
        os._exit(4)

    threading.Thread(target=watch, daemon=True, name='parent-watch').start()


def child_main(argv) -> int:
    """One job, one process: the debugging form of the child protocol."""
    parser = argparse.ArgumentParser(prog='sbom-scanner-worker --child',
                                     description='run one job in a child process (internal)')
    parser.add_argument('--child', required=True, metavar='JOB', help='job file to read')
    parser.add_argument('--out', required=True, metavar='RESULT', help='result file to write')
    parser.add_argument('--store', default='data/osv-cache', help='evidence directory')
    parser.add_argument('--work', help='scratch directory owned by the parent')
    parser.add_argument('--watch-parent', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--max-job-workers', type=int, default=0,
                        help='cap on OSV threads for this scan (opt-in)')
    args = parser.parse_args(argv)
    if args.watch_parent:
        # Superseded by the reader thread in --serve, still the right thing here:
        # this form has no reader, so it needs its own way to notice.
        _watch_parent()
    job = _read_job(args.child)
    if job is None:
        body = {'ok': False, 'code': 'internal_error',
                'detail': f'cannot read the job file {args.child}'}
    else:
        body = _execute_job(job, args.store, args.work, args.max_job_workers)
    if not _write_result(args.out, body):
        return 3
    return 0 if body['ok'] else 3


def serve_main(argv) -> int:
    """Serve jobs from the parent until the pipe closes.

    One job at a time, in the order they arrive. The reader thread exists for a
    single reason: to notice the parent dying *while* a scan is running. When it
    does, the child leaves immediately instead of finishing work nobody can
    write back — the same intent as ``--watch-parent``, which this replaces.
    """
    parser = argparse.ArgumentParser(prog='sbom-scanner-worker --serve',
                                     description='serve scan jobs on stdin (internal)')
    parser.add_argument('--store', default='data/osv-cache', help='evidence directory')
    parser.add_argument('--max-job-workers', type=int, default=0,
                        help='cap on OSV threads per scan (opt-in)')
    args = parser.parse_args(argv)

    proto = _claim_stdout()
    _say(proto, {'ready': True})
    jobs: queue.Queue = queue.Queue()
    busy = threading.Event()

    def read() -> None:
        for line in sys.stdin:
            line = line.strip()
            if line:
                jobs.put(line)
        if busy.is_set():
            os._exit(4)  # the parent died mid-scan; do not finish work for a corpse
        jobs.put(None)

    threading.Thread(target=read, daemon=True, name='job-reader').start()
    while True:
        text = jobs.get()
        if text is None:
            return 0
        envelope = _read_envelope(text)
        if envelope is None:
            print('error: the parent sent an envelope this child cannot read',
                  file=sys.stderr)
            return 3
        job = _read_job(envelope['job'])
        if job is None:
            body = {'ok': False, 'code': 'internal_error',
                    'detail': f'cannot read the job file {envelope["job"]}'}
        else:
            busy.set()
            try:
                body = _execute_job(job, args.store, envelope.get('work'),
                                    args.max_job_workers)
            finally:
                busy.clear()
        if not _write_result(envelope['out'], body):
            return 3
        _say(proto, {'id': envelope['id']})


def _claim_stdout():
    """Keep the pipe for receipts; send everything else to stderr.

    The scanner and its libraries print to stdout whenever they feel like it. A
    receipt protocol cannot share that channel, so fd 1 becomes stderr and the
    only writer to the original descriptor is this function's return value.
    """
    fd = os.dup(1)
    os.dup2(2, 1)
    return os.fdopen(fd, 'w', encoding='utf-8', newline='\n', buffering=1)


def _say(stream, body: dict) -> None:
    stream.write(json.dumps(body) + '\n')
    stream.flush()


def _read_envelope(text: str) -> dict | None:
    try:
        envelope = json.loads(text)
    except ValueError:
        return None
    if not isinstance(envelope, dict):
        return None
    if not all(isinstance(envelope.get(key), str) for key in ('id', 'job', 'out')):
        return None
    return envelope


def _read_job(path) -> dict | None:
    try:
        job = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError, UnicodeError):
        return None
    return job if isinstance(job, dict) else None


def _execute_job(job: dict, store: str, work: str | None, cap: int = 0) -> dict:
    """Run one job and describe the outcome; the only job path in a child."""
    request = job.get('request') or {}
    if cap and int(request.get('workers', 8)) > cap:
        print(f'warning: workers {request.get("workers")} capped to {cap}; '
              f'this scan id will differ from an uncapped run', file=sys.stderr, flush=True)
        job = dict(job, request=dict(request, workers=cap))
    try:
        report = run_job(job, store, work_dir=work)
        return {'ok': True, 'payload': report.payload(), 'html': render_html(report)}
    except git_collector.GitError as exc:
        return {'ok': False, 'code': exc.code, 'detail': exc.detail}
    except ScanError as exc:
        return {'ok': False, 'code': getattr(exc, 'code', 'scan_failed'), 'detail': str(exc)}
    except BaseException as exc:  # noqa: BLE001 - the parent has to hear about it
        traceback.print_exc()
        return {'ok': False, 'code': 'internal_error',
                'detail': f'{type(exc).__name__}: {exc}'}


def _write_result(path, body: dict) -> bool:
    try:
        Path(path).write_text(json.dumps(body), encoding='utf-8')
    except OSError as exc:
        print(f'error: cannot write the result: {exc}', file=sys.stderr)
        return False
    return True


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if '--child' in argv:
        return child_main(argv)  # internal protocol, not a user-facing mode
    if '--serve' in argv:
        # The flag is a dispatch marker; the serving child has no options of its own.
        return serve_main([arg for arg in argv if arg != '--serve'])

    parser = argparse.ArgumentParser(prog='sbom-scanner-worker',
                                     description='claim scan jobs from PostgreSQL and run them')
    parser.add_argument('--dsn', help='PostgreSQL DSN (default: SBOM_DSN or POSTGRES_* env)')
    parser.add_argument('--store', default='data/osv-cache', help='evidence directory')
    parser.add_argument('--owner', help='lease label prefix (default host:pid; slots add :sN)')
    parser.add_argument('--lease', type=int, default=DEFAULT_LEASE_SECONDS,
                        help='lease length in seconds')
    parser.add_argument('--timeout', type=int, default=DEFAULT_TIMEOUT_SECONDS,
                        help='default per-job scan timeout in seconds')
    parser.add_argument('--poll', type=float, default=DEFAULT_POLL_SECONDS,
                        help='idle wait between claims in seconds')
    parser.add_argument('--slots', type=int, default=DEFAULT_SLOTS,
                        help='how many jobs this process runs at once (1-16)')
    parser.add_argument('--runner', choices=('process', 'local'), default='process',
                        help='"process" can be killed on timeout and cancel; '
                             '"local" runs in a thread and can only be abandoned')
    parser.add_argument('--no-reuse', action='store_true',
                        help='start a fresh child per job (one import per job; for measurement)')
    parser.add_argument('--shutdown-grace', type=float, default=DEFAULT_SHUTDOWN_GRACE,
                        help='seconds to let a running scan finish before it is killed')
    parser.add_argument('--max-job-workers', type=int, default=0,
                        help='opt-in cap on OSV threads per scan; changes the scan id')
    parser.add_argument('--once', action='store_true', help='claim at most one job and exit')
    parser.add_argument('--migrate', action='store_true', help='apply pending migrations first')
    args = parser.parse_args(argv)

    if not 1 <= args.slots <= 16:
        print('error: --slots must be between 1 and 16', file=sys.stderr)
        return 2
    if args.max_job_workers and not 1 <= args.max_job_workers <= 32:
        print('error: --max-job-workers must be between 1 and 32', file=sys.stderr)
        return 2

    try:
        storage = Storage(args.dsn)
        if args.migrate:
            applied = storage.migrate()
            print('migrations: ' + (', '.join(applied) if applied else 'up to date'),
                  file=sys.stderr)
        queue = JobQueue(storage)
    except StorageError as exc:
        print(f'error: {exc.code}', file=sys.stderr)
        return 2

    prefix = args.owner or default_owner()
    executor = (ProcessExecutor(store_path=args.store, poll=min(args.poll, 0.5),
                                max_job_workers=args.max_job_workers,
                                reuse=not args.no_reuse)
                if args.runner == 'process' else None)

    def build_worker(index: int) -> Worker:
        return Worker(queue, store_path=args.store, executor=executor,
                      owner=f'{prefix}:s{index}', lease_seconds=args.lease,
                      poll_seconds=args.poll, default_timeout=args.timeout,
                      shutdown_grace=args.shutdown_grace,
                      log=lambda message, slot=index: print(f'[slot {slot}] {message}',
                                                           file=sys.stderr, flush=True))

    if args.once:
        worker = build_worker(0)
        try:
            outcome = worker.run_once()
        finally:
            worker.close()
        print(outcome, file=sys.stderr)
        return 0

    print(f'pool {prefix} slots {args.slots} runner {args.runner} '
          f'reuse {"off" if args.no_reuse else "on"} lease {args.lease}s',
          file=sys.stderr, flush=True)
    in_flight = args.slots * (args.max_job_workers or 8)
    if in_flight > 64:
        print(f'warning: up to {in_flight} concurrent OSV requests; '
              f'lower --slots or --max-job-workers', file=sys.stderr, flush=True)
    stop = threading.Event()
    _install_stop_signals(stop)
    try:
        Pool(queue, slots=args.slots, build_worker=build_worker,
             poll_seconds=args.poll).run_forever(stop=stop)
    except KeyboardInterrupt:  # a signal we could not take over
        print('stopping', file=sys.stderr)
    return 0


def _install_stop_signals(stop: threading.Event) -> None:
    """Turn SIGTERM and SIGINT into "stop claiming", so shutdown can be graceful.

    Without this, ``docker stop`` (SIGTERM) kills the process outright: running
    jobs keep their leases until expiry and the ``worker_shutdown`` path, which
    exists to requeue them honestly, never runs. Signals cannot be installed
    from a thread, so callers that are not the main thread just get the default.
    """
    for name in ('SIGTERM', 'SIGINT'):
        number = getattr(signal, name, None)
        if number is None:
            continue
        try:
            signal.signal(number, lambda *_: stop.set())
        except (ValueError, OSError):  # not the main thread
            return


if __name__ == '__main__':
    raise SystemExit(main())
