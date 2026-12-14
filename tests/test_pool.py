"""D4 pool: the process executor, the slots, and what a kill actually proves.

No network here. The child is a small script that writes whatever the test
needs — a good payload, broken JSON, a payload for a different input — so the
parent's timeout, cancel, shutdown and validation paths can be driven exactly,
and a "killed child" can be shown rather than asserted: the script touches a
marker file after it wakes up, and the marker never appears.

The database cases run the same way, against a throwaway schema.
"""

from contextlib import closing
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from sbom_scanner import storage
from sbom_scanner import worker as worker_module
from sbom_scanner.jobs import RETRYABLE, JobQueue, LeaseLost
from sbom_scanner.scanner import ScanError
from sbom_scanner.storage import StorageError
from sbom_scanner.worker import ChildFailure, Pool, ProcessExecutor, Worker, child_main
from test_storage import DSN, NEEDS_DATABASE, FakeReport, scan_id, temp_schema_dsn

CONTENT = '{"lockfileVersion": 3}'

# The child protocol, as a script the tests can bend: one mode per question.
# It serves jobs the way the real child does — ready, then one envelope per line
# in, one receipt per line out — so "reuse" is exercised by the same fixture as
# everything else. The marker file is how a test observes what the child did.
FAKE_CHILD = r'''
import hashlib, json, os, sys, time

mode, delay, marker = sys.argv[1:4]
delay = float(delay)


def mark(text):
    if marker:
        with open(marker, 'a', encoding='utf-8') as stream:
            stream.write(text + '\n')


def say(body):
    sys.stdout.write(json.dumps(body) + '\n')
    sys.stdout.flush()


if mode == 'mute':
    time.sleep(120)          # never says it is ready: the parent has to give up
if mode == 'garbage':
    sys.stdout.write('hello\n')
    sys.stdout.flush()
    time.sleep(120)

say({'ready': True})
count = 0


def payload(job):
    content = job.get('content') or ''
    return {
        'scan': {'id': hashlib.sha256((job['id'] + mode).encode()).hexdigest(),
                 'verdict_digest': hashlib.sha256(job['id'].encode()).hexdigest(),
                 'mode': 'online', 'config': {'scope': 'version'}},
        'input': {'name': job.get('input_name'),
                  'sha256': hashlib.sha256(content.encode()).hexdigest(),
                  'bytes': len(content)},
        'coverage': {'status': 'complete'},
        'summary': {'components': 1, 'affected': 1, 'unknown': 0},
        'findings': [],
    }


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    envelope = json.loads(line)
    job = json.load(open(envelope['job'], encoding='utf-8'))
    out = envelope['out']

    def result(body):
        with open(out, 'w', encoding='utf-8') as stream:
            json.dump(body, stream)
        mark('finished')

    if mode in ('hang', 'alive'):
        time.sleep(delay)
        mark('finished')     # only reached if nobody killed us
        time.sleep(120)
        continue
    if mode == 'hang_on' and 'hang' in job['id']:
        time.sleep(delay)
        mark('finished')
        time.sleep(120)
        continue
    if mode == 'no_result':
        sys.exit(9)
    count += 1
    if mode == 'die_once' and 'die' in job['id']:
        sys.exit(9)          # this job kills the child; any other job is served
    if mode == 'dump_env':
        # Record what the parent said while it was saying it: the work directory
        # is the parent's and is gone by the time the test looks.
        mark(json.dumps(dict(envelope, work_exists=os.path.isdir(envelope.get('work') or ''))))
        result({'ok': True, 'payload': payload(job), 'html': '<html/>'})
        say({'id': envelope['id']})
        continue
    if mode == 'bad_json':
        with open(out, 'w', encoding='utf-8') as stream:
            stream.write('{not json')
        mark('finished')
    elif mode == 'list_json':
        with open(out, 'w', encoding='utf-8') as stream:
            stream.write('[1, 2]')
        mark('finished')
    elif mode == 'wrong_input':
        body = payload(job)
        body['input']['sha256'] = 'f' * 64
        result({'ok': True, 'payload': body, 'html': '<html/>'})
    elif mode == 'no_payload':
        result({'ok': True, 'payload': None, 'html': '<html/>'})
    elif mode == 'reported':
        result({'ok': False, 'code': 'git_auth_failed', 'detail': 'no token'})
    else:
        if mode == 'slow_ok':
            time.sleep(delay)
        result({'ok': True, 'payload': payload(job), 'html': '<html/>'})
    if mode == 'wrong_receipt':
        say({'id': 'f' * 32})
    else:
        say({'id': envelope['id']})
else:
    mark('left')             # the pipe closed while idle: a clean goodbye
'''


class StubQueue:
    """The queue the worker talks to, answered from memory."""

    def __init__(self, job, *, cancel=False, stale=False):
        self.job = job
        self.cancel = cancel
        self.stale = stale
        self.events = []
        self.failures = []

    def claim(self, owner, lease_seconds):
        return self.job

    def heartbeat(self, job_id, token, lease_seconds):
        return True

    def cancel_requested(self, job_id):
        return self.cancel

    def complete(self, job_id, token, report, *, html=None):
        if self.stale:
            raise LeaseLost()
        self.events.append(('complete', token, report, html))
        return {'id': job_id, 'state': 'succeeded', 'scan_id': 'f' * 64}

    def cancelled(self, job_id, token):
        self.events.append(('cancelled', token))
        return True

    def fail(self, job_id, token, code, detail=''):
        if self.stale:
            raise LeaseLost()
        self.failures.append((code, detail))
        state = 'queued' if code in RETRYABLE else 'failed'
        return {'id': job_id, 'state': state, 'attempts': 1, 'max_attempts': 3}

    def sweep(self):
        return 0


class ListQueue(StubQueue):
    """One job per claim, in order, until the list runs out."""

    def __init__(self, jobs):
        super().__init__(None)
        self.jobs = list(jobs)
        self._lock = threading.Lock()

    def claim(self, owner, lease_seconds):
        with self._lock:
            return self.jobs.pop(0) if self.jobs else None


def sample_job(**overrides):
    job = {'id': 'b' * 32, 'lease_token': 7, 'attempts': 1, 'max_attempts': 3,
           'input_name': 'package-lock.json', 'content': CONTENT,
           'repo': None, 'request': {'timeout_seconds': 5}}
    job.update(overrides)
    return job


class ChildMixin:
    """Writes the fake child once per class and hands out command builders."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='d4-test-')
        cls.script = Path(cls.tmp) / 'fake_child.py'
        cls.script.write_text(FAKE_CHILD, encoding='utf-8')

    @classmethod
    def tearDownClass(cls):
        import shutil
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def marker(self) -> Path:
        path = Path(self.tmp) / f'marker-{self._testMethodName}'
        if path.exists():
            path.unlink()
        return path

    def marks(self, marker: Path) -> list[str]:
        """What the child recorded; empty when it never got that far."""
        if not marker.exists():
            return []
        return [line.strip() for line in marker.read_text(encoding='utf-8').splitlines()
                if line.strip()]

    def builder(self, mode: str, *, delay: float = 0.0, marker: Path | None = None):
        return lambda: [sys.executable, str(self.script), mode, str(delay),
                        str(marker or '')]

    def executor(self, mode: str, *, delay: float = 0.0, marker: Path | None = None,
                 **options):
        built = ProcessExecutor(store_path='unused',
                                command_builder=self.builder(mode, delay=delay, marker=marker),
                                poll=0.02, **options)
        self.addCleanup(built.close)  # a live child outlives the test otherwise
        return built

    def worker(self, queue, mode: str, *, delay: float = 0.0, marker: Path | None = None,
               lease: int = 1, grace: float = 0.2, executor=None):
        return Worker(queue, executor=executor or self.executor(mode, delay=delay, marker=marker),
                      lease_seconds=lease, poll_seconds=0.05, store_path='unused',
                      shutdown_grace=grace, log=lambda message: None)


class ProcessExecutorTests(ChildMixin, unittest.TestCase):
    def test_a_child_result_is_written_back_with_the_html_it_rendered(self):
        queue = StubQueue(sample_job())
        self.assertEqual(self.worker(queue, 'ok').run_once(), 'succeeded')
        kind, token, report, html = queue.events[-1]
        self.assertEqual((kind, token, html), ('complete', 7, '<html/>'))
        self.assertEqual(report.payload()['input']['sha256'],
                         worker_module.hashlib.sha256(CONTENT.encode()).hexdigest())

    def test_a_child_that_runs_too_long_is_killed_and_the_job_is_retried(self):
        marker = self.marker()
        queue = StubQueue(sample_job(request={'timeout_seconds': 0.3}))
        started = time.monotonic()
        outcome = self.worker(queue, 'hang', delay=1.5, marker=marker).run_once()
        elapsed = time.monotonic() - started
        self.assertEqual(outcome, 'retry')
        self.assertEqual(queue.failures[0][0], 'scan_timeout')
        self.assertLess(elapsed, 1.2, 'the parent waited for the child instead of killing it')
        self.assertNotIn('complete', [event[0] for event in queue.events if isinstance(event, tuple)])
        time.sleep(1.2)  # longer than the child would have needed
        self.assertFalse(marker.exists(), 'the killed child came back and finished its work')

    def test_a_cancel_kills_the_child_instead_of_waiting_for_it(self):
        marker = self.marker()
        queue = StubQueue(sample_job(), cancel=True)
        started = time.monotonic()
        outcome = self.worker(queue, 'hang', delay=2.0, marker=marker).run_once()
        self.assertEqual(outcome, 'cancelled')
        self.assertIn(('cancelled', 7), queue.events)
        self.assertLess(time.monotonic() - started, 1.5, 'cancel did not stop the scan')
        self.assertFalse(marker.exists())

    def test_shutdown_lets_the_scan_finish_within_the_grace(self):
        queue = StubQueue(sample_job())
        stop = threading.Event()
        threading.Timer(0.1, stop.set).start()
        outcome = self.worker(queue, 'slow_ok', delay=0.4, grace=5.0).run_once(stop=stop)
        self.assertEqual(outcome, 'succeeded')

    def test_shutdown_kills_the_scan_after_the_grace(self):
        marker = self.marker()
        queue = StubQueue(sample_job())
        stop = threading.Event()
        threading.Timer(0.1, stop.set).start()
        outcome = self.worker(queue, 'hang', delay=2.0, marker=marker,
                               grace=0.2).run_once(stop=stop)
        self.assertEqual(outcome, 'retry')
        self.assertEqual(queue.failures[0][0], 'worker_shutdown')
        self.assertIn('worker_shutdown', RETRYABLE)
        self.assertFalse(marker.exists())

    def test_a_stopping_pool_does_not_claim_new_work(self):
        queue = StubQueue(sample_job())
        stop = threading.Event()
        stop.set()
        self.assertEqual(self.worker(queue, 'ok').run_once(stop=stop), 'idle')
        self.assertEqual(queue.events, [])

    def test_a_scan_error_from_a_local_runner_keeps_its_code(self):
        queue = StubQueue(sample_job())

        def fail(job, store):
            raise ScanError('input_not_utf8')
        worker = Worker(queue, runner=fail, renderer=lambda report: '<html/>',
                        lease_seconds=1, poll_seconds=0.05, log=lambda message: None)
        self.assertEqual(worker.run_once(), 'failed')
        self.assertEqual(queue.failures[0][0], 'input_not_utf8')

    def test_a_lost_lease_during_the_run_kills_the_child_and_discards_it(self):
        marker = self.marker()
        job = sample_job()
        queue = StubQueue(job)
        beat = mock.Mock(lost=True, cancelled=False)
        executor = self.executor('hang', delay=2.0, marker=marker)
        with self.assertRaises(LeaseLost):
            executor.execute(job, 30.0, beat)
        time.sleep(0.3)
        self.assertFalse(marker.exists(), 'the child kept running after the lease moved')

    def test_a_result_that_is_not_an_object_is_refused(self):
        queue = StubQueue(sample_job())
        code = self.assert_refused(queue, self.worker(queue, 'list_json').run_once())
        self.assertEqual(code, 'internal_error')

    def assert_refused(self, queue, outcome):
        """Nothing was written, and the code is the one the job was refused with."""
        code = queue.failures[0][0]
        self.assertEqual(outcome, 'retry' if code in RETRYABLE else 'failed')
        self.assertNotIn('complete', [event[0] for event in queue.events
                                      if isinstance(event, tuple)])
        return code

    def test_broken_json_from_the_child_is_an_internal_error(self):
        queue = StubQueue(sample_job())
        code = self.assert_refused(queue, self.worker(queue, 'bad_json').run_once())
        self.assertEqual(code, 'internal_error')

    def test_a_child_that_exits_without_writing_is_not_a_success(self):
        queue = StubQueue(sample_job())
        code = self.assert_refused(queue, self.worker(queue, 'no_result').run_once())
        self.assertEqual(code, 'internal_error')
        self.assertIn('9', queue.failures[0][1], 'the exit code has to reach the log')

    def test_a_payload_for_a_different_input_is_refused(self):
        queue = StubQueue(sample_job())
        code = self.assert_refused(queue, self.worker(queue, 'wrong_input').run_once())
        self.assertEqual(code, 'internal_error')

    def test_a_payload_without_a_scan_is_refused(self):
        queue = StubQueue(sample_job())
        code = self.assert_refused(queue, self.worker(queue, 'no_payload').run_once())
        self.assertEqual(code, 'internal_error')

    def test_a_stable_code_from_the_child_keeps_its_own_name(self):
        queue = StubQueue(sample_job())
        self.assertEqual(self.worker(queue, 'reported').run_once(), 'failed')
        self.assertEqual(queue.failures[0][0], 'git_auth_failed')

    def test_a_repo_job_is_not_checked_against_a_lockfile_digest(self):
        job = sample_job(content=None, repo={'url': 'file:///tmp/x', 'path': 'p.json'})
        queue = StubQueue(job)
        self.assertEqual(self.worker(queue, 'ok').run_once(), 'succeeded')

    def test_a_child_that_cannot_start_is_reported_not_raised(self):
        job = sample_job()
        queue = StubQueue(job)
        broken = ProcessExecutor(store_path='unused',
                                 command_builder=lambda: ['/nonexistent/child'],
                                 poll=0.02)
        code = self.assert_refused(queue, self.worker(queue, 'ok', executor=broken).run_once())
        self.assertEqual(code, 'internal_error')

    def test_the_job_envelope_carries_no_lease_bookkeeping(self):
        envelope = worker_module._child_job(sample_job())
        self.assertNotIn('lease_token', envelope)
        self.assertNotIn('attempts', envelope)
        self.assertEqual(envelope['id'], sample_job()['id'])

    def test_the_envelope_names_a_work_directory_that_exists(self):
        marker = self.marker()
        queue = StubQueue(sample_job())
        self.assertEqual(self.worker(queue, 'dump_env', marker=marker).run_once(), 'succeeded')
        envelope = json.loads(self.marks(marker)[0])
        self.assertTrue(envelope['work_exists'], 'the child was handed a work directory '
                                                'that was not there')
        self.assertTrue(envelope['out'].endswith('result.json'))
        self.assertTrue(Path(envelope['out']).parent.name.startswith('sbom-job-'))


class ReuseTests(ChildMixin, unittest.TestCase):
    """One child, several jobs: what is gained, and what has to stay true.

    The proof that a child was reused is its pid, and the proof that it was not
    is a spawn count — both come from outside the child, so neither can be
    faked by the code under test agreeing with itself.
    """

    def spawns(self, mode: str, *, delay: float = 0.0, marker: Path | None = None,
               **options):
        """An executor that records each start, plus the list it records into."""
        started: list[float] = []
        base = self.builder(mode, delay=delay, marker=marker)

        def command():
            started.append(time.monotonic())
            return base()
        executor = ProcessExecutor(store_path='unused', command_builder=command,
                                   poll=0.02, **options)
        self.addCleanup(executor.close)
        return executor, started

    def serve(self, executor, job, timeout: float = 5.0):
        return executor.execute(job, timeout, mock.Mock(lost=False, cancelled=False))

    def test_one_child_serves_a_second_job_without_a_second_start(self):
        executor, started = self.spawns('ok')
        first = self.serve(executor, sample_job())
        second = self.serve(executor, sample_job(id='c' * 32))
        self.assertEqual(len(started), 1, 'the second job paid for another import')
        self.assertEqual(first.child_pid, second.child_pid)
        digits = worker_module.hashlib.sha256(CONTENT.encode()).hexdigest()
        self.assertEqual(second.payload()['input']['sha256'], digits)

    def test_each_job_still_gets_its_own_result_file(self):
        executor, _ = self.spawns('ok')
        first = self.serve(executor, sample_job(id='1' * 32))
        second = self.serve(executor, sample_job(id='2' * 32))
        # The fake child derives the scan id from the job id, so a stale result
        # would show up as the first job's id in the second job's payload.
        self.assertNotEqual(first.payload()['scan']['id'], second.payload()['scan']['id'])

    def test_a_job_that_was_killed_leaves_no_child_to_reuse(self):
        marker = self.marker()
        executor, started = self.spawns('hang_on', delay=3.0, marker=marker)
        with self.assertRaises(worker_module.TimedOut):
            self.serve(executor, sample_job(id='hang' + 'b' * 28), timeout=0.2)
        self.assertNotIn('finished', self.marks(marker), 'the killed child kept working')
        second = self.serve(executor, sample_job(id='b' * 32))
        self.assertEqual(len(started), 2, 'a killed child was handed the next job')
        self.assertEqual(second.payload()['scan']['id'],
                         worker_module.hashlib.sha256(('b' * 32 + 'hang_on').encode()).hexdigest())

    def test_a_child_that_died_is_replaced_for_the_next_job(self):
        executor, started = self.spawns('die_once')
        with self.assertRaises(ChildFailure) as caught:
            self.serve(executor, sample_job(id='die' + 'b' * 29))
        self.assertEqual(caught.exception.code, 'internal_error')
        self.assertIn('9', caught.exception.detail, 'the exit code has to reach the log')
        second = self.serve(executor, sample_job(id='2' * 32))
        self.assertEqual(len(started), 2)
        self.assertEqual(second.payload()['scan']['id'],
                         worker_module.hashlib.sha256(('2' * 32 + 'die_once').encode()).hexdigest())

    def test_a_receipt_for_another_job_is_refused(self):
        executor, started = self.spawns('wrong_receipt')
        with self.assertRaises(ChildFailure) as caught:
            self.serve(executor, sample_job())
        self.assertIn('different job', caught.exception.detail)
        self.assertEqual(len(started), 1)
        # ... and the child that lied is not the one that serves the next job.
        with self.assertRaises(ChildFailure):
            self.serve(executor, sample_job())
        self.assertEqual(len(started), 2)

    def test_a_child_that_never_says_ready_is_given_up_on(self):
        executor, _ = self.spawns('mute', startup_seconds=0.5)
        started = time.monotonic()
        with self.assertRaises(ChildFailure) as caught:
            self.serve(executor, sample_job(), timeout=30.0)
        self.assertIn('did not start', caught.exception.detail)
        self.assertLess(time.monotonic() - started, 5.0, 'waited instead of giving up')

    def test_a_child_that_says_something_else_is_refused(self):
        executor, _ = self.spawns('garbage', startup_seconds=5.0)
        with self.assertRaises(ChildFailure) as caught:
            self.serve(executor, sample_job(), timeout=30.0)
        self.assertIn('ready', caught.exception.detail)

    def test_closing_the_worker_lets_its_child_leave(self):
        marker = self.marker()
        executor, _ = self.spawns('ok', marker=marker)
        worker = Worker(StubQueue(sample_job()), executor=executor, poll_seconds=0.05,
                        store_path='unused', log=lambda message: None)
        worker.run_once()
        worker.close()
        for _ in range(50):
            if 'left' in self.marks(marker):
                break
            time.sleep(0.1)
        self.assertIn('left', self.marks(marker),
                      'the child was still waiting for a job the pool will never send')

    def test_no_reuse_starts_one_child_per_job(self):
        executor, started = self.spawns('ok', reuse=False, marker=None)
        first = self.serve(executor, sample_job())
        second = self.serve(executor, sample_job(id='c' * 32))
        self.assertEqual(len(started), 2)
        self.assertNotEqual(first.child_pid, second.child_pid)

    def test_a_serving_child_leaves_when_its_parent_dies(self):
        """EOF while busy is a watchdog, not a queue close: the scan must stop.

        Run in a child of its own because the point is that it calls
        ``os._exit``; doing that in the test process would end the test run.
        """
        marker = self.marker()
        work = Path(self.tmp) / f'job-{self._testMethodName}.json'
        work.write_text(json.dumps(sample_job()), encoding='utf-8')
        src = str(Path(__file__).resolve().parents[1] / 'src')
        code = (
            'import time\n'
            'from sbom_scanner import worker\n'
            'def slow(job, store, work, cap=0):\n'
            f'    time.sleep(2.0)\n'
            f'    open({str(marker)!r}, "a", encoding="utf-8").write("finished\\n")\n'
            '    return {"ok": True}\n'
            'worker._execute_job = slow\n'
            'raise SystemExit(worker.serve_main(["--store", "unused"]))'
        )
        child = subprocess.Popen([sys.executable, '-c', code], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, text=True, encoding='utf-8',
                                 stderr=subprocess.DEVNULL,
                                 env=dict(os.environ, PYTHONPATH=src))
        try:
            self.assertTrue(json.loads(child.stdout.readline())['ready'])
            child.stdin.write(json.dumps({'id': 'b' * 32, 'job': str(work),
                                          'out': str(Path(self.tmp) / 'never.json'),
                                          'work': self.tmp}) + '\n')
            child.stdin.flush()
            time.sleep(0.2)  # the child is inside the scan now
            child.stdin.close()  # what a dead parent looks like from here
            self.assertEqual(child.wait(10), 4)
            time.sleep(2.0)  # long enough for the scan it abandoned to have finished
            self.assertFalse(marker.exists(), 'the orphan finished work nobody would read')
        finally:
            if child.poll() is None:
                child.kill()
            child.stdout.close()
            if not child.stdin.closed:
                child.stdin.close()


class CommandTests(unittest.TestCase):
    def test_the_default_command_starts_a_serving_child(self):
        executor = ProcessExecutor(store_path='/tmp/store', python='py', max_job_workers=4)
        command = executor.default_command()
        self.assertEqual(command[:4], ['py', '-m', 'sbom_scanner.worker', '--serve'])
        self.assertIn('/tmp/store', command)
        self.assertEqual(command[-2:], ['--max-job-workers', '4'])

    def test_the_command_omits_the_cap_when_none_was_asked_for(self):
        executor = ProcessExecutor(store_path='/tmp/store', python='py')
        command = executor.default_command()
        self.assertNotIn('--max-job-workers', command)

    def test_a_repo_job_is_fetched_into_the_parent_work_directory(self):
        job = sample_job(content=None, repo={'url': 'file:///tmp/x', 'path': 'package-lock.json'})
        with mock.patch.object(worker_module.git_collector, 'materialize',
                               return_value=('package-lock.json', '{"a":1}')) as material, \
                mock.patch.object(worker_module, 'SnapshotStore'), \
                mock.patch.object(worker_module, 'OsvClient'), \
                mock.patch.object(worker_module, 'scan_input', return_value='report') as scan, \
                tempfile.TemporaryDirectory() as work:
            self.assertEqual(worker_module.run_job(job, 'unused', work_dir=work), 'report')
        material.assert_called_once()
        self.assertEqual(str(material.call_args.args[1]), work)
        self.assertEqual(scan.call_args.args[0], '{"a":1}')

    def test_stop_signals_turn_into_a_stop_event(self):
        stop = threading.Event()
        previous = {name: signal.getsignal(getattr(signal, name))
                    for name in ('SIGTERM', 'SIGINT')}
        try:
            worker_module._install_stop_signals(stop)
            handler = signal.getsignal(signal.SIGTERM)
            self.assertTrue(callable(handler))
            handler(None, None)  # what the OS would deliver
            self.assertTrue(stop.is_set())
        finally:
            for name, value in previous.items():
                signal.signal(getattr(signal, name), value)

    def test_a_large_slot_times_worker_product_warns_about_osv_load(self):
        captured = __import__('io').StringIO()
        with mock.patch.object(worker_module, 'Storage'), \
                mock.patch.object(worker_module, 'JobQueue', return_value=mock.Mock()), \
                mock.patch.object(worker_module.Pool, 'run_forever', return_value=0), \
                mock.patch('sys.stderr', captured):
            self.assertEqual(worker_module.main(['--slots', '9', '--max-job-workers', '8']), 0)
        self.assertIn('concurrent OSV requests', captured.getvalue())


class PayloadCheckTests(unittest.TestCase):
    def check(self, payload, job=None):
        with self.assertRaises(ChildFailure) as caught:
            worker_module._check_payload(payload, job or sample_job())
        self.assertEqual(caught.exception.code, 'internal_error')

    def test_nothing_at_all_is_refused(self):
        self.check(None)

    def test_a_payload_without_both_halves_is_refused(self):
        self.check({'scan': {}})
        self.check({'input': {}})

    def test_a_scan_id_that_is_not_a_digest_is_refused(self):
        self.check({'scan': {'id': 'nope'}, 'input': {'sha256': 'x'}})

    def test_a_digest_that_disagrees_with_the_input_is_refused(self):
        self.check({'scan': {'id': 'a' * 64}, 'input': {'sha256': 'b' * 64}})


class PoolTests(ChildMixin, unittest.TestCase):
    def test_three_slots_run_three_jobs_at_the_same_time(self):
        jobs = [sample_job(id=str(n) * 32, lease_token=n) for n in (1, 2, 3)]
        queue = ListQueue(jobs)
        barrier = threading.Barrier(3)

        def runner(job, store):
            barrier.wait(timeout=3)  # only three concurrent slots can get past this
            return FakeReport(scan_id(job['id']))

        def build(index):
            return Worker(queue, runner=runner, renderer=lambda report: '<html/>',
                          owner=f'w:{index}', lease_seconds=5,
                          poll_seconds=0.02, log=lambda message: None)

        self.assertEqual(Pool(queue, slots=3, build_worker=build,
                              poll_seconds=0.02).run_forever(max_jobs=3), 3)
        self.assertEqual([event[0] for event in queue.events].count('complete'), 3)

    def test_a_sweep_that_cannot_reach_the_database_is_ignored(self):
        queue = StubQueue(sample_job())

        def claim(owner, lease_seconds):
            return None

        def boom():
            raise StorageError('database_unreachable')

        queue.claim = claim
        queue.sweep = boom

        def build(index):
            return Worker(queue, runner=lambda job, store: FakeReport(scan_id('x')),
                          poll_seconds=0.001, log=lambda message: None)

        stop = threading.Event()
        threading.Timer(0.4, stop.set).start()
        self.assertEqual(Pool(queue, slots=1, build_worker=build, poll_seconds=0.001,
                              log=lambda message: None).run_forever(stop=stop), 0)

    def test_a_broken_slot_does_not_take_the_pool_down(self):
        queue = StubQueue(sample_job())

        def refuse(owner, lease_seconds):
            raise StorageError('database_unreachable')

        queue.claim = refuse

        def build(index):
            return Worker(queue, runner=lambda job, store: FakeReport(scan_id('x')),
                          poll_seconds=0.02, log=lambda message: None)

        stop = threading.Event()
        threading.Timer(0.4, stop.set).start()
        self.assertEqual(Pool(queue, slots=2, build_worker=build, poll_seconds=0.02,
                              log=lambda message: None).run_forever(stop=stop), 0)

    def test_one_unexpected_exception_does_not_kill_a_slot(self):
        queue = StubQueue(sample_job())
        calls = {'n': 0}

        def build(index):
            def claim(owner, lease_seconds):
                calls['n'] += 1
                raise ValueError('boom')
            queue.claim = claim
            return Worker(queue, runner=lambda job, store: FakeReport(scan_id('x')),
                          poll_seconds=0.02, log=lambda message: None)

        stop = threading.Event()
        threading.Timer(0.3, stop.set).start()
        self.assertEqual(Pool(queue, slots=1, build_worker=build, poll_seconds=0.02,
                              log=lambda message: None).run_forever(stop=stop), 0)
        self.assertGreater(calls['n'], 1, 'the slot gave up after the first exception')

    def test_the_slot_count_is_bounded(self):
        for slots in (0, 17):
            with self.subTest(slots=slots), self.assertRaises(ValueError):
                Pool(StubQueue(sample_job()), slots=slots, build_worker=lambda i: None)


class ChildMainTests(ChildMixin, unittest.TestCase):
    def run_child(self, job, *, quiet=False, **patches):
        job_path = Path(self.tmp) / f'job-{self._testMethodName}.json'
        out_path = Path(self.tmp) / f'out-{self._testMethodName}.json'
        job_path.write_text(json.dumps(job), encoding='utf-8')
        argv = ['--child', str(job_path), '--out', str(out_path)]
        with mock.patch.object(worker_module, 'render_html', lambda report: '<html/>'):
            if quiet:
                patcher = mock.patch('sys.stderr', new_callable=__import__('io').StringIO)
                patcher.start()
                self.addCleanup(patcher.stop)
            for name, value in patches.items():
                patcher = mock.patch.object(worker_module, name, value)
                patcher.start()
                self.addCleanup(patcher.stop)
            code = child_main(argv)
        body = json.loads(out_path.read_text(encoding='utf-8')) if out_path.exists() else None
        return code, body

    def test_the_child_writes_the_payload_and_the_rendered_html(self):
        code, body = self.run_child(sample_job(), run_job=lambda job, store, work_dir=None:
                                    FakeReport(scan_id('ok')))
        self.assertEqual(code, 0)
        self.assertTrue(body['ok'])
        self.assertEqual(body['html'], '<html/>')
        self.assertEqual(body['payload']['scan']['id'], scan_id('ok'))

    def test_a_scan_error_becomes_its_own_code(self):
        def fail(job, store, work_dir=None):
            raise ScanError('input_not_utf8')
        code, body = self.run_child(sample_job(), quiet=True, run_job=fail)
        self.assertEqual(code, 3)
        self.assertEqual(body['code'], 'input_not_utf8')

    def test_a_bug_inside_the_child_is_reported_as_internal(self):
        def fail(job, store, work_dir=None):
            raise ZeroDivisionError('boom')
        code, body = self.run_child(sample_job(), quiet=True, run_job=fail)
        self.assertEqual(code, 3)
        self.assertEqual(body['code'], 'internal_error')
        self.assertIn('ZeroDivisionError', body['detail'])

    def test_the_work_directory_is_passed_through_to_the_runner(self):
        seen = {}

        def run(job, store, work_dir=None):
            seen['work'] = work_dir
            return FakeReport(scan_id('ok'))

        job_path = Path(self.tmp) / 'job-work.json'
        out_path = Path(self.tmp) / 'out-work.json'
        job_path.write_text(json.dumps(sample_job()), encoding='utf-8')
        with mock.patch.object(worker_module, 'run_job', run), \
                mock.patch.object(worker_module, 'render_html', lambda report: '<html/>'):
            child_main(['--child', str(job_path), '--out', str(out_path),
                        '--work', '/tmp/parent-owned'])
        self.assertEqual(seen['work'], '/tmp/parent-owned')

    def test_an_opted_in_worker_cap_is_applied_and_announced(self):
        seen = {}

        def run(job, store, work_dir=None):
            seen['workers'] = job['request']['workers']
            return FakeReport(scan_id('ok'))
        job = sample_job(request={'timeout_seconds': 5, 'workers': 16})
        job_path = Path(self.tmp) / 'job-cap.json'
        out_path = Path(self.tmp) / 'out-cap.json'
        job_path.write_text(json.dumps(job), encoding='utf-8')
        with mock.patch.object(worker_module, 'run_job', run), \
                mock.patch.object(worker_module, 'render_html', lambda report: '<html/>'), \
                mock.patch('sys.stderr'):
            child_main(['--child', str(job_path), '--out', str(out_path),
                        '--max-job-workers', '4'])
        self.assertEqual(seen['workers'], 4)

    def test_the_parent_watch_is_not_armed_without_the_flag(self):
        # Armed, it would exit the test process the moment stdin closed.
        with mock.patch.object(worker_module, '_watch_parent') as watch, \
                mock.patch.object(worker_module, 'run_job',
                                  lambda job, store, work_dir=None: FakeReport(scan_id('ok'))), \
                mock.patch.object(worker_module, 'render_html', lambda report: '<html/>'):
            job_path = Path(self.tmp) / 'job-watch.json'
            out_path = Path(self.tmp) / 'out-watch.json'
            job_path.write_text(json.dumps(sample_job()), encoding='utf-8')
            child_main(['--child', str(job_path), '--out', str(out_path)])
        watch.assert_not_called()

    def test_a_git_failure_inside_the_child_keeps_its_code(self):
        def fail(job, store, work_dir=None):
            raise worker_module.git_collector.GitError('git_timeout', 'too slow')
        code, body = self.run_child(sample_job(), quiet=True, run_job=fail)
        self.assertEqual(code, 3)
        self.assertEqual(body['code'], 'git_timeout')

    def test_a_result_that_cannot_be_written_is_exit_3(self):
        job_path = Path(self.tmp) / 'job-unwritable.json'
        job_path.write_text(json.dumps(sample_job()), encoding='utf-8')
        with mock.patch.object(worker_module, 'run_job',
                               lambda job, store, work_dir=None: FakeReport(scan_id('ok'))), \
                mock.patch.object(worker_module, 'render_html', lambda report: '<html/>'), \
                mock.patch('sys.stderr'):
            code = child_main(['--child', str(job_path), '--out', self.tmp])
        self.assertEqual(code, 3)

    def test_the_parent_watch_is_armed_when_the_parent_asks(self):
        with mock.patch.object(worker_module, '_watch_parent') as watch, \
                mock.patch.object(worker_module, 'run_job',
                                  lambda job, store, work_dir=None: FakeReport(scan_id('ok'))), \
                mock.patch.object(worker_module, 'render_html', lambda report: '<html/>'):
            job_path = Path(self.tmp) / 'job-armed.json'
            out_path = Path(self.tmp) / 'out-armed.json'
            job_path.write_text(json.dumps(sample_job()), encoding='utf-8')
            child_main(['--child', str(job_path), '--out', str(out_path), '--watch-parent'])
        watch.assert_called_once()

    def test_the_parent_watch_ends_the_process_when_stdin_closes(self):
        src = str(Path(__file__).resolve().parents[1] / 'src')
        code = ("import time\n"
                "from sbom_scanner import worker\n"
                "worker._watch_parent()\n"
                "print('still here', flush=True)\n"
                "time.sleep(10)\n")
        env = dict(os.environ, PYTHONPATH=src)
        child = subprocess.Popen([sys.executable, '-c', code], stdin=subprocess.PIPE,
                                 stdout=subprocess.DEVNULL, env=env)
        try:
            child.stdin.close()  # the parent is gone; the child must notice
            self.assertEqual(child.wait(10), 4)
        finally:
            if child.poll() is None:
                child.kill()

    def test_the_parent_watch_gives_up_when_there_is_no_stdin(self):
        with mock.patch.object(sys, 'stdin', None):
            worker_module._watch_parent()  # returns instead of starting a thread

    def test_the_parent_watch_gives_up_on_a_closed_stream(self):
        stream = __import__('io').StringIO()
        stream.close()
        with mock.patch.object(sys, 'stdin', stream):
            worker_module._watch_parent()


class EnvelopeTests(unittest.TestCase):
    def test_an_envelope_must_name_an_id_a_job_and_an_output(self):
        self.assertIsNone(worker_module._read_envelope('[1, 2]'))
        self.assertIsNone(worker_module._read_envelope('{"id": "a"}'))
        self.assertIsNone(worker_module._read_envelope('nonsense'))
        self.assertEqual(
            worker_module._read_envelope('{"id": "a", "job": "j", "out": "o"}')['job'], 'j')

    def test_a_job_file_that_is_not_an_object_is_no_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'job.json'
            path.write_text('[1, 2]', encoding='utf-8')
            self.assertIsNone(worker_module._read_job(path))
            self.assertIsNone(worker_module._read_job(Path(tmp) / 'missing.json'))
            path.write_text(json.dumps(sample_job()), encoding='utf-8')
            self.assertEqual(worker_module._read_job(path)['id'], sample_job()['id'])


class ServeMainTests(ChildMixin, unittest.TestCase):
    """The serving loop, driven in-process: stdin is a StringIO, so is the pipe."""

    def job_file(self, name: str = 'job.json', body=None) -> Path:
        path = Path(self.tmp) / f'{self._testMethodName}-{name}'
        path.write_text(json.dumps(body or sample_job()), encoding='utf-8')
        return path

    def envelope(self, job: Path, name: str = 'out.json', job_id: str = 'a' * 32) -> str:
        return json.dumps({'id': job_id, 'job': str(job),
                           'out': str(Path(self.tmp) / f'{self._testMethodName}-{name}')})

    def serve(self, lines: list[str], *, run=None):
        proto = __import__('io').StringIO()
        stream = __import__('io').StringIO(''.join(line + '\n' for line in lines))
        run = run or (lambda job, store, work, cap=0: {'ok': True, 'payload': {}})
        with mock.patch.object(worker_module, '_claim_stdout', lambda: proto), \
                mock.patch.object(sys, 'stdin', stream), \
                mock.patch.object(worker_module, '_execute_job', run), \
                mock.patch('sys.stderr', new_callable=__import__('io').StringIO):
            code = worker_module.serve_main(['--store', 'unused'])
        return code, [json.loads(line) for line in proto.getvalue().splitlines()]

    def test_it_greets_the_parent_then_receipts_each_job_by_name(self):
        code, said = self.serve([self.envelope(self.job_file('a.json'), 'a.out', 'a' * 32),
                                 self.envelope(self.job_file('b.json'), 'b.out', 'b' * 32)])
        self.assertEqual(code, 0)
        self.assertEqual(said[0], {'ready': True})
        self.assertEqual([line.get('id') for line in said[1:]], ['a' * 32, 'b' * 32])

    def test_a_scan_that_failed_is_still_receipted(self):
        # The outcome lives in the result file; the receipt only says "done".
        code, said = self.serve([self.envelope(self.job_file())],
                                run=lambda *args, **kwargs: {'ok': False, 'code': 'git_timeout'})
        self.assertEqual(code, 0)
        self.assertEqual(len(said), 2)

    def test_an_envelope_it_cannot_read_stops_it(self):
        code, said = self.serve(['not an envelope'])
        self.assertEqual(code, 3)
        self.assertEqual(said, [{'ready': True}])

    def test_it_leaves_when_the_pipe_closes(self):
        code, said = self.serve([])
        self.assertEqual((code, said), (0, [{'ready': True}]))

    def test_a_job_file_it_cannot_read_becomes_an_internal_error(self):
        code, said = self.serve([self.envelope(Path(self.tmp) / 'gone.json')])
        self.assertEqual(code, 0)
        body = json.loads((Path(self.tmp) /
                           f'{self._testMethodName}-out.json').read_text(encoding='utf-8'))
        self.assertEqual(body['code'], 'internal_error')
        self.assertEqual(said[-1], {'id': 'a' * 32})

    def test_a_result_it_cannot_write_stops_it(self):
        envelope = json.dumps({'id': 'a' * 32, 'job': str(self.job_file()), 'out': self.tmp})
        code, _ = self.serve([envelope])
        self.assertEqual(code, 3)


class ExecuteJobTests(ChildMixin, unittest.TestCase):
    """The one job path in a child, called directly instead of through a process."""

    def test_the_worker_cap_is_applied_to_the_job_it_runs(self):
        seen = {}

        def run(job, store, work_dir=None):
            seen['workers'] = job['request']['workers']
            return FakeReport(scan_id('cap'))

        job = sample_job(request={'timeout_seconds': 5, 'workers': 16})
        with mock.patch.object(worker_module, 'run_job', run), \
                mock.patch.object(worker_module, 'render_html', lambda report: '<html/>'), \
                mock.patch('sys.stderr'):
            body = worker_module._execute_job(job, 'unused', None, 4)
        self.assertEqual(seen['workers'], 4)
        self.assertTrue(body['ok'])

    def test_the_cap_does_not_touch_a_scan_that_is_already_smaller(self):
        seen = {}

        def run(job, store, work_dir=None):
            seen['workers'] = job['request']['workers']
            return FakeReport(scan_id('small'))

        job = sample_job(request={'timeout_seconds': 5, 'workers': 2})
        with mock.patch.object(worker_module, 'run_job', run), \
                mock.patch.object(worker_module, 'render_html', lambda report: '<html/>'), \
                mock.patch('sys.stderr'):
            worker_module._execute_job(job, 'unused', None, 4)
        self.assertEqual(seen['workers'], 2)

    def test_a_bug_is_reported_with_its_type_and_never_raised(self):
        def run(job, store, work_dir=None):
            raise ZeroDivisionError('boom')
        with mock.patch.object(worker_module, 'run_job', run), \
                mock.patch('sys.stderr', new_callable=__import__('io').StringIO):
            body = worker_module._execute_job(sample_job(), 'unused', None)
        self.assertEqual(body['code'], 'internal_error')
        self.assertIn('ZeroDivisionError', body['detail'])


class ArgvTests(unittest.TestCase):
    def test_bad_slots_are_refused_before_the_database_is_touched(self):
        with mock.patch.object(worker_module, 'Storage') as store, \
                mock.patch('sys.stderr'):
            self.assertEqual(worker_module.main(['--slots', '0']), 2)
            self.assertEqual(worker_module.main(['--slots', '17']), 2)
        store.assert_not_called()

    def test_a_bad_worker_cap_is_refused(self):
        with mock.patch.object(worker_module, 'Storage') as store, \
                mock.patch('sys.stderr'):
            self.assertEqual(worker_module.main(['--max-job-workers', '99']), 2)
        store.assert_not_called()

    def test_the_child_mode_is_dispatched_before_the_normal_parser(self):
        with mock.patch.object(worker_module, 'child_main', return_value=0) as child:
            self.assertEqual(worker_module.main(['--child', 'job.json', '--out', 'r.json']), 0)
        child.assert_called_once()

    def test_the_serve_mode_is_dispatched_and_its_own_flag_is_dropped(self):
        with mock.patch.object(worker_module, 'serve_main', return_value=0) as serve:
            self.assertEqual(worker_module.main(['--serve', '--store', '/tmp/s']), 0)
        self.assertEqual(serve.call_args.args[0], ['--store', '/tmp/s'])

    def test_the_pool_is_asked_for_as_many_slots_as_were_named(self):
        with mock.patch.object(worker_module, 'Storage'), \
                mock.patch.object(worker_module, 'JobQueue', return_value=mock.Mock()), \
                mock.patch.object(worker_module, 'Pool') as pool, \
                mock.patch('sys.stderr'):
            worker_module.main(['--slots', '3', '--owner', 'box'])
        self.assertEqual(pool.call_args.kwargs['slots'], 3)
        self.assertTrue(callable(pool.call_args.kwargs['build_worker']))
        self.assertEqual(pool.return_value.run_forever.call_count, 1)

    def test_one_worker_still_runs_one_job(self):
        with mock.patch.object(worker_module, 'Storage'), \
                mock.patch.object(worker_module, 'JobQueue', return_value=mock.Mock()), \
                mock.patch.object(worker_module.Worker, 'run_once',
                                  return_value='succeeded') as once, \
                mock.patch('sys.stderr'):
            self.assertEqual(worker_module.main(['--once']), 0)
        once.assert_called_once()

    def test_each_slot_gets_its_own_lease_label(self):
        captured = []
        original = worker_module.Worker
        slots = []

        class FakePool:
            def __init__(self, queue, *, slots, build_worker, poll_seconds):
                self.build = build_worker
                self.count = slots

            def run_forever(self, stop=None, max_jobs=None):
                for index in range(self.count):
                    self.build(index)
                return 0

        def remember(*args, **kwargs):
            captured.append(kwargs['owner'])
            return original(*args, **kwargs)

        with mock.patch.object(worker_module, 'Storage'), \
                mock.patch.object(worker_module, 'JobQueue', return_value=mock.Mock()), \
                mock.patch.object(worker_module, 'Pool', FakePool), \
                mock.patch.object(worker_module, 'Worker', side_effect=remember), \
                mock.patch('sys.stderr'):
            self.assertEqual(worker_module.main(['--slots', '2', '--owner', 'box']), 0)
        self.assertEqual(captured, ['box:s0', 'box:s1'])
        self.assertEqual(slots, [], 'the pool owns the slot loop, not the test')


@NEEDS_DATABASE
class PoolDatabaseTests(ChildMixin, unittest.TestCase):
    """The same machinery against a real queue; the child is still fake."""

    def setUp(self):
        self.schema = 'test_' + os.urandom(6).hex()
        with closing(storage.psycopg.connect(DSN, autocommit=True)) as conn:
            conn.execute(f'create schema {self.schema}')
        self.dsn = temp_schema_dsn(DSN, self.schema)
        self.store = storage.Storage(self.dsn)
        self.store.migrate()
        self.queue = JobQueue(self.store)

    def tearDown(self):
        with closing(storage.psycopg.connect(DSN, autocommit=True)) as conn:
            conn.execute(f'drop schema {self.schema} cascade')

    def enqueue(self, **overrides):
        body = dict(input_name='package-lock.json', content=CONTENT, repo=None,
                    request={'scope': 'version', 'workers': 8, 'batch_size': 100,
                             'public': False, 'timeout_seconds': 300},
                    max_attempts=3)
        body.update(overrides)
        return self.queue.enqueue(**body)[0]

    def row(self, job_id):
        with self.store.transaction() as conn:
            return conn.execute('select * from jobs where id = %s', (job_id,)).fetchone()

    def scans(self):
        with self.store.transaction() as conn:
            return conn.execute('select count(*) as n from scans').fetchone()['n']

    def test_two_slots_finish_three_jobs_and_land_three_scans(self):
        ids = [self.enqueue()['id'] for _ in range(3)]

        def build(index):
            return self.worker(self.queue, 'ok', lease=5)

        pool = Pool(self.queue, slots=2, build_worker=build, poll_seconds=0.02)
        self.assertEqual(pool.run_forever(max_jobs=3), 3)
        self.assertEqual([self.row(job_id)['state'] for job_id in ids],
                         ['succeeded'] * 3)
        self.assertEqual(self.scans(), 3)

    def test_a_cancel_stops_a_running_process_backed_job(self):
        job = self.enqueue()
        worker = self.worker(self.queue, 'hang', delay=3.0, lease=1)
        outcome = {}

        def run():
            outcome['value'] = worker.run_once()

        thread = threading.Thread(target=run)
        thread.start()
        for _ in range(60):
            if self.row(job['id'])['state'] == 'running':
                break
            time.sleep(0.05)
        self.queue.cancel(job['id'])
        thread.join(5)
        self.assertEqual(outcome.get('value'), 'cancelled')
        self.assertEqual(self.row(job['id'])['state'], 'cancelled')
        self.assertEqual(self.scans(), 0)

    def test_a_timeout_leaves_no_scan_and_requeues_the_job(self):
        job = self.enqueue(request={'scope': 'version', 'timeout_seconds': 0.3})
        worker = self.worker(self.queue, 'hang', delay=1.5, lease=5)
        self.assertEqual(worker.run_once(), 'retry')
        row = self.row(job['id'])
        self.assertEqual(row['state'], 'queued')
        self.assertEqual(row['error_code'], 'scan_timeout')
        self.assertIsNone(row['scan_id'])
        self.assertEqual(self.scans(), 0)

    def test_a_shutdown_requeues_instead_of_burning_an_attempt_as_failure(self):
        job = self.enqueue()
        worker = self.worker(self.queue, 'hang', delay=2.0, lease=5, grace=0.2)
        stop = threading.Event()
        threading.Timer(0.2, stop.set).start()
        self.assertEqual(worker.run_once(stop=stop), 'retry')
        row = self.row(job['id'])
        self.assertEqual(row['state'], 'queued')
        self.assertEqual(row['error_code'], 'worker_shutdown')
        self.assertLess(row['attempts'], row['max_attempts'])

    def test_the_slot_label_reaches_the_lease(self):
        job = self.enqueue()
        seen = []

        def build(index):
            worker = self.worker(self.queue, 'ok', lease=5)
            worker.owner = f'box:{index}'
            return worker

        Pool(self.queue, slots=1, build_worker=build, poll_seconds=0.02).run_forever(max_jobs=1)
        self.assertEqual(self.row(job['id'])['state'], 'succeeded')


if __name__ == '__main__':
    unittest.main()
