"""D2 recovery: leases, fencing tokens, retries, cancellation, Git auth.

The database cases create a throwaway schema, so they never touch the default
one. They are the only place where "two workers, one result" can be shown
rather than asserted: ``FOR UPDATE SKIP LOCKED`` and the fenced write are
properties of PostgreSQL, not of Python.
"""

from contextlib import closing
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from sbom_scanner import storage
from sbom_scanner.collector import git as git_collector
from sbom_scanner.jobs import (JobError, JobQueue, LeaseLost, backoff_seconds,
                               public_view, request_digest)
from sbom_scanner.worker import Worker, TimedOut
from test_storage import DSN, NEEDS_DATABASE, FakeReport, scan_id, temp_schema_dsn

TRUSTED = {'name': 'package-lock.json', 'content': '{"lockfileVersion": 3}'}


def make_queue(store):
    return JobQueue(store)


def enqueue(queue, **overrides):
    body = dict(input_name='package-lock.json', content='{"lockfileVersion": 3}',
                repo=None, request={'scope': 'version', 'workers': 8,
                                    'batch_size': 100, 'public': False,
                                    'timeout_seconds': 300},
                max_attempts=3)
    body.update(overrides)
    return queue.enqueue(**body)


def job_row(store, job_id):
    with store.transaction() as conn:
        return conn.execute('select * from jobs where id = %s', (job_id,)).fetchone()


def age_lease(store, job_id):
    """Push the lease into the past, the way a stalled worker would."""
    with store.transaction() as conn:
        conn.execute("update jobs set lease_expires_at = now() - interval '1 second' "
                     'where id = %s', (job_id,))


# --------------------------------------------------------------- unit tests
class BackoffTests(unittest.TestCase):
    def test_backoff_doubles_then_caps(self):
        self.assertEqual([backoff_seconds(n) for n in range(1, 7)], [1, 2, 4, 8, 16, 32])
        self.assertEqual(backoff_seconds(20), 60)
        self.assertEqual(backoff_seconds(0), 1)


class PublicViewTests(unittest.TestCase):
    def test_the_body_and_the_lease_bookkeeping_stay_internal(self):
        job = {'id': 'a' * 32, 'state': 'queued', 'content': 'secret lockfile',
               'lease_token': 3, 'lease_owner': 'w1', 'repo': None,
               'created_at': None, 'updated_at': None, 'available_at': None,
               'lease_expires_at': None, 'heartbeat_at': None}
        view = public_view(job)
        for hidden in ('content', 'lease_token', 'lease_owner', 'repo'):
            self.assertNotIn(hidden, view)
        self.assertNotIn('secret', json.dumps(view))


class QueueUnitTests(unittest.TestCase):
    def test_a_job_needs_exactly_one_source(self):
        store = mock.Mock()
        queue = make_queue(store)
        with self.assertRaises(JobError) as caught:
            queue.enqueue(input_name='x', content=None, repo=None, request={})
        self.assertEqual(caught.exception.code, 'invalid_source')
        with self.assertRaises(JobError):
            queue.enqueue(input_name='x', content='x', repo={'url': 'https://a/b'}, request={})

    def test_timestamps_leave_the_public_view_in_utc_iso(self):
        from datetime import datetime, timezone
        stamp = datetime(2026, 12, 13, 5, 7, 9, tzinfo=timezone.utc)
        view = public_view({'id': 'a' * 32, 'state': 'queued', 'created_at': stamp,
                            'updated_at': None, 'content': 'x'})
        self.assertEqual(view['created_at'], '2026-12-13T05:07:09Z')
        self.assertIsNone(view['updated_at'])

    def test_the_digest_covers_the_body_not_the_formatting(self):
        one = request_digest({'a': 1, 'b': [2, 3]})
        same = request_digest({'b': [2, 3], 'a': 1})
        other = request_digest({'a': 2, 'b': [2, 3]})
        self.assertEqual(one, same)
        self.assertNotEqual(one, other)


class StubQueue:
    """A queue that answers from memory, so the worker loop can be tested fast."""

    def __init__(self, job, *, topic='ok', beat=True, cancel=False, stale=False):
        self.job = job
        self.topic = topic
        self.beat = beat
        self.cancel = cancel
        self.stale = stale
        self.events = []
        self.failures = []

    def claim(self, owner, lease_seconds):
        return self.job

    def heartbeat(self, job_id, token, lease_seconds):
        self.events.append('beat')
        return self.beat

    def cancel_requested(self, job_id):
        return self.cancel

    def complete(self, job_id, token, report, *, html=None):
        if self.stale:
            raise LeaseLost()
        self.events.append(('complete', token, html))
        return {'id': job_id, 'state': 'succeeded', 'scan_id': 'f' * 64}

    def cancelled(self, job_id, token):
        self.events.append(('cancelled', token))
        return True

    def fail(self, job_id, token, code, detail=''):
        if self.stale:
            raise LeaseLost()
        self.failures.append((code, detail))
        state = 'queued' if code in ('scan_timeout',) else 'failed'
        return {'id': job_id, 'state': state, 'attempts': 1, 'max_attempts': 3}


def sample_job(**overrides):
    job = {'id': 'b' * 32, 'lease_token': 7, 'attempts': 1, 'max_attempts': 3,
           'input_name': 'package-lock.json', 'content': '{"lockfileVersion": 3}',
           'repo': None, 'request': {'timeout_seconds': 5}}
    job.update(overrides)
    return job


class WorkerUnitTests(unittest.TestCase):
    def build(self, queue, *, runner=None, renderer=lambda report: '<html/>'):
        return Worker(queue, runner=runner or (lambda job, store: FakeReport(scan_id('x'))),
                      renderer=renderer, lease_seconds=1, poll_seconds=0.1,
                      log=lambda message: None)

    def test_success_completes_with_the_token_it_claimed(self):
        queue = StubQueue(sample_job())
        outcome = self.build(queue).run_once()
        self.assertEqual(outcome, 'succeeded')
        self.assertEqual(queue.events[-1][0], 'complete')
        self.assertEqual(queue.events[-1][1], 7)

    def test_a_lost_lease_discards_the_result_instead_of_writing_it(self):
        queue = StubQueue(sample_job(), beat=False)

        def slow(job, store):
            time.sleep(0.5)
            return FakeReport(scan_id('late'))

        outcome = self.build(queue, runner=slow).run_once()
        self.assertEqual(outcome, 'stale')
        self.assertNotIn(('complete', 7), [(e[0], e[1]) if isinstance(e, tuple) else e
                                           for e in queue.events])

    def test_a_lease_lost_at_write_time_is_reported_as_stale(self):
        queue = StubQueue(sample_job(), stale=True)
        self.assertEqual(self.build(queue).run_once(), 'stale')

    def test_timeout_becomes_a_retryable_failure(self):
        queue = StubQueue(sample_job(request={'timeout_seconds': 0.2}))

        def hang(job, store):
            time.sleep(5)
            return FakeReport(scan_id('never'))

        started = time.monotonic()
        outcome = self.build(queue, runner=hang).run_once()
        self.assertEqual(outcome, 'retry')
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(queue.failures[0][0], 'scan_timeout')

    def test_a_cancel_request_stops_the_worker_before_the_write(self):
        queue = StubQueue(sample_job(), cancel=True)

        def slow(job, store):
            time.sleep(0.2)
            return FakeReport(scan_id('cancelled'))

        outcome = self.build(queue, runner=slow).run_once()
        self.assertEqual(outcome, 'cancelled')
        self.assertIn(('cancelled', 7), queue.events)

    def test_a_git_failure_is_recorded_with_its_own_code(self):
        queue = StubQueue(sample_job())

        def broken(job, store):
            raise git_collector.GitError('git_auth_failed', 'Authentication failed')

        outcome = self.build(queue, runner=broken).run_once()
        self.assertEqual(outcome, 'failed')
        self.assertEqual(queue.failures[0][0], 'git_auth_failed')

    def test_an_unexpected_exception_does_not_escape_the_loop(self):
        queue = StubQueue(sample_job())

        def boom(job, store):
            raise ValueError('bad')

        self.assertEqual(self.build(queue, runner=boom).run_once(), 'failed')
        self.assertEqual(queue.failures[0][0], 'internal_error')

    def test_an_idle_worker_reports_idle(self):
        queue = StubQueue(None)
        queue.claim = lambda owner, lease: None
        self.assertEqual(self.build(queue).run_once(), 'idle')

    def test_run_forever_stops_after_the_requested_jobs(self):
        queue = StubQueue(sample_job())
        worker = self.build(queue)
        self.assertEqual(worker.run_forever(max_jobs=1), 1)

    def test_the_default_runner_wires_the_job_into_the_scanner(self):
        from sbom_scanner import worker as worker_module
        seen = {}
        job = sample_job(request={'scope': 'package', 'workers': 3, 'batch_size': 9,
                                  'public': True, 'timeout_seconds': 30})

        def fake_scan(content, name, **kwargs):
            seen.update({'content': content, 'name': name, 'config': kwargs['config']})
            return 'report'

        with mock.patch.object(worker_module, 'SnapshotStore'), \
                mock.patch.object(worker_module, 'OsvClient') as client_cls, \
                mock.patch.object(worker_module, 'scan_input', side_effect=fake_scan):
            self.assertEqual(worker_module.run_job(job, 'data/cache'), 'report')

        self.assertEqual(seen['content'], '{"lockfileVersion": 3}')
        self.assertEqual(seen['config'].scope, 'package')
        self.assertEqual(seen['config'].policy.mode, 'all')
        self.assertEqual(client_cls.call_args.kwargs,
                         {'scope': 'package', 'workers': 3, 'batch_size': 9})

    def test_a_repo_job_is_materialized_before_scanning(self):
        from sbom_scanner import worker as worker_module
        job = sample_job(repo={'url': 'file:///tmp/x', 'path': 'package-lock.json'}, content=None)
        with mock.patch.object(worker_module, 'SnapshotStore'), \
                mock.patch.object(worker_module, 'OsvClient'), \
                mock.patch.object(worker_module.git_collector, 'materialize',
                                  return_value=('package-lock.json', '{"a":1}')) as material, \
                mock.patch.object(worker_module, 'scan_input',
                                  return_value='report') as scan:
            self.assertEqual(worker_module.run_job(job, 'data/cache'), 'report')
        material.assert_called_once()
        self.assertEqual(scan.call_args.args[0], '{"a":1}')

    def test_main_reports_an_unreachable_database_as_exit_2(self):
        from sbom_scanner import worker as worker_module
        with mock.patch.object(worker_module, 'Storage', side_effect=storage.StorageError('database_unreachable')), \
                mock.patch('sys.stderr', new_callable=__import__('io').StringIO):
            self.assertEqual(worker_module.main(['--once']), 2)

    def test_main_runs_one_job_and_exits(self):
        from sbom_scanner import worker as worker_module
        with mock.patch.object(worker_module, 'Storage'), \
                mock.patch.object(worker_module, 'JobQueue'), \
                mock.patch.object(worker_module.Worker, 'run_once', return_value='idle'), \
                mock.patch('sys.stderr', new_callable=__import__('io').StringIO):
            self.assertEqual(worker_module.main(['--once']), 0)


    def test_a_database_blip_while_writing_leaves_the_job_to_expire(self):
        queue = StubQueue(sample_job())

        def broken_store(job_id, token, report, *, html=None):
            raise storage.StorageError('database_unreachable')

        queue.complete = broken_store
        self.assertEqual(self.build(queue).run_once(), 'stale')

    def test_a_lease_lost_while_recording_a_failure_is_stale(self):
        queue = StubQueue(sample_job(), stale=True)

        def boom(job, store):
            raise ValueError('bad')

        self.assertEqual(self.build(queue, runner=boom).run_once(), 'stale')

    def test_an_idle_loop_sweeps_and_stops_when_asked(self):
        queue = StubQueue(None)
        queue.claim = lambda owner, lease: None
        swept = []
        queue.sweep = lambda: swept.append(1) or 0
        worker = Worker(queue, runner=lambda job, store: None, lease_seconds=1,
                        poll_seconds=0.001, log=lambda message: None)
        stop = threading.Event()
        timer = threading.Timer(0.6, stop.set)  # Windows timers tick at ~15 ms
        timer.start()
        self.assertEqual(worker.run_forever(stop=stop), 0)
        self.assertTrue(swept, 'the sweep should run on a long idle stretch')

    def test_main_migrates_when_asked(self):
        from sbom_scanner import worker as worker_module
        fake_store = mock.Mock()
        fake_store.migrate.return_value = ['0001']
        with mock.patch.object(worker_module, 'Storage', return_value=fake_store), \
                mock.patch.object(worker_module, 'JobQueue'), \
                mock.patch.object(worker_module.Worker, 'run_once', return_value='idle'), \
                mock.patch('sys.stderr', new_callable=__import__('io').StringIO) as err:
            self.assertEqual(worker_module.main(['--once', '--migrate']), 0)
        self.assertIn('0001', err.getvalue())

    def test_a_keyboard_interrupt_stops_the_loop_without_a_traceback(self):
        from sbom_scanner import worker as worker_module
        with mock.patch.object(worker_module, 'Storage'), \
                mock.patch.object(worker_module, 'JobQueue'), \
                mock.patch.object(worker_module.Pool, 'run_forever',
                                  side_effect=KeyboardInterrupt), \
                mock.patch('sys.stderr', new_callable=__import__('io').StringIO):
            self.assertEqual(worker_module.main([]), 0)


class HeartbeatTests(unittest.TestCase):
    def current(self, queue, *, lease=1):
        from sbom_scanner.worker import Heartbeat
        beat = Heartbeat(queue, 'c' * 32, 4, lease, interval=0.01)
        beat.start()
        return beat

    def test_a_beat_that_stops_matching_marks_the_lease_lost(self):
        queue = StubQueue(sample_job(), beat=False)
        beat = self.current(queue)
        beat.join(5)
        self.assertTrue(beat.lost)
        self.assertGreaterEqual(beat.beats, 0)

    def test_beats_are_counted_while_the_lease_holds(self):
        queue = StubQueue(sample_job())
        beat = self.current(queue)
        time.sleep(0.12)
        beat.stop()
        self.assertFalse(beat.lost)
        self.assertGreater(beat.beats, 0)

    def test_a_database_blip_does_not_prove_the_lease_is_gone(self):
        class Blip(StubQueue):
            def heartbeat(self, job_id, token, lease_seconds):
                self.events.append('beat')
                if len(self.events) == 1:
                    raise storage.StorageError('database_unreachable')
                return True

        queue = Blip(sample_job())
        beat = self.current(queue)
        time.sleep(0.12)
        beat.stop()
        self.assertFalse(beat.lost)
        self.assertGreater(beat.beats, 0)

    def test_a_cancel_flag_stops_the_beat(self):
        queue = StubQueue(sample_job(), cancel=True)
        beat = self.current(queue)
        beat.join(5)
        self.assertTrue(beat.cancelled)


class GitCollectorTests(unittest.TestCase):
    def test_only_http_and_file_urls_are_accepted(self):
        for url in ('https://example.com/x.git', 'http://example.com/x.git',
                    'file:///tmp/x'):
            self.assertEqual(git_collector.check_url(url), url)
        for url in ('ssh://git@example.com/x.git', 'git@example.com:x.git', ''):
            with self.assertRaises(git_collector.GitError) as caught:
                git_collector.check_url(url)
            self.assertEqual(caught.exception.code, 'git_url_unsupported')
        with self.assertRaises(git_collector.GitError) as caught:
            git_collector.check_url('https:///nohost')
        self.assertEqual(caught.exception.detail, 'missing host')

    def test_an_empty_stderr_still_produces_a_code(self):
        self.assertEqual(git_collector.classify('', 9).detail, 'git exited 9')
        self.assertEqual(git_collector.classify('   \n ', 9).detail, 'git exited 9')

    def test_the_token_travels_in_the_environment_not_in_argv(self):
        captured = {}

        def fake_run(argv, **kwargs):
            captured['argv'] = argv
            captured['env'] = kwargs['env']
            raise subprocess.TimeoutExpired(argv, 1)

        with mock.patch.object(git_collector.subprocess, 'run', side_effect=fake_run):
            with self.assertRaises(git_collector.GitError):
                git_collector.clone('https://example.com/x.git', Path('x'),
                                    token='s3cret-token', env={}, timeout=1)

        self.assertNotIn('s3cret-token', ' '.join(captured['argv']))
        self.assertEqual(captured['env']['GIT_CONFIG_KEY_0'], 'http.https://example.com/.extraheader')
        self.assertIn(git_collector.basic_header('s3cret-token'),
                      captured['env']['GIT_CONFIG_VALUE_0'])
        self.assertEqual(captured['env']['GIT_TERMINAL_PROMPT'], '0')

    def test_auth_and_missing_repositories_are_told_apart(self):
        self.assertEqual(git_collector.classify('fatal: Authentication failed', 128).code,
                         'git_auth_failed')
        self.assertEqual(git_collector.classify('Permission denied (publickey).', 128).code,
                         'git_auth_failed')
        self.assertEqual(git_collector.classify('remote: Repository not found.', 128).code,
                         'repo_not_found')
        self.assertEqual(git_collector.classify('boom', 9).code, 'git_failed')

    def test_a_relative_path_cannot_escape_the_clone(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'repo'
            root.mkdir()
            (Path(tmp) / 'outside.txt').write_text('secret', encoding='utf-8')
            with self.assertRaises(git_collector.GitError) as caught:
                git_collector.read_file(root, '../outside.txt')
            self.assertEqual(caught.exception.code, 'git_path_invalid')

    def test_a_missing_file_is_its_own_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(git_collector.GitError) as caught:
                git_collector.read_file(Path(tmp), 'nope.json')
            self.assertEqual(caught.exception.code, 'git_path_missing')

    @unittest.skipUnless(os.name == 'nt' or os.access('/bin/sh', os.X_OK), 'needs a shell')
    def test_a_stub_git_explains_an_auth_failure_without_a_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / ('git.cmd' if os.name == 'nt' else 'git')
            if os.name == 'nt':
                stub.write_text('@echo off\r\necho fatal: Authentication failed for repo 1>&2\r\n'
                                'exit /b 128\r\n', encoding='ascii')
            else:
                stub.write_text('#!/bin/sh\necho "fatal: Authentication failed" >&2\nexit 128\n',
                                encoding='ascii')
                stub.chmod(0o755)
            with self.assertRaises(git_collector.GitError) as caught:
                git_collector.clone('https://example.com/x.git', Path(tmp) / 'c',
                                    git_bin=str(stub), timeout=10)
            self.assertEqual(caught.exception.code, 'git_auth_failed')

    @unittest.skipUnless(os.name == 'nt' or os.access('/bin/sh', os.X_OK), 'needs a shell')
    def test_a_stub_git_that_hangs_is_a_timeout_not_a_deadlock(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / ('git.cmd' if os.name == 'nt' else 'git')
            if os.name == 'nt':
                stub.write_text('@echo off\r\nping -n 6 127.0.0.1 > nul\r\nexit /b 0\r\n',
                                encoding='ascii')
            else:
                stub.write_text('#!/bin/sh\nsleep 5\n', encoding='ascii')
                stub.chmod(0o755)
            with self.assertRaises(git_collector.GitError) as caught:
                git_collector.clone('https://example.com/x.git', Path(tmp) / 'c',
                                    git_bin=str(stub), timeout=1)
            self.assertEqual(caught.exception.code, 'git_timeout')

    @unittest.skipUnless(os.name == 'nt' or os.access('/bin/sh', os.X_OK), 'needs a shell')
    def test_a_missing_git_binary_is_reported_as_such(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(git_collector.GitError) as caught:
                git_collector.clone('https://example.com/x.git', Path(tmp) / 'c',
                                    git_bin='definitely-not-git-here', timeout=5)
            self.assertEqual(caught.exception.code, 'git_missing')


# ------------------------------------------------------------ database tests
@unittest.skipUnless(__import__('shutil').which('git'), 'needs a git binary')
class GitRepositoryTests(unittest.TestCase):
    """A real clone from a local repository: no network, real git behaviour."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='sbom-git-')
        self.repo = Path(self.tmp.name) / 'seed #1'
        self.repo.mkdir()
        (self.repo / 'package-lock.json').write_text('{"lockfileVersion": 3}', encoding='utf-8')
        (self.repo / 'empty.json').write_text('   \n', encoding='utf-8')
        self.git('init', '--quiet', '-b', 'main')
        self.git('add', '.')
        self.git('-c', 'user.email=t@example.com', '-c', 'user.name=t',
                 'commit', '--quiet', '-m', 'seed')
        self.url = self.repo.resolve().as_uri()

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *argv):
        subprocess.run(['git', '-C', str(self.repo), *argv], check=True,
                       capture_output=True, text=True)

    def test_materialize_reads_a_file_from_a_real_repository(self):
        name, content = git_collector.materialize(
            {'url': self.url, 'path': 'package-lock.json'}, Path(self.tmp.name) / 'work')
        self.assertEqual(name, 'package-lock.json')
        self.assertEqual(content, '{"lockfileVersion": 3}')

    def test_a_ref_and_a_full_depth_still_work(self):
        name, content = git_collector.materialize(
            {'url': self.url, 'ref': 'main', 'path': 'package-lock.json',
             'timeout_seconds': 30},
            Path(self.tmp.name) / 'work-ref')
        self.assertEqual(name, 'package-lock.json')
        self.assertIn('lockfileVersion', content)

    def test_an_empty_file_is_refused_rather_than_scanned(self):
        with self.assertRaises(git_collector.GitError) as caught:
            git_collector.materialize({'url': self.url, 'path': 'empty.json'},
                                      Path(self.tmp.name) / 'work-empty')
        self.assertEqual(caught.exception.code, 'git_path_empty')

    def test_a_missing_file_names_the_path(self):
        with self.assertRaises(git_collector.GitError) as caught:
            git_collector.materialize({'url': self.url, 'path': 'nope.json'},
                                      Path(self.tmp.name) / 'work-missing')
        self.assertEqual(caught.exception.code, 'git_path_missing')
        self.assertIn('nope.json', caught.exception.detail)

    def test_a_nonexistent_local_repository_is_not_found(self):
        with self.assertRaises(git_collector.GitError) as caught:
            git_collector.materialize({'url': 'file:///definitely/not/here'},
                                      Path(self.tmp.name) / 'work-missing-repo')
        self.assertEqual(caught.exception.code, 'repo_not_found')


@NEEDS_DATABASE
class QueueDatabaseTests(unittest.TestCase):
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

    def test_a_claim_steps_over_the_row_another_worker_holds(self):
        first, _ = enqueue(self.queue)
        second, _ = enqueue(self.queue)
        # Hold the first row in an open transaction, as a slow worker would.
        held = storage.psycopg.connect(self.dsn, autocommit=False)
        try:
            held.execute('select id from jobs where id = %s for update', (first['id'],))
            started = time.monotonic()
            claimed = self.queue.claim('worker-2', 60)
            elapsed = time.monotonic() - started
            self.assertEqual(claimed['id'], second['id'])
            self.assertLess(elapsed, 2, 'the claim blocked instead of skipping')
            self.assertIsNone(self.queue.claim('worker-3', 60))
        finally:
            held.rollback()
            held.close()

    def test_a_leased_job_is_not_handed_out_twice(self):
        job, _ = enqueue(self.queue)
        mine = self.queue.claim('worker-1', 60)
        self.assertEqual(mine['id'], job['id'])
        self.assertEqual(mine['lease_token'], 1)
        self.assertIsNone(self.queue.claim('worker-2', 60))

    def test_an_expired_lease_is_reclaimed_with_a_new_token(self):
        job, _ = enqueue(self.queue, max_attempts=3)
        mine = self.queue.claim('worker-1', 60)
        age_lease(self.store, job['id'])
        theirs = self.queue.claim('worker-2', 60)
        self.assertEqual(theirs['id'], job['id'])
        self.assertEqual(theirs['lease_token'], mine['lease_token'] + 1)
        self.assertEqual(theirs['attempts'], 2)

    def test_the_old_worker_cannot_write_after_the_lease_moves(self):
        job, _ = enqueue(self.queue)
        mine = self.queue.claim('worker-1', 60)
        age_lease(self.store, job['id'])
        theirs = self.queue.claim('worker-2', 60)

        with self.assertRaises(LeaseLost):
            self.queue.complete(job['id'], mine['lease_token'], FakeReport(scan_id('zombie')))
        self.assertIsNone(self.store.get(scan_id('zombie')))
        self.assertEqual(job_row(self.store, job['id'])['scan_id'], None)

        # the current holder still can
        done = self.queue.complete(job['id'], theirs['lease_token'], FakeReport(scan_id('winner')))
        self.assertEqual(done['state'], 'succeeded')
        self.assertEqual(done['scan_id'], scan_id('winner'))

    def test_a_stale_worker_cannot_record_a_failure_either(self):
        job, _ = enqueue(self.queue)
        mine = self.queue.claim('worker-1', 60)
        age_lease(self.store, job['id'])
        self.queue.claim('worker-2', 60)
        with self.assertRaises(LeaseLost):
            self.queue.fail(job['id'], mine['lease_token'], 'internal_error', 'boom')

    def test_the_heartbeat_follows_the_token_not_the_clock(self):
        job, _ = enqueue(self.queue)
        mine = self.queue.claim('worker-1', 60)
        self.assertTrue(self.queue.heartbeat(job['id'], mine['lease_token'], 60))

        # An expired lease that nobody took over is still ours: a short stall
        # should not cost a finished scan. Only a reclaim does.
        age_lease(self.store, job['id'])
        self.assertTrue(self.queue.heartbeat(job['id'], mine['lease_token'], 60))
        age_lease(self.store, job['id'])  # that beat pushed the expiry out again
        self.queue.claim('worker-2', 60)
        self.assertFalse(self.queue.heartbeat(job['id'], mine['lease_token'], 60))

    def test_a_retryable_failure_goes_back_to_the_queue_with_a_delay(self):
        job, _ = enqueue(self.queue, max_attempts=3)
        mine = self.queue.claim('worker-1', 60)
        after = self.queue.fail(job['id'], mine['lease_token'], 'scan_timeout', 'too slow')
        self.assertEqual(after['state'], 'queued')
        self.assertGreater(after['available_at'], after['updated_at'])
        self.assertEqual(after['error']['code'], 'scan_timeout')
        self.assertIsNone(self.queue.claim('worker-2', 60), 'a backoff must not be claimable')

    def test_a_permanent_failure_is_terminal(self):
        job, _ = enqueue(self.queue, max_attempts=3)
        mine = self.queue.claim('worker-1', 60)
        after = self.queue.fail(job['id'], mine['lease_token'], 'unreadable_input', 'bad file')
        self.assertEqual(after['state'], 'failed')
        self.assertEqual(after['attempts'], 1)

    def test_retries_stop_at_max_attempts(self):
        job, _ = enqueue(self.queue, max_attempts=2)
        for expected_state in ('queued', 'failed'):
            claim = self.queue.claim('worker-1', 60)
            self.assertIsNotNone(claim, 'the job should be claimable while attempts remain')
            after = self.queue.fail(job['id'], claim['lease_token'], 'scan_timeout', 'slow')
            self.assertEqual(after['state'], expected_state)
            with self.store.transaction() as conn:
                conn.execute('update jobs set available_at = now() where id = %s', (job['id'],))
        self.assertIsNone(self.queue.claim('worker-1', 60))

    def test_cancelling_a_queued_job_stops_it_before_any_claim(self):
        job, _ = enqueue(self.queue)
        after = self.queue.cancel(job['id'])
        self.assertEqual(after['state'], 'cancelled')
        self.assertTrue(after['cancel_requested'])
        self.assertIsNone(self.queue.claim('worker-1', 60))

    def test_a_running_job_is_cancelled_at_the_worker_and_otherwise_swept(self):
        job, _ = enqueue(self.queue)
        self.queue.claim('worker-1', 60)
        asked = self.queue.cancel(job['id'])
        self.assertEqual(asked['state'], 'running')
        self.assertTrue(asked['cancel_requested'])
        self.assertEqual(self.queue.sweep(), 0, 'a live lease still belongs to its worker')
        age_lease(self.store, job['id'])
        self.assertEqual(self.queue.sweep(), 1)
        self.assertEqual(self.queue.get(job['id'])['state'], 'cancelled')

    def test_the_same_key_and_body_return_the_same_job(self):
        body = {'scope': 'version', 'workers': 8, 'batch_size': 100,
                'public': False, 'timeout_seconds': 300}
        digest = request_digest({'name': 'package-lock.json', 'content': 'x'})
        first, created = enqueue(self.queue, request=body, idempotency_key='k-1', digest=digest)
        same, created_again = enqueue(self.queue, request=body, idempotency_key='k-1', digest=digest)
        self.assertTrue(created)
        self.assertFalse(created_again)
        self.assertEqual(first['id'], same['id'])
        with self.assertRaises(JobError) as caught:
            enqueue(self.queue, request=body, idempotency_key='k-1',
                    digest=request_digest({'name': 'other', 'content': 'y'}))
        self.assertEqual(caught.exception.code, 'idempotency_conflict')

    def test_cancelling_an_unknown_job_changes_nothing(self):
        self.assertIsNone(self.queue.cancel('0' * 32))

    def test_the_worker_may_mark_its_own_job_cancelled(self):
        job, _ = enqueue(self.queue)
        mine = self.queue.claim('worker-1', 60)
        self.assertTrue(self.queue.cancelled(job['id'], mine['lease_token']))
        self.assertFalse(self.queue.cancelled(job['id'], mine['lease_token']),
                         'a second attempt with the same token must not match')
        self.assertEqual(self.queue.get(job['id'])['state'], 'cancelled')

    def test_counts_report_the_queue_depth(self):
        enqueue(self.queue)
        enqueue(self.queue)
        self.queue.claim('worker-1', 60)
        self.assertEqual(self.queue.counts(), {'queued': 1, 'running': 1})


@NEEDS_DATABASE
class WorkerDatabaseTests(unittest.TestCase):
    """The worker end to end, with a fake scan so no network is involved."""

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

    def worker(self, runner=None, **kwargs):
        return Worker(self.queue, runner=runner or (lambda job, store: FakeReport(scan_id('ok'))),
                      renderer=lambda report: '<html/>', store_path='unused',
                      lease_seconds=5, poll_seconds=0.05,
                      log=lambda message: None, **kwargs)

    def test_one_job_produces_one_scan_and_one_succeeded_row(self):
        job, _ = enqueue(self.queue)
        self.assertEqual(self.worker().run_once(), 'succeeded')
        row = job_row(self.store, job['id'])
        self.assertEqual(row['state'], 'succeeded')
        self.assertEqual(row['scan_id'], scan_id('ok'))
        self.assertIsNotNone(self.store.get(scan_id('ok')))

    def test_a_timeout_is_retried_and_the_scan_never_lands(self):
        job, _ = enqueue(self.queue, request={'timeout_seconds': 0.2})

        def hang(job, store):
            time.sleep(5)
            return FakeReport(scan_id('late'))

        self.assertEqual(self.worker(hang).run_once(), 'retry')
        row = job_row(self.store, job['id'])
        self.assertEqual(row['state'], 'queued')
        self.assertEqual(row['error_code'], 'scan_timeout')
        self.assertIsNone(self.store.get(scan_id('late')))

    def test_two_workers_take_two_jobs_and_neither_duplicates(self):
        ids = [enqueue(self.queue)[0]['id'] for _ in range(2)]
        results = []

        def run(owner):
            worker = self.worker(owner=owner)
            results.append(worker.run_forever(max_jobs=1))

        threads = [threading.Thread(target=run, args=(f'w{n}',)) for n in (1, 2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)

        states = [job_row(self.store, job_id)['state'] for job_id in ids]
        self.assertEqual(states, ['succeeded', 'succeeded'])
        with self.store.transaction() as conn:
            self.assertEqual(conn.execute('select count(*) as n from scans').fetchone()['n'], 1)

    def test_a_worker_that_dies_after_claiming_leaves_the_job_recoverable(self):
        job, _ = enqueue(self.queue)
        child = subprocess.run(
            [sys.executable, '-c',
             'import sys\n'
             'from sbom_scanner.jobs import JobQueue\n'
             'from sbom_scanner.storage import Storage\n'
             'job = JobQueue(Storage(sys.argv[1])).claim("dying-worker", 60)\n'
             'print(job["id"] if job else "none")\n',
             self.dsn],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertEqual(child.stdout.strip(), job['id'])
        row = job_row(self.store, job['id'])
        self.assertEqual(row['state'], 'running')
        self.assertEqual(row['lease_owner'], 'dying-worker')

        # The process is gone; the lease is what eventually revives the job.
        age_lease(self.store, job['id'])
        self.assertEqual(self.worker().run_once(), 'succeeded')
        self.assertEqual(job_row(self.store, job['id'])['scan_id'], scan_id('ok'))

    def test_a_second_worker_cannot_redo_a_job_it_does_not_own(self):
        job, _ = enqueue(self.queue)
        mine = self.queue.claim('worker-1', 60)
        # worker-2 takes over after expiry, completes; worker-1 then wakes up.
        age_lease(self.store, job['id'])
        self.assertEqual(self.worker().run_once(), 'succeeded')
        with self.assertRaises(LeaseLost):
            self.queue.complete(job['id'], mine['lease_token'], FakeReport(scan_id('zombie')))
        with self.store.transaction() as conn:
            self.assertEqual(conn.execute('select count(*) as n from scans').fetchone()['n'], 1)


if __name__ == '__main__':
    unittest.main()
