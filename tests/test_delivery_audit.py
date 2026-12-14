"""Regression cases from the cross-stage evidence review."""

from datetime import timedelta
import gzip
import json
from pathlib import Path
import sys
from unittest import mock, TestCase

from test_cli import Base, FakeOsv, LOCK, advisory, lockfile
from test_incremental import Incremental, NOW, baseline_payload, component
from sbom_scanner import baseline, cache, scanner
from sbom_scanner.collector import git

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import benchmark
import ci_local
from test_benchmark import QUIET, state


class EvidenceTests(Base):
    def test_shipped_v1_evidence_keeps_both_fingerprints(self):
        root = Path(__file__).resolve().parents[1]
        for fixture, source in [('c1-report', 'tests/fixtures/pypi/requirements.txt'),
                                ('c3-baseline', 'docs/validation/b5-demo-lock.json')]:
            data = json.loads((root / 'docs/validation' / (fixture + '.json')).read_bytes())
            report = scanner.replay_input(data['evidence']['manifest'],
                (root / source).read_bytes().decode(), data['input']['name'],
                store=scanner.SnapshotStore(root / data['evidence']['store']))
            self.assertEqual(report.id, data['scan']['id'])
            self.assertEqual(report.verdict_digest(), data['scan']['verdict_digest'])

    def test_bulk_scan_keeps_raw_responses_and_replays_with_few_files(self):
        text = lockfile({}, {f'node_modules/pkg{i}': {'version':'1.0.0'} for i in range(300)})
        report, _ = self.scan(text, fake=FakeOsv(advisory('TEST', package='pkg2')))
        files = list((self.store_path / 'objects').glob('*.json'))
        self.assertLess(len(files), 15)
        with mock.patch('socket.socket', side_effect=AssertionError('network')):
            replay = scanner.replay_input(report.manifest, text, LOCK, store=self.store)
        self.assertEqual(report.id, replay.id)
        self.assertEqual(report.counts['affected'], 1)
        key = next(k for k in files if 'querybatch' in json.loads(k.read_bytes())['source'])
        key.unlink()
        with self.assertRaisesRegex(scanner.ScanError, 'broken_evidence'):
            scanner.replay_input(report.manifest, text, LOCK, store=self.store)

    def test_missing_or_swapped_batch_is_not_silent(self):
        text = lockfile({}, {f'node_modules/pkg{i}': {'version':'1.0.0'} for i in range(260)})
        report, _ = self.scan(text)
        root = self.store.get(report.manifest)
        body = json.loads(root.raw)
        self.assertGreater(len(body['batches']), 1)
        body['batches'][0] = body['batches'][1]
        forged = self.store.put(root.source, json.dumps(body).encode())
        with self.assertRaises(scanner.ScanError):
            scanner.replay_input(forged, text, LOCK, store=self.store)

    def test_fixture_detects_valid_gzip_with_changed_bytes(self):
        fx = benchmark.Fixture(self.root / 'fixture')
        fx.add('test', 'GET', '/v1/vulns/TEST', None, b'{}')
        digest = fx.entries['test']['body']
        fx.body_path(digest).write_bytes(gzip.compress(b'{"changed":true}'))
        with self.assertRaisesRegex(SystemExit, 'digest'):
            fx.body(digest)

    def test_git_refuses_credentials_and_invalid_utf8(self):
        for url in ('https://name:secret@example.org/repo', 'https://example.org/repo?token=secret'):
            with self.assertRaises(git.GitError):
                git.check_url(url)
        (self.root / 'a.txt').write_bytes(b'x==1\n\xff')
        with self.assertRaises(git.GitError):
            git.read_file(self.root, 'a.txt')

    def test_git_bytes_and_size_bound(self):
        path = self.root / 'a.txt'
        path.write_bytes(b'x==1\r\n')
        self.assertEqual(git.read_file(self.root, 'a.txt')[1], 'x==1\r\n')
        path.write_bytes(b'a' * (8 * 1024 * 1024 + 1))
        with self.assertRaises(git.GitError):
            git.read_file(self.root, 'a.txt')

    def test_worker_token_only_for_configured_https_origin(self):
        with mock.patch.dict('os.environ', {'SBOM_GIT_TOKEN':'test','SBOM_GIT_HOST':'github.com'}):
            self.assertEqual(git.worker_token('https://github.com/a/b'), 'test')
            for url in ('http://github.com/a', 'https://github.com:444/a',
                        'https://github.com.example.org/a', 'file:///tmp/demo'):
                self.assertIsNone(git.worker_token(url))
            self.assertNotIn('SBOM_GIT_TOKEN', git.git_env())
            self.assertEqual(git.git_env('test', origin='https://github.com')['GIT_CONFIG_VALUE_1'], 'false')
        self.assertNotIn('secret', git.classify('fatal: secret', 128).detail)


class HistoryTests(Incremental):
    def test_parallel_version_is_a_new_finding(self):
        def view(*versions):
            return baseline.baseline_from_payload(baseline_payload([
                component('npm:a@'+v, 'a', v, [('T','affected','reason')]) for v in versions]))
        diff = baseline.compare_views(view('1'),view('1','2'))
        self.assertEqual(diff.counts['new_finding'], 1)
        self.assertEqual(diff.counts['upgrade_still_affected'], 0)

    def test_future_timestamp_and_fractional_expiry_never_hit(self):
        report, _ = self.scan(clock=lambda: NOW.isoformat())
        self.record(report)
        for seconds in (-3600, 60.5):
            decision = cache.find_reusable(self.history, input_sha=report.input_sha256,
                tool=scanner.TOOL, scope='version', policy=('all', ()), store=str(self.store_path),
                max_age_seconds=60, now=NOW + timedelta(seconds=seconds))
            self.assertFalse(decision.reused)

    def test_same_second_partial_cannot_be_hidden_by_id_order(self):
        report, _ = self.scan(clock=lambda: NOW.isoformat())
        for key, coverage in [('a'*64, 'partial'), ('f'*64, 'complete')]:
            payload = self.payload(report)
            payload['scan']['id'] = key
            payload['coverage']['status'] = coverage
            cache.record_report(self.history, payload)
        decision = cache.find_reusable(self.history, input_sha=report.input_sha256,
            tool=scanner.TOOL, scope='version', policy=('all', ()), store=str(self.store_path),
            max_age_seconds=60, now=NOW)
        self.assertFalse(decision.reused)

    def test_unknown_successor_is_not_still_affected(self):
        def view(version, verdict):
            item = component('npm:a@'+version, 'a', version, [('T',verdict,'reason')])
            return baseline.baseline_from_payload(baseline_payload([item]))
        diff = baseline.compare_views(view('1','affected'),view('2','unknown'))
        self.assertEqual(diff.counts['upgrade_still_affected'], 0)
        self.assertGreater(diff.counts['undetermined'], 0)


class BenchmarkTests(TestCase):
    def test_final_recovery_cannot_hide_a_slow_midpoint(self):
        doc = self.document()
        doc['host_probe']['during'] = [dict(QUIET, create_median_us=625)]
        checks = benchmark.summarise(doc)[1]
        self.assertEqual([c['name'] for c in checks if not c['ok']],
                         ['the host did not degrade during the run'])

    def test_accepted_and_missing_probe_history_do_not_qualify(self):
        doc = self.document()
        doc['host_probe']['accepted'] = True
        self.assertEqual([c['name'] for c in benchmark.summarise(doc)[1] if not c['ok']],
                         ['no host override was requested'])
        doc['format'] = 2
        del doc['host_probe']
        self.assertTrue(any(not c['ok'] for c in benchmark.summarise(doc)[1]))

    def test_recycled_pid_requires_independent_process_identity(self):
        runs = state([1, 1], pids=[47, 47])['runs']
        self.assertFalse(benchmark._isolated(runs))
        for index, run in enumerate(runs):
            run['process_id'] = str(index) * 32
        self.assertTrue(benchmark._isolated(runs, require_identity=True))
        runs[1]['process_id'] = runs[0]['process_id']
        self.assertFalse(benchmark._isolated(runs, require_identity=True))
        runs[1].pop('process_id')
        self.assertFalse(benchmark._isolated(runs, require_identity=True))

    def document(self):
        return {'format':1, 'states':['cold','warm'], 'repeats':3,
                'host_probe':{'before':QUIET, 'after':QUIET},
                'samples':[{'sample':'x','kind':'real','states':{
                    'cold':dict(state([1,1,1], detail=2), repeats=3),
                    'warm':dict(state([1,1,1]), repeats=3)}}]}

    def test_every_repeat_counts_and_partial_tables_fail(self):
        for defect in ('late_detail','missing','empty','pid','late_slow','lost_after','drift','coverage'):
            with self.subTest(defect=defect):
                doc = self.document()
                runs = doc['samples'][0]['states']['warm']['runs']
                if defect == 'late_detail': runs[-1]['requests']['detail'] = 1
                if defect == 'missing': runs.pop()
                if defect == 'empty': doc['samples'] = []
                if defect == 'pid': runs[-1]['pid'] = None
                if defect == 'late_slow': runs[1]['seconds'] = runs[2]['seconds'] = 9
                if defect == 'lost_after': doc['host_probe']['after'] = None
                if defect == 'drift': doc['host_probe']['during'] = [dict(QUIET, create_median_us=1999)]
                if defect == 'coverage': runs[-1]['coverage'] = 'partial'
                self.assertFalse(any(not c['ok'] for c in benchmark.summarise(self.document())[1]))
                self.assertTrue(any(not c['ok'] for c in benchmark.summarise(doc)[1]))

    def test_subset_never_overwrites_committed_records_by_default(self):
        with mock.patch.object(benchmark, 'run', return_value=0) as run:
            benchmark.main(['run','--only','real-axios'])
        self.assertIsNotNone(run.call_args.kwargs['out'])
        self.assertNotEqual(run.call_args.kwargs['out'].resolve(), benchmark.RUNS.resolve())

    def test_ci_dry_run_does_not_print_dsn(self):
        with mock.patch('builtins.print') as output:
            ci_local.main(['--dry-run','--dsn','postgresql://x:secret@localhost/db'])
        self.assertNotIn('secret',str(output.call_args_list))

    def test_ci_requires_driver(self):
        with mock.patch.dict(sys.modules, {'psycopg':None}):
            self.assertIsNotNone(ci_local._probe_database('unused'))
