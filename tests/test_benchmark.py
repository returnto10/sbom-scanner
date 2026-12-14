"""E1's own tests: the parts that would quietly make a number wrong."""

import gzip
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'tools'))

import benchmark  # noqa: E402


def sample(**overrides):
    base = {'id': 'real-x', 'kind': 'real',
            'source': {'repo': 'o/r', 'ref': 'v1.0.0', 'ref_kind': 'tag',
                       'path': 'package-lock.json'}}
    base.update(overrides)
    return base


def manifest(*samples):
    return {'format': 1, 'osv': {'base_url': 'https://api.osv.dev'},
            'scan_config': {'scope': 'version', 'batch_size': 100, 'workers': 8, 'public': True},
            'samples': list(samples) or [sample()]}


class RequestKeyTests(unittest.TestCase):
    def test_key_order_does_not_change_the_key(self):
        one = {'queries': [{'package': {'name': 'a', 'ecosystem': 'npm'}}]}
        two = {'queries': [{'package': {'ecosystem': 'npm', 'name': 'a'}}]}
        self.assertEqual(benchmark.request_key('POST', '/v1/querybatch', one),
                         benchmark.request_key('POST', '/v1/querybatch', two))

    def test_a_query_list_is_order_sensitive(self):
        one = {'queries': [{'package': {'name': 'a'}}, {'package': {'name': 'b'}}]}
        two = {'queries': [{'package': {'name': 'b'}}, {'package': {'name': 'a'}}]}
        self.assertNotEqual(benchmark.request_key('POST', '/v1/querybatch', one),
                            benchmark.request_key('POST', '/v1/querybatch', two))

    def test_no_payload_differs_from_an_empty_one(self):
        self.assertNotEqual(benchmark.request_key('GET', '/v1/vulns/X', None),
                            benchmark.request_key('GET', '/v1/vulns/X', {}))

    def test_the_method_and_path_are_part_of_the_key(self):
        self.assertNotEqual(benchmark.request_key('GET', '/v1/vulns/X', None),
                            benchmark.request_key('GET', '/v1/vulns/Y', None))

    def test_the_kind_splits_details_from_sweeps(self):
        self.assertEqual(benchmark.request_kind('/v1/vulns/GHSA-1'), 'detail')
        self.assertEqual(benchmark.request_kind('/v1/querybatch'), 'querybatch')


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.fixture = benchmark.Fixture(self.tmp / 'fx')

    def test_a_saved_fixture_comes_back_with_its_body(self):
        self.fixture.add('k1', 'POST', '/v1/querybatch', {'q': 1}, b'{"results": []}')
        self.fixture.save({'sample': 'real-x'})
        loaded = benchmark.Fixture.load(self.tmp / 'fx')
        self.assertEqual(loaded.meta, {'sample': 'real-x'})
        entry = loaded.entries['k1']
        self.assertEqual(loaded.body(entry['body']), b'{"results": []}')

    def test_identical_bodies_are_written_once(self):
        self.fixture.add('k1', 'GET', '/v1/vulns/A', None, b'{}')
        self.fixture.add('k2', 'GET', '/v1/vulns/B', None, b'{}')
        self.fixture.save({})
        self.assertEqual(len(list((self.tmp / 'fx' / 'bodies').iterdir())), 1)

    def test_a_body_without_an_encoding_hint_is_still_recognised(self):
        # A compacted fixture whose entries share one body used to lose the
        # hint on all but the first entry; the bytes were gzip and the reader
        # handed them to json.loads. The magic number has to decide.
        raw = b'{"id": "X"}'
        digest = hashlib.sha256(raw).hexdigest()
        self.fixture.body_path(digest).parent.mkdir(parents=True, exist_ok=True)
        self.fixture.body_path(digest).write_bytes(gzip.compress(raw))
        self.assertEqual(self.fixture.body(digest, None), raw)

    def test_a_plain_body_is_not_decompressed(self):
        raw = b'{"id": "X"}'
        digest = hashlib.sha256(raw).hexdigest()
        self.fixture.body_path(digest).parent.mkdir(parents=True, exist_ok=True)
        self.fixture.body_path(digest).write_bytes(raw)
        self.assertEqual(self.fixture.body(digest, None), raw)

    def test_compact_gives_every_entry_that_shares_a_body_its_encoding(self):
        root = Path(tempfile.mkdtemp())
        directory = root / 'fx'
        directory.mkdir()
        raw = b'{"shared": true}'
        digest = hashlib.sha256(raw).hexdigest()
        fixture = benchmark.Fixture(directory)
        (directory / 'bodies').mkdir()
        (directory / 'bodies' / f'{digest}.json').write_bytes(raw)
        for key in ('k1', 'k2'):
            fixture.entries[key] = {'key': key, 'method': 'GET', 'path': '/v1/vulns/' + key,
                                    'status': 200, 'body': digest, 'bytes': len(raw)}
        fixture.save({'sample': 'x'})
        with mock.patch.object(benchmark, 'FIXTURES', root):
            benchmark.compact()
        loaded = benchmark.Fixture.load(directory)
        self.assertEqual({entry['encoding'] for entry in loaded.entries.values()}, {'gzip'})
        self.assertEqual(loaded.body(digest), raw)
        self.assertEqual(loaded.body(digest, None), raw)

    def test_a_missing_body_is_reported_not_guessed(self):
        self.fixture.entries['k1'] = {'key': 'k1', 'body': 'f' * 64, 'status': 200}
        with self.assertRaises(SystemExit):
            self.fixture.body('f' * 64)

    def test_loading_nothing_says_to_record_first(self):
        with self.assertRaises(SystemExit) as caught:
            benchmark.Fixture.load(self.tmp / 'absent')
        self.assertIn('record', str(caught.exception))


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.fixture = benchmark.Fixture(self.tmp / 'fx')
        self.replayer = benchmark.Replayer(self.fixture, 'https://api.osv.dev')

    def test_a_frozen_response_is_returned_byte_for_byte(self):
        self.fixture.add(benchmark.request_key('GET', '/v1/vulns/X', None),
                         'GET', '/v1/vulns/X', None, b'{"id": "X"}')
        raw = self.replayer('GET', '/v1/vulns/X', None, 5)
        self.assertEqual(raw, b'{"id": "X"}')
        self.assertEqual(self.replayer.counts['detail'], 1)

    def test_a_miss_is_an_error_that_names_the_request(self):
        with self.assertRaises(benchmark.FixtureMiss) as caught:
            self.replayer('POST', '/v1/querybatch', {'queries': []}, 5)
        self.assertIn('/v1/querybatch', str(caught.exception))
        self.assertEqual(self.replayer.misses, ['POST /v1/querybatch'])

    def test_a_miss_never_reaches_the_network(self):
        with mock.patch.object(benchmark, 'urlopen') as opener:
            with self.assertRaises(benchmark.FixtureMiss):
                self.replayer('GET', '/v1/vulns/X', None, 5)
        opener.assert_not_called()

    def test_a_frozen_error_comes_back_as_an_http_error(self):
        self.fixture.add(benchmark.request_key('GET', '/v1/vulns/X', None),
                         'GET', '/v1/vulns/X', None, b'not found', 404,
                         {'retry-after': '3'})
        with self.assertRaises(HTTPError) as caught:
            self.replayer('GET', '/v1/vulns/X', None, 5)
        self.assertEqual(caught.exception.code, 404)
        self.assertEqual(caught.exception.headers.get('Retry-After'), '3')
        self.assertEqual(caught.exception.read(), b'not found')


class RecorderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.fixture = benchmark.Fixture(self.tmp / 'fx')

    def test_a_successful_call_is_frozen_and_passed_through(self):
        recorder = benchmark.Recorder(self.fixture, lambda *args: b'{"ok": true}')
        self.assertEqual(recorder('POST', '/v1/querybatch', {'queries': []}, 5), b'{"ok": true}')
        self.assertEqual(recorder.counts['querybatch'], 1)
        self.assertEqual(len(self.fixture.entries), 1)

    def test_an_http_error_is_frozen_before_it_is_raised(self):
        def failing(*args):
            raise HTTPError('https://x', 404, 'nope', {'Retry-After': '1'}, io.BytesIO(b'gone'))
        recorder = benchmark.Recorder(self.fixture, failing)
        with self.assertRaises(HTTPError):
            recorder('GET', '/v1/vulns/X', None, 5)
        entry = next(iter(self.fixture.entries.values()))
        self.assertEqual(entry['status'], 404)
        self.assertEqual(self.fixture.body(entry['body']), b'gone')
        self.assertEqual(recorder.failures[0]['status'], 404)

    def test_details_and_sweeps_are_counted_apart(self):
        recorder = benchmark.Recorder(self.fixture, lambda *args: b'{}')
        recorder('POST', '/v1/querybatch', {}, 5)
        recorder('GET', '/v1/vulns/A', None, 5)
        recorder('GET', '/v1/vulns/B', None, 5)
        self.assertEqual(dict(recorder.counts), {'querybatch': 1, 'detail': 2})


class SyntheticTests(unittest.TestCase):
    POOL = [('alpha', '1.0.0'), ('alpha', '2.0.0'), ('alpha', '3.0.0'),
            ('beta', '1.0.0'), ('gamma', '2.0.0')]

    def sample(self, target=4, seed=7):
        return {'id': 'syn-x', 'kind': 'synthetic',
                'generator': {'pool': 'real', 'target_components': target, 'seed': seed}}

    def test_the_same_seed_builds_the_same_lockfile(self):
        one, _ = benchmark.synthetic_text(self.sample(), self.POOL)
        two, _ = benchmark.synthetic_text(self.sample(), self.POOL)
        self.assertEqual(one, two)

    def test_a_different_seed_builds_a_different_lockfile(self):
        one, _ = benchmark.synthetic_text(self.sample(seed=1), self.POOL)
        two, _ = benchmark.synthetic_text(self.sample(seed=2), self.POOL)
        self.assertNotEqual(one, two)

    def test_every_picked_pair_survives_parsing(self):
        from sbom_scanner.parsers.npm import parse_package_lock

        text, detail = benchmark.synthetic_text(self.sample(target=5), self.POOL)
        graph = parse_package_lock(text).graph
        found = {(item.component.name, item.component.version) for item in graph.occurrences}
        self.assertEqual(len(found), 5)
        self.assertEqual(detail['picked'], 5)
        self.assertEqual(detail['shortfall'], 0)

    def test_three_versions_of_one_package_do_not_overwrite_each_other(self):
        from sbom_scanner.parsers.npm import parse_package_lock

        text, _ = benchmark.synthetic_text(self.sample(target=5), self.POOL)
        graph = parse_package_lock(text).graph
        versions = sorted(item.component.version for item in graph.occurrences
                          if item.component.name == 'alpha')
        self.assertEqual(versions, ['1.0.0', '2.0.0', '3.0.0'])

    def test_a_small_pool_is_reported_as_a_shortfall(self):
        text, detail = benchmark.synthetic_text(self.sample(target=50), self.POOL)
        self.assertEqual(detail['picked'], 5)
        self.assertEqual(detail['shortfall'], 45)
        self.assertEqual(detail['pool_available'], 5)


class ManifestTests(unittest.TestCase):
    def write(self, document):
        path = Path(tempfile.mkdtemp()) / 'manifest.json'
        path.write_text(json.dumps(document), encoding='utf-8')
        return path

    def test_a_duplicate_id_is_refused(self):
        path = self.write(manifest(sample(), sample()))
        with self.assertRaises(SystemExit):
            benchmark.load_manifest(path)

    def test_a_real_sample_needs_a_repo_and_a_ref(self):
        broken = sample(source={'ref_kind': 'tag', 'path': 'package-lock.json'})
        with self.assertRaises(SystemExit):
            benchmark.load_manifest(self.write(manifest(broken)))

    def test_a_ref_must_say_what_kind_it_is(self):
        broken = sample(source={'repo': 'o/r', 'ref': 'x', 'path': 'p'})
        with self.assertRaises(SystemExit):
            benchmark.load_manifest(self.write(manifest(broken)))

    def test_a_synthetic_sample_needs_a_size_and_a_seed(self):
        broken = {'id': 's', 'kind': 'synthetic', 'generator': {'pool': 'real'}}
        with self.assertRaises(SystemExit):
            benchmark.load_manifest(self.write(manifest(broken)))

    def test_scan_config_is_required(self):
        document = manifest()
        del document['scan_config']['workers']
        with self.assertRaises(SystemExit):
            benchmark.load_manifest(self.write(document))

    def test_a_glob_selects_matching_samples(self):
        chosen = benchmark.select(manifest(sample(id='real-a'), sample(id='syn-b'),
                                           sample(id='syn-c')), 'syn-*')
        self.assertEqual([item['id'] for item in chosen], ['syn-b', 'syn-c'])

    def test_no_match_is_an_error_not_an_empty_run(self):
        with self.assertRaises(SystemExit):
            benchmark.select(manifest(sample(id='real-a')), 'nothing-*')


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.patch = mock.patch.object(benchmark, 'SAMPLES', self.tmp)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def write(self, raw: bytes, digest: str | None = None) -> dict:
        directory = self.tmp / 'real-x'
        directory.mkdir(parents=True, exist_ok=True)
        (directory / 'package-lock.json').write_bytes(raw)
        (directory / 'provenance.json').write_text(json.dumps(
            {'sha256': digest or hashlib.sha256(raw).hexdigest(), 'bytes': len(raw),
             'ref': 'v1.0.0'}), encoding='utf-8')
        return {'id': 'real-x'}

    def test_bytes_that_still_match_are_read(self):
        self.assertEqual(benchmark.real_text(self.write(b'{"lockfileVersion": 3}')),
                         '{"lockfileVersion": 3}')

    def test_bytes_that_changed_are_refused(self):
        item = self.write(b'{"lockfileVersion": 3}', digest='f' * 64)
        with self.assertRaises(SystemExit) as caught:
            benchmark.real_text(item)
        self.assertIn('provenance', str(caught.exception))

    def test_a_missing_provenance_says_to_fetch(self):
        (self.tmp / 'real-x').mkdir(parents=True)
        (self.tmp / 'real-x' / 'package-lock.json').write_bytes(b'{}')
        with self.assertRaises(SystemExit) as caught:
            benchmark.real_text({'id': 'real-x'})
        self.assertIn('fetch', str(caught.exception))


class StatsTests(unittest.TestCase):
    def test_the_nearest_rank_is_used_not_an_interpolation(self):
        values = [1.0, 2.0, 3.0, 4.0]
        self.assertEqual(benchmark._percentile(values, 0.5), 2.0)
        self.assertEqual(benchmark._percentile(values, 0.95), 4.0)

    def test_one_value_is_its_own_median_and_p95(self):
        self.assertEqual(benchmark._percentile([2.5], 0.5), 2.5)
        self.assertEqual(benchmark._percentile([2.5], 0.95), 2.5)

    def test_no_values_is_not_zero(self):
        self.assertIsNone(benchmark._percentile([], 0.5))


def state(seconds, detail=0, digest='a' * 64, misses=(), pids=None):
    pid_of = (lambda index: 1000 + index) if pids is None else (
        lambda index: pids[index % len(pids)])
    return {'sample': 'syn-x', 'state': 'cold', 'repeats': 1, 'warmup': None,
            'runs': [{'seconds': value, 'cpu_seconds': round(value * 0.8, 4),
                      'pid': pid_of(index),
                      'requests': {'querybatch': 1, 'detail': detail},
                      'misses': list(misses), 'components': 100, 'affected': 3,
                      'coverage': 'complete', 'verdict_digest': digest,
                      'counts': {}, 'rss_before': 1, 'peak_rss': 2}
                     for index, value in enumerate(seconds)]}


class SummariseTests(unittest.TestCase):
    def document(self, cold, warm):
        return {'format': 1, 'repeats': 1, 'states': ['cold', 'warm'],
                'environment': {'tool_version': 't', 'python': '3', 'platform': 'p',
                                'cpu_count': 1},
                'scan_config': {}, 'manifest_sha256': 'f' * 64,
                'samples': [{'sample': 'syn-x', 'kind': 'synthetic', 'input': {},
                             'states': {'cold': cold, 'warm': warm}}]}

    def checks(self, document):
        _, checks = benchmark.summarise(document)
        return {check['name']: check['ok'] for check in checks}

    def test_a_warm_run_with_no_detail_requests_passes(self):
        results = self.checks(self.document(state([1.0]), state([0.5], detail=0)))
        self.assertTrue(results['syn-x: a warm run sends no detail request'])

    def test_a_warm_run_that_still_fetches_details_fails(self):
        results = self.checks(self.document(state([1.0]), state([0.5], detail=2)))
        self.assertFalse(results['syn-x: a warm run sends no detail request'])

    def test_different_verdicts_between_cold_and_warm_fail(self):
        results = self.checks(self.document(state([1.0], digest='a' * 64),
                                            state([0.5], digest='b' * 64)))
        self.assertFalse(results['syn-x: cold and warm reach the same verdicts'])

    def test_a_replay_miss_fails_and_is_reported(self):
        results = self.checks(self.document(state([1.0], misses=['POST /v1/querybatch']),
                                            state([0.5])))
        self.assertFalse(results['syn-x [cold]: replay found every response'])

    def test_repeats_that_disagree_fail(self):
        results = self.checks(self.document(state([1.0, 1.0], digest='a' * 64),
                                            state([0.5])))
        self.assertTrue(results['syn-x [cold]: every repeat agrees'])

    def test_a_warm_run_much_slower_than_cold_fails(self):
        results = self.checks(self.document(state([1.0]), state([2.0])))
        self.assertFalse(results['syn-x: warm stays within 1.5x of cold'])

    def test_repeats_that_share_a_process_fail(self):
        # Same seconds, same verdict, but one pid: that is not thirty samples,
        # it is one process measured thirty times.
        results = self.checks(self.document(state([1.0, 1.0], pids=[7]), state([0.5])))
        self.assertFalse(results['syn-x [cold]: every repeat ran in its own process'])

    def test_repeats_in_separate_processes_pass(self):
        results = self.checks(self.document(state([1.0, 1.0]), state([0.5])))
        self.assertTrue(results['syn-x [cold]: every repeat ran in its own process'])

    def test_old_records_without_pids_are_not_asked_the_question(self):
        results = self.checks(self.document(state([1.0, 1.0], pids=[None]), state([0.5])))
        self.assertNotIn('syn-x [cold]: every repeat ran in its own process', results)

    def test_a_run_without_a_host_probe_has_no_host_checks(self):
        results = self.checks(self.document(state([1.0]), state([0.5])))
        self.assertNotIn('the host was quiet when the run started', results)

    def test_a_busy_host_fails_the_host_check(self):
        document = self.document(state([1.0]), state([0.5]))
        document['host_probe'] = {'before': {'create_median_us': 2334.0, 'create_p95_us': 5243.0,
                                             'read_median_us': 381.0,
                                             'cpu_iterations_per_second': 10_900_000},
                                  'after': None}
        results = self.checks(document)
        self.assertFalse(results['the host was quiet when the run started'])

    def test_a_host_that_slowed_down_mid_run_fails(self):
        document = self.document(state([1.0]), state([0.5]))
        before = {'create_median_us': 60.0, 'create_p95_us': 90.0, 'read_median_us': 40.0,
                  'cpu_iterations_per_second': 20_000_000}
        after = dict(before, create_median_us=900.0)
        document['host_probe'] = {'before': before, 'after': after}
        results = self.checks(document)
        self.assertFalse(results['the host did not degrade during the run'])
        self.assertTrue(results['the host was quiet when the run started'])


QUIET = {'create_median_us': 60.0, 'create_p95_us': 90.0, 'read_median_us': 40.0,
         'cpu_iterations_per_second': 20_000_000}
BUSY = {'create_median_us': 2334.0, 'create_p95_us': 5243.0, 'read_median_us': 381.0,
        'cpu_iterations_per_second': 10_900_000}


class HostProbeTests(unittest.TestCase):
    def test_the_probe_measures_what_a_cold_scan_pays_for(self):
        probe = benchmark.host_probe()
        self.assertEqual((probe['files'], probe['iterations']),
                         (benchmark.PROBE_FILES, benchmark.PROBE_ITERATIONS))
        self.assertGreater(probe['create_median_us'], 0)
        self.assertGreaterEqual(probe['create_p95_us'], probe['create_median_us'])
        self.assertGreater(probe['read_median_us'], 0)
        self.assertGreater(probe['cpu_iterations_per_second'], 0)

    def test_a_quiet_host_has_nothing_to_complain_about(self):
        self.assertEqual(benchmark.host_complaints(QUIET), [])

    def test_a_file_filter_in_the_way_is_named_as_such(self):
        complaints = benchmark.host_complaints(BUSY)
        self.assertEqual(len(complaints), 1)
        self.assertIn('2334', complaints[0])
        self.assertIn('scanner', complaints[0])

    def test_a_clocked_down_core_is_named_as_such(self):
        complaints = benchmark.host_complaints(dict(QUIET, cpu_iterations_per_second=1_000_000))
        self.assertEqual(len(complaints), 1)
        self.assertIn('clocked down', complaints[0])

    def test_several_samples_keep_the_worst_and_report_the_spread(self):
        # At 00:16 on 2026-12-14 one sample read 920 us and the gate opened; the
        # same host read 1306-2081 us twelve minutes later. So the worst sample
        # decides, and the spread is kept in the record rather than averaged away.
        lull, bad, worse = (dict(QUIET, create_median_us=900.0, create_p95_us=1200.0),
                            dict(QUIET, create_median_us=1500.0, create_p95_us=1900.0,
                                 cpu_iterations_per_second=9_000_000),
                            dict(QUIET, create_median_us=1300.0, create_p95_us=1700.0))
        with mock.patch.object(benchmark, '_one_probe', side_effect=[lull, bad, worse]):
            probe = benchmark.host_probe(samples=3, spacing=0)
        self.assertEqual(probe['create_median_us'], 1500.0)
        self.assertEqual(probe['create_p95_us'], 1900.0)
        self.assertEqual(probe['cpu_iterations_per_second'], 9_000_000)
        self.assertEqual((probe['create_min_us'], probe['create_max_us']), (900.0, 1500.0))
        self.assertEqual(len(probe['samples']), 3)

    def test_one_sample_is_the_default_and_there_is_no_fake_spread(self):
        with mock.patch.object(benchmark, '_one_probe', return_value=dict(QUIET)) as once:
            probe = benchmark.host_probe()
        self.assertEqual(once.call_count, 1)
        self.assertEqual(len(probe['samples']), 1)
        self.assertNotIn('create_min_us', benchmark._probe_text(probe))


class HostGateTests(unittest.TestCase):
    def test_a_busy_host_is_refused_before_any_measurement(self):
        # The point of refusing is that it costs two seconds, not two hours.
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'runs.json'
            with mock.patch.object(benchmark, 'host_probe', return_value=BUSY), \
                    mock.patch.object(benchmark, 'RUNS', target):
                self.assertEqual(benchmark.run(manifest(), None, 1, ('cold',)), 2)
            self.assertFalse(target.exists())

    def test_a_lull_between_samples_does_not_open_the_gate(self):
        # Two quiet samples and one busy one is a busy host: the run would spend
        # most of its life in the state the quiet samples happened to miss.
        lull = dict(QUIET, create_median_us=900.0, create_p95_us=1100.0)
        busy = dict(QUIET, create_median_us=1500.0, create_p95_us=2000.0)
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'runs.json'
            with mock.patch.object(benchmark, '_one_probe',
                                   side_effect=[lull, busy, lull]), \
                    mock.patch.object(benchmark, 'PROBE_SPACING_SECONDS', 0), \
                    mock.patch.object(benchmark, 'select') as selector, \
                    mock.patch.object(benchmark, 'RUNS', target):
                code = benchmark.run(manifest(), None, 1, ('cold',))
            self.assertEqual(code, 2)
            self.assertEqual(selector.call_count, 0)
            self.assertFalse(target.exists())

    def test_accept_host_measures_anyway_and_stamps_the_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'runs.json'
            with mock.patch.object(benchmark, 'host_probe', return_value=BUSY), \
                    mock.patch.object(benchmark, 'select', return_value=[]):
                code = benchmark.run(manifest(), None, 1, ('cold',), accept_host=True, out=target)
            self.assertEqual(code, 1)  # override cannot validate an empty selection
            saved = json.loads(target.read_text(encoding='utf-8'))
            self.assertTrue(saved['host_probe']['accepted'])
            self.assertEqual(saved['host_probe']['before'], BUSY)


class RepeatIsolationTests(unittest.TestCase):
    def test_two_repeats_are_two_processes(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'runs.json'
            code = benchmark.run(benchmark.load_manifest(), 'syn-100-a', 2, ('cold',),
                                 accept_host=True, out=target)
            self.assertEqual(code, 0)
            saved = json.loads(target.read_text(encoding='utf-8'))
            runs = saved['samples'][0]['states']['cold']['runs']
            self.assertEqual(len(runs), 2)
            self.assertNotEqual(runs[0]['pid'], runs[1]['pid'])


class RunRecordTests(unittest.TestCase):
    def test_the_runs_file_is_replaced_atomically_and_names_its_repeat_count(self):
        # `run` rewrites the records after every sample, because a 30-repeat run
        # lasts hours: a crash must cost the sample in flight, not the whole day.
        # Written through a temporary file, so no reader ever sees half a JSON.
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'runs.json'
            with mock.patch.object(benchmark, 'RUNS', target):
                benchmark._write_runs([], 30, ('cold', 'warm'), False, manifest())
            self.assertEqual([path.name for path in Path(tmp).iterdir()], ['runs.json'])
            saved = json.loads(target.read_text(encoding='utf-8'))
            self.assertEqual((saved['repeats'], saved['states']), (30, ['cold', 'warm']))
            self.assertEqual(saved['samples'], [])
            self.assertIn('host_probe', saved)

    def test_the_probe_travels_with_the_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'runs.json'
            probes = {'before': QUIET, 'after': QUIET, 'accepted': False}
            with mock.patch.object(benchmark, 'RUNS', target):
                benchmark._write_runs([], 1, ('cold',), False, manifest(), probes)
            saved = json.loads(target.read_text(encoding='utf-8'))
            self.assertEqual(saved['host_probe'], probes)

    def test_a_narrower_run_can_be_written_elsewhere(self):
        # A one-sample thirty-repeat table must not land on the twenty-sample
        # published one; `--out` exists so the subset has its own file and
        # `report --runs` can read it there.
        with tempfile.TemporaryDirectory() as tmp:
            committed = Path(tmp) / 'e1-runs.json'
            committed.write_text('{"published": true}', encoding='utf-8')
            elsewhere = Path(tmp) / 'sub' / 'axios-30.json'
            with mock.patch.object(benchmark, 'RUNS', committed), \
                    mock.patch.object(benchmark, 'host_probe', return_value=BUSY), \
                    mock.patch.object(benchmark, 'select', return_value=[]):
                code = benchmark.run(manifest(), 'real-x', 30, ('cold',), accept_host=True,
                                     out=elsewhere)
            self.assertEqual(code, 1)  # empty sample set, but checkpoint survives
            self.assertEqual(committed.read_text(encoding='utf-8'), '{"published": true}')
            saved = json.loads(elsewhere.read_text(encoding='utf-8'))
            self.assertEqual(saved['repeats'], 30)


class ReportTextTests(unittest.TestCase):
    """The rendered text must describe the records it actually read."""

    def document(self, probe=True, pids=None):
        quiet = {'create_median_us': 90.0, 'create_p95_us': 140.0, 'read_median_us': 55.0,
                 'cpu_iterations_per_second': 12_000_000, 'files': 60, 'iterations': 1_000_000}
        document = {'format': 1, 'repeats': 1, 'states': ['cold', 'warm'],
                    'environment': {'tool_version': 't', 'python': '3', 'platform': 'p',
                                    'cpu_count': 1},
                    'scan_config': {}, 'manifest_sha256': 'f' * 64,
                    'samples': [{'sample': 'syn-x', 'kind': 'synthetic', 'input': {},
                                 'states': {'cold': state([1.0], detail=1, pids=pids),
                                            'warm': state([0.5], detail=0, pids=pids)}}]}
        if probe:
            document['host_probe'] = {'before': quiet, 'after': quiet, 'accepted': False}
        return document

    def rendered(self, document, source=None):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'report.md'
            benchmark.report(document, str(out), source=source)
            return out.read_text(encoding='utf-8')

    def test_it_names_the_file_it_actually_read(self):
        # `--runs` can point anywhere; the closing line used to name e1-runs.json
        # regardless, which is a small lie of exactly the kind rule 7 forbids.
        text = self.rendered(self.document(), source=Path('/tmp/elsewhere/some-run.json'))
        self.assertIn('some-run.json', text)
        self.assertNotIn('e1-runs.json', text)

    def test_the_default_source_is_the_committed_records(self):
        text = self.rendered(self.document())
        self.assertIn('e1-runs.json', text)

    def test_a_record_without_a_probe_says_so(self):
        text = self.rendered(self.document(probe=False))
        self.assertIn('Host before: not recorded', text)
        self.assertNotIn('the host was quiet when the run started', text)

    def test_a_record_without_pids_is_not_called_isolated(self):
        text = self.rendered(self.document(pids=[None]))
        self.assertIn('process isolation not recorded', text)
        self.assertNotIn('one process per repeat', text)


if __name__ == '__main__':
    unittest.main()
