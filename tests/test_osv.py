import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError, URLError

from sbom_scanner.models import Component, Ecosystem, Source
from sbom_scanner.vulndb.osv import OsvClient, _Throttle, load_result, save_result
from sbom_scanner.vulndb.snapshot import SnapshotError, SnapshotStore


STAMP = '2026-01-01T00:00:00Z'


def summary(id='TEST-1', modified=STAMP):
    return {'id': id, 'modified': modified}


def detail(id='TEST-1', modified=STAMP):
    return dict(summary(id, modified), affected=[{'package': {'ecosystem': 'npm', 'name': 'demo'},
                'ranges': [{'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '2.0.0'}]}]}])


def page(items=(), token=None):
    result = {'vulns': list(items)}
    if token is not None:
        result['next_page_token'] = token
    return {'results': [result]}


def batch(*items):
    """One querybatch reply, one result per query, in request order."""
    return {'results': [item if isinstance(item, dict) else {'vulns': list(item)} for item in items]}


class FakeTransport:
    """FIFO script for sequential requests. Route parallel GETs by advisory ID."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, method, path, payload, timeout):
        self.calls.append((method, path, payload, timeout))
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item if isinstance(item, bytes) else json.dumps(item).encode()


class FakeClock:
    """Deterministic time for backoff tests: sleep advances the clock."""

    def __init__(self):
        self.now = 0.0
        self.slept = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(round(seconds, 6))
        self.now += seconds


class ProbedTransport:
    """Blocks detail GETs on a barrier, so overlap is proven rather than assumed."""

    def __init__(self, advisories, parties=2):
        self.advisories = advisories
        self.barrier = threading.Barrier(parties)
        self._lock = threading.Lock()
        self.active = 0
        self.peak = 0

    def __call__(self, method, path, payload, timeout):
        with self._lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            if method == 'POST':
                return json.dumps(batch([summary(item) for item in self.advisories])).encode()
            try:
                self.barrier.wait(timeout=0.5)
            except threading.BrokenBarrierError:
                pass
            return json.dumps(detail(path.rsplit('/', 1)[-1])).encode()
        finally:
            with self._lock:
                self.active -= 1


class ScriptedDetailTransport:
    """Per-advisory delay or failure, to test ordering and isolation."""

    def __init__(self, advisories, delays=None, failing=()):
        self.advisories, self.delays, self.failing = advisories, delays or {}, set(failing)

    def __call__(self, method, path, payload, timeout):
        if method == 'POST':
            return json.dumps(batch([summary(item) for item in self.advisories])).encode()
        advisory_id = path.rsplit('/', 1)[-1]
        time.sleep(self.delays.get(advisory_id, 0))
        if advisory_id in self.failing:
            raise HTTPError('private-url', 404, 'secret', {}, None)
        return json.dumps(detail(advisory_id)).encode()


class RoutingTransport:
    """Answers from the payload instead of call order, for bisection tests."""

    def __init__(self, reject=lambda payload: False, vulns=lambda name: ()):
        self.reject, self.vulns, self.calls = reject, vulns, []

    def __call__(self, method, path, payload, timeout):
        self.calls.append((method, path, payload, timeout))
        if method == 'POST' and self.reject(payload):
            raise HTTPError('x', 400, 'x', {}, None)
        if method == 'GET':
            advisory_id = path.rsplit('/', 1)[-1]
            return json.dumps(detail(advisory_id)).encode()
        return json.dumps(batch(*[{'vulns': [summary(v) for v in self.vulns(q['package']['name'])]}
                                 for q in payload['queries']])).encode()

    def posted_queries(self):
        return [q for call in self.calls if call[0] == 'POST' for q in call[2]['queries']]


class OsvTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = SnapshotStore(Path(self.tmp.name))
        self.public = Component(Ecosystem.NPM, 'demo', '1.0.0', Source.PUBLIC)

    def client(self, fake, **kwargs):
        return OsvClient(self.store, transport=fake, sleep=lambda _: None, **kwargs)

    def test_private_and_unknown_blocked_without_requests(self):
        fake = FakeTransport()
        for source in (Source.PRIVATE, Source.UNKNOWN):
            result = self.client(fake).fetch(Component(Ecosystem.NPM, 'demo', '1', source))
            self.assertEqual(result.status, 'blocked')
        self.assertEqual(fake.calls, [])

    def test_allowlist_unknown_but_never_explicit_private(self):
        fake = FakeTransport(page())
        client = self.client(fake, public_packages={(Ecosystem.NPM, 'demo')})
        self.assertEqual(client.fetch(Component(Ecosystem.NPM, 'demo', '1')).status, 'complete')
        self.assertEqual(client.fetch(Component(Ecosystem.NPM, 'demo', '1', Source.PRIVATE)).status, 'blocked')
        self.assertEqual(len(fake.calls), 1)

    def test_pages_until_empty_page_token(self):
        fake = FakeTransport(page(token='next'), page([summary()]), detail())
        result = self.client(fake).fetch(self.public)
        self.assertEqual(result.status, 'complete')
        self.assertEqual(len(result.query_snapshots), 2)
        self.assertEqual(len(result.advisory_snapshots), 1)
        self.assertEqual(fake.calls[0][2]['queries'][0]['version'], '1.0.0')
        self.assertEqual(fake.calls[1][2]['queries'][0]['page_token'], 'next')

    def test_refresh_candidates_reuses_detail_and_discovers_new(self):
        fake = FakeTransport(page([summary()]), detail(),
                             page([summary(), summary('TEST-2')]), detail('TEST-2'))
        client = self.client(fake)
        first = client.fetch(self.public); second = client.fetch(self.public)
        self.assertEqual(len(second.advisory_snapshots), 2)
        self.assertIn(first.advisory_snapshots[0], second.advisory_snapshots)
        self.assertEqual(sum(call[0] == 'GET' for call in fake.calls), 2)

    def test_modified_and_withdrawn_are_refetched(self):
        newer = '2026-02-01T00:00:00Z'
        changed = dict(detail(modified=newer), withdrawn=newer)
        fake = FakeTransport(page([summary()]), detail(), page([summary(modified=newer)]), changed)
        client = self.client(fake)
        first = client.fetch(self.public); second = client.fetch(self.public)
        self.assertNotEqual(first.advisory_snapshots, second.advisory_snapshots)
        self.assertIn('withdrawn', json.loads(self.store.get(second.advisory_snapshots[0]).raw))

    def test_partial_keeps_successful_details(self):
        fake = ScriptedDetailTransport(['TEST-1', 'TEST-2'], failing={'TEST-2'})
        result = self.client(fake, workers=2).fetch(self.public)
        self.assertEqual(result.status, 'partial')
        self.assertEqual(len(result.advisory_snapshots), 1)
        saved = self.store.get(result.advisory_snapshots[0])
        self.assertEqual(json.loads(saved.raw)['id'], 'TEST-1')
        self.assertEqual(result.diagnostics, ('detail_TEST-2: http_404',))

    def test_timeout_retry_bounded(self):
        fake = FakeTransport(URLError('secret'), TimeoutError(), page())
        self.assertEqual(self.client(fake).fetch(self.public).status, 'complete')
        self.assertEqual(len(fake.calls), 3)
        exhausted = FakeTransport(TimeoutError(), TimeoutError(), TimeoutError())
        result = self.client(exhausted).fetch(self.public)
        self.assertEqual(result.status, 'partial')
        self.assertEqual(len(exhausted.calls), 3)

    def test_429_retries_but_400_does_not(self):
        fake = FakeTransport(HTTPError('x', 429, 'x', {}, None), page())
        self.assertEqual(self.client(fake).fetch(self.public).status, 'complete')
        # 包级查询的 400 没有更宽的退路，只能如实报部分结果
        fake = FakeTransport(HTTPError('x', 400, 'x', {}, None))
        self.assertEqual(self.client(fake, scope='package').fetch(self.public).status, 'partial')
        self.assertEqual(len(fake.calls), 1)

    def test_loop_and_page_limit(self):
        for fake, kwargs in ((FakeTransport(page(token='a'), page(token='a')), {}),
                             (FakeTransport(page(token='a')), {'max_pages': 1})):
            self.assertEqual(self.client(fake, **kwargs).fetch(self.public).status, 'partial')

    def test_bad_response_does_not_look_clean(self):
        for item in (b'bad', [], {}, {'results': []}, {'results': [None]},
                     {'results': [{'vulns': 'not-a-list'}]},
                     page([{'id': '../escape', 'modified': STAMP}]), page(token=1),
                     page([{'id': 'TEST-1', 'modified': '2026-01-01T00:00:00+00:00'}]),
                     page([{'id': 'TEST-1', 'modified': '2026-13-01T00:00:00Z'}])):
            with self.subTest(item=item):
                self.assertEqual(self.client(FakeTransport(item)).fetch(self.public).status, 'partial')

    def test_same_advisory_with_two_revisions_inside_one_sweep(self):
        fake = FakeTransport(page([summary()], token='next'),
                             page([summary(modified='2026-05-05T00:00:00Z')]), detail())
        result = self.client(fake).fetch(self.public)
        self.assertEqual(result.status, 'partial')
        self.assertIn('candidate_changed_during_pagination', result.diagnostics)

    def test_corrupt_cached_detail_is_refetched(self):
        fake = FakeTransport(page([summary()]), detail(), page([summary()]), detail())
        client = self.client(fake)
        first = client.fetch(self.public)
        object_file = Path(self.tmp.name)/'objects'/f'{first.advisory_snapshots[0]}.json'
        object_file.write_text('{"format": 1}')  # 哈希不符，缓存不可信
        second = client.fetch(self.public)
        self.assertEqual(second.status, 'complete')
        self.assertNotEqual(second.advisory_snapshots[0], first.advisory_snapshots[0])
        self.assertEqual([call[0] for call in fake.calls].count('GET'), 2)

    def test_detail_mismatch_is_not_cached(self):
        for record in (detail('OTHER'), detail(modified='2026-03-01T00:00:00Z'),
                       summary(), dict(detail(), affected='bad')):
            result = self.client(FakeTransport(page([summary()]), record)).fetch(self.public)
            self.assertEqual(result.status, 'partial')
            self.assertIsNone(self.store.cached_detail('TEST-1', STAMP))

    def test_batch_microseconds_and_detail_nanoseconds_are_one_revision(self):
        batch = {'id': 'TEST-1', 'modified': '2026-01-01T00:00:00.123456Z'}
        fetched = dict(detail(), modified='2026-01-01T00:00:00.123456789Z')
        fake = FakeTransport(page([batch]), fetched, page([batch]))
        client = self.client(fake)
        first = client.fetch(self.public)
        self.assertEqual(first.status, 'complete')
        self.assertEqual(len(first.advisory_snapshots), 1)
        self.assertIsNotNone(self.store.cached_detail('TEST-1', '2026-01-01T00:00:00.123456Z'))
        calls = len(fake.calls)
        second = client.fetch(self.public)
        self.assertEqual(second.advisory_snapshots, first.advisory_snapshots)
        self.assertEqual(len(fake.calls) - calls, 1)  # 只有一次候选查询，详情走缓存

    def test_one_microsecond_later_is_a_new_revision(self):
        batch = {'id': 'TEST-1', 'modified': '2026-01-01T00:00:00.123456Z'}
        fetched = dict(detail(), modified='2026-01-01T00:00:00.123457000Z')
        result = self.client(FakeTransport(page([batch]), fetched)).fetch(self.public)
        self.assertEqual(result.status, 'partial')
        self.assertEqual(result.advisory_snapshots, ())
        self.assertIn('detail_metadata_changed', str(result.diagnostics))

    def test_invalid_limits_are_rejected_before_any_request(self):
        for kwargs in ({'timeout': 0}, {'timeout': 61}, {'attempts': 0}, {'attempts': 6},
                       {'max_pages': 0}, {'max_pages': 101},
                       {'max_candidates': 0}, {'max_candidates': 10001},
                       {'scope': ''}, {'scope': 'package-wide'}, {'scope': None}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.client(FakeTransport(), **kwargs)

    def test_retry_after_header_is_capped(self):
        delays = []
        failing = HTTPError('x', 503, 'x', {'Retry-After': '120'}, None)
        client = OsvClient(self.store, transport=FakeTransport(failing, page()), sleep=delays.append)
        self.assertEqual(client.fetch(self.public).status, 'complete')
        self.assertEqual(delays, [30])

    def test_5xx_exhaustion_is_partial_not_clean(self):
        fake = FakeTransport(*[HTTPError('x', 503, 'x', {}, None)] * 3)
        result = self.client(fake).fetch(self.public)
        self.assertEqual(result.status, 'partial')
        self.assertIn('request_retries_exhausted', result.diagnostics)
        self.assertEqual(len(fake.calls), 3)

    def test_diagnostics_name_the_failing_advisory(self):
        fake = FakeTransport(page([summary()]), HTTPError('x', 404, 'x', {}, None))
        result = self.client(fake).fetch(self.public)
        self.assertEqual(result.diagnostics, ('detail_TEST-1: http_404',))

    def test_invalid_manifests_are_rejected_not_partially_trusted(self):
        good = {'package': ['npm', 'demo'], 'status': 'complete',
                'advisory_snapshots': [], 'query_snapshots': [], 'diagnostics': []}
        cases = [
            b'{',
            dict(good, package=['npm']),
            dict(good, package=['npm', '']),
            dict(good, status='unknown'),
            dict(good, diagnostics='x'),
            dict(good, diagnostics=['boom']),
            dict(good, status='partial'),
            dict(good, advisory_snapshots=['0' * 64]),
            dict(good, scope='package-wide'),
            dict(good, scope=''),
            dict(good, notes='version_prefilter_rejected'),
            dict(good, notes=['made_up_note']),
            dict(good, scope='version', notes=['version_prefilter_rejected']),
        ]
        for case in cases:
            with self.subTest(case=case):
                raw = case if isinstance(case, bytes) else json.dumps(case).encode()
                key = self.store.put('sbom:osv-fetch-result/v1', raw)
                with self.assertRaises(SnapshotError):
                    load_result(self.store, key)
        with self.assertRaises(SnapshotError):
            load_result(self.store, self.store.put('other-source', b'{}'))

    def test_pypi_name_is_canonicalised_in_the_package_key(self):
        fake = FakeTransport(page())
        result = self.client(fake).fetch(Component(Ecosystem.PYPI, 'PyYAML', '5.4', Source.PUBLIC))
        self.assertEqual(result.package, ('PyPI', 'pyyaml'))
        self.assertEqual(result.scope, 'version')
        self.assertEqual(fake.calls[0][2]['queries'][0]['package']['name'], 'pyyaml')
        self.assertEqual(fake.calls[0][2]['queries'][0]['version'], '5.4')

    def test_query_payload_carries_no_unsupported_page_size(self):
        fake = FakeTransport(page())
        self.client(fake).fetch(self.public)
        self.assertEqual(set(fake.calls[0][2]['queries'][0]), {'package', 'version'})

    def test_version_scope_is_opt_in_per_call_not_per_server(self):
        fake = FakeTransport(page())
        result = self.client(fake, scope='package').fetch(self.public)
        self.assertNotIn('version', fake.calls[0][2]['queries'][0])
        self.assertEqual((result.scope, result.notes, result.upstream_filtered), ('package', (), False))

    def test_unparsable_version_keeps_the_wide_sweep_and_says_so(self):
        for version in ('git+https://example.invalid/repo#abc', '1.2.3.4', 'latest'):
            with self.subTest(version=version):
                fake = FakeTransport(page())
                result = self.client(fake).fetch(Component(Ecosystem.NPM, 'demo', version, Source.PUBLIC))
                self.assertNotIn('version', fake.calls[0][2]['queries'][0])
                self.assertEqual((result.scope, result.notes), ('package', ('version_prefilter_unavailable',)))
                self.assertEqual(result.status, 'complete')  # 变宽不是不完整

    def test_version_rejected_by_upstream_retries_once_wider(self):
        fake = FakeTransport(HTTPError('x', 400, 'x', {}, None), page([summary()]), detail())
        result = self.client(fake).fetch(self.public)
        self.assertEqual(result.status, 'complete')
        self.assertEqual((result.scope, result.notes), ('package', ('version_prefilter_rejected',)))
        self.assertEqual(len(result.advisory_snapshots), 1)
        self.assertEqual([call[0] for call in fake.calls], ['POST', 'POST', 'GET'])
        self.assertNotIn('version', fake.calls[1][2]['queries'][0])

    def test_transport_failure_is_not_mistaken_for_a_rejection(self):
        fake = FakeTransport(*[TimeoutError()] * 3)
        result = self.client(fake).fetch(self.public)
        self.assertEqual((result.status, result.scope, result.notes), ('partial', 'version', ()))
        self.assertNotIn('version_prefilter_rejected', str(result.diagnostics))

    def test_pagination_failure_after_a_page_does_not_widen_scope(self):
        fake = FakeTransport(page([summary()], token='next'), HTTPError('x', 400, 'x', {}, None), detail())
        result = self.client(fake).fetch(self.public)
        self.assertEqual((result.status, result.scope), ('partial', 'version'))
        self.assertEqual(len(fake.calls), 3)  # 两页 + 一详情，未重跑整轮
        self.assertEqual(len(result.advisory_snapshots), 1)

    def test_candidate_cap_truncates_but_never_looks_complete(self):
        fake = FakeTransport(page([summary(), summary('TEST-2')]), detail())
        result = self.client(fake, max_candidates=1).fetch(self.public)
        self.assertEqual(result.status, 'partial')
        self.assertIn('candidate_limit_reached', result.diagnostics)
        self.assertEqual(len(result.advisory_snapshots), 1)

    def test_cache_index_pointing_at_an_unusable_payload_is_not_trusted(self):
        fake = FakeTransport(page([summary()]), detail(), page([summary()]), detail())
        client = self.client(fake)
        first = client.fetch(self.public)
        # 索引文件可被写坏：指向一份格式合法但不是完整公告的快照
        unusable = self.store.put('sbom:advisory/v1', json.dumps(summary()).encode())
        self.store.cache_detail('TEST-1', STAMP, unusable)
        second = client.fetch(self.public)
        self.assertEqual(second.status, 'complete')
        self.assertNotEqual(second.advisory_snapshots[0], first.advisory_snapshots[0])

    def test_offline_result_roundtrip_and_tamper(self):
        from sbom_scanner.judge.ranges import judge
        fake = FakeTransport(page([summary()]), detail())
        result = self.client(fake).fetch(self.public)
        self.assertEqual((result.scope, result.upstream_filtered), ('version', True))
        key = save_result(self.store, result)
        loaded = load_result(self.store, key)
        self.assertEqual(loaded, result)
        self.assertEqual(loaded.scope, 'version')
        before = judge(self.public, detail())
        after = judge(self.public, json.loads(self.store.get(loaded.advisory_snapshots[0]).raw))
        self.assertEqual(before, after)
        (Path(self.tmp.name)/'objects'/f'{loaded.advisory_snapshots[0]}.json').write_text('{}')
        with self.assertRaises(SnapshotError):
            load_result(self.store, key)

    def test_notes_survive_the_manifest_that_broadened_the_sweep(self):
        fake = FakeTransport(page(), page([summary()]), detail())
        result = self.client(fake).fetch(Component(Ecosystem.NPM, 'demo', 'latest', Source.PUBLIC))
        self.assertEqual(result.notes, ('version_prefilter_unavailable',))
        loaded = load_result(self.store, save_result(self.store, result))
        self.assertEqual(loaded, result)
        self.assertFalse(loaded.upstream_filtered)

    def test_manifest_without_scope_is_read_as_a_package_sweep(self):
        result = self.client(FakeTransport(page())).fetch(self.public)
        payload = json.loads(self.store.get(save_result(self.store, result)).raw)
        for field in ('scope', 'notes'):
            payload.pop(field)
        legacy = load_result(self.store, self.store.put('sbom:osv-fetch-result/v1', json.dumps(payload).encode()))
        self.assertEqual((legacy.scope, legacy.notes), ('package', ()))


class BatchTests(unittest.TestCase):
    """`fetch_many` sends one request per batch and keeps positions stable."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = SnapshotStore(Path(self.tmp.name))

    def client(self, fake, **kwargs):
        return OsvClient(self.store, transport=fake, sleep=lambda _: None, **kwargs)

    def components(self, *pairs, source=Source.PUBLIC):
        return tuple(Component(Ecosystem.NPM, name, version, source) for name, version in pairs)

    def test_one_request_covers_many_components(self):
        advisories = {'a': ['TEST-1'], 'b': [], 'c': ['TEST-2']}
        fake = RoutingTransport(vulns=advisories.__getitem__)
        items = self.components(('a', '1.0.0'), ('b', '2.0.0'), ('c', '3.0.0'))
        results = self.client(fake, workers=2).fetch_many(items)
        self.assertEqual([r.package for r in results], [('npm', 'a'), ('npm', 'b'), ('npm', 'c')])
        self.assertEqual([r.status for r in results], ['complete'] * 3)
        ids = [[json.loads(self.store.get(key).raw)['id'] for key in r.advisory_snapshots]
               for r in results]
        self.assertEqual(ids, [['TEST-1'], [], ['TEST-2']])
        posts = [call for call in fake.calls if call[0] == 'POST']
        self.assertEqual(len(posts), 1)
        queries = posts[0][2]['queries']
        self.assertEqual([q['package']['name'] for q in queries], ['a', 'b', 'c'])
        self.assertEqual([q['version'] for q in queries], ['1.0.0', '2.0.0', '3.0.0'])
        self.assertEqual([r.scope for r in results], ['version'] * 3)

    def test_identical_components_share_one_query_and_one_detail(self):
        fake = FakeTransport(batch([summary()]), detail())
        items = self.components(('demo', '1.0.0'), ('demo', '1.0.0'), ('demo', '1.0.0'))
        results = self.client(fake).fetch_many(items)
        self.assertEqual(len(fake.calls[0][2]['queries']), 1)
        self.assertEqual([call[0] for call in fake.calls], ['POST', 'GET'])
        self.assertEqual(results[0], results[2])

    def test_batch_size_splits_the_queries(self):
        items = self.components(*[(f'p{i}', '1.0.0') for i in range(5)])
        fake = FakeTransport(*[batch([], []) for _ in range(2)], batch([]))
        results = self.client(fake, batch_size=2).fetch_many(items)
        sizes = [len(call[2]['queries']) for call in fake.calls if call[0] == 'POST']
        self.assertEqual(sizes, [2, 2, 1])
        self.assertEqual(len(results), 5)
        self.assertTrue(all(r.status == 'complete' and r.advisory_snapshots == () for r in results))

    def test_blocked_components_take_no_place_in_the_batch(self):
        fake = FakeTransport(batch([], []))
        items = (Component(Ecosystem.NPM, 'a', '1.0.0', Source.PUBLIC),
                 Component(Ecosystem.NPM, 'secret', '1.0.0', Source.PRIVATE),
                 Component(Ecosystem.NPM, 'c', '1.0.0', Source.PUBLIC))
        results = self.client(fake).fetch_many(items)
        self.assertEqual([r.status for r in results], ['complete', 'blocked', 'complete'])
        self.assertEqual([q['package']['name'] for q in fake.calls[0][2]['queries']], ['a', 'c'])
        self.assertEqual(len(fake.calls), 1)

    def test_one_poisoned_query_is_bisected_out_of_the_batch(self):
        transport = RoutingTransport(reject=lambda payload: any(
            q['package']['name'] == 'bad' and 'version' in q for q in payload['queries']),
            vulns=lambda name: ['TEST-1'] if name == 'good2' else [])
        items = self.components(('good1', '1.0.0'), ('good2', '1.0.0'),
                                 ('bad', '1.0.0'), ('good3', '1.0.0'))
        results = self.client(transport).fetch_many(items)
        self.assertEqual([r.status for r in results], ['complete'] * 4)
        self.assertEqual(results[2].scope, 'package')
        self.assertEqual(results[2].notes, ('version_prefilter_rejected',))
        self.assertEqual(len(results[1].advisory_snapshots), 1)
        # 被拒的那条最终按包重取，其余三条仍是版本查询；二分只多花 log2(N) 次
        widened = [q for q in transport.posted_queries() if q['package']['name'] == 'bad']
        self.assertTrue(all('version' in q for q in widened[:-1]))
        self.assertNotIn('version', widened[-1])
        self.assertEqual(len(widened), 4)  # 4→2→1 三次定位，再一次放宽

    def test_unmappable_result_count_fails_the_batch_it_belongs_to(self):
        fake = FakeTransport(batch([]))
        items = self.components(('a', '1.0.0'), ('b', '1.0.0'))
        results = self.client(fake).fetch_many(items)
        self.assertEqual([r.status for r in results], ['partial', 'partial'])
        self.assertIn('invalid_query_results', results[1].diagnostics)

    def test_pagination_token_applies_only_to_its_own_query(self):
        fake = FakeTransport(batch({'vulns': [], 'next_page_token': 't1'}, []),
                             batch([]), detail())
        items = self.components(('a', '1.0.0'), ('b', '1.0.0'))
        self.client(fake).fetch_many(items)
        posts = [call for call in fake.calls if call[0] == 'POST']
        self.assertEqual(len(posts[1][2]['queries']), 1)
        self.assertEqual(posts[1][2]['queries'][0]['package']['name'], 'a')
        self.assertEqual(posts[1][2]['queries'][0]['page_token'], 't1')

    def test_one_advisory_shared_by_two_packages_is_detailed_once(self):
        fake = FakeTransport(batch([summary()], [summary()]), detail())
        results = self.client(fake).fetch_many(self.components(('a', '1.0.0'), ('b', '1.0.0')))
        self.assertEqual([call[0] for call in fake.calls], ['POST', 'GET'])
        self.assertEqual(results[0].advisory_snapshots, results[1].advisory_snapshots)

    def test_one_unreadable_candidate_does_not_sink_its_neighbours(self):
        fake = FakeTransport(batch([{'id': '../escape', 'modified': STAMP}], [summary('TEST-2')]),
                             detail('TEST-2'))
        results = self.client(fake).fetch_many(self.components(('a', '1.0.0'), ('b', '1.0.0')))
        self.assertEqual([r.status for r in results], ['partial', 'complete'])
        self.assertIn('invalid_advisory_id', results[0].diagnostics)
        self.assertEqual(results[0].advisory_snapshots, ())

    def test_empty_input_costs_nothing(self):
        fake = FakeTransport()
        self.assertEqual(self.client(fake).fetch_many(()), ())
        self.assertEqual(fake.calls, [])


class ConcurrencyTests(unittest.TestCase):
    """Detail fetches overlap, stay ordered, and fail per advisory."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = SnapshotStore(Path(self.tmp.name))

    def client(self, fake, **kwargs):
        return OsvClient(self.store, transport=fake, sleep=lambda _: None, **kwargs)

    def component(self):
        return Component(Ecosystem.NPM, 'demo', '1.0.0', Source.PUBLIC)

    def ids_of(self, result):
        return [json.loads(self.store.get(key).raw)['id'] for key in result.advisory_snapshots]

    def test_detail_requests_really_overlap(self):
        probe = ProbedTransport(['TEST-1', 'TEST-2'])
        result = self.client(probe, workers=2).fetch(self.component())
        self.assertEqual(result.status, 'complete')
        self.assertEqual(len(result.advisory_snapshots), 2)
        self.assertEqual(probe.peak, 2)

    def test_one_worker_is_still_the_serial_path(self):
        probe = ProbedTransport(['TEST-1', 'TEST-2'])
        result = self.client(probe, workers=1).fetch(self.component())
        self.assertEqual(len(result.advisory_snapshots), 2)
        self.assertEqual(probe.peak, 1)

    def test_order_follows_advisory_id_not_completion(self):
        transport = ScriptedDetailTransport(['TEST-1', 'TEST-2'], delays={'TEST-1': 0.2})
        result = self.client(transport, workers=2).fetch(self.component())
        self.assertEqual(self.ids_of(result), ['TEST-1', 'TEST-2'])

    def test_one_failing_detail_does_not_stop_the_rest(self):
        advisories = [f'TEST-{index}' for index in range(12)]
        transport = ScriptedDetailTransport(advisories, failing={'TEST-7'})
        result = self.client(transport, workers=4).fetch(self.component())
        self.assertEqual(result.status, 'partial')
        self.assertEqual(len(result.advisory_snapshots), 11)
        self.assertEqual(result.diagnostics, ('detail_TEST-7: http_404',))
        self.assertNotIn('TEST-7', self.ids_of(result))

    def test_throttle_window_is_shared_by_every_waiter(self):
        clock, slept = FakeClock(), []
        # 两个 worker 同时醒来时看到的是同一段窗口：记录型 sleep 不推进时钟
        gate = _Throttle(clock, slept.append)
        gate.wait()
        self.assertEqual(slept, [])
        gate.penalize(2)
        gate.wait()
        gate.wait()
        self.assertEqual(slept, [2.0, 2.0])
        clock.now += 5
        gate.wait()
        self.assertEqual(slept, [2.0, 2.0])

    def test_429_pauses_through_the_shared_gate(self):
        clock = FakeClock()
        fake = FakeTransport(HTTPError('x', 429, 'x', {'Retry-After': '5'}, None),
                             batch([summary()]), detail())
        client = OsvClient(self.store, transport=fake, sleep=clock.sleep, clock=clock)
        self.assertEqual(client.fetch(self.component()).status, 'complete')
        self.assertEqual(clock.slept, [5])

    def test_429_without_retry_after_still_pauses(self):
        clock = FakeClock()
        fake = FakeTransport(HTTPError('x', 429, 'x', {}, None), batch([]), batch([]))
        client = OsvClient(self.store, transport=fake, sleep=clock.sleep, clock=clock)
        self.assertEqual(client.fetch(self.component()).status, 'complete')
        self.assertEqual(clock.slept, [1])

    def test_unbounded_worker_counts_are_rejected(self):
        for workers in (0, 33):
            with self.subTest(workers=workers), self.assertRaises(ValueError):
                self.client(FakeTransport(), workers=workers)
