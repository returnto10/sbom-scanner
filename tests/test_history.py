"""D3: one history, two sources — and one comparison for both entry points.

The assertions that matter:
  * a diff computed from a live report and a diff computed from its stored
    payload are the same document, so the API cannot explain a change
    differently from the CLI
  * an incomplete run stays incomplete through that round trip
  * ``--record`` writes an online run and refuses a reused one, because a
    reused report is not a scan that happened
  * both history sources export the same entry shape, so a consumer does not
    have to care where the rows came from
  * paging is keyset, not offset: rows inserted while paging neither duplicate
    nor disappear
"""

from contextlib import closing
import base64
import hashlib
import json
import os
import unittest
from unittest import mock

from sbom_scanner import baseline as bl, cli, storage
from sbom_scanner.scanner import TOOL
from test_api import StubStorage, stored_component, stored_payload
from test_cli import FakeOsv, LOCK, advisory
from test_incremental import Incremental, baseline_payload, component as payload_component
from test_storage import DSN, NEEDS_DATABASE, temp_schema_dsn

ENTRY_KEYS = {'scan_id', 'generated_at', 'mode', 'tool', 'coverage', 'scope', 'public',
              'input', 'manifest', 'store', 'counts'}


class ViewEquivalenceTests(Incremental):
    """The CLI compares a live report; the API compares two stored payloads."""

    def test_a_report_and_its_payload_produce_the_same_diff(self):
        report, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT')))
        previous = bl.baseline_from_payload(baseline_payload([]))
        live = bl.compare(previous, report)
        stored = bl.compare_views(previous, bl.baseline_from_payload(
            json.loads(json.dumps(report.payload()))))
        self.assertEqual(live.as_json(), stored.as_json())

    def test_an_incomplete_run_cannot_confirm_a_fix_after_a_round_trip(self):
        before = baseline_payload([payload_component(
            'npm:lodash@1.0.0', 'lodash', '1.0.0',
            [('GHSA-A', 'affected', 'matched_affected_data')])], public=('none', ()))
        after = stored_payload(
            hashlib.sha256(b'after').hexdigest(), coverage='partial',
            components=[stored_component('npm:lodash@1.0.0', 'lodash', '1.0.0',
                                         [('GHSA-A', 'not_affected', 'outside_affected_data')])])
        diff = bl.compare_views(bl.baseline_from_payload(before),
                                bl.baseline_from_payload(after))
        self.assertEqual([item.kind for item in diff.changes], ['fixed_unconfirmed'])
        self.assertEqual(diff.changes[0].detail, 'current_coverage_incomplete')

    def test_a_payload_that_is_not_a_scan_is_refused_by_both_paths(self):
        for payload in ({'schema': 'other/v1'}, {}, {'schema': 'sbom.scan/v1'}):
            with self.subTest(payload=payload):
                with self.assertRaises(bl.BaselineError) as caught:
                    bl.baseline_from_payload(payload)
                self.assertEqual(caught.exception.code, 'invalid_baseline')


class CliBridgeTests(Incremental):
    """The CLI side of the bridge; the database is a stub with the real rules."""

    def setUp(self):
        super().setUp()
        self.db = StubStorage()
        patcher = mock.patch.object(cli, 'Storage', lambda dsn: self.db)
        patcher.start()
        self.addCleanup(patcher.stop)
        # A developer with SBOM_DSN exported must not change what these assert.
        environment = mock.patch.dict(os.environ, {'SBOM_DSN': ''})
        environment.start()
        self.addCleanup(environment.stop)

    def test_record_writes_the_online_run_into_the_store(self):
        code, out, err = self.run_cli(self.scan_argv('--record', '--dsn', 'postgresql://x/y'),
                                      fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual((code, err), (cli.EXIT_FINDINGS, ''))
        self.assertEqual(len(self.db.rows), 1)
        sid = next(iter(self.db.rows))
        self.assertIn(f'scan {sid}', out)
        self.assertIn(f'/v1/scans/{sid}', out)
        self.assertEqual(self.db.rows[sid]['payload']['summary']['affected'], 1)

    def test_a_reused_run_is_not_stored_as_a_scan_that_did_not_happen(self):
        self.run_cli(self.scan_argv('--record', '--dsn', 'd'),
                     fake=FakeOsv(advisory('GHSA-AFFECT')))
        code, _, err = self.run_cli(self.scan_argv('--record', '--dsn', 'd',
                                                   '--reuse-within', '600'),
                                    fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual(code, cli.EXIT_FINDINGS)
        self.assertIn('not stored: report is not an online run', err)
        self.assertEqual(len(self.db.rows), 1)

    def test_a_storage_failure_warns_but_the_scan_still_reports(self):
        self.db.fail = 'save'
        code, out, err = self.run_cli(self.scan_argv('--record', '--dsn', 'd'),
                                      fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual(code, cli.EXIT_FINDINGS)
        self.assertIn('not stored: database_unreachable', err)
        self.assertIn('受影响', out)

    def test_a_stored_scan_can_serve_as_the_baseline(self):
        sid = hashlib.sha256(b'old-run').hexdigest()
        self.db.put(stored_payload(sid, components=[], input_sha=self.file_sha()))
        code, out, err = self.run_cli(self.scan_argv('--baseline-scan', sid, '--dsn', 'd'),
                                      fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual((code, err), (cli.EXIT_FINDINGS, ''))
        self.assertIn(f'基线   {sid[:12]}', out)
        self.assertIn('新增受影响 1', out)

    def test_an_unknown_baseline_scan_is_an_input_error(self):
        code, _, err = self.run_cli(self.scan_argv('--baseline-scan', '0' * 64, '--dsn', 'd'),
                                    clients='forbidden')
        self.assertEqual(code, cli.EXIT_INPUT)
        self.assertIn('unknown_baseline_scan', err)

    def test_sbom_dsn_from_the_environment_is_enough(self):
        with mock.patch.dict(os.environ, {'SBOM_DSN': 'postgresql://env/db'}):
            code, out, err = self.run_cli(self.scan_argv('--record'),
                                          fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual((code, err), (cli.EXIT_FINDINGS, ''))
        self.assertIn('入库   scan ', out)
        self.assertEqual(len(self.db.rows), 1)

    def test_the_arguments_are_validated_before_any_work(self):
        cases = [
            (self.scan_argv('--baseline-scan', '0' * 64), '--dsn'),
            (self.scan_argv('--record'), '--dsn'),
            (self.scan_argv('--dsn', 'd'), '--dsn'),
            (self.scan_argv('--baseline', 'x.json', '--baseline-scan', '0' * 64, '--dsn', 'd'),
             'mutually exclusive'),
            (['history', '--dsn', 'd', '--history-dir', str(self.history)], 'mutually exclusive'),
            (['history', '--dsn', 'd', '--limit', '201'], '--limit'),
            (['history', '--limit', '0'], '--limit'),
        ]
        for argv, needle in cases:
            with self.subTest(argv=argv):
                code, _, err = self.run_cli(argv, clients='forbidden')
                self.assertEqual(code, cli.EXIT_INPUT)
                self.assertIn(needle, err)

    def test_history_for_a_lockfile_only_lists_that_input(self):
        self.run_cli(self.scan_argv(), fake=FakeOsv(advisory('GHSA-AFFECT')))
        other = self.root / 'other.txt'
        other.write_text('requests==2.31.0\n', encoding='utf-8')
        self.run_cli(['scan', str(other), '--store', str(self.store_path), '--public'],
                     fake=FakeOsv())
        code, out, err = self.run_cli(['history', '--for', str(self.lock),
                                       '--history-dir', str(self.history)])
        self.assertEqual((code, err), (cli.EXIT_CLEAN, ''))
        self.assertIn(LOCK, out)
        self.assertNotIn('other.txt', out)
        self.assertIn('1', out)

    def test_history_reads_the_store_and_exports_the_same_entry_shape(self):
        report, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.record(report)
        sid = self.db.put(stored_payload(hashlib.sha256(b'stored').hexdigest(),
                                         input_sha=self.file_sha()))
        file_json, store_json = self.root / 'files.json', self.root / 'store.json'
        self.run_cli(['history', '--history-dir', str(self.history), '--json', str(file_json)])
        code, out, err = self.run_cli(['history', '--dsn', 'd', '--json', str(store_json)])
        self.assertEqual((code, err), (cli.EXIT_CLEAN, ''))
        self.assertIn(sid[:12], out)

        stored_body = json.loads(store_json.read_text(encoding='utf-8'))
        file_body = json.loads(file_json.read_text(encoding='utf-8'))
        self.assertEqual(stored_body['source'], 'postgres')
        self.assertEqual(file_body['source'], 'files')
        self.assertEqual(set(stored_body['entries'][0]), ENTRY_KEYS)
        self.assertEqual(set(file_body['entries'][0]), ENTRY_KEYS)
        self.assertEqual(stored_body['entries'][0]['scan_id'], sid)

    def test_history_says_when_a_page_is_not_the_whole_story(self):
        for index in range(3):
            self.db.put(stored_payload(hashlib.sha256(f'p{index}'.encode()).hexdigest(),
                                       input_sha=self.file_sha()),
                        created_at=f'2026-12-13T00:00:0{index}Z')
        out_path = self.root / 'page.json'
        code, out, _ = self.run_cli(['history', '--dsn', 'd', '--limit', '2',
                                     '--json', str(out_path)])
        self.assertEqual(code, cli.EXIT_CLEAN)
        self.assertIn('还有更早的记录', out)
        self.assertIsNotNone(json.loads(out_path.read_text(encoding='utf-8'))['next_cursor'])

    def test_history_for_narrows_the_store_too(self):
        mine = self.db.put(stored_payload(hashlib.sha256(b'mine').hexdigest(),
                                          input_sha=self.file_sha()))
        self.db.put(stored_payload(hashlib.sha256(b'other').hexdigest(), input_sha='f' * 64))
        code, out, err = self.run_cli(['history', '--dsn', 'd', '--for', str(self.lock)])
        self.assertEqual((code, err), (cli.EXIT_CLEAN, ''))
        rows = [line for line in out.splitlines() if line[:4].isdigit()]
        self.assertEqual(len(rows), 1)
        self.assertIn(mine[:12], rows[0])

    def test_history_for_a_missing_lockfile_is_an_input_error(self):
        code, _, err = self.run_cli(['history', '--dsn', 'd',
                                     '--for', str(self.root / 'absent.json')])
        self.assertEqual(code, cli.EXIT_INPUT)
        self.assertIn('cannot read input', err)

    def test_an_unreachable_store_is_an_input_error_not_a_crash(self):
        self.db.fail = 'list'
        code, _, err = self.run_cli(['history', '--dsn', 'd'])
        self.assertEqual(code, cli.EXIT_INPUT)
        self.assertIn('database_unreachable', err)


class StoredReport:
    """The only contract storage.save needs: payload()."""

    def __init__(self, payload: dict) -> None:
        self._payload = payload

    def payload(self) -> dict:
        return self._payload


@NEEDS_DATABASE
class StoredHistoryDatabaseTests(unittest.TestCase):
    """Each test owns a throwaway schema reached through search_path."""

    def setUp(self):
        self.base = DSN
        self.schema = 'test_' + os.urandom(6).hex()
        with closing(storage.psycopg.connect(self.base, autocommit=True)) as conn:
            conn.execute(f'create schema {self.schema}')
        self.dsn = temp_schema_dsn(self.base, self.schema)
        self.store = storage.Storage(self.dsn)
        self.store.migrate()

    def tearDown(self):
        with closing(storage.psycopg.connect(self.base, autocommit=True)) as conn:
            conn.execute(f'drop schema {self.schema} cascade')

    def insert(self, seed, *, created_at=None, **fields):
        sid = hashlib.sha256(seed.encode()).hexdigest()
        self.store.save(StoredReport(stored_payload(sid, **fields)))
        if created_at:
            with closing(storage.psycopg.connect(self.dsn, autocommit=True)) as conn:
                conn.execute('update scans set created_at = %s where id = %s', (created_at, sid))
        return sid

    def test_the_history_indexes_are_part_of_the_schema(self):
        with closing(storage.psycopg.connect(self.dsn)) as conn:
            names = {row[0] for row in conn.execute(
                "select indexname from pg_indexes where schemaname = current_schema()")}
        self.assertIn('scans_history_idx', names)
        self.assertIn('scans_input_history_idx', names)

    def test_an_empty_history_is_an_empty_page_not_an_error(self):
        page = self.store.list_scans()
        self.assertEqual(page, {'scans': [], 'next_cursor': None, 'limit': 20})

    def test_paging_neither_repeats_nor_skips_a_row(self):
        stored = [self.insert(f'row-{index}', created_at=f'2026-12-13T00:00:0{index}Z')
                  for index in range(5)]
        seen, cursor, pages = [], None, 0
        while True:
            page = self.store.list_scans(limit=2, cursor=cursor)
            pages += 1
            seen.extend(row['id'] for row in page['scans'])
            cursor = page['next_cursor']
            if cursor is None or pages > 5:
                break
        self.assertEqual(seen, list(reversed(stored)))
        self.assertEqual(len(set(seen)), len(stored))
        self.assertEqual(pages, 3)

    def test_a_row_inserted_between_pages_does_not_shift_the_page(self):
        older = [self.insert(f'old-{index}', created_at=f'2026-12-13T00:00:0{index}Z')
                 for index in range(3)]
        first = self.store.list_scans(limit=2)
        self.insert('brand-new', created_at='2026-12-13T00:00:09Z')
        second = self.store.list_scans(limit=2, cursor=first['next_cursor'])
        # The new row is newer than the cursor, so it cannot appear on page two.
        self.assertEqual([row['id'] for row in first['scans']], older[::-1][:2])
        self.assertEqual([row['id'] for row in second['scans']], [older[0]])

    def test_filters_select_the_page_and_are_not_applied_by_the_caller(self):
        mine = 'b' * 64
        self.insert('mine', created_at='2026-12-13T00:00:01Z', input_sha=mine)
        self.insert('other', created_at='2026-12-13T00:00:02Z', input_sha='c' * 64)
        self.insert('partial', created_at='2026-12-13T00:00:03Z', input_sha=mine,
                    coverage='partial')
        same_input = self.store.list_scans(input_sha256=mine)
        self.assertEqual({row['input']['sha256'] for row in same_input['scans']}, {mine})
        complete = self.store.list_scans(status='complete')
        self.assertEqual(len(complete['scans']), 2)
        partial = self.store.list_scans(status='incomplete')
        self.assertEqual([row['coverage'] for row in partial['scans']], ['partial'])

    def test_a_listed_row_carries_what_a_history_file_carries(self):
        sid = self.insert('full', input_sha='d' * 64)
        row = self.store.list_scans()['scans'][0]
        self.assertEqual(row['id'], sid)
        self.assertEqual(row['input'], {'name': LOCK, 'sha256': 'd' * 64, 'bytes': 32})
        self.assertEqual(row['tool'], TOOL)
        self.assertEqual(row['manifest'], 'd' * 64)
        self.assertEqual(row['store'], 'data/osv-cache')
        self.assertEqual(row['public'], {'mode': 'none', 'packages': []})
        self.assertEqual(row['generated_at'], '2026-12-13T00:00:00Z')

    def test_previous_scan_is_the_nearest_earlier_run_of_the_same_input(self):
        self.insert('earlier', created_at='2026-12-13T00:00:01Z', input_sha='e' * 64)
        nearest = self.insert('nearer', created_at='2026-12-13T00:00:02Z', input_sha='e' * 64)
        latest = self.insert('latest', created_at='2026-12-13T00:00:03Z', input_sha='e' * 64)
        self.assertEqual(self.store.previous_scan(latest), nearest)
        self.assertEqual(self.store.previous_scan(nearest), hashlib.sha256(b'earlier').hexdigest())
        self.assertIsNone(self.store.previous_scan(hashlib.sha256(b'earlier').hexdigest()))

    def test_a_different_input_is_never_a_default_baseline(self):
        self.insert('stranger', created_at='2026-12-13T00:00:01Z', input_sha='f' * 64)
        latest = self.insert('mine', created_at='2026-12-13T00:00:02Z', input_sha='e' * 64)
        self.assertIsNone(self.store.previous_scan(latest))

    def test_a_timestamp_tie_is_broken_by_the_id_not_by_a_guess(self):
        # Same created_at, different ids: the ordering still has to be total.
        first = self.insert('tie-1', created_at='2026-12-13T00:00:01Z', input_sha='e' * 64)
        second = self.insert('tie-2', created_at='2026-12-13T00:00:01Z', input_sha='e' * 64)
        newer, older = sorted([first, second], reverse=True)
        self.assertEqual(self.store.previous_scan(newer), older)
        page = self.store.list_scans()
        self.assertEqual([row['id'] for row in page['scans']], [newer, older])

    def test_previous_scan_of_an_unknown_scan_is_none(self):
        self.assertIsNone(self.store.previous_scan('0' * 64))
        self.assertIsNone(self.store.previous_scan('not-a-hash'))

    def test_bad_parameters_are_stable_codes(self):
        cases = [
            (dict(limit=0), 'invalid_limit'), (dict(limit=storage.MAX_PAGE + 1), 'invalid_limit'),
            (dict(cursor='nonsense'), 'invalid_cursor'), (dict(status='bogus'), 'invalid_status'),
            (dict(mode='bogus'), 'invalid_mode'), (dict(scope='bogus'), 'invalid_scope'),
            (dict(input_sha256='zz'), 'invalid_input_sha256'),
        ]
        for kwargs, code in cases:
            with self.subTest(kwargs=kwargs), self.assertRaises(storage.StorageError) as caught:
                self.store.list_scans(**kwargs)
            self.assertEqual(caught.exception.code, code)

    def test_a_cursor_is_an_opaque_round_trip(self):
        older = self.insert('cursor-1', created_at='2026-12-13T00:00:01Z')
        newer = self.insert('cursor-2', created_at='2026-12-13T00:00:02Z')
        page = self.store.list_scans(limit=1)
        self.assertEqual([row['id'] for row in page['scans']], [newer])
        moment, last = storage.decode_cursor(page['next_cursor'])
        self.assertEqual(last, newer)
        self.assertTrue(moment)
        rest = self.store.list_scans(limit=1, cursor=page['next_cursor'])
        self.assertEqual([row['id'] for row in rest['scans']], [older])

    def test_a_cursor_that_decodes_but_makes_no_sense_is_refused(self):
        def cursor(body) -> str:
            raw = json.dumps(body).encode()
            return base64.urlsafe_b64encode(raw).decode().rstrip('=')

        cases = [cursor({'t': 1, 'i': 'a' * 64}),        # wrong type
                 cursor({'t': 'not-a-time', 'i': 'a' * 64}),  # unparseable moment
                 cursor({'t': '2026-12-13T00:00:01Z', 'i': 'zz'}),  # not a scan id
                 cursor({'t': '2026-12-13T00:00:01Z'})]  # missing id
        for value in cases:
            with self.subTest(cursor=value), self.assertRaises(storage.StorageError) as caught:
                storage.decode_cursor(value)
            self.assertEqual(caught.exception.code, 'invalid_cursor')

    def test_payload_reads_the_stored_document(self):
        sid = self.insert('payload')
        self.assertEqual(self.store.payload(sid)['summary']['components'], 0)
        self.assertIsNone(self.store.payload('0' * 64))


if __name__ == '__main__':
    unittest.main()
