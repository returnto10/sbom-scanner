"""D1 storage: numbered migrations, immutable rows, idempotent submits.

Two kinds of tests live here. The unit ones need no database and always run.
The database ones run only when ``SBOM_TEST_DSN`` points at a reachable
PostgreSQL; they create and drop their own schema, so they never touch data a
developer already has in the default schema.
"""

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from sbom_scanner import storage

DSN = os.environ.get('SBOM_TEST_DSN')


def driver_available() -> bool:
    return storage.HAS_DRIVER


def database_available() -> bool:
    if not driver_available() or not DSN:
        return False
    return storage.Storage(DSN).health()


if DSN and not database_available():
    raise RuntimeError('SBOM_TEST_DSN was set but PostgreSQL or its driver is unavailable')


NEEDS_DATABASE = unittest.skipUnless(DSN,
                                     'set SBOM_TEST_DSN to a reachable PostgreSQL to run these')


class FakeReport:
    """Just enough of ScanReport for storage: payload() is the only contract."""

    def __init__(self, scan_id: str, *, affected: int = 1, coverage: str = 'complete',
                 name: str = 'package-lock.json', scope: str = 'version',
                 digest: str | None = None) -> None:
        self._payload = {
            'scan': {'id': scan_id, 'verdict_digest': digest or hashlib.sha256(scan_id.encode()).hexdigest(),
                     'mode': 'online', 'config': {'scope': scope}},
            'input': {'name': name, 'sha256': hashlib.sha256(name.encode()).hexdigest(),
                      'bytes': len(name)},
            'coverage': {'status': coverage},
            'summary': {'components': 3, 'affected': affected, 'unknown': 0},
            'findings': [],
        }

    def payload(self) -> dict:
        return dict(self._payload)


def scan_id(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


def temp_schema_dsn(base: str, name: str) -> str:
    joiner = '&' if '?' in base else '?'
    return f'{base}{joiner}options=-csearch_path%3D{name}'


class MigrationUnitTests(unittest.TestCase):
    def test_files_are_ordered_and_versions_unique(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / '0002_second.sql').write_text('select 2;', encoding='utf-8')
            (root / '0001_first.sql').write_text('select 1;', encoding='utf-8')
            (root / 'notes.md').write_text('ignored', encoding='utf-8')
            files = storage.migration_files(root)
            self.assertEqual([p.name for p in files], ['0001_first.sql', '0002_second.sql'])

    def test_duplicate_version_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / '0001_a.sql').write_text('select 1;', encoding='utf-8')
            (root / '0001_b.sql').write_text('select 1;', encoding='utf-8')
            with self.assertRaises(storage.StorageError) as caught:
                storage.migration_files(root)
            self.assertEqual(caught.exception.code, 'migration_version_duplicate')

    def test_missing_directory_is_a_stable_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(storage.StorageError) as caught:
                storage.migration_files(Path(tmp))
            self.assertEqual(caught.exception.code, 'migrations_missing')

    def test_absent_directory_is_the_same_code(self):
        with self.assertRaises(storage.StorageError) as caught:
            storage.migration_files(Path('does-not-exist-migrations'))
        self.assertEqual(caught.exception.code, 'migrations_missing')

    def test_connection_codes_are_classified_not_echoed(self):
        self.assertEqual(storage._connection_code(Exception('database "sbom" does not exist')),
                         'database_missing')
        self.assertEqual(storage._connection_code(Exception('password authentication failed')), 
                         'database_auth_failed')
        self.assertEqual(storage._connection_code(Exception('Connection refused')), 'database_unreachable')
        self.assertEqual(storage._connection_code(Exception('something else')), 'database_unavailable')

    def test_missing_driver_is_reported_before_any_connection(self):
        with mock.patch.object(storage, 'HAS_DRIVER', False):
            with self.assertRaises(storage.StorageError) as caught:
                storage.Storage('postgresql://x/y')
        self.assertEqual(caught.exception.code, 'driver_missing')

    def test_checksum_changes_with_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / '0001_x.sql'
            path.write_text('select 1;', encoding='utf-8')
            first = storage.checksum(path)
            path.write_text('select 2;', encoding='utf-8')
            self.assertNotEqual(first, storage.checksum(path))

    def test_migrations_dir_is_overridable_and_has_a_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {'SBOM_MIGRATIONS_DIR': tmp}):
                self.assertEqual(storage.default_migrations_dir(), Path(tmp))
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('SBOM_MIGRATIONS_DIR', None)
            found = storage.default_migrations_dir()
        self.assertTrue(found.is_dir())
        self.assertTrue(any(found.glob('0001_*.sql')))

    def test_dsn_prefers_explicit_env(self):
        self.assertEqual(storage.dsn_from_env({'SBOM_DSN': 'postgresql://x/y'}), 'postgresql://x/y')
        built = storage.dsn_from_env({'POSTGRES_USER': 'u', 'POSTGRES_PASSWORD': 'p',
                                      'POSTGRES_DB': 'd'})
        self.assertEqual(built, 'postgresql://u:p@127.0.0.1:5432/d')

    def test_exit_code_puts_coverage_before_findings(self):
        self.assertEqual(storage.exit_code_for({'coverage': {'status': 'partial'},
                                                'summary': {'affected': 5}}), 2)
        self.assertEqual(storage.exit_code_for({'coverage': {'status': 'complete'},
                                                'summary': {'affected': 1}}), 1)
        self.assertEqual(storage.exit_code_for({'coverage': {'status': 'complete'},
                                                'summary': {'affected': 0}}), 0)


@NEEDS_DATABASE
class StorageDatabaseTests(unittest.TestCase):
    """Each test owns a throwaway schema reached through search_path."""

    def setUp(self):
        self.base = DSN
        self.schema = 'test_' + os.urandom(6).hex()
        with closing(storage.psycopg.connect(self.base, autocommit=True)) as conn:
            conn.execute(f'create schema {self.schema}')
        self.dsn = temp_schema_dsn(self.base, self.schema)
        self.store = storage.Storage(self.dsn)

    def tearDown(self):
        with closing(storage.psycopg.connect(self.base, autocommit=True)) as conn:
            conn.execute(f'drop schema {self.schema} cascade')

    def test_empty_database_upgrade_is_ordered_and_repeatable(self):
        on_disk = [p.name[:4] for p in storage.migration_files(self.store.migrations_dir)]
        self.assertEqual(self.store.migrate(), on_disk)
        self.assertEqual(self.store.migrate(), [])

    def test_checksum_drift_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / 'migrations'
            shutil.copytree(storage.default_migrations_dir(), copy)
            drifting = storage.Storage(self.dsn, migrations_dir=copy)
            self.assertEqual(drifting.migrate(),
                             [p.name[:4] for p in storage.migration_files(copy)])
            target = copy / '0001_init.sql'
            target.write_text(target.read_text(encoding='utf-8') + '\n-- edited\n', encoding='utf-8')
            with self.assertRaises(storage.StorageError) as caught:
                drifting.migrate()
            self.assertEqual(caught.exception.code, 'migration_checksum_mismatch')

    def test_save_then_read_roundtrip(self):
        self.store.migrate()
        report = FakeReport(scan_id('a'), affected=2)
        self.assertEqual(self.store.save(report, html='<html>a</html>'), (report.payload()['scan']['id'], True))

        summary = self.store.get(report.payload()['scan']['id'])
        self.assertEqual(summary['status'], 'complete')
        self.assertEqual(summary['exit_code'], 1)
        self.assertEqual(summary['counts']['affected'], 2)
        self.assertEqual(summary['coverage'], 'complete')
        self.assertEqual(summary['input']['name'], 'package-lock.json')

        payload, html = self.store.report(report.payload()['scan']['id'])
        self.assertEqual(payload['summary']['affected'], 2)
        self.assertEqual(html, '<html>a</html>')

    def test_incomplete_coverage_maps_to_exit_code_two(self):
        self.store.migrate()
        report = FakeReport(scan_id('b'), coverage='partial')
        self.store.save(report)
        self.assertEqual(self.store.get(report.payload()['scan']['id'])['exit_code'], 2)

    def test_rows_are_immutable(self):
        self.store.migrate()
        report = FakeReport(scan_id('c'), affected=1)
        self.assertEqual(self.store.save(report), (report.payload()['scan']['id'], True))
        second = self.store.save(FakeReport(scan_id('c'), affected=9))
        self.assertEqual(second, (report.payload()['scan']['id'], False))
        self.assertEqual(self.store.get(report.payload()['scan']['id'])['counts']['affected'], 1)

    def test_idempotent_replay_returns_the_first_scan(self):
        self.store.migrate()
        first = FakeReport(scan_id('d'))
        key, body = 'key-1', hashlib.sha256(b'body-1').hexdigest()
        self.assertEqual(self.store.save(first, idempotency_key=key, request_sha256=body),
                         (first.payload()['scan']['id'], True))
        replay = self.store.save(FakeReport(scan_id('e')), idempotency_key=key, request_sha256=body)
        self.assertEqual(replay, (first.payload()['scan']['id'], False))
        self.assertEqual(self.store.lookup_key(key)['scan_id'], first.payload()['scan']['id'])

    def test_same_key_different_body_is_a_conflict(self):
        self.store.migrate()
        key = 'key-2'
        self.store.save(FakeReport(scan_id('f')), idempotency_key=key,
                        request_sha256=hashlib.sha256(b'body-1').hexdigest())
        with self.assertRaises(storage.StorageError) as caught:
            self.store.save(FakeReport(scan_id('g')), idempotency_key=key,
                            request_sha256=hashlib.sha256(b'body-2').hexdigest())
        self.assertEqual(caught.exception.code, 'idempotency_conflict')
        # the rejected scan must not have been stored either
        self.assertIsNone(self.store.get(FakeReport(scan_id('g')).payload()['scan']['id']))

    def test_unknown_rows_come_back_as_none(self):
        self.store.migrate()
        self.assertIsNone(self.store.get(scan_id('nope')))
        self.assertIsNone(self.store.report(scan_id('nope')))
        self.assertIsNone(self.store.lookup_key('never-used'))

    def test_html_download_requires_stored_html(self):
        self.store.migrate()
        report = FakeReport(scan_id('h'))
        self.store.save(report)
        self.assertIsNone(self.store.report(report.payload()['scan']['id'], 'html'))

    def test_database_errors_become_stable_codes(self):
        unreachable = storage.Storage('postgresql://sbom:sbom@127.0.0.1:1/sbom')
        with self.assertRaises(storage.StorageError) as caught:
            unreachable.get(scan_id('x'))
        self.assertIn(caught.exception.code, {'database_unreachable', 'database_unavailable'})

    def test_a_malformed_scan_id_reads_as_missing_instead_of_erroring(self):
        self.store.migrate()
        for bad in ('../../etc', 'not-a-uuid', '0' * 63, 'A' * 64):
            with self.subTest(bad=bad):
                self.assertIsNone(self.store.get(bad))
                self.assertIsNone(self.store.report(bad))

    def test_a_report_with_a_non_sha_id_is_refused_on_write(self):
        self.store.migrate()
        with self.assertRaises(storage.StorageError) as caught:
            self.store.save(FakeReport('not-a-sha256'))
        self.assertEqual(caught.exception.code, 'invalid_scan_id')

    def test_the_same_key_racing_twice_keeps_the_first_winner(self):
        self.store.migrate()
        first = FakeReport(scan_id('race'))
        digest = hashlib.sha256(b'race-body').hexdigest()
        self.store.save(first, idempotency_key='race-key', request_sha256=digest)
        again = self.store.save(FakeReport(scan_id('race')), idempotency_key='race-key',
                                request_sha256=digest)
        self.assertEqual(again, (first.payload()['scan']['id'], False))
        other = FakeReport(scan_id('other'))
        with self.assertRaises(storage.StorageError) as caught:
            self.store.save(other, idempotency_key='race-key',
                            request_sha256=hashlib.sha256(b'different').hexdigest())
        self.assertEqual(caught.exception.code, 'idempotency_conflict')


if __name__ == '__main__':
    unittest.main()
