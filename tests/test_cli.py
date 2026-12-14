"""B5: scan pipeline, report formats, replay and the exit-code contract."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest import mock
from urllib.error import HTTPError

from sbom_scanner import cli, scanner
from sbom_scanner.models import Coverage, Verdict
from sbom_scanner.scanner import (
    MANIFEST_SOURCE, PublicPolicy, ScanConfig, ScanError, ScanReport, load_manifest,
    read_lockfile, replay_input, scan_input,
)
from sbom_scanner.vulndb.osv import FetchResult, OsvClient, save_result
from sbom_scanner.vulndb.snapshot import SnapshotStore

STAMP = '2026-01-01T00:00:00Z'
LOCK = 'package-lock.json'


def advisory(advisory_id, *, package='lodash', ecosystem='npm', introduced='0',
             fixed='4.17.21', withdrawn=None):
    entry = {'package': {'ecosystem': ecosystem, 'name': package},
             'ranges': [{'type': 'SEMVER', 'events': [{'introduced': introduced}, {'fixed': fixed}]}]}
    body = {'id': advisory_id, 'modified': STAMP, 'affected': [entry]}
    if withdrawn:
        # Withdrawn advisories still list their ranges; the judge refuses them.
        body['withdrawn'] = withdrawn
    return body


class FakeOsv:
    """Answers from the advisory set, not from call order."""

    def __init__(self, *advisories, missing=()):
        self.advisories = {item['id']: item for item in advisories}
        self.missing = set(missing)
        self.calls = []

    def _package(self, item):
        entries = item.get('affected') or []
        return entries[0]['package']['name'] if entries else None

    def __call__(self, method, path, payload, timeout):
        self.calls.append((method, path, payload))
        if method == 'GET':
            advisory_id = path.rsplit('/', 1)[-1]
            if advisory_id in self.missing:
                raise HTTPError(path, 404, 'not found', {}, None)
            return json.dumps(self.advisories[advisory_id]).encode()
        if path != '/v1/querybatch':
            raise AssertionError(f'unexpected path {path}')
        results = []
        for query in payload['queries']:
            name = query['package']['name']
            ids = [item for item, body in self.advisories.items() if self._package(body) == name]
            results.append({'vulns': [{'id': item, 'modified': STAMP} for item in ids]})
        return json.dumps({'results': results}).encode()


def lockfile(root_deps, packages):
    document = {'name': 'demo', 'lockfileVersion': 3,
                'packages': {'': {'name': 'demo', 'dependencies': dict(root_deps)}, **packages}}
    return json.dumps(document, indent=2)


SIMPLE = lockfile({'lodash': '^4.17.0'},
                  {'node_modules/lodash': {'version': '4.17.20', 'name': 'lodash'}})


def client(store, fake):
    return OsvClient(store, transport=fake, sleep=lambda _delay: None)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store_path = self.root / 'store'
        self.store = SnapshotStore(self.store_path)
        self.lock = self.root / LOCK
        self.lock.write_text(SIMPLE, encoding='utf-8')
        self.json_path = self.root / 'out' / 'scan.json'
        self.html_path = self.root / 'out' / 'scan.html'
        self.config = ScanConfig(policy=PublicPolicy('all'))

    # helpers -------------------------------------------------------------
    def scan(self, text=None, **kwargs):
        fake = kwargs.pop('fake', FakeOsv())
        store = kwargs.pop('store', self.store)
        config = kwargs.pop('config', self.config)
        text = SIMPLE if text is None else text
        report = scan_input(text, LOCK, store=store, config=config,
                            client=client(store, fake), store_path=str(self.store_path), **kwargs)
        return report, fake

    def run_main(self, argv, fake=None):
        out, err = io.StringIO(), io.StringIO()
        def factory(store, **kwargs):
            return OsvClient(store, transport=fake or FakeOsv(), sleep=lambda _delay: None, **kwargs)
        with mock.patch.object(cli, 'OsvClient', factory), \
                redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def scan_argv(self, *extra):
        return ['scan', str(self.lock), '--store', str(self.store_path), '--public', *extra]


class ScanTests(Base):
    def test_clean_scan_exits_zero_and_counts_nothing(self):
        report, _ = self.scan(fake=FakeOsv(advisory('GHSA-CLEAR', introduced='9.0.0')))
        self.assertIs(report.coverage, Coverage.COMPLETE)
        self.assertEqual(report.counts['affected'], 0)
        self.assertEqual(report.counts['not_affected'], 1)
        self.assertEqual(cli.exit_code(report), cli.EXIT_CLEAN)

    def test_affected_scan_reports_fix_locations_and_depth(self):
        report, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertIs(report.coverage, Coverage.COMPLETE)
        self.assertEqual(cli.exit_code(report), cli.EXIT_FINDINGS)
        component, item = report.findings[0]
        self.assertEqual(component.key, 'npm:lodash@4.17.20')
        self.assertEqual(item.verdict, Verdict.AFFECTED)
        self.assertEqual(item.fixed, ('4.17.21',))
        self.assertEqual(component.occurrences[0].location, 'node_modules/lodash')
        self.assertEqual(component.occurrences[0].depth, 0)
        self.assertTrue(item.evidence)

    def test_nested_dependency_reports_depth_and_path(self):
        text = lockfile({'parent': '^1.0.0'}, {
            'node_modules/parent': {'version': '1.0.0', 'name': 'parent',
                                    'dependencies': {'lodash': '^4.17.0'}},
            'node_modules/parent/node_modules/lodash': {'version': '4.17.20', 'name': 'lodash'},
        })
        report, _ = self.scan(text, fake=FakeOsv(advisory('GHSA-AFFECT')))
        occurrence = next(component for component in report.components
                          if component.key == 'npm:lodash@4.17.20').occurrences[0]
        self.assertEqual(occurrence.depth, 1)
        self.assertEqual(occurrence.path, ('node_modules/parent', 'node_modules/parent/node_modules/lodash'))

    def test_duplicate_instances_share_one_lookup(self):
        text = lockfile({'parent': '^1.0.0'}, {
            'node_modules/parent': {'version': '1.0.0', 'name': 'parent',
                                    'dependencies': {'lodash': '^4.17.0'}},
            'node_modules/lodash': {'version': '4.17.20', 'name': 'lodash'},
            'node_modules/parent/node_modules/lodash': {'version': '4.17.20', 'name': 'lodash'},
        })
        report, fake = self.scan(text, fake=FakeOsv(advisory('GHSA-AFFECT')))
        lodash = next(component for component in report.components
                      if component.key == 'npm:lodash@4.17.20')
        self.assertEqual(len(lodash.occurrences), 2)
        self.assertEqual(report.counts['components'], 2)
        self.assertEqual(sum(1 for method, path, _ in fake.calls if method == 'GET'), 1)

    def test_partial_lookup_marks_coverage_and_exit_two(self):
        report, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT'), missing=['GHSA-AFFECT']))
        self.assertIs(report.coverage, Coverage.PARTIAL)
        self.assertEqual(cli.exit_code(report), cli.EXIT_INCOMPLETE)
        self.assertEqual(report.counts['incomplete_lookups'], 1)
        self.assertTrue(any('lookup_incomplete' in reason for reason in report.coverage_reasons()))

    def test_blocked_lookup_never_queries_and_exits_two(self):
        config = ScanConfig(policy=PublicPolicy('none'))
        report, fake = self.scan(config=config)
        self.assertEqual(fake.calls, [])
        self.assertEqual(report.counts['unscanned'], 1)
        self.assertIs(report.coverage, Coverage.PARTIAL)
        self.assertEqual(cli.exit_code(report), cli.EXIT_INCOMPLETE)

    def test_unknown_verdict_is_partial_not_clean(self):
        report, _ = self.scan(fake=FakeOsv(advisory('GHSA-WITHDRAWN', withdrawn='2026-02-01T00:00:00Z')))
        self.assertEqual(report.findings[0][1].verdict, Verdict.UNKNOWN)
        self.assertIs(report.coverage, Coverage.PARTIAL)
        self.assertEqual(cli.exit_code(report), cli.EXIT_INCOMPLETE)

    def test_partial_parse_is_partial_even_with_no_components(self):
        text = lockfile({}, {'vendor/thing': {'version': '1.0.0'}})
        report, fake = self.scan(text)
        self.assertEqual(fake.calls, [])
        self.assertIs(report.parse_coverage, Coverage.PARTIAL)
        self.assertIs(report.coverage, Coverage.PARTIAL)
        self.assertIn('input_parsed_partially', report.coverage_reasons()[0])

    def test_empty_lockfile_is_a_complete_clean_scan(self):
        text = json.dumps({'name': 'demo', 'lockfileVersion': 3, 'packages': {'': {'name': 'demo'}}})
        report, fake = self.scan(text)
        self.assertEqual(fake.calls, [])
        self.assertEqual(report.counts['components'], 0)
        self.assertIs(report.coverage, Coverage.COMPLETE)
        self.assertEqual(cli.exit_code(report), cli.EXIT_CLEAN)

    def test_foreign_ecosystem_advisory_is_not_a_hit(self):
        # Same name, different ecosystem: the advisory must not be read as a match.
        report, _ = self.scan(fake=FakeOsv(advisory('GHSA-PYPI', ecosystem='PyPI')))
        self.assertEqual(report.counts['affected'], 0)
        self.assertEqual(report.counts['not_affected'], 1)
        self.assertEqual(report.components[0].assessments[0].reason, 'package_not_listed')

    def test_upstream_scope_is_labelled_and_carries_a_note(self):
        report, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual(report.components[0].lookup_scope, 'version')
        self.assertIn(scanner.NOTE_UPSTREAM_FILTER, report.notes)

    def test_package_scope_has_no_upstream_note(self):
        report, _ = self.scan(config=ScanConfig(scope='package'), fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual(report.components[0].lookup_scope, 'package')
        self.assertEqual(report.notes, ())

    def test_findings_are_ordered_with_affected_first(self):
        report, _ = self.scan(fake=FakeOsv(
            advisory('GHSA-Z', withdrawn='2026-02-01T00:00:00Z'),
            advisory('GHSA-A')))
        verdicts = [item.verdict for _, item in report.findings]
        self.assertEqual(verdicts, [Verdict.AFFECTED, Verdict.UNKNOWN])

    def test_verdict_digest_ignores_evidence_refresh_but_id_does_not(self):
        fake = FakeOsv(advisory('GHSA-AFFECT'))
        store_a = SnapshotStore(self.root / 'a', clock=lambda: '2026-01-01T00:00:00Z')
        store_b = SnapshotStore(self.root / 'b', clock=lambda: '2026-02-02T00:00:00Z')
        first, _ = self.scan(fake=fake, store=store_a)
        second, _ = self.scan(fake=fake, store=store_b)
        self.assertNotEqual(first.id, second.id)
        self.assertEqual(first.verdict_digest(), second.verdict_digest())

    def test_reports_survive_an_empty_advisory_set(self):
        report, _ = self.scan(fake=FakeOsv())
        self.assertEqual(report.counts['advisories'], 0)
        self.assertIs(report.coverage, Coverage.COMPLETE)


class ReplayTests(Base):
    def test_replay_is_identical_apart_from_the_timestamp(self):
        first, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT')))
        second = replay_input(first.manifest, SIMPLE, LOCK, store=self.store,
                              store_path=str(self.store_path))
        self.assertEqual(second.mode, 'offline')
        self.assertEqual(second.id, first.id)
        a, b = first.payload(), second.payload()
        for payload in (a, b):
            payload['scan'].pop('generated_at')
            payload['scan'].pop('mode')  # online/offline is metadata, not a conclusion
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))

    def test_replay_never_touches_the_network(self):
        first, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT')))
        original = socket.socket

        def blocked(*args, **kwargs):
            raise AssertionError('replay attempted a network connection')

        socket.socket = blocked
        try:
            report = replay_input(first.manifest, SIMPLE, LOCK, store=self.store)
        finally:
            socket.socket = original
        self.assertEqual(report.counts['affected'], 1)

    def test_replay_refuses_a_changed_lockfile(self):
        first, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT')))
        changed = SIMPLE.replace('4.17.20', '4.17.19')
        with self.assertRaises(ScanError) as caught:
            replay_input(first.manifest, changed, LOCK, store=self.store)
        self.assertEqual(caught.exception.code, 'input_changed')

    def test_replay_refuses_foreign_components(self):
        first, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT')))
        body = json.loads(self.store.get(first.manifest).raw)
        body['components'] = [{'key': 'npm:ghost@1.0.0', 'result': body['components'][0]['result']}]
        forged = self.store.put(MANIFEST_SOURCE, json.dumps(body).encode())
        with self.assertRaises(ScanError) as caught:
            replay_input(forged, SIMPLE, LOCK, store=self.store)
        self.assertEqual(caught.exception.code, 'manifest_component_mismatch')

    def test_replay_refuses_missing_evidence(self):
        first, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT')))
        snapshot = first.components[0].assessments[0].snapshot
        (self.store_path / 'objects' / f'{snapshot}.json').unlink()
        with self.assertRaises(ScanError) as caught:
            replay_input(first.manifest, SIMPLE, LOCK, store=self.store)
        self.assertTrue(caught.exception.code.startswith('broken_evidence'))

    def test_hashed_but_unusable_evidence_is_rejected(self):
        first, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT')))
        body = json.loads(self.store.get(first.manifest).raw)
        for index, raw in enumerate((b'{}', b'{', b'[]')):
            with self.subTest(raw=raw):
                # A valid hash only proves the bytes are unchanged, not that they
                # are an advisory: schema checks must happen after integrity checks.
                bogus = self.store.put('elsewhere', raw)
                forged_result = FetchResult(('npm', 'lodash'), 'complete', (bogus,))
                body['components'] = [{'key': 'npm:lodash@4.17.20',
                                       'result': save_result(self.store, forged_result)}]
                forged = self.store.put(MANIFEST_SOURCE, json.dumps(body).encode())
                with self.assertRaises(ScanError) as caught:
                    replay_input(forged, SIMPLE, LOCK, store=self.store)
                self.assertEqual(caught.exception.code, 'invalid_evidence')

    def test_manifest_roundtrip_and_validation(self):
        first, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT')))
        loaded = load_manifest(self.store, first.manifest)
        self.assertEqual(list(loaded['components']), ['npm:lodash@4.17.20'])
        good = json.loads(self.store.get(first.manifest).raw)
        cases = [
            dict(good, format=2),
            dict(good, components=[{'key': 'a', 'result': 'b'}, {'key': 'a', 'result': 'c'}]),
            dict(good, components=[{'key': 'a', 'result': 1}]),
            dict(good, config={'scope': 'version', 'public': {'mode': 'some', 'packages': []}}),
            dict(good, config={'scope': 'version', 'public': {'mode': 'list', 'packages': ['npm']}}),
            dict(good, input={'name': 'x', 'sha256': 'a' * 64, 'bytes': True}),
        ]
        for body in cases:
            with self.subTest(body=body):
                key = self.store.put(MANIFEST_SOURCE, json.dumps(body).encode())
                with self.assertRaises(ScanError):
                    load_manifest(self.store, key)
        other = self.store.put('other/source', json.dumps(good).encode())
        with self.assertRaises(ScanError):
            load_manifest(self.store, other)


class CliTests(Base):
    def test_scan_writes_both_reports_and_prints_a_summary(self):
        code, out, err = self.run_main(
            self.scan_argv('--json', str(self.json_path), '--html', str(self.html_path)),
            fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual((code, err), (cli.EXIT_FINDINGS, ''))
        self.assertTrue(self.json_path.exists() and self.html_path.exists())
        self.assertIn('受影响', out)
        self.assertIn(f'退出码 {cli.EXIT_FINDINGS}', out)
        self.assertIn('证据', out)

    def test_summary_truncates_long_finding_and_reason_lists(self):
        advisories = [advisory(f'GHSA-{index:02d}', withdrawn='2026-02-01T00:00:00Z')
                      for index in range(12)]
        code, out, _ = self.run_main(self.scan_argv(), fake=FakeOsv(*advisories))
        self.assertEqual(code, cli.EXIT_INCOMPLETE)
        self.assertIn('另有 2 条', out)
        self.assertIn('另有 2 项', out)

    def test_quiet_suppresses_the_summary_but_keeps_reports(self):
        code, out, _ = self.run_main(
            self.scan_argv('--json', str(self.json_path), '--quiet'),
            fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual(code, cli.EXIT_FINDINGS)
        self.assertEqual(out, '')
        self.assertTrue(self.json_path.exists())

    def test_json_report_schema(self):
        self.run_main(self.scan_argv('--json', str(self.json_path)),
                      fake=FakeOsv(advisory('GHSA-AFFECT')))
        body = json.loads(self.json_path.read_text(encoding='utf-8'))
        self.assertEqual(body['schema'], 'sbom.scan/v1')
        self.assertEqual(body['scan']['mode'], 'online')
        self.assertEqual(body['input']['name'], LOCK)
        self.assertEqual(len(body['input']['sha256']), 64)
        self.assertEqual(body['findings'][0]['component'], 'npm:lodash@4.17.20')
        self.assertEqual(body['findings'][0]['fixed'], ['4.17.21'])
        self.assertEqual(body['summary']['affected'], 1)
        self.assertEqual(body['evidence']['store'], str(self.store_path))
        self.assertEqual(len(body['scan']['id']), 64)

    def test_cli_replay_matches_the_online_report(self):
        first_code, out, _ = self.run_main(
            self.scan_argv('--json', str(self.json_path)),
            fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual(first_code, cli.EXIT_FINDINGS)
        manifest = json.loads(self.json_path.read_text(encoding='utf-8'))['evidence']['manifest']
        replay_json = self.root / 'out' / 'replay.json'

        out_io, err_io = io.StringIO(), io.StringIO()
        with mock.patch.object(cli, 'OsvClient', side_effect=AssertionError('replay built a client')), \
                redirect_stdout(out_io), redirect_stderr(err_io):
            code = cli.main(['replay', manifest, '--input', str(self.lock),
                             '--store', str(self.store_path), '--json', str(replay_json), '--quiet'])
        self.assertEqual((code, err_io.getvalue()), (cli.EXIT_FINDINGS, ''))
        online = json.loads(self.json_path.read_text(encoding='utf-8'))
        offline = json.loads(replay_json.read_text(encoding='utf-8'))
        self.assertEqual((online['scan']['mode'], offline['scan']['mode']), ('online', 'offline'))
        for payload in (online, offline):
            payload['scan'].pop('generated_at')
            payload['scan'].pop('mode')
        self.assertEqual(online, offline)

    def test_replay_rejects_a_changed_lockfile(self):
        self.run_main(self.scan_argv('--json', str(self.json_path)),
                      fake=FakeOsv(advisory('GHSA-AFFECT')))
        manifest = json.loads(self.json_path.read_text(encoding='utf-8'))['evidence']['manifest']
        self.lock.write_text(SIMPLE.replace('4.17.20', '4.17.19'), encoding='utf-8')
        code, _, err = self.run_main(['replay', manifest, '--input', str(self.lock),
                                      '--store', str(self.store_path)])
        self.assertEqual(code, cli.EXIT_INPUT)
        self.assertIn('input_changed', err)

    def test_replay_reports_broken_evidence(self):
        self.run_main(self.scan_argv('--json', str(self.json_path)),
                      fake=FakeOsv(advisory('GHSA-AFFECT')))
        body = json.loads(self.json_path.read_text(encoding='utf-8'))
        snapshot = body['components'][0]['assessments'][0]['snapshot']
        (self.store_path / 'objects' / f'{snapshot}.json').unlink()
        code, _, err = self.run_main(['replay', body['evidence']['manifest'], '--input', str(self.lock),
                                      '--store', str(self.store_path)])
        self.assertEqual(code, cli.EXIT_INPUT)
        self.assertIn('broken_evidence', err)

    def test_public_file_allows_only_listed_packages(self):
        text = lockfile({'lodash': '^4.17.0', 'left-pad': '^1.0.0'}, {
            'node_modules/lodash': {'version': '4.17.20', 'name': 'lodash'},
            'node_modules/left-pad': {'version': '1.3.0', 'name': 'left-pad'},
        })
        self.lock.write_text(text, encoding='utf-8')
        allow = self.root / 'public.txt'
        allow.write_text('# only this one\nnpm:lodash\n', encoding='utf-8')
        code, out, _ = self.run_main(
            ['scan', str(self.lock), '--store', str(self.store_path),
             '--public-file', str(allow), '--json', str(self.json_path)],
            fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual(code, cli.EXIT_INCOMPLETE)  # affected, but one package unseen
        body = json.loads(self.json_path.read_text(encoding='utf-8'))
        statuses = {item['name']: item['lookup']['status'] for item in body['components']}
        self.assertEqual(statuses, {'lodash': 'complete', 'left-pad': 'blocked'})

    def test_usage_errors_use_exit_three(self):
        cases = [
            [],
            ['nonsense'],
            ['scan', str(self.lock), '--workers', '0'],
            ['scan', str(self.lock), '--workers', '33'],
            ['scan', str(self.lock), '--batch-size', '0'],
            ['scan', str(self.lock), '--scope', 'nope'],
            ['scan', str(self.lock), '--public', '--public-file', 'x'],
            ['replay', 'a' * 64],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                code, _, err = self.run_main(argv)
                self.assertEqual(code, cli.EXIT_INPUT)
                self.assertTrue(err.startswith('error: '))

    def test_help_exits_zero(self):
        code, out, _ = self.run_main(['--help'])
        self.assertEqual(code, 0)
        self.assertIn('scan', out)

    def test_bad_public_lists_are_usage_errors(self):
        bad = [self.root / 'missing.txt', self.root / 'empty.txt', self.root / 'bad.txt']
        bad[1].write_text('# nothing\n\n', encoding='utf-8')
        bad[2].write_text('rubygems:rake\n', encoding='utf-8')
        for path in bad:
            with self.subTest(path=path.name):
                code, _, err = self.run_main(['scan', str(self.lock), '--public-file', str(path)])
                self.assertEqual(code, cli.EXIT_INPUT)
                self.assertIn('error: ', err)


class InputTests(Base):
    def test_missing_and_directory_inputs(self):
        missing = self.root / 'nope.json'
        for target in (missing, self.root):
            with self.subTest(target=target.name):
                code, _, err = self.run_main(['scan', str(target), '--public'])
                self.assertEqual(code, cli.EXIT_INPUT)
                self.assertIn('unreadable_input', err)

    def test_invalid_documents_use_exit_three(self):
        cases = ['{', '[]', '{"lockfileVersion": 1, "packages": {}}',
                 '{"lockfileVersion": 3}', '{"lockfileVersion": 3, "packages": {"": {}, "": {}}}']
        for index, text in enumerate(cases):
            with self.subTest(text=text):
                path = self.root / f'bad{index}.json'
                path.write_text(text, encoding='utf-8')
                code, _, err = self.run_main(['scan', str(path), '--public'])
                self.assertEqual(code, cli.EXIT_INPUT)
                self.assertTrue(err.startswith('error: '))

    def test_non_utf8_and_oversized_inputs(self):
        binary = self.root / 'binary.json'
        binary.write_bytes(b'{"lockfileVersion": 3, "packages": {"\xff": {}}}')
        code, _, err = self.run_main(['scan', str(binary), '--public'])
        self.assertEqual(code, cli.EXIT_INPUT)
        self.assertIn('input_not_utf8', err)

        huge = self.root / 'huge.json'
        huge.write_bytes(b' ' * (scanner.MAX_LOCKFILE_BYTES + 1))
        code, _, err = self.run_main(['scan', str(huge), '--public'])
        self.assertEqual(code, cli.EXIT_INPUT)
        self.assertIn('input_too_large', err)


class HtmlTests(Base):
    def render(self, report: ScanReport) -> str:
        from sbom_scanner.report.html import render_html
        return render_html(report)

    def test_html_is_self_contained(self):
        report, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT')))
        page = self.render(report)
        for forbidden in ('<script', '<link', 'http://', 'https://', '<iframe', 'src='):
            self.assertNotIn(forbidden, page.lower())
        self.assertIn('<!DOCTYPE html>', page)

    def test_html_escapes_every_stored_string(self):
        text = lockfile({'lodash': '^4.17.0'},
                        {'node_modules/lodash': {'version': '1.0.0"><script>alert(1)</script>',
                                                 'name': 'lodash'}})
        report, _ = self.scan(text, fake=FakeOsv(advisory('GHSA-AFFECT')))
        page = self.render(report)
        self.assertNotIn('<script>alert(1)</script>', page)
        self.assertIn('&lt;script&gt;', page)
        self.assertIn('&quot;', page)

    def test_html_shows_coverage_gaps_and_notes(self):
        report, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT'), missing=['GHSA-AFFECT']))
        page = self.render(report)
        self.assertIn('覆盖不完整', page)
        self.assertIn('lookup_incomplete', page)
        self.assertIn('上游按版本收窄', page)

    def test_clean_report_has_an_empty_findings_state(self):
        report, _ = self.scan(fake=FakeOsv())
        page = self.render(report)
        self.assertIn('没有受影响或无法判定的公告', page)
        self.assertIn('覆盖完整', page)


class EntryPointTests(Base):
    def test_module_entry_point_scans_without_network(self):
        import os
        import subprocess
        import sys

        root = Path(__file__).resolve().parents[1]
        env = dict(os.environ, PYTHONPATH=str(root / 'src'))
        out_path = self.root / 'module.json'
        completed = subprocess.run(
            [sys.executable, '-m', 'sbom_scanner', 'scan', str(self.lock),
             '--store', str(self.store_path), '--json', str(out_path), '--quiet'],
            cwd=root, env=env, capture_output=True, text=True, timeout=60)
        # no --public: nothing is queried, so this must not touch the network
        self.assertEqual(completed.returncode, cli.EXIT_INCOMPLETE, completed.stderr)
        self.assertEqual(json.loads(out_path.read_text(encoding='utf-8'))['summary']['unscanned'], 1)


if __name__ == '__main__':
    unittest.main()
