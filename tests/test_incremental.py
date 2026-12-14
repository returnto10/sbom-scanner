"""C3: recorded history, time-boxed reuse and baseline explanations.

The important assertions are about what must NOT happen: a reuse must not touch
the network or pretend to be a fresh scan, and a disappearance must not be
called a fix unless both runs are comparable, the current coverage is complete
and the advisory document still says the version is outside its ranges.
"""

from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import socket
import unittest
from unittest import mock

from sbom_scanner import baseline as bl, cache, cli, scanner
from sbom_scanner.models import Coverage, Verdict
from sbom_scanner.report.html import render_html
from sbom_scanner.scanner import PublicPolicy, ScanConfig, ScanError
from test_cli import LOCK, SIMPLE, Base, FakeOsv, advisory, lockfile

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)


def component(key, name, version, assessments, *, status='complete', scope='version',
              ecosystem='npm'):
    return {'key': key, 'ecosystem': ecosystem, 'name': name, 'version': version,
            'lookup': {'status': status, 'scope': scope, 'notes': [], 'diagnostics': []},
            'occurrences': [],
            'assessments': [{'advisory': advisory_id, 'verdict': verdict, 'reason': reason,
                             'fixed': [], 'evidence': [], 'snapshot': 'd' * 64}
                            for advisory_id, verdict, reason in assessments]}


def baseline_payload(components, *, tool=None, scope='version', public=('all', ()),
                     coverage='complete', input_sha='a' * 64,
                     generated='2026-12-01T00:00:00Z'):
    return {'schema': 'sbom.scan/v1',
            'scan': {'id': 'b' * 64, 'verdict_digest': 'c' * 64, 'generated_at': generated,
                     'tool': tool or scanner.TOOL, 'mode': 'online',
                     'config': {'scope': scope, 'workers': 8, 'batch_size': 100,
                                'public': {'mode': public[0], 'packages': list(public[1])}}},
            'input': {'name': LOCK, 'sha256': input_sha, 'bytes': 1},
            'coverage': {'status': coverage, 'parse': coverage,
                         'parse_diagnostics': [], 'reasons': []},
            'components': components}


class Incremental(Base):
    def payload(self, report):
        return json.loads(json.dumps(report.payload()))

    def file_sha(self):
        """The CLI hashes the file; a text-based scan must agree to be reusable."""
        return hashlib.sha256(self.lock.read_bytes()).hexdigest()

    def scan_like_cli(self, **kwargs):
        """Reproduce the CLI's input identity: file bytes, not the decoded text."""
        kwargs.setdefault('input_sha', self.file_sha())
        kwargs.setdefault('input_bytes', len(self.lock.read_bytes()))
        return self.scan(**kwargs)

    def record(self, report, directory=None):
        return cache.record_report(directory or self.history, self.payload(report))

    def run_cli(self, argv, *, fake=None, clients='unset'):
        out, err = io.StringIO(), io.StringIO()
        patches = []
        if clients == 'forbidden':
            patches.append(mock.patch.object(cli, 'OsvClient',
                                             mock.Mock(side_effect=AssertionError('network used'))))
        elif fake is not None:
            patches.append(mock.patch.object(
                cli, 'OsvClient', lambda store, **kwargs: scanner.OsvClient(
                    store, transport=fake, sleep=lambda _delay: None, **kwargs)))
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    @property
    def history(self):
        return self.root / 'history'

    def setUp(self):
        super().setUp()
        self.out_json = self.root / 'out' / 'scan.json'


class HistoryTests(Incremental):
    def test_records_are_listed_newest_first(self):
        first, _ = self.scan(clock=lambda: '2026-12-01T00:00:00Z')
        second, _ = self.scan(clock=lambda: '2026-12-02T00:00:00Z',
                              fake=FakeOsv(advisory('GHSA-LATER')))
        self.record(first)
        self.record(second)
        entries, problems = cache.list_history(self.history)
        self.assertEqual(problems, ())
        self.assertEqual([item.scan_id for item in entries], [second.id, first.id])
        self.assertEqual(entries[0].counts['affected'], 1)
        self.assertEqual(entries[0].manifest, second.manifest)

    def test_identical_scan_id_replaces_instead_of_duplicating(self):
        report, _ = self.scan(clock=lambda: '2026-12-01T00:00:00Z')
        path = self.record(report)
        written = path.read_text(encoding='utf-8')
        self.record(report)
        entries, _ = cache.list_history(self.history)
        self.assertEqual(len(entries), 1)
        self.assertEqual(len(list(self.history.iterdir())), 1)
        self.assertIn(report.id, written)

    def test_replay_and_cached_reports_are_not_recordable(self):
        report, _ = self.scan()
        cached = scanner.replay_input(report.manifest, SIMPLE, LOCK, store=self.store,
                                      mode='cached',
                                      reuse=scanner.ReuseInfo(5, 60, 'e' * 64, '2026-12-01T00:00:00Z'))
        for item in (cached, scanner.replay_input(report.manifest, SIMPLE, LOCK, store=self.store)):
            with self.subTest(mode=item.mode), self.assertRaises(cache.CacheError) as caught:
                self.record(item)
            self.assertEqual(caught.exception.code, 'not_recordable')

    def test_corrupt_entry_is_reported_not_silently_dropped(self):
        report, _ = self.scan()
        self.record(report)
        (self.history / f'{"f" * 64}.json').write_text('{', encoding='utf-8')
        (self.history / 'notes.txt').write_text('ignore me', encoding='utf-8')
        entries, problems = cache.list_history(self.history)
        self.assertEqual(len(entries), 1)
        self.assertEqual(len(problems), 1)
        self.assertIn('f' * 64, problems[0])

    def test_payload_without_identity_is_rejected(self):
        report, _ = self.scan()
        body = self.payload(report)
        for broken in ({}, dict(body, schema='sbom.scan/v2'), dict(body, input={'name': LOCK}),
                       dict(body, summary=[])):
            with self.subTest(broken=list(broken)), self.assertRaises(cache.CacheError):
                cache.record_report(self.history, broken)

    def test_load_entry_round_trips_and_rejects_bad_ids(self):
        report, _ = self.scan()
        self.record(report)
        self.assertEqual(cache.load_entry(self.history, report.id)['scan']['id'], report.id)
        for scan_id in ('', '*' * 64, report.id + 'x'):
            with self.subTest(scan_id=scan_id), self.assertRaises(cache.CacheError):
                cache.load_entry(self.history, scan_id)

    def test_unknown_scan_id_is_a_distinct_error(self):
        with self.assertRaises(cache.CacheError) as caught:
            cache.load_entry(self.history, 'a' * 64)
        self.assertEqual(caught.exception.code, 'unknown_scan_id')

    def test_report_field_types_are_enforced(self):
        report, _ = self.scan()
        good = self.payload(report)
        scan = good['scan']
        cases = [
            dict(good, scan={**scan, 'id': 'x'}),
            dict(good, scan={**scan, 'mode': 'guess'}),
            dict(good, scan={**scan, 'generated_at': 5}),
            dict(good, scan={**scan, 'config': {'scope': 'commit',
                                               'public': {'mode': 'all', 'packages': []}}}),
            dict(good, scan={**scan, 'config': {'scope': 'version',
                                               'public': {'mode': 'maybe', 'packages': []}}}),
            dict(good, scan={**scan, 'config': {'scope': 'version',
                                               'public': {'mode': 'all', 'packages': [1]}}}),
            dict(good, scan={**scan, 'config': {'scope': 'version',
                                               'public': {'mode': 'all', 'packages': 'x'}}}),
            dict(good, input={'name': LOCK, 'sha256': 'zz'}),
            dict(good, evidence={'manifest': 'd' * 64}),
        ]
        for broken in cases:
            with self.subTest(case=str(broken)[:60]), self.assertRaises(cache.CacheError):
                cache.record_report(self.history, broken)

    def test_humanize_keeps_the_unit_next_to_the_number(self):
        self.assertEqual(cache.humanize(45), '45 秒')
        self.assertEqual(cache.humanize(120), '2 分钟')
        self.assertEqual(cache.humanize(3600), '1 小时')
        self.assertEqual(cache.humanize(5400), '1.5 小时')
        self.assertEqual(cache.humanize(172800), '2 天')


class ReuseTests(Incremental):
    def test_reuse_is_off_by_default_and_by_zero(self):
        report, _ = self.scan_like_cli()
        self.record(report)
        decision = cache.find_reusable(self.history, input_sha=report.input_sha256,
                                       tool=scanner.TOOL, scope='version', policy=('all', ()),
                                       store=str(self.store_path), max_age_seconds=0)
        self.assertEqual(decision.state, 'disabled')

    def test_fresh_complete_run_is_reused(self):
        report, _ = self.scan()
        self.record(report)
        decision = cache.find_reusable(self.history, input_sha=report.input_sha256,
                                       tool=scanner.TOOL, scope='version', policy=('all', ()),
                                       store=str(self.store_path), max_age_seconds=3600)
        self.assertEqual(decision.state, 'reused')
        self.assertEqual(decision.entry.scan_id, report.id)
        self.assertLess(decision.age_seconds, 60)

    def test_each_mismatch_has_its_own_reason(self):
        report, _ = self.scan_like_cli()
        self.record(report)
        cases = [
            ({'input_sha': 'f' * 64}, 'input_changed'),
            ({'tool': 'sbom-scanner/0.0.1'}, 'tool_changed'),
            ({'scope': 'package'}, 'config_changed'),
            ({'policy': ('list', ('npm:lodash',))}, 'config_changed'),
            ({'store': '/elsewhere'}, 'store_changed'),
            ({'max_age_seconds': -1}, 'disabled'),
        ]
        base = {'input_sha': report.input_sha256, 'tool': scanner.TOOL, 'scope': 'version',
                'policy': ('all', ()), 'store': str(self.store_path), 'max_age_seconds': 3600}
        for override, expected in cases:
            with self.subTest(expected=expected):
                decision = cache.find_reusable(self.history, **dict(base, **override))
                self.assertEqual(decision.state, expected)

    def test_expired_entry_uses_the_window_not_the_clock(self):
        report, _ = self.scan_like_cli(clock=lambda: '2026-01-01T00:00:00Z')
        self.record(report)
        decision = cache.find_reusable(self.history, input_sha=report.input_sha256,
                                       tool=scanner.TOOL, scope='version', policy=('all', ()),
                                       store=str(self.store_path), max_age_seconds=60, now=NOW)
        self.assertEqual(decision.state, 'expired')
        self.assertGreater(decision.age_seconds, 60)

    def test_empty_or_missing_history_is_not_an_error(self):
        report, _ = self.scan()
        self.assertEqual(cache.find_reusable(self.history, input_sha='a' * 64, tool=scanner.TOOL,
                                             scope='version', policy=('all', ()),
                                             store=str(self.store_path),
                                             max_age_seconds=60).state, 'no_history')
        self.assertEqual(cache.list_history(self.root / 'absent'), ((), ()))

    def test_an_offline_entry_never_stands_in_for_a_refresh(self):
        report, _ = self.scan_like_cli()
        body = self.payload(report)
        body['scan']['mode'] = 'offline'
        path = self.history / f'{body["scan"]["id"]}.json'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(body), encoding='utf-8')
        decision = cache.find_reusable(self.history, input_sha=body['input']['sha256'],
                                       tool=scanner.TOOL, scope='version', policy=('all', ()),
                                       store=str(self.store_path), max_age_seconds=3600)
        self.assertEqual(decision.state, 'previous_not_online')
        self.assertTrue(decision.reused is False)

    def test_partial_run_blocks_reuse_but_does_not_block_recording(self):
        report, _ = self.scan(fake=FakeOsv(advisory('GHSA-X'), missing=['GHSA-X']))
        self.assertIs(report.coverage, Coverage.PARTIAL)
        self.record(report)
        decision = cache.find_reusable(self.history, input_sha=report.input_sha256,
                                       tool=scanner.TOOL, scope='version', policy=('all', ()),
                                       store=str(self.store_path), max_age_seconds=3600)
        self.assertEqual(decision.state, 'previous_incomplete')

    def test_cached_run_reuses_the_fingerprint_and_never_queries(self):
        original, _ = self.scan_like_cli(fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.record(original)
        original_json = self.payload(original)
        code, out, err = self.run_cli(
            self.scan_argv('--reuse-within', '3600', '--json', str(self.out_json)),
            clients='forbidden')
        self.assertEqual((code, err), (cli.EXIT_FINDINGS, ''))
        body = json.loads(self.out_json.read_text(encoding='utf-8'))
        self.assertEqual(body['scan']['mode'], 'cached')
        self.assertEqual(body['scan']['id'], original.id)
        self.assertEqual(body['scan']['reuse']['source_scan_id'], original.id)
        self.assertGreaterEqual(body['scan']['reuse']['age_seconds'], 0)
        for payload in (body, original_json):
            payload['scan'].pop('generated_at')
            payload['scan'].pop('reuse')
            payload['scan'].pop('mode')
        self.assertEqual(body, original_json)
        self.assertIn('缓存   复用', out)
        # A cached run must not add a history entry of its own.
        self.assertEqual(len(cache.list_history(self.history)[0]), 1)

    def test_reuse_path_is_offline_even_with_sockets_blocked(self):
        report, _ = self.scan_like_cli()
        self.record(report)
        with mock.patch('socket.socket', side_effect=AssertionError('socket used')):
            code, _, err = self.run_cli(
                self.scan_argv('--reuse-within', '3600', '--json', str(self.out_json)),
                clients='forbidden')
        self.assertEqual((code, err), (cli.EXIT_CLEAN, ''))

    def test_window_miss_scans_again_and_says_why(self):
        report, _ = self.scan_like_cli(clock=lambda: '2026-01-01T00:00:00Z')
        self.record(report)
        code, out, _ = self.run_cli(self.scan_argv('--reuse-within', '60'),
                                    fake=FakeOsv(advisory('GHSA-NEW')))
        self.assertEqual(code, cli.EXIT_FINDINGS)
        self.assertIn('未复用（超出复用窗口）', out)
        # The refresh is recorded, so history now has both runs.
        self.assertEqual(len(cache.list_history(self.history)[0]), 2)

    def test_history_recording_can_be_switched_off(self):
        self.run_cli(self.scan_argv('--no-history'), fake=FakeOsv())
        self.assertEqual(cache.list_history(self.history), ((), ()))

    def test_scan_records_beside_the_store_by_default(self):
        self.run_cli(self.scan_argv(), fake=FakeOsv(advisory('GHSA-AFFECT')))
        entries, _ = cache.list_history(self.history)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].mode, 'online')
        self.assertEqual(entries[0].input_name, LOCK)
        self.assertEqual(entries[0].path.parent, self.history)


class BaselineTests(Incremental):
    def diff(self, payload, **scan_kwargs):
        report, _ = self.scan(**scan_kwargs)
        return bl.compare(bl.baseline_from_payload(payload), report), report

    def test_new_advisory_on_an_unchanged_component(self):
        payload = baseline_payload([component('npm:lodash@4.17.20', 'lodash', '4.17.20', [])])
        diff, _ = self.diff(payload, fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual(diff.counts['new_finding'], 1)
        self.assertEqual(diff.changes[0].detail, 'advisory_not_in_baseline')
        self.assertTrue(diff.comparable)

    def test_new_component_is_labelled_as_added(self):
        diff, _ = self.diff(baseline_payload([]), fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual(diff.changes[0].detail, 'component_added')

    def test_regression_from_not_affected(self):
        payload = baseline_payload([component('npm:lodash@4.17.20', 'lodash', '4.17.20',
                                             [('GHSA-AFFECT', 'not_affected', 'outside_affected_data')])])
        diff, _ = self.diff(payload, fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual(diff.counts['regressed'], 1)
        self.assertEqual(diff.changes[0].current_verdict, 'affected')

    def test_fix_is_confirmed_only_with_a_local_range_conclusion(self):
        payload = baseline_payload([component('npm:lodash@4.17.20', 'lodash', '4.17.20',
                                             [('GHSA-AFFECT', 'affected', 'matched_affected_data')])])
        diff, _ = self.diff(payload, fake=FakeOsv(advisory('GHSA-AFFECT', fixed='4.17.20')))
        self.assertEqual(diff.counts['fixed_confirmed'], 1)
        self.assertEqual(diff.changes[0].detail, 'judged_outside_ranges')
        self.assertTrue(diff.verdict_changed)

    def test_incomplete_coverage_never_confirms_a_fix(self):
        text = lockfile({'lodash': '^4.17.0', 'left-pad': '^1.0.0'}, {
            'node_modules/lodash': {'version': '4.17.20', 'name': 'lodash'},
            'node_modules/left-pad': {'version': '1.0.0', 'name': 'left-pad'}})
        payload = baseline_payload(
            [component('npm:lodash@4.17.20', 'lodash', '4.17.20',
                       [('GHSA-AFFECT', 'affected', 'matched_affected_data')])],
            public=('list', ['npm:lodash']))
        config = ScanConfig(policy=PublicPolicy('list', frozenset({('npm', 'lodash')})))
        report, _ = self.scan(text, config=config,
                              fake=FakeOsv(advisory('GHSA-AFFECT', fixed='4.17.20')))
        self.assertIs(report.coverage, Coverage.PARTIAL)
        diff = bl.compare(bl.baseline_from_payload(payload), report)
        self.assertEqual(diff.counts['fixed_confirmed'], 0)
        self.assertEqual(diff.counts['fixed_unconfirmed'], 1)
        self.assertEqual(diff.changes[0].detail, 'current_coverage_incomplete')

    def test_incomparable_runs_never_confirm_a_fix(self):
        payload = baseline_payload([component('npm:lodash@4.17.20', 'lodash', '4.17.20',
                                             [('GHSA-AFFECT', 'affected', 'matched_affected_data')])],
                                   tool='sbom-scanner/0.0.9')
        diff, _ = self.diff(payload, fake=FakeOsv(advisory('GHSA-AFFECT', fixed='4.17.20')))
        self.assertFalse(diff.comparable)
        self.assertEqual(diff.incomparable_reasons, ('tool_changed',))
        self.assertEqual(diff.changes[0].kind, 'fixed_unconfirmed')
        self.assertEqual(diff.changes[0].detail, 'runs_not_comparable')

    def test_scope_change_is_not_comparable(self):
        payload = baseline_payload([], scope='package')
        diff, _ = self.diff(payload)
        self.assertEqual(diff.incomparable_reasons, ('scope_changed',))

    def test_withdrawn_advisory_is_not_a_fix(self):
        payload = baseline_payload([component('npm:lodash@4.17.20', 'lodash', '4.17.20',
                                             [('GHSA-GONE', 'affected', 'matched_affected_data')])])
        diff, _ = self.diff(payload, fake=FakeOsv(advisory('GHSA-GONE', withdrawn='2026-02-01T00:00:00Z')))
        self.assertEqual(diff.counts['withdrawn'], 1)
        self.assertEqual(diff.counts['fixed_confirmed'], 0)
        self.assertEqual(diff.changes[0].detail, 'withdrawn_advisory')

    def test_advisory_no_longer_returned_is_not_a_fix(self):
        payload = baseline_payload([component('npm:lodash@4.17.20', 'lodash', '4.17.20',
                                             [('GHSA-GONE', 'affected', 'matched_affected_data')])])
        diff, _ = self.diff(payload, fake=FakeOsv(advisory('GHSA-OTHER')))
        self.assertEqual(diff.counts['advisory_missing'], 1)
        missing = next(item for item in diff.changes if item.kind == 'advisory_missing')
        self.assertEqual(missing.detail, 'candidate_list_narrowed_upstream')
        self.assertEqual(diff.counts['fixed_confirmed'], 0)

    def test_blocked_lookup_is_reported_as_incomplete(self):
        payload = baseline_payload([component('npm:lodash@4.17.20', 'lodash', '4.17.20',
                                             [('GHSA-AFFECT', 'affected', 'matched_affected_data')])])
        config = ScanConfig(policy=PublicPolicy('none'))
        report, fake = self.scan(config=config)
        self.assertEqual(fake.calls, [])
        diff = bl.compare(bl.baseline_from_payload(payload), report)
        self.assertEqual(diff.counts['lookup_incomplete'], 1)
        self.assertEqual(diff.changes[0].detail, 'lookup_blocked')

    def test_upgraded_out_of_range_is_an_upgrade_not_a_fix(self):
        payload = baseline_payload([
            component('npm:lodash@4.17.19', 'lodash', '4.17.19',
                      [('GHSA-AFFECT', 'affected', 'matched_affected_data')]),
            component('npm:gone@1.0.0', 'gone', '1.0.0',
                      [('GHSA-OLD', 'affected', 'matched_affected_data')]),
        ])
        diff, _ = self.diff(payload, fake=FakeOsv(advisory('GHSA-AFFECT', fixed='4.17.20')))
        kinds = {(change.kind, change.component) for change in diff.changes}
        self.assertIn(('component_upgraded', 'npm:lodash@4.17.19'), kinds)
        self.assertIn(('component_removed', 'npm:gone@1.0.0'), kinds)
        self.assertEqual(diff.counts['upgrade_still_affected'], 0)
        self.assertEqual(diff.counts['fixed_confirmed'], 0)
        upgraded = next(item for item in diff.changes if item.kind == 'component_upgraded')
        self.assertEqual(upgraded.detail, '4.17.19 -> 4.17.20')

    def test_an_advisory_that_followed_an_upgrade_is_not_a_new_finding(self):
        # Upgrading lodash must not read as "2 new vulnerabilities appeared":
        # the same advisory simply still matches the new version.
        payload = baseline_payload([
            component('npm:lodash@4.17.19', 'lodash', '4.17.19',
                      [('GHSA-AFFECT', 'affected', 'matched_affected_data')]),
        ])
        diff, _ = self.diff(payload, fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual(diff.counts['new_finding'], 0)
        self.assertEqual(diff.counts['upgrade_still_affected'], 1)
        change = next(item for item in diff.changes if item.kind == 'upgrade_still_affected')
        self.assertEqual(change.detail, '4.17.19 -> 4.17.20')

    def test_still_affected_is_counted_not_reported_as_a_change(self):
        payload = baseline_payload([component('npm:lodash@4.17.20', 'lodash', '4.17.20',
                                             [('GHSA-AFFECT', 'affected', 'matched_affected_data')])])
        diff, _ = self.diff(payload, fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual(diff.counts['still_affected'], 1)
        self.assertEqual(diff.changes, ())

    def test_undecidable_becoming_decidable_is_explained_both_ways(self):
        payload = baseline_payload([component('npm:lodash@4.17.20', 'lodash', '4.17.20',
                                             [('GHSA-AFFECT', 'unknown', 'invalid_advisory')])])
        diff, _ = self.diff(payload, fake=FakeOsv(advisory('GHSA-AFFECT', fixed='4.17.20')))
        self.assertEqual(diff.counts['resolved_not_affected'], 1)
        self.assertEqual(diff.changes[0].detail, 'outside_affected_data')

    def test_disappearances_that_were_never_findings_stay_silent(self):
        payload = baseline_payload([
            component('npm:lodash@4.17.20', 'lodash', '4.17.20',
                      [('GHSA-OLD', 'not_affected', 'outside_affected_data')]),
            component('npm:gone@1.0.0', 'gone', '1.0.0',
                      [('GHSA-OLD2', 'not_affected', 'outside_affected_data')]),
        ])
        diff, _ = self.diff(payload, fake=FakeOsv())
        self.assertEqual(diff.changes, ())
        self.assertEqual(diff.counts['component_removed'], 0)
        self.assertEqual(diff.counts['advisory_missing'], 0)

    def test_becoming_undecidable_is_reported_not_hidden(self):
        broken = advisory('GHSA-AFFECT')
        broken['affected'][0]['ranges'][0]['type'] = 'GIT'
        payload = baseline_payload([component('npm:lodash@4.17.20', 'lodash', '4.17.20',
                                             [('GHSA-AFFECT', 'not_affected', 'outside_affected_data')])])
        diff, _ = self.diff(payload, fake=FakeOsv(broken))
        self.assertEqual(diff.counts['undetermined'], 1)
        self.assertEqual(diff.changes[0].kind, 'undetermined')
        self.assertTrue(diff.changes[0].detail.startswith('became_undecidable'))

    def test_unknown_staying_unknown_produces_no_change(self):
        broken = advisory('GHSA-AFFECT')
        broken['affected'][0]['ranges'][0]['type'] = 'GIT'
        payload = baseline_payload([component('npm:lodash@4.17.20', 'lodash', '4.17.20',
                                             [('GHSA-AFFECT', 'unknown', 'invalid_advisory')])])
        diff, _ = self.diff(payload, fake=FakeOsv(broken))
        self.assertEqual(diff.changes, ())

    def test_unknown_to_affected_is_a_regression(self):
        broken = advisory('GHSA-AFFECT')
        broken['affected'][0]['ranges'][0]['type'] = 'GIT'
        payload = baseline_payload([component('npm:lodash@4.17.20', 'lodash', '4.17.20',
                                             [('GHSA-AFFECT', 'unknown', 'invalid_advisory')])])
        diff, _ = self.diff(payload, fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual(diff.counts['regressed'], 1)

    def test_attach_keeps_the_fingerprint_and_writes_a_block(self):
        report, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT')))
        payload = baseline_payload([])
        diff = bl.compare(bl.baseline_from_payload(payload), report)
        attached = bl.attach(report, diff)
        self.assertEqual(attached.id, report.id)
        self.assertEqual(attached.verdict_digest(), report.verdict_digest())
        body = attached.payload()
        self.assertEqual(body['baseline']['counts']['new_finding'], 1)
        self.assertIsNone(report.payload()['baseline'])


class BaselineValidationTests(unittest.TestCase):
    def test_bad_baselines_are_rejected_by_code(self):
        good = baseline_payload([component('npm:lodash@4.17.20', 'lodash', '4.17.20', [])])
        cases = [
            dict(good, schema='sbom.scan/v2'),
            dict(good, scan=dict(good['scan'], id='nope')),
            dict(good, scan=dict(good['scan'], verdict_digest='zz')),
            dict(good, coverage={'status': 'half'}),
            dict(good, components={'a': 1}),
            dict(good, components=[component('', 'a', '1', [])]),
            dict(good, scan=dict(good['scan'], tool='')),
            dict(good, scan=dict(good['scan'], generated_at='')),
            dict(good, scan=dict(good['scan'], config={'scope': 'version',
                                                      'public': {'mode': 'sometimes', 'packages': []}})),
            dict(good, scan=dict(good['scan'], config={'scope': 'commit',
                                                      'public': {'mode': 'all', 'packages': []}})),
            dict(good, components=[component('a', 'a', '1', []), component('a', 'a', '1', [])]),
            dict(good, components=[component('a', 'a', '1', [('X', 'maybe', 'r')])]),
            dict(good, components=[component('a', 'a', '1', [], status='weird')]),
            dict(good, components=[dict(component('a', 'a', '1', []),
                                        assessments=[{'advisory': 'X', 'verdict': 'affected'}])]),
        ]
        for broken in cases:
            with self.subTest(broken=str(broken)[:60]):
                with self.assertRaises(bl.BaselineError) as caught:
                    bl.baseline_from_payload(broken)
                self.assertEqual(caught.exception.code, 'invalid_baseline')

    def test_missing_and_unreadable_files_are_distinct_errors(self):
        import tempfile
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'baseline.json'
            with self.assertRaises(bl.BaselineError) as caught:
                bl.load_baseline(path)
            self.assertEqual(caught.exception.code, 'unreadable_baseline')
            path.write_text('{', encoding='utf-8')
            with self.assertRaises(bl.BaselineError) as caught:
                bl.load_baseline(path)
            self.assertEqual(caught.exception.code, 'invalid_baseline')


class CliIncrementalTests(Incremental):
    def baseline_file(self, components=None):
        path = self.root / 'baseline.json'
        path.write_text(json.dumps(baseline_payload(components or [])), encoding='utf-8')
        return path

    def test_scan_with_a_baseline_reports_changes_without_changing_the_exit_code(self):
        path = self.baseline_file()
        code, out, err = self.run_cli(
            self.scan_argv('--baseline', str(path), '--json', str(self.out_json)),
            fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual((code, err), (cli.EXIT_FINDINGS, ''))
        body = json.loads(self.out_json.read_text(encoding='utf-8'))
        self.assertEqual(body['baseline']['counts']['new_finding'], 1)
        self.assertIn('基线', out)
        self.assertIn('新增受影响 1', out)

    def test_invalid_baseline_fails_before_any_request(self):
        path = self.root / 'baseline.json'
        path.write_text('{"schema": "nope"}', encoding='utf-8')
        code, _, err = self.run_cli(self.scan_argv('--baseline', str(path)), clients='forbidden')
        self.assertEqual(code, cli.EXIT_INPUT)
        self.assertIn('invalid_baseline', err)

    def test_replay_supports_a_baseline(self):
        report, _ = self.scan_like_cli(fake=FakeOsv(advisory('GHSA-AFFECT')))
        path = self.baseline_file()
        code, out, _ = self.run_cli(['replay', report.manifest, '--input', str(self.lock),
                                     '--store', str(self.store_path), '--baseline', str(path)],
                                    clients='forbidden')
        self.assertEqual(code, cli.EXIT_FINDINGS)
        self.assertIn('新增受影响 1', out)

    def test_html_shows_the_diff_and_the_reuse_note(self):
        report, _ = self.scan(fake=FakeOsv(advisory('GHSA-AFFECT')))
        diff = bl.compare(bl.baseline_from_payload(baseline_payload([])), report)
        html = render_html(bl.attach(report, diff))
        self.assertIn('与基线比较', html)
        self.assertIn('新增受影响', html)
        self.assertIn('确认修复', html)
        cached = scanner.replay_input(report.manifest, SIMPLE, LOCK, store=self.store,
                                      mode='cached',
                                      reuse=scanner.ReuseInfo(90, 3600, report.id,
                                                              '2026-12-12T10:00:00Z'))
        page = render_html(cached)
        self.assertIn('缓存复用扫描', page)
        self.assertIn('没有重新查询候选', page)

    def test_history_command_lists_and_exports(self):
        first, _ = self.scan(clock=lambda: '2026-12-01T00:00:00Z')
        second, _ = self.scan(clock=lambda: '2026-12-02T00:00:00Z',
                              fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.record(first)
        self.record(second)
        out_path = self.root / 'out' / 'history.json'
        code, out, err = self.run_cli(['history', '--history-dir', str(self.history),
                                       '--json', str(out_path), '--limit', '1'])
        self.assertEqual((code, err), (cli.EXIT_CLEAN, ''))
        self.assertIn(second.id[:12], out)
        self.assertNotIn(first.id[:12], out)
        self.assertIn('另有 1 条', out)
        body = json.loads(out_path.read_text(encoding='utf-8'))
        self.assertEqual([item['scan_id'] for item in body['entries']], [second.id, first.id])

    def test_history_command_on_an_empty_directory(self):
        code, out, err = self.run_cli(['history', '--history-dir', str(self.history)])
        self.assertEqual((code, err), (cli.EXIT_CLEAN, ''))
        self.assertIn('没有历史记录', out)

    def test_history_limit_is_validated(self):
        for value in ('0', '501'):
            with self.subTest(value=value):
                code, _, err = self.run_cli(['history', '--limit', value])
                self.assertEqual(code, cli.EXIT_INPUT)
                self.assertIn('--limit', err)

    def test_history_write_failure_warns_but_keeps_the_scan(self):
        self.history.write_text('not a directory', encoding='utf-8')
        code, out, err = self.run_cli(self.scan_argv(), fake=FakeOsv(advisory('GHSA-AFFECT')))
        self.assertEqual(code, cli.EXIT_FINDINGS)
        self.assertIn('warning: history not recorded', err)
        self.assertIn('受影响', out)

    def test_corrupt_history_entries_are_warned_on_stderr(self):
        self.history.mkdir(parents=True)
        (self.history / f'{"e" * 64}.json').write_text('{', encoding='utf-8')
        code, _, err = self.run_cli(['history', '--history-dir', str(self.history)])
        self.assertEqual(code, cli.EXIT_CLEAN)
        self.assertIn('history entry skipped', err)

    def test_more_changes_than_the_summary_limit_are_counted(self):
        gone = [component(f'npm:gone{index}@1.0.0', f'gone{index}', '1.0.0',
                          [(f'GHSA-{index}', 'affected', 'matched_affected_data')])
                for index in range(12)]
        path = self.baseline_file(gone)
        code, out, _ = self.run_cli(self.scan_argv('--baseline', str(path)), fake=FakeOsv())
        self.assertEqual(code, cli.EXIT_CLEAN)
        self.assertIn('组件移除 12', out)
        self.assertIn('另有 2 条', out)

    def test_usage_error_keeps_exit_three(self):
        code, _, err = self.run_cli(self.scan_argv('--reuse-within', '-1'), fake=FakeOsv())
        self.assertEqual(code, cli.EXIT_INPUT)
        self.assertIn('--reuse-within', err)


class ReplayModeTests(unittest.TestCase):
    def test_mode_and_reuse_must_agree(self):
        import tempfile
        with tempfile.TemporaryDirectory() as name:
            store = scanner.SnapshotStore(Path(name) / 'store')
            with self.assertRaises(ScanError) as caught:
                scanner.replay_input('0' * 64, SIMPLE, LOCK, store=store, mode='cached')
            self.assertEqual(caught.exception.code, 'invalid_replay_mode')
            with self.assertRaises(ScanError) as caught:
                scanner.replay_input('0' * 64, SIMPLE, LOCK, store=store, mode='last-night')
            self.assertEqual(caught.exception.code, 'invalid_replay_mode')
