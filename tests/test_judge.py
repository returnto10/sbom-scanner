import unittest

from sbom_scanner.models import Component, Ecosystem, Verdict
from sbom_scanner.judge.versions import compare_versions
from sbom_scanner.judge.ranges import judge


def advisory(events=None, *, ranges=None, versions=None, ecosystem='npm', name='demo'):
    entry = {'package': {'ecosystem': ecosystem, 'name': name}}
    if events is not None:
        entry['ranges'] = [{'type': 'SEMVER' if ecosystem == 'npm' else 'ECOSYSTEM',
                            'events': events}]
    if ranges is not None:
        entry['ranges'] = ranges
    if versions is not None:
        entry['versions'] = versions
    return {'id': 'TEST-1', 'affected': [entry]}


def assess(version, data, ecosystem=Ecosystem.NPM, name='demo'):
    return judge(Component(ecosystem, name, version), data)


class VersionTests(unittest.TestCase):
    def test_ordering_matrix(self):
        cases = [
            (Ecosystem.NPM, '1.0.0-alpha', '1.0.0', -1),
            (Ecosystem.NPM, '1.0.0-alpha.1', '1.0.0-alpha.beta', -1),
            (Ecosystem.NPM, '1.0.0+one', '1.0.0+two', 0),
            (Ecosystem.NPM, '2.0.0', '1.0.0', 1),
            (Ecosystem.PYPI, '1.0.dev1', '1.0a1', -1),
            (Ecosystem.PYPI, '1.0rc1', '1.0', -1),
            (Ecosystem.PYPI, '1.0', '1.0.post1', -1),
            (Ecosystem.PYPI, '1!1.0', '2.0', 1),
            (Ecosystem.PYPI, '1.0', '1.0.0', 0),
        ]
        for eco, a, b, expected in cases:
            with self.subTest(a=a, b=b):
                self.assertEqual(compare_versions(eco, a, b), expected)

    def test_invalid_and_unknown_ecosystem(self):
        for eco, a in [(Ecosystem.NPM, '1.0'), (Ecosystem.NPM, 'v1.0.0'),
                       (Ecosystem.PYPI, 'invalid'), ('Maven', '1.0'), (Ecosystem.NPM, None)]:
            with self.subTest(eco=eco, a=a), self.assertRaises(ValueError):
                compare_versions(eco, a, '1.0.0')


class JudgeTests(unittest.TestCase):
    def test_endpoints_and_zero(self):
        for end, at, after in [('fixed', Verdict.NOT_AFFECTED, Verdict.NOT_AFFECTED),
                               ('last_affected', Verdict.AFFECTED, Verdict.NOT_AFFECTED),
                               ('limit', Verdict.NOT_AFFECTED, Verdict.NOT_AFFECTED)]:
            data = advisory([{'introduced': '0'}, {end: '2.0.0'}])
            for v, expected in [('1.9.9', Verdict.AFFECTED), ('2.0.0', at), ('2.0.1', after)]:
                with self.subTest(end=end, v=v):
                    self.assertEqual(assess(v, data).assessment.verdict, expected)

    def test_unsorted_events_multiple_intervals(self):
        data = advisory([{'fixed': '4.0.0'}, {'introduced': '3.0.0'},
                         {'fixed': '2.0.0'}, {'introduced': '1.0.0'}])
        for v, affected in [('0.9.0', False), ('1.0.0', True), ('2.1.0', False),
                            ('3.0.0', True), ('4.0.0', False)]:
            self.assertEqual(assess(v, data).assessment.verdict,
                             Verdict.AFFECTED if affected else Verdict.NOT_AFFECTED)

    def test_open_range_and_infinite_limit(self):
        for events in ([{'introduced': '0'}], [{'introduced': '1.0.0'}, {'limit': '*'}]):
            self.assertEqual(assess('99.0.0', advisory(events)).assessment.verdict, Verdict.AFFECTED)

    def test_limits_are_union_not_sequential_closures(self):
        data = advisory([{'introduced': '0'}, {'limit': '2.0.0'}, {'limit': '4.0.0'}])
        self.assertEqual(assess('3.0.0', data).assessment.verdict, Verdict.AFFECTED)
        self.assertEqual(assess('4.0.0', data).assessment.verdict, Verdict.NOT_AFFECTED)

    def test_versions_and_ranges_are_union(self):
        data = advisory([{'introduced': '1.0.0'}, {'fixed': '2.0.0'}], versions=['3.0.0'])
        for v in ('1.5.0', '3.0.0'):
            self.assertEqual(assess(v, data).assessment.verdict, Verdict.AFFECTED)
        self.assertEqual(assess('4.0.0', data).assessment.verdict, Verdict.NOT_AFFECTED)

    def test_multiple_ranges_and_entries(self):
        data = advisory(ranges=[{'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '1.0.0'}]},
                                {'type': 'SEMVER', 'events': [{'introduced': '2.0.0'}]}])
        self.assertEqual(assess('2.5.0', data).assessment.verdict, Verdict.AFFECTED)
        data['affected'].append(advisory(versions=['1.5.0'])['affected'][0])
        self.assertEqual(assess('1.5.0', data).assessment.verdict, Verdict.AFFECTED)

    def test_pypi_normalization_and_boundaries(self):
        data = advisory([{'introduced': '0'}, {'fixed': '1!2.0'}],
                        ecosystem='PyPI', name='my-package')
        self.assertEqual(assess('1!2.0rc1', data, Ecosystem.PYPI, 'My_Package').assessment.verdict,
                         Verdict.AFFECTED)
        self.assertEqual(assess('1!2.0', data, Ecosystem.PYPI, 'My.Package').assessment.verdict,
                         Verdict.NOT_AFFECTED)

    def test_non_matching_package_is_not_affected_by_this_advisory(self):
        self.assertEqual(assess('1.0.0', advisory(versions=['1.0.0'], name='other')).assessment.verdict,
                         Verdict.NOT_AFFECTED)

    def test_invalid_input_never_safe(self):
        for data in (None, [], {}, {'affected': []}, {'affected': 'bad'}, {'affected': [None]},
                     {'affected': [{'package': {}}]}, advisory(), advisory(versions='1'),
                     advisory(ranges='bad'), advisory(versions=['bad']), advisory(ranges=[None])):
            with self.subTest(data=data):
                self.assertEqual(assess('1.0.0', data).assessment.verdict, Verdict.UNKNOWN)
        self.assertEqual(assess('bad', advisory(versions=['1.0.0'])).assessment.verdict, Verdict.UNKNOWN)

    def test_unsupported_and_bad_ranges(self):
        bad = [
            {'type': 'GIT', 'events': [{'introduced': '0'}]},
            {'type': 'FUTURE', 'events': [{'introduced': '0'}]},
            {'type': 'SEMVER', 'events': []},
            {'type': 'SEMVER', 'events': 'bad'},
            {'type': 'SEMVER', 'events': [None]},
            {'type': 'SEMVER', 'events': [{'fixed': '2.0.0'}]},
            {'type': 'SEMVER', 'events': [{'introduced': 'bad'}]},
            {'type': 'SEMVER', 'events': [{'introduced': '0', 'fixed': '2.0.0'}]},
            {'type': 'SEMVER', 'events': [{'introduced': '0'}, {'unknown': '2.0.0'}]},
            {'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': None}]},
            {'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '2.0.0'}, {'last_affected': '3.0.0'}]},
            {'type': 'SEMVER', 'events': [{'introduced': '1.0.0'}, {'fixed': '1.0.0'}]},
        ]
        for r in bad:
            with self.subTest(r=r):
                self.assertEqual(assess('1.0.0', advisory(ranges=[r])).assessment.verdict, Verdict.UNKNOWN)

    def test_known_hit_wins_over_unknown_but_miss_does_not(self):
        data = advisory(ranges=[{'type': 'GIT'}], versions=['1.0.0'])
        self.assertEqual(assess('1.0.0', data).assessment.verdict, Verdict.AFFECTED)
        self.assertEqual(assess('2.0.0', data).assessment.verdict, Verdict.UNKNOWN)

    def test_withdrawn_is_not_reported_as_fixed(self):
        data = advisory(versions=['1.0.0']); data['withdrawn'] = '2026-01-01T00:00:00Z'
        result = assess('1.0.0', data)
        self.assertEqual(result.assessment.verdict, Verdict.UNKNOWN)
        self.assertEqual(result.assessment.reason, 'withdrawn_advisory')
        self.assertEqual(result.fixed_candidates, ())

    def test_candidate_rechecks_all_ranges_and_versions(self):
        data = advisory([{'introduced': '0'}, {'fixed': '2.0.0'},
                         {'introduced': '2.0.0-alpha'}, {'fixed': '3.0.0'}], versions=['2.0.0'])
        result = assess('1.0.0', data)
        self.assertEqual(result.fixed_candidates, ('3.0.0',))
        self.assertTrue(any('ranges/0' in e for e in result.evidence))

    def test_unknown_ranges_prevent_fix_recommendation(self):
        data = advisory([{'introduced': '0'}, {'fixed': '2.0.0'}])
        data['affected'][0]['ranges'].append({'type': 'GIT'})
        self.assertEqual(assess('1.0.0', data).fixed_candidates, ())

    def test_last_affected_does_not_invent_next_version(self):
        self.assertEqual(assess('1.0.0', advisory([{'introduced': '0'},
                         {'last_affected': '2.0.0'}])).fixed_candidates, ())

    def test_equivalent_fix_versions_deduplicated(self):
        data = advisory(ranges=[
            {'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '2.0.0+a'}]},
            {'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '2.0.0+b'}]},
        ])
        result = assess('1.0.0', data)
        self.assertEqual(result.fixed_candidates, ('2.0.0+a',))
        self.assertEqual(compare_versions(Ecosystem.NPM, result.fixed_candidates[0], '2.0.0'), 0)

    def test_old_fix_skipped_and_other_range_blocks_candidate(self):
        data = advisory(ranges=[
            {'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '1.0.0'}]},
            {'type': 'SEMVER', 'events': [{'introduced': '2.0.0'}, {'fixed': '3.0.0'}]},
            {'type': 'SEMVER', 'events': [{'introduced': '3.0.0'}, {'fixed': '4.0.0'}]},
        ])
        self.assertEqual(assess('2.5.0', data).fixed_candidates, ('4.0.0',))

    def test_invalid_identity_and_other_ecosystem(self):
        for package in (None, [], {'name': 'demo'}, {'name': '', 'ecosystem': 'npm'}):
            self.assertEqual(assess('1.0.0', {'affected': [{'package': package}]}).assessment.verdict,
                             Verdict.UNKNOWN)
        self.assertEqual(assess('1.0.0', advisory(versions=['1.0.0'], ecosystem='PyPI')).assessment.verdict,
                         Verdict.NOT_AFFECTED)

    def test_prerelease_and_pypi_semver_type_mismatch(self):
        self.assertEqual(assess('1.0.0-alpha.1', advisory([{'introduced': '0'},
                         {'fixed': '1.0.0'}])).assessment.verdict, Verdict.AFFECTED)
        data = advisory(ranges=[{'type': 'SEMVER', 'events': [{'introduced': '0'}]}], ecosystem='PyPI')
        self.assertEqual(assess('1.0', data, Ecosystem.PYPI).assessment.verdict, Verdict.UNKNOWN)
