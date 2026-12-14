import json
from pathlib import Path
import unittest

from sbom_scanner.models import ContractError, Coverage, Source
from sbom_scanner.parsers.npm import MAX_LOCKFILE_BYTES, parse_package_lock


def parse(packages, version=3):
    return parse_package_lock(json.dumps({'lockfileVersion': version, 'packages': packages}))


class NpmParserTests(unittest.TestCase):
    def test_teaching_fixture_resolves_nested_and_hoisted(self):
        text = (Path(__file__).parent / 'fixtures/npm/hoisted-v3.json').read_text()
        result = parse_package_lock(text)
        self.assertEqual(result.graph.coverage, Coverage.COMPLETE)
        self.assertEqual(result.direct_ids, ('node_modules/app-a', 'node_modules/helper'))
        self.assertEqual({(e.parent, e.child) for e in result.graph.edges}, {
            ('node_modules/app-a', 'node_modules/app-a/node_modules/helper'),
            ('node_modules/app-a', 'node_modules/shared'),
        })

    def test_v2_ignores_legacy_dependency_tree(self):
        data = {'lockfileVersion': 2, 'packages': {'': {'dependencies': {'a': '*'}},
                'node_modules/a': {'version': '1'}},
                'dependencies': {'a': {'version': '999'}}}
        result = parse_package_lock(json.dumps(data))
        self.assertEqual([o.component.version for o in result.graph.occurrences], ['1'])

    def test_order_does_not_matter(self):
        p = {'': {'dependencies': {'a': '*'}}, 'node_modules/a': {'version': '1',
             'dependencies': {'b': '*'}}, 'node_modules/b': {'version': '2'}}
        self.assertEqual(parse(p), parse(dict(reversed(list(p.items())))))

    def test_scoped_name_and_ancestor_resolution(self):
        r = parse({'': {'dependencies': {'@org/a': '*'}},
                   'node_modules/@org/a': {'version': '1', 'dependencies': {'@org/b': '*'}},
                   'node_modules/@org/b': {'version': '2'}})
        self.assertEqual([o.component.name for o in r.graph.occurrences], ['@org/a', '@org/b'])
        self.assertEqual(r.graph.edges[0].child, 'node_modules/@org/b')

    def test_same_component_different_instances_not_merged(self):
        r = parse({'': {}, 'node_modules/a': {'version': '1'},
                   'node_modules/a/node_modules/b': {'version': '2'},
                   'node_modules/b': {'version': '2'}})
        self.assertEqual(len(r.graph.occurrences), 3)

    def test_missing_required_is_partial(self):
        r = parse({'': {'dependencies': {'missing': '*'}}})
        self.assertEqual(r.graph.coverage, Coverage.PARTIAL)
        self.assertEqual(r.direct_ids, ())

    def test_optional_overrides_required_and_can_be_absent(self):
        r = parse({'': {'dependencies': {'absent': '1'},
                        'optionalDependencies': {'absent': '2'}}})
        self.assertEqual(r.graph.coverage, Coverage.COMPLETE)

    def test_root_dev_dependency_included_but_nested_dev_not(self):
        r = parse({'': {'devDependencies': {'a': '*'}},
                   'node_modules/a': {'version': '1', 'devDependencies': {'not-installed': '*'}}})
        self.assertEqual(r.direct_ids, ('node_modules/a',))
        self.assertEqual(r.graph.coverage, Coverage.COMPLETE)

    def test_link_workspace_and_peer_are_explicitly_partial(self):
        for entry in ({'link': True, 'resolved': '../outside'},
                      {'version': '1', 'peerDependencies': {'p': '*'}}):
            with self.subTest(entry=entry):
                r = parse({'': {}, 'node_modules/a': entry})
                self.assertEqual(r.graph.coverage, Coverage.PARTIAL)
        self.assertEqual(parse({'': {}, 'packages/a': {'version': '1'}}).graph.coverage,
                         Coverage.PARTIAL)

    def test_invalid_nearest_node_does_not_fall_back(self):
        r = parse({'': {}, 'node_modules/a': {'version': '1', 'dependencies': {'b': '*'}},
                   'node_modules/a/node_modules/b': {}, 'node_modules/b': {'version': '2'}})
        self.assertEqual(r.graph.edges, ())
        self.assertEqual(r.graph.coverage, Coverage.PARTIAL)

    def test_unsupported_alias_does_not_invent_package_identity(self):
        r = parse({'': {'dependencies': {'alias': 'npm:real@1'}},
                   'node_modules/alias': {'version': '1'}})
        self.assertEqual(r.graph.occurrences, ())
        self.assertEqual(r.graph.coverage, Coverage.PARTIAL)

    def test_non_registry_version_source_stays_unknown(self):
        r = parse({'': {}, 'node_modules/a': {'version': 'odd-version',
                   'resolved': 'https://registry.npmjs.org/a/-/a.tgz'}})
        self.assertEqual(r.graph.occurrences[0].component.source, Source.UNKNOWN)
        self.assertEqual(r.graph.occurrences[0].component.version, 'odd-version')

    def test_invalid_input_and_duplicate_keys_rejected(self):
        for text in ('{', '[]', '{"lockfileVersion":1,"packages":{}}',
                     '{"lockfileVersion":3,"packages":[]}',
                     '{"lockfileVersion":3,"packages":{},"packages":{}}'):
            with self.subTest(text=text), self.assertRaises(ContractError):
                parse_package_lock(text)

    def test_malformed_local_records_are_partial_not_crashes(self):
        for value in (None, [], {'version': 1}, {'version': ''},
                      {'version': '1', 'dependencies': []}):
            with self.subTest(value=value):
                self.assertEqual(parse({'': {}, 'node_modules/a': value}).graph.coverage,
                                 Coverage.PARTIAL)

    def test_unsafe_locations_are_not_normalised_into_valid_packages(self):
        for location in ('../node_modules/a', '/node_modules/a', 'node_modules/../a',
                         'node_modules\\a', 'node_modules/a//node_modules/b'):
            with self.subTest(location=location):
                r = parse({'': {}, location: {'version': '1'}})
                self.assertEqual(r.graph.occurrences, ())
                self.assertEqual(r.graph.coverage, Coverage.PARTIAL)

    def test_missing_root_is_partial(self):
        self.assertEqual(parse({'node_modules/a': {'version': '1'}}).graph.coverage,
                         Coverage.PARTIAL)

    def test_deep_lookup_finds_parent_scope_before_root(self):
        r = parse({'': {},
                   'node_modules/a': {'version': '1'},
                   'node_modules/a/node_modules/b': {'version': '1', 'dependencies': {'c': '*'}},
                   'node_modules/a/node_modules/c': {'version': '2'},
                   'node_modules/c': {'version': '3'}})
        self.assertEqual(r.graph.edges[0].child, 'node_modules/a/node_modules/c')

    def test_size_limit_rejects_before_json_decode(self):
        with self.assertRaises(ContractError) as caught:
            parse_package_lock(' ' * (MAX_LOCKFILE_BYTES + 1))
        self.assertEqual(caught.exception.code, 'input_too_large')

    def test_invalid_dependency_name_cannot_escape_resolution_scope(self):
        r = parse({'': {'dependencies': {'../hidden': '*'}},
                   'node_modules/hidden': {'version': '1'}})
        self.assertEqual(r.direct_ids, ())
        self.assertEqual(r.graph.coverage, Coverage.PARTIAL)

    def test_missing_optional_target_with_present_record_is_not_ignored(self):
        r = parse({'': {'optionalDependencies': {'a': '*'}}, 'node_modules/a': {}})
        self.assertEqual(r.graph.coverage, Coverage.PARTIAL)
