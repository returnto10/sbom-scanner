import unittest

from sbom_scanner.models import (
    Assessment, Component, ContractError, Coverage, DependencyEdge,
    Ecosystem, Occurrence, ParsedGraph, Source, Verdict,
)


class ModelContracts(unittest.TestCase):
    def component(self, **overrides):
        return Component(**({'ecosystem': Ecosystem.NPM, 'name': 'demo',
                             'version': '1.0.0'} | overrides))

    def test_unknown_source_is_preserved(self):
        self.assertEqual(self.component().source, Source.UNKNOWN)

    def test_unrecognised_version_is_not_dropped(self):
        self.assertEqual(self.component(version='not-a-version').version,
                         'not-a-version')

    def test_empty_fields_have_stable_error_without_value(self):
        for field in ('name', 'version'):
            with self.subTest(field=field):
                with self.assertRaises(ContractError) as caught:
                    self.component(**{field: '  '})
                self.assertEqual(caught.exception.code, 'empty_field')
                self.assertEqual(caught.exception.field, field)

    def test_enum_strings_are_not_silently_accepted(self):
        for field, value in [('ecosystem', 'npm'), ('source', 'private')]:
            with self.subTest(field=field):
                with self.assertRaises(ContractError):
                    self.component(**{field: value})

    def test_distinct_occurrences_of_same_component_survive(self):
        c = self.component()
        a = Occurrence('a', c, 'package-lock.json', 'node_modules/demo')
        b = Occurrence('b', c, 'package-lock.json', 'node_modules/x/node_modules/demo')
        graph = ParsedGraph((a, b), (DependencyEdge('a', 'b'),))
        self.assertEqual(len(graph.occurrences), 2)

    def test_duplicate_occurrence_ids_rejected(self):
        a = Occurrence('a', self.component(), 'package-lock.json')
        with self.assertRaises(ContractError) as caught:
            ParsedGraph((a, a))
        self.assertEqual(caught.exception.code, 'duplicate_occurrence')

    def test_dangling_edges_rejected(self):
        a = Occurrence('a', self.component(), 'package-lock.json')
        with self.assertRaises(ContractError) as caught:
            ParsedGraph((a,), (DependencyEdge('a', 'missing'),))
        self.assertEqual(caught.exception.code, 'dangling_edge')

    def test_cycle_is_valid_graph_data(self):
        a = Occurrence('a', self.component(), 'package-lock.json')
        self.assertEqual(len(ParsedGraph((a,), (DependencyEdge('a', 'a'),)).edges), 1)

    def test_partial_coverage_requires_reason(self):
        with self.assertRaises(ContractError):
            ParsedGraph(coverage=Coverage.PARTIAL)
        graph = ParsedGraph(coverage=Coverage.PARTIAL,
                            diagnostics=('unsupported lockfile',))
        self.assertEqual(graph.coverage, Coverage.PARTIAL)

    def test_complete_coverage_cannot_hide_diagnostics(self):
        with self.assertRaises(ContractError):
            ParsedGraph(diagnostics=('unsupported input',))

    def test_unknown_is_default_not_safe(self):
        self.assertEqual(Assessment(reason='unsupported version').verdict,
                         Verdict.UNKNOWN)

    def test_all_verdicts_require_evidence(self):
        for verdict in Verdict:
            with self.subTest(verdict=verdict):
                with self.assertRaises(ContractError):
                    Assessment(reason='', verdict=verdict)

    def test_mutable_collections_rejected(self):
        with self.assertRaises(ContractError):
            ParsedGraph(occurrences=[])

    def test_empty_graph_is_not_a_clean_scan_verdict(self):
        graph = ParsedGraph()
        self.assertEqual(graph.occurrences, ())
        self.assertFalse(hasattr(graph, 'verdict'))


if __name__ == '__main__':
    unittest.main()
