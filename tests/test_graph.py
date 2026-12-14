import unittest

from sbom_scanner.graph import shortest_paths
from sbom_scanner.models import Component, ContractError, DependencyEdge, Ecosystem, Occurrence, ParsedGraph


class PathTests(unittest.TestCase):
    def graph(self, edges):
        c = Component(Ecosystem.NPM, 'x', '1')
        return ParsedGraph(tuple(Occurrence(x, c, 'lock') for x in 'abcd'),
                           tuple(DependencyEdge(a, b) for a, b in edges))

    def test_cycle_terminates_and_orphan_is_not_invented(self):
        paths = shortest_paths(self.graph([('a', 'b'), ('b', 'a'), ('b', 'c')]), ('a',))
        self.assertEqual(paths, {'a': ('a',), 'b': ('a', 'b'), 'c': ('a', 'b', 'c')})

    def test_multiple_roots_take_shortest_route(self):
        paths = shortest_paths(self.graph([('a', 'b'), ('b', 'c'), ('d', 'c')]), ('a', 'd'))
        self.assertEqual(paths['c'], ('d', 'c'))

    def test_tie_is_deterministic(self):
        edges = [('a', 'c'), ('b', 'c')]
        self.assertEqual(shortest_paths(self.graph(edges), ('b', 'a'))['c'], ('a', 'c'))

    def test_unknown_root_rejected(self):
        with self.assertRaises(ContractError):
            shortest_paths(self.graph([]), ('missing',))
