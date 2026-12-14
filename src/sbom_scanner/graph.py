"""Deterministic shortest introduction paths over occurrence identities."""

from collections import deque

from sbom_scanner.models import ContractError, ParsedGraph


def shortest_paths(graph: ParsedGraph, direct_ids: tuple[str, ...]) -> dict[str, tuple[str, ...]]:
    """One shortest path per reachable instance; direct instances have depth 0.

    Sort roots and neighbors to make ties independent of input ordering.
    Unreachable instances are omitted rather than assigned an invented root.
    """
    adjacent: dict[str, set[str]] = {item.id: set() for item in graph.occurrences}
    for root in direct_ids:
        if root not in adjacent:
            raise ContractError('unknown_root', 'direct_ids')
    for edge in graph.edges:
        adjacent[edge.parent].add(edge.child)
    paths = {root: (root,) for root in sorted(set(direct_ids))}
    queue = deque(paths)
    while queue:
        parent = queue.popleft()
        for child in sorted(adjacent[parent]):
            if child not in paths:
                paths[child] = (*paths[parent], child)
                queue.append(child)
    return paths
