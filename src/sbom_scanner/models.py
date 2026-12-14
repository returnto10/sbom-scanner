"""Immutable input contracts, independent of IO and ecosystem version rules."""

from dataclasses import dataclass
from enum import StrEnum


class ContractError(ValueError):
    """Stable machine-readable error without echoing potentially private input."""

    def __init__(self, code: str, field: str) -> None:
        self.code = code
        self.field = field
        super().__init__(f"{code}: {field}")


class Ecosystem(StrEnum):
    NPM = "npm"
    PYPI = "PyPI"


class Source(StrEnum):
    PUBLIC = "public"
    PRIVATE = "private"
    UNKNOWN = "unknown"


class Coverage(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"


class Verdict(StrEnum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    UNKNOWN = "unknown"


def _text(value: object, field: str) -> None:
    if not isinstance(value, str):
        raise ContractError("invalid_type", field)
    if not value.strip():
        raise ContractError("empty_field", field)


def _typed(value: object, expected: type, field: str) -> None:
    if not isinstance(value, expected):
        raise ContractError("invalid_type", field)


@dataclass(frozen=True, slots=True)
class Component:
    ecosystem: Ecosystem
    name: str
    version: str
    source: Source = Source.UNKNOWN

    def __post_init__(self) -> None:
        _typed(self.ecosystem, Ecosystem, "ecosystem")
        _typed(self.source, Source, "source")
        _text(self.name, "name")
        _text(self.version, "version")


@dataclass(frozen=True, slots=True)
class Occurrence:
    id: str
    component: Component
    lockfile: str
    location: str | None = None

    def __post_init__(self) -> None:
        _text(self.id, "id")
        _typed(self.component, Component, "component")
        _text(self.lockfile, "lockfile")
        if self.location is not None:
            _text(self.location, "location")


@dataclass(frozen=True, slots=True)
class DependencyEdge:
    parent: str
    child: str

    def __post_init__(self) -> None:
        _text(self.parent, "parent")
        _text(self.child, "child")


@dataclass(frozen=True, slots=True)
class ParsedGraph:
    """Coverage describes parsing only, not vulnerability lookup completeness."""

    occurrences: tuple[Occurrence, ...] = ()
    edges: tuple[DependencyEdge, ...] = ()
    coverage: Coverage = Coverage.COMPLETE
    diagnostics: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _typed(self.coverage, Coverage, "coverage")
        for field, items, kind in (
            ("occurrences", self.occurrences, Occurrence),
            ("edges", self.edges, DependencyEdge),
            ("diagnostics", self.diagnostics, str),
        ):
            _typed(items, tuple, field)
            for item in items:
                _typed(item, kind, field)
        for diagnostic in self.diagnostics:
            _text(diagnostic, "diagnostics")
        ids = {item.id for item in self.occurrences}
        if len(ids) != len(self.occurrences):
            raise ContractError("duplicate_occurrence", "occurrences")
        if any(edge.parent not in ids or edge.child not in ids for edge in self.edges):
            raise ContractError("dangling_edge", "edges")
        if (self.coverage is Coverage.PARTIAL) != bool(self.diagnostics):
            raise ContractError("coverage_mismatch", "diagnostics")


@dataclass(frozen=True, slots=True)
class Assessment:
    """A reason is required for every verdict, including unknown."""

    reason: str
    verdict: Verdict = Verdict.UNKNOWN

    def __post_init__(self) -> None:
        _text(self.reason, "reason")
        _typed(self.verdict, Verdict, "verdict")
