"""Conservative package-lock v2/v3 inventory and dependency reconstruction."""

from dataclasses import dataclass
import json
import re

from sbom_scanner.models import (
    Component, ContractError, Coverage, DependencyEdge, Ecosystem, Occurrence,
    ParsedGraph,
)

# Only canonical install locations; no filesystem normalization or traversal.
_PART = r"[A-Za-z0-9_~][A-Za-z0-9._~-]*"
_NAME = rf"(?:@{_PART}/)?{_PART}"
_LOCATION = re.compile(rf"node_modules/{_NAME}(?:/node_modules/{_NAME})*")
_PACKAGE_NAME = re.compile(_NAME)
MAX_LOCKFILE_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class NpmParseResult:
    graph: ParsedGraph
    direct_ids: tuple[str, ...]


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ContractError("duplicate_json_key", "lockfile")
        result[key] = value
    return result


def _resolve(parent: str, name: str, packages: dict) -> str | None:
    """Return nearest RAW entry, even if invalid, to avoid false fallback."""
    current = parent
    while True:
        candidate = f"{current}/node_modules/{name}" if current else f"node_modules/{name}"
        if candidate in packages:
            return candidate
        if not current:
            return None
        current = current.rsplit('/node_modules/', 1)[0] if '/node_modules/' in current else ''


def parse_package_lock(text: str, *, lockfile: str = "package-lock.json") -> NpmParseResult:
    """Parse a locked inventory, not the installed tree of the current OS.

    Unknown local entries yield partial coverage. Invalid document structure is
    rejected. Source remains UNKNOWN until an explicit provenance policy exists.
    """
    if not isinstance(text, str):
        raise ContractError("invalid_type", "text")
    if not isinstance(lockfile, str) or not lockfile.strip():
        raise ContractError("empty_field", "lockfile")
    if len(text.encode('utf-8')) > MAX_LOCKFILE_BYTES:
        raise ContractError("input_too_large", "lockfile")
    try:
        data = json.loads(text, object_pairs_hook=_unique_object)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ContractError("invalid_json", "lockfile") from exc
    if not isinstance(data, dict):
        raise ContractError("invalid_type", "document")
    if type(data.get('lockfileVersion')) is not int or data['lockfileVersion'] not in (2, 3):
        raise ContractError("unsupported_lockfile_version", "lockfileVersion")
    packages = data.get('packages')
    if not isinstance(packages, dict):
        raise ContractError("invalid_type", "packages")

    diagnostics: set[str] = set()
    declarations: dict[str, dict[str, tuple[str, bool]]] = {}
    aliases: set[str] = set()

    def note(code: str, location: str) -> None:
        # Never include resolved URLs or raw dependency specs in diagnostics.
        diagnostics.add(f"{code}: {location or '<root>'}")

    if not isinstance(packages.get(''), dict):
        note('missing_root_metadata', '')
    for location, entry in sorted(packages.items()):
        if location and not _LOCATION.fullmatch(location):
            note('unsupported_location', location)
            continue
        if not isinstance(entry, dict):
            note('invalid_package_record', location)
            continue
        if entry.get('peerDependencies') or entry.get('workspaces'):
            note('unsupported_peer_or_workspace', location)
        deps: dict[str, tuple[str, bool]] = {}
        fields = ['dependencies']
        if not location:
            fields.append('devDependencies')
        fields.append('optionalDependencies')
        for field in fields:
            values = entry.get(field, {})
            if not isinstance(values, dict):
                note('invalid_dependency_map', location)
                continue
            for name, spec in values.items():
                if not _PACKAGE_NAME.fullmatch(name) or not isinstance(spec, str) or not spec.strip():
                    note('invalid_dependency_declaration', location)
                    continue
                deps[name] = (spec, field == 'optionalDependencies')
        declarations[location] = deps
        for name, (spec, _) in deps.items():
            if spec.startswith('npm:'):
                note('unsupported_alias', location)
                target = _resolve(location, name, packages)
                if target is not None:
                    aliases.add(target)

    instances: dict[str, Occurrence] = {}
    for location, entry in sorted(packages.items()):
        if not location or location not in declarations:
            continue
        if location in aliases:
            continue
        if entry.get('link'):
            note('unsupported_link', location)
            continue
        version = entry.get('version')
        name = entry.get('name', location.rsplit('node_modules/', 1)[-1])
        if not isinstance(name, str) or not _PACKAGE_NAME.fullmatch(name):
            note('invalid_package_name', location)
            continue
        if not isinstance(version, str) or not version.strip():
            note('missing_or_invalid_version', location)
            continue
        if entry.get('hasShrinkwrap'):
            note('nested_shrinkwrap_unread', location)
        instances[location] = Occurrence(
            location, Component(Ecosystem.NPM, name, version), lockfile, location,
        )

    edges: set[tuple[str, str]] = set()
    direct: set[str] = set()
    for parent, deps in sorted(declarations.items()):
        if parent and parent not in instances:
            continue
        for name, (spec, optional) in sorted(deps.items()):
            if spec.startswith('npm:'):
                continue
            target = _resolve(parent, name, packages)
            if target is None:
                if not optional:
                    note('missing_required_dependency', parent)
                continue
            if target not in instances:
                note('unresolved_dependency_record', parent)
                continue
            if parent:
                edges.add((parent, target))
            else:
                direct.add(target)
    graph = ParsedGraph(
        tuple(instances.values()),
        tuple(DependencyEdge(*edge) for edge in sorted(edges)),
        Coverage.PARTIAL if diagnostics else Coverage.COMPLETE,
        tuple(sorted(diagnostics)),
    )
    return NpmParseResult(graph, tuple(sorted(direct)))
