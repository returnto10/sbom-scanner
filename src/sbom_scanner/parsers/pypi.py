"""Conservative requirements inventory, never a dependency resolver.

Conditional pins are retained without evaluating this host's environment.
Includes, index configuration, VCS and URLs are never followed.
"""

from dataclasses import dataclass
import re

from packaging.requirements import Requirement, InvalidRequirement
from packaging.utils import canonicalize_name
from packaging.version import Version, InvalidVersion

from sbom_scanner.models import Component, ContractError, Coverage, Ecosystem, Occurrence, ParsedGraph

MAX_REQUIREMENTS_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class RequirementsParseResult:
    graph: ParsedGraph
    direct_ids: tuple[str, ...] = ()


def parse_requirements(text: str, *, lockfile: str = 'requirements.txt') -> RequirementsParseResult:
    if not isinstance(text, str):
        raise ContractError('invalid_type', 'text')
    if len(text.encode('utf-8')) > MAX_REQUIREMENTS_BYTES:
        raise ContractError('input_too_large', 'requirements')
    diagnostics = ['requirements_dependency_graph_unknown']
    occurrences = []
    pins: dict[str, set[str]] = {}
    pending = ''
    start = 1
    logical = []
    for number, raw in enumerate(text.lstrip('\ufeff').splitlines(), 1):
        if not pending:
            start = number
        line = raw.rstrip()
        # Continuations precede comment processing, matching pip's text format.
        slashes = len(line) - len(line.rstrip('\\'))
        if slashes % 2:
            pending += line[:-1] + ' '
            continue
        logical.append((start, pending + line))
        pending = ''
    if pending:
        diagnostics.append(f'dangling_continuation: line:{start}')
    for number, raw in logical:
        line = re.split(r'(^|\s)#', raw, maxsplit=1)[0].strip()
        if not line:
            continue
        location = f'line:{number}'

        def note(code: str) -> None:
            diagnostics.append(f'{code}: {location}')

        if line.startswith('-'):
            note('unsupported_requirement_option')
            continue
        # Hashes restrict artifacts, not package version identity. Validate the
        # supported SHA256 syntax then discard; this tool never installs them.
        pieces = re.split(r'\s+--hash(?:=|\s+)', line)
        if len(pieces) > 1 and any(not re.fullmatch(r'sha256:[0-9a-fA-F]{64}', p.strip()) for p in pieces[1:]):
            note('unsupported_or_invalid_hash')
            continue
        try:
            req = Requirement(pieces[0])
        except InvalidRequirement:
            note('invalid_requirement')
            continue
        if req.url:
            note('unsupported_requirement_url')
            continue
        specifiers = list(req.specifier)
        if len(specifiers) != 1 or specifiers[0].operator not in ('==', '===') or '*' in specifiers[0].version:
            note('unpinned_requirement')
            continue
        version = specifiers[0].version
        try:
            Version(version)
        except InvalidVersion:
            note('invalid_requirement_version')
            continue
        if req.marker:
            note('conditional_requirement_not_evaluated')
        if req.extras:
            note('extras_dependencies_not_expanded')
        name = str(canonicalize_name(req.name))
        pins.setdefault(name, set()).add(str(Version(version)))
        if len(pins[name]) > 1:
            note('conflicting_requirement_pins')
        occurrences.append(Occurrence(location, Component(Ecosystem.PYPI, name, version), lockfile, location))
    return RequirementsParseResult(ParsedGraph(tuple(occurrences), (), Coverage.PARTIAL, tuple(diagnostics)))
