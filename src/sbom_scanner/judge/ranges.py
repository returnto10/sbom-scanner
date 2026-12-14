"""OSV timeline evaluation, conservative unknowns and verified fix candidates.

Implements https://ossf.github.io/osv-schema/#evaluation for supported linear
version types. This does not infer safety for other advisories or source code.
"""

from dataclasses import dataclass, replace

from packaging.utils import canonicalize_name

from sbom_scanner.models import Assessment, Component, Ecosystem, Verdict
from .versions import compare_versions, parse_version


@dataclass(frozen=True, slots=True)
class Judgment:
    assessment: Assessment
    evidence: tuple[str, ...] = ()
    fixed_candidates: tuple[str, ...] = ()


def _range(ecosystem: Ecosystem, version: str, data: object) -> tuple[bool, tuple[str, ...]]:
    """Validate an entire range before returning a conclusion from it."""
    if not isinstance(data, dict):
        raise ValueError('invalid_range')
    supported = ('SEMVER', 'ECOSYSTEM') if ecosystem is Ecosystem.NPM else ('ECOSYSTEM',)
    if data.get('type') not in supported:
        raise ValueError('unsupported_range_type')
    events = data.get('events')
    if not isinstance(events, list) or not events:
        raise ValueError('invalid_events')
    timeline = []
    limits = []
    fixed = []
    kinds = set()
    for event in events:
        if not isinstance(event, dict) or len(event) != 1:
            raise ValueError('invalid_event')
        kind, raw = next(iter(event.items()))
        if kind not in ('introduced', 'fixed', 'last_affected', 'limit') or not isinstance(raw, str):
            raise ValueError('invalid_event')
        kinds.add(kind)
        if kind == 'limit':
            limits.append(None if '*' in raw else parse_version(ecosystem, raw))
        else:
            key = (0,) if kind == 'introduced' and raw == '0' else (1, parse_version(ecosystem, raw))
            timeline.append((key, kind))
            if kind == 'fixed':
                fixed.append(raw)
    if 'introduced' not in kinds or {'fixed', 'last_affected'} <= kinds:
        raise ValueError('invalid_timeline')
    timeline.sort(key=lambda item: item[0])
    for previous, current in zip(timeline, timeline[1:]):
        if previous[0] == current[0] and previous[1] != current[1]:
            raise ValueError('conflicting_events')
    v = parse_version(ecosystem, version)
    if limits and not any(limit is None or v < limit for limit in limits):
        return False, tuple(fixed)
    vulnerable = False
    for key, kind in timeline:
        if kind == 'introduced' and (key == (0,) or v >= key[1]):
            vulnerable = True
        elif kind == 'fixed' and v >= key[1]:
            vulnerable = False
        elif kind == 'last_affected' and v > key[1]:
            vulnerable = False
    return vulnerable, tuple(fixed)


def _matches(component: Component, package: object) -> bool:
    if not isinstance(package, dict):
        raise ValueError('invalid_package_identity')
    name, ecosystem = package.get('name'), package.get('ecosystem')
    if not isinstance(name, str) or not name.strip() or not isinstance(ecosystem, str) or not ecosystem:
        raise ValueError('invalid_package_identity')
    if ecosystem != component.ecosystem.value:
        return False
    if component.ecosystem is Ecosystem.PYPI:
        return canonicalize_name(name) == canonicalize_name(component.name)
    return name == component.name


def _evaluate(component: Component, advisory: object) -> Judgment:
    def unknown(reason: str) -> Judgment:
        return Judgment(Assessment(reason, Verdict.UNKNOWN))

    if not isinstance(advisory, dict):
        return unknown('invalid_advisory')
    if 'withdrawn' in advisory:
        return unknown('withdrawn_advisory')
    try:
        parse_version(component.ecosystem, component.version)
    except ValueError:
        return unknown('invalid_version')
    entries = advisory.get('affected')
    if not isinstance(entries, list) or not entries:
        return unknown('missing_affected_data')
    hits, errors, evidence, candidates = [], [], [], []
    matched = False
    for index, entry in enumerate(entries):
        pointer = f'/affected/{index}'
        try:
            if not isinstance(entry, dict) or not _matches(component, entry.get('package')):
                if not isinstance(entry, dict):
                    raise ValueError('invalid_affected_entry')
                continue
        except ValueError as exc:
            errors.append(f'{pointer}: {exc}')
            continue
        matched = True
        versions, ranges = entry.get('versions', []), entry.get('ranges', [])
        if not versions and not ranges:
            errors.append(f'{pointer}: missing_version_data')
        if not isinstance(versions, list):
            errors.append(f'{pointer}/versions: invalid_versions')
        else:
            for vi, version in enumerate(versions):
                ep = f'{pointer}/versions/{vi}'
                try:
                    equal = compare_versions(component.ecosystem, component.version, version) == 0
                    evidence.append(f'{ep}: {"matched" if equal else "not_matched"}')
                    if equal:
                        hits.append(ep)
                except ValueError:
                    errors.append(f'{ep}: invalid_version')
        if not isinstance(ranges, list):
            errors.append(f'{pointer}/ranges: invalid_ranges')
        else:
            for ri, item in enumerate(ranges):
                ep = f'{pointer}/ranges/{ri}'
                try:
                    hit, fixes = _range(component.ecosystem, component.version, item)
                    candidates.extend(fixes)
                    evidence.append(f'{ep}: {"matched" if hit else "not_matched"}')
                    if hit:
                        hits.append(ep)
                except ValueError as exc:
                    errors.append(f'{ep}: {exc}')
    if hits:
        assessment = Assessment('matched_affected_data', Verdict.AFFECTED)
    elif errors:
        assessment = Assessment('incomplete_or_unsupported_data', Verdict.UNKNOWN)
    else:
        assessment = Assessment('outside_affected_data' if matched else 'package_not_listed', Verdict.NOT_AFFECTED)
    return Judgment(assessment, tuple(evidence + errors), tuple(candidates))


def judge(component: Component, advisory: object) -> Judgment:
    """Judge one component against one advisory, not overall package safety.

    Only fixed endpoints that re-evaluate as NOT_AFFECTED are returned as
    candidates. They are not compatibility guarantees or automatic upgrades.
    """
    result = _evaluate(component, advisory)
    if result.assessment.verdict is not Verdict.AFFECTED:
        return replace(result, fixed_candidates=())
    candidates = []
    for candidate in sorted(set(result.fixed_candidates), key=lambda v: (parse_version(component.ecosystem, v), v)):
        if compare_versions(component.ecosystem, candidate, component.version) <= 0:
            continue
        if candidates and compare_versions(component.ecosystem, candidates[-1], candidate) == 0:
            continue
        check = _evaluate(replace(component, version=candidate), advisory)
        if check.assessment.verdict is Verdict.NOT_AFFECTED:
            candidates.append(candidate)
    return replace(result, fixed_candidates=tuple(candidates))
