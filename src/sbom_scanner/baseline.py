"""Compare a scan against an earlier report and explain every difference.

A disappearance is not a fix. Only a *comparable*, *complete* current run that
still returns the advisory document and locally judges the version outside the
affected ranges counts as ``fixed_confirmed``. Everything else keeps its own
label: component removed, component upgraded, advisory withdrawn, advisory no
longer returned upstream, lookup incomplete, or undetermined. The point is to
make "it went away" impossible to read as "we fixed it".
"""

from dataclasses import dataclass, replace
import json
from pathlib import Path
import re

from sbom_scanner.models import Coverage, Verdict
from sbom_scanner.scanner import TOOL, ScanReport

SCHEMA = 'sbom.scan/v1'
LOOKUPS = ('complete', 'partial', 'blocked')
SCOPES = ('version', 'package')

# Ordered by how much attention a change deserves; also the sort order.
KINDS = ('new_finding', 'regressed', 'upgrade_still_affected', 'fixed_unconfirmed',
         'advisory_missing', 'withdrawn', 'component_upgraded', 'component_removed',
         'lookup_incomplete', 'undetermined', 'fixed_confirmed', 'resolved_not_affected')
_PRIORITY = {kind: index for index, kind in enumerate(KINDS)}

KIND_LABELS = {
    'new_finding': '新增受影响',
    'regressed': '重新受影响',
    'upgrade_still_affected': '升级后仍受影响',
    'fixed_unconfirmed': '消失未确认',
    'advisory_missing': '上游不再返回',
    'withdrawn': '公告被撤回',
    'component_upgraded': '组件升级',
    'component_removed': '组件移除',
    'lookup_incomplete': '查询不完整',
    'undetermined': '无法判定',
    'fixed_confirmed': '确认修复',
    'resolved_not_affected': '转为不受影响',
}
KIND_TONES = {kind: 'neutral' for kind in KINDS}
KIND_TONES.update({'new_finding': 'bad', 'regressed': 'bad', 'fixed_confirmed': 'ok',
                   'upgrade_still_affected': 'warn', 'fixed_unconfirmed': 'warn',
                   'advisory_missing': 'warn', 'withdrawn': 'warn',
                   'lookup_incomplete': 'warn', 'undetermined': 'warn'})

_VERDICTS = frozenset(item.value for item in Verdict)


class BaselineError(ValueError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class BaselineComponent:
    key: str
    ecosystem: str
    name: str
    version: str
    lookup_status: str
    lookup_scope: str
    assessments: dict[str, tuple[str, str]]


@dataclass(frozen=True, slots=True)
class ScanView:
    """One scan reduced to what a comparison reads: identity, config, components.

    The same type is built from a live ``ScanReport`` and from a stored payload,
    so the CLI and the API run one comparison instead of two readings of the
    same document. Verdicts stay as strings here because a payload only has
    strings; nothing in a comparison needs the enum back.
    """

    id: str
    generated_at: str
    verdict_digest: str
    tool: str
    coverage: str
    scope: str
    policy: tuple[str, tuple[str, ...]]
    input_sha256: str
    components: dict[str, BaselineComponent]


# The earlier side of a comparison. Kept as an alias because "a baseline" is
# still what ``--baseline`` and the diff endpoint accept.
Baseline = ScanView


@dataclass(frozen=True, slots=True)
class Change:
    kind: str
    component: str
    advisory: str
    detail: str
    baseline_verdict: str | None = None
    current_verdict: str | None = None

    def as_json(self) -> dict:
        return {'kind': self.kind, 'component': self.component, 'advisory': self.advisory,
                'detail': self.detail, 'baseline_verdict': self.baseline_verdict,
                'current_verdict': self.current_verdict}


@dataclass(frozen=True, slots=True)
class BaselineDiff:
    baseline_id: str
    baseline_generated_at: str
    baseline_verdict_digest: str
    baseline_coverage: str
    baseline_input_sha256: str
    current_id: str
    current_verdict_digest: str
    current_coverage: str
    input_changed: bool
    comparable: bool
    incomparable_reasons: tuple[str, ...]
    counts: dict[str, int]
    changes: tuple[Change, ...]

    @property
    def verdict_changed(self) -> bool:
        return self.baseline_verdict_digest != self.current_verdict_digest

    def as_json(self) -> dict:
        return {
            'baseline': {'id': self.baseline_id, 'generated_at': self.baseline_generated_at,
                         'verdict_digest': self.baseline_verdict_digest,
                         'coverage': self.baseline_coverage,
                         'input_sha256': self.baseline_input_sha256},
            'current': {'id': self.current_id, 'verdict_digest': self.current_verdict_digest,
                        'coverage': self.current_coverage},
            'input_changed': self.input_changed,
            'verdict_changed': self.verdict_changed,
            'comparable': self.comparable,
            'incomparable_reasons': list(self.incomparable_reasons),
            'counts': dict(self.counts),
            'changes': [item.as_json() for item in self.changes],
        }


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _hex(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None


def baseline_from_payload(payload: object) -> ScanView:
    """Read only the fields a comparison needs; reject anything ambiguous."""
    try:
        if not isinstance(payload, dict) or payload.get('schema') != SCHEMA:
            raise ValueError()
        scan, input_info = payload['scan'], payload['input']
        public = scan['config']['public']
        coverage = payload['coverage']['status']
        entries = payload['components']
        if not isinstance(entries, list):
            raise ValueError()
        components = {}
        for entry in entries:
            lookup = entry['lookup']
            assessments = {}
            for item in entry['assessments']:
                advisory, verdict, reason = item['advisory'], item['verdict'], item['reason']
                if not _text(advisory) or verdict not in _VERDICTS or not _text(reason):
                    raise ValueError()
                assessments[advisory] = (verdict, reason)
            component = BaselineComponent(
                entry['key'], entry['ecosystem'], entry['name'], entry['version'],
                lookup['status'], lookup['scope'], assessments)
            if not all(_text(value) for value in (component.key, component.ecosystem,
                                                  component.name, component.version)):
                raise ValueError()
            if component.lookup_status not in LOOKUPS or component.lookup_scope not in SCOPES:
                raise ValueError()
            if component.key in components:
                raise ValueError()
            components[component.key] = component
        body = ScanView(
            scan['id'], scan['generated_at'], scan['verdict_digest'], scan['tool'], coverage,
            scan['config']['scope'], (public['mode'], tuple(public['packages'])),
            input_info['sha256'], components)
    except (KeyError, TypeError, AttributeError, ValueError):
        raise BaselineError('invalid_baseline') from None
    if not all(_hex(value) for value in (body.id, body.verdict_digest, body.input_sha256)):
        raise BaselineError('invalid_baseline')
    if not _text(body.generated_at) or not _text(body.tool):
        raise BaselineError('invalid_baseline')
    if body.coverage not in ('complete', 'partial') or body.scope not in SCOPES:
        raise BaselineError('invalid_baseline')
    if body.policy[0] not in ('all', 'none', 'list'):
        raise BaselineError('invalid_baseline')
    if not isinstance(body.policy[1], tuple) or not all(isinstance(item, str) for item in body.policy[1]):
        raise BaselineError('invalid_baseline')
    return body


def load_baseline(path: Path) -> ScanView:
    try:
        raw = Path(path).read_bytes()
    except OSError:
        raise BaselineError('unreadable_baseline') from None
    try:
        payload = json.loads(raw.decode('utf-8'))
    except (ValueError, UnicodeError):
        raise BaselineError('invalid_baseline') from None
    return baseline_from_payload(payload)


def _policy_of(report: ScanReport) -> tuple[str, tuple[str, ...]]:
    policy = report.config.policy
    return policy.mode, tuple(sorted(f'{ecosystem}:{name}' for ecosystem, name in policy.packages))


def view_from_report(report: ScanReport) -> ScanView:
    """The live report as the same shape a stored payload yields.

    ``coverage`` is read from the report's own property, so an incomplete run is
    still incomplete here: a view is a reduction, not a relaxation.
    """
    components = {}
    for component in report.components:
        components[component.key] = BaselineComponent(
            component.key, component.ecosystem, component.name, component.version,
            component.lookup_status, component.lookup_scope,
            {advisory: (item.verdict.value, item.reason)
             for advisory, item in component.assessment_map.items()})
    return ScanView(report.id, report.generated_at, report.verdict_digest(), TOOL,
                    report.coverage.value, report.config.scope, _policy_of(report),
                    report.input_sha256, components)


def _incomparable(baseline: ScanView, current: ScanView) -> tuple[str, ...]:
    reasons = []
    if baseline.tool != TOOL:
        reasons.append('tool_changed')
    if baseline.scope != current.scope:
        reasons.append('scope_changed')
    if baseline.policy != current.policy:
        reasons.append('policy_changed')
    return tuple(reasons)


def compare(baseline: ScanView, report: ScanReport) -> BaselineDiff:
    """The CLI's entry point: a stored baseline against a report just produced."""
    return compare_views(baseline, view_from_report(report))


def compare_views(baseline: ScanView, current: ScanView) -> BaselineDiff:
    """Explain every difference between two scans; neither side is trusted.

    Both sides are views, so an API diff between two stored payloads and a CLI
    diff against a file cannot drift apart.
    """
    reasons = _incomparable(baseline, current)
    comparable = not reasons
    complete = current.coverage == Coverage.COMPLETE.value
    present = current.components
    def changes_by_name(source, other):
        groups = {}
        for key in source.keys() - other.keys():
            component = source[key]
            groups.setdefault((component.ecosystem, component.name), []).append(component)
        return groups

    removed = changes_by_name(baseline.components, present)
    added = changes_by_name(present, baseline.components)
    pairs = {name: (removed[name][0], added[name][0]) for name in removed.keys() & added.keys()
             if len(removed[name]) == len(added[name]) == 1}
    counts = {kind: 0 for kind in KINDS}
    still_affected = 0
    changes: list[Change] = []

    def emit(kind: str, component: str, advisory: str, detail: str,
             baseline_verdict: str | None, current_verdict: str | None) -> None:
        counts[kind] += 1
        changes.append(Change(kind, component, advisory, detail, baseline_verdict, current_verdict))

    for key, previous in sorted(baseline.components.items()):
        now = present.get(key)
        for advisory, (verdict, reason) in sorted(previous.assessments.items()):
            if now is None:
                if verdict == Verdict.NOT_AFFECTED.value:
                    continue  # nothing was claimed, so nothing disappeared
                _, replacement = pairs.get((previous.ecosystem, previous.name), (None, None))
                if replacement is None:
                    emit('component_removed', key, advisory, 'component_absent',
                         verdict, None)
                else:
                    carried = replacement.assessments.get(advisory)
                    if (verdict == Verdict.AFFECTED.value and carried is not None
                            and carried[0] == Verdict.AFFECTED.value):
                        # The successor still carries it; the "new version"
                        # loop reports that once, as upgrade_still_affected.
                        continue
                    emit('component_upgraded', key, advisory,
                         f'{previous.version} -> {replacement.version}', verdict, None)
                continue
            found = now.assessments.get(advisory)
            if found is None:
                if verdict == Verdict.NOT_AFFECTED.value:
                    continue
                if now.lookup_status != 'complete':
                    emit('lookup_incomplete', key, advisory, f'lookup_{now.lookup_status}',
                         verdict, None)
                else:
                    detail = ('candidate_list_narrowed_upstream' if now.lookup_scope == 'version'
                              else 'candidate_list_changed')
                    emit('advisory_missing', key, advisory, detail, verdict, None)
                continue
            current_verdict, current_reason = found
            if verdict == Verdict.AFFECTED.value:
                if current_verdict == Verdict.AFFECTED.value:
                    still_affected += 1
                elif current_verdict == Verdict.NOT_AFFECTED.value:
                    if comparable and complete and now.lookup_status == 'complete' \
                            and current_reason == 'outside_affected_data':
                        emit('fixed_confirmed', key, advisory, 'judged_outside_ranges',
                             verdict, current_verdict)
                    else:
                        emit('fixed_unconfirmed', key, advisory, _unconfirmed(comparable, complete,
                                                                             current_reason),
                             verdict, current_verdict)
                elif current_verdict == Verdict.UNKNOWN.value:
                    if current_reason == 'withdrawn_advisory':
                        emit('withdrawn', key, advisory, current_reason, verdict, current_verdict)
                    else:
                        emit('undetermined', key, advisory, current_reason, verdict, current_verdict)
            elif verdict == Verdict.NOT_AFFECTED.value:
                if current_verdict == Verdict.AFFECTED.value:
                    emit('regressed', key, advisory, current_reason, verdict, current_verdict)
                elif current_verdict == Verdict.UNKNOWN.value:
                    emit('undetermined', key, advisory, f'became_undecidable: {current_reason}',
                         verdict, current_verdict)
            else:  # baseline was unknown
                if current_verdict == Verdict.AFFECTED.value:
                    emit('regressed', key, advisory, current_reason, verdict, current_verdict)
                elif current_verdict == Verdict.NOT_AFFECTED.value:
                    emit('resolved_not_affected', key, advisory, current_reason, verdict, current_verdict)

    for component in sorted(present.values(), key=lambda item: item.key):
        previous = baseline.components.get(component.key)
        for advisory, (verdict, reason) in sorted(component.assessments.items()):
            if previous is not None and advisory in previous.assessments:
                continue
            if verdict != Verdict.AFFECTED.value and verdict != Verdict.UNKNOWN.value:
                continue
            if previous is None:
                # Only a unique departure and arrival can be paired.
                peer, _ = pairs.get((component.ecosystem, component.name), (None, None))
                carries = peer.assessments.get(advisory) if peer else None
                if verdict == Verdict.AFFECTED.value and carries and carries[0] == Verdict.AFFECTED.value:
                    # Same advisory, same package, new version: it followed the
                    # upgrade. Calling this "new" would raise a false alarm.
                    emit('upgrade_still_affected', component.key, advisory,
                         f'{peer.version} -> {component.version}', carries[0], verdict)
                    continue
                detail = 'component_upgraded_from_baseline' if peer else 'component_added'
            elif previous.lookup_status != 'complete':
                detail = f'baseline_lookup_{previous.lookup_status}'
            else:
                detail = 'advisory_not_in_baseline'
            kind = 'new_finding' if verdict == Verdict.AFFECTED.value else 'undetermined'
            emit(kind, component.key, advisory, detail, None, verdict)

    changes.sort(key=lambda item: (_PRIORITY[item.kind], item.component, item.advisory))
    counts['still_affected'] = still_affected
    return BaselineDiff(
        baseline.id, baseline.generated_at, baseline.verdict_digest, baseline.coverage,
        baseline.input_sha256, current.id, current.verdict_digest, current.coverage,
        baseline.input_sha256 != current.input_sha256, comparable, reasons, counts, tuple(changes))


def _unconfirmed(comparable: bool, complete: bool, reason: str) -> str:
    if not comparable:
        return 'runs_not_comparable'
    if not complete:
        return 'current_coverage_incomplete'
    return reason


def attach(report: ScanReport, diff: BaselineDiff) -> ScanReport:
    """Attach a diff without touching the fingerprint: it explains, not concludes."""
    return replace(report, baseline=diff)
