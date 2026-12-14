"""SARIF 2.1.0 export; levels express presentation, never invented CVSS."""

from urllib.parse import quote

from sbom_scanner.models import Verdict
from sbom_scanner.scanner import ScanReport, TOOL_VERSION
from .common import provenance, source_line, stable_ref

SCHEMA_URI = 'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json'
_KINDS = {Verdict.AFFECTED: ('fail', 'warning'),
          Verdict.UNKNOWN: ('review', 'warning'), Verdict.NOT_AFFECTED: ('pass', 'none')}
_LABELS = {Verdict.AFFECTED: '版本受影响', Verdict.UNKNOWN: '无法判定',
           Verdict.NOT_AFFECTED: '当前版本不受此公告影响'}


def render_sarif(report: ScanReport) -> dict:
    ids = sorted({a.advisory for c in report.components for a in c.assessments})
    indexes = {advisory: index for index, advisory in enumerate(ids)}
    rules = [{'id': advisory, 'shortDescription': {'text': f'OSV 公告 {advisory}'},
              'helpUri': 'https://osv.dev/vulnerability/' + quote(advisory, safe='')}
             for advisory in ids]
    results = []
    for component in sorted(report.components, key=lambda item: item.key):
        for assessment in sorted(component.assessments, key=lambda item: item.advisory):
            kind, level = _KINDS[assessment.verdict]
            locations = []
            for occurrence in sorted(component.occurrences, key=lambda item: item.id):
                physical = {'artifactLocation': {'uri': quote(occurrence.lockfile, safe='')}}
                line = source_line(component.ecosystem, occurrence)
                if line is not None:
                    physical['region'] = {'startLine': line}
                locations.append({'physicalLocation': physical,
                                  'properties': {'occurrence': occurrence.as_json()}})
            results.append({
                'ruleId': assessment.advisory, 'ruleIndex': indexes[assessment.advisory],
                'kind': kind, 'level': level,
                'message': {'text': f'{component.key}：{_LABELS[assessment.verdict]}（{assessment.reason}）。'
                            '此判断仅基于版本和公告，不代表可达性或可利用性已验证。'},
                'locations': locations,
                'partialFingerprints': {'componentAdvisory/v1': stable_ref('finding', component.key, assessment.advisory)},
                'properties': {'component': component.key, 'verdict': assessment.verdict.value,
                               'reason': assessment.reason, 'fixed_candidates': list(assessment.fixed),
                               'snapshot': assessment.snapshot, 'evidence': list(assessment.evidence),
                               'lookup_scope': component.lookup_scope, 'lookup_status': component.lookup_status},
            })
    invocation = {'executionSuccessful': True}
    reasons = report.coverage_reasons()
    if reasons:
        invocation['toolExecutionNotifications'] = [
            {'level': 'warning', 'message': {'text': f'覆盖不完整：{reason}'}} for reason in reasons]
    return {'$schema': SCHEMA_URI, 'version': '2.1.0', 'runs': [{
        'tool': {'driver': {'name': 'sbom-scanner', 'version': TOOL_VERSION, 'rules': rules}},
        'invocations': [invocation], 'results': results,
        'properties': provenance(report),
    }]}
