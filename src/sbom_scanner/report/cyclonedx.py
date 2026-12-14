"""CycloneDX 1.6 inventory and version findings, without claiming exploitability."""

import json
import re
from urllib.parse import quote

from packageurl import PackageURL

from sbom_scanner.models import Verdict
from sbom_scanner.scanner import ComponentRecord, ScanReport, TOOL_VERSION
from .common import provenance, source_line, stable_ref

SCHEMA_URI = 'http://cyclonedx.org/schema/bom-1.6.schema.json'
_STATUSES = {Verdict.AFFECTED: 'affected', Verdict.NOT_AFFECTED: 'unaffected', Verdict.UNKNOWN: 'unknown'}


def _properties(values: dict) -> list[dict]:
    return [{'name': 'sbom:' + name,
             'value': value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)}
            for name, value in sorted(values.items())]


def _package_url(component: ComponentRecord) -> str | None:
    name, namespace = component.name, None
    if component.ecosystem == 'npm':
        if name.startswith('@') and name.count('/') == 1:
            namespace, name = name.split('/', 1)
            if not re.fullmatch(r'@[A-Za-z0-9._~-]+', namespace):
                return None
        if not re.fullmatch(r'[A-Za-z0-9._~-]+', name):
            return None
    elif component.ecosystem != 'PyPI':
        return None
    return PackageURL(type=component.ecosystem.lower(), namespace=namespace,
                      name=name, version=component.version).to_string()


def render_cyclonedx(report: ScanReport) -> dict:
    components, vulnerabilities = [], []
    for component in sorted(report.components, key=lambda item: item.key):
        reference = stable_ref('component', component.key)
        properties = {'component_key': component.key, 'lookup_status': component.lookup_status,
                      'lookup_scope': component.lookup_scope, 'lookup_notes': list(component.lookup_notes),
                      'lookup_diagnostics': list(component.lookup_diagnostics),
                      'occurrences': [o.as_json() for o in component.occurrences]}
        item = {'type': 'library', 'bom-ref': reference, 'name': component.name, 'version': component.version}
        purl = _package_url(component)
        if purl:
            item['purl'] = purl
        else:
            properties['purl_unavailable'] = 'unrepresentable_package_name'
        occurrences = []
        for occurrence in sorted(component.occurrences, key=lambda item: item.id):
            found = {'bom-ref': stable_ref('occurrence', component.key, occurrence.lockfile, occurrence.id),
                     'location': occurrence.lockfile,
                     'additionalContext': json.dumps(occurrence.as_json(), ensure_ascii=False, sort_keys=True)}
            line = source_line(component.ecosystem, occurrence)
            if line is not None:
                found['line'] = line
            occurrences.append(found)
        if occurrences:
            item['evidence'] = {'occurrences': occurrences}
        item['properties'] = _properties(properties)
        components.append(item)
        for assessment in sorted(component.assessments, key=lambda item: item.advisory):
            vulnerabilities.append({
                'bom-ref': stable_ref('vulnerability', component.key, assessment.advisory),
                'id': assessment.advisory,
                'source': {'name': 'OSV', 'url': 'https://osv.dev/vulnerability/' + quote(assessment.advisory, safe='')},
                'affects': [{'ref': reference, 'versions': [{'version': component.version,
                                                            'status': _STATUSES[assessment.verdict]}]}],
                'analysis': {'detail': f'版本判定：{assessment.verdict.value}；原因：{assessment.reason}。'
                             '仅比较版本与公告；未验证可达性、可利用性或升级兼容性。'},
                'properties': _properties({'verdict': assessment.verdict.value, 'reason': assessment.reason,
                                           'snapshot': assessment.snapshot, 'evidence': list(assessment.evidence),
                                           'fixed_candidates': list(assessment.fixed)}),
            })
    metadata = provenance(report)
    metadata['dependency_graph'] = 'not_exported'
    return {'$schema': SCHEMA_URI, 'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
            'metadata': {'timestamp': report.generated_at,
                         'tools': {'components': [{'type': 'application', 'name': 'sbom-scanner', 'version': TOOL_VERSION}]},
                         'properties': _properties(metadata)},
            'components': components, 'vulnerabilities': vulnerabilities,
            'compositions': [{'aggregate': 'incomplete'}]}
