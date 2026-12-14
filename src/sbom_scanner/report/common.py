"""Shared identity and provenance contracts for standard report exporters."""

import hashlib
import json
import re

from sbom_scanner.scanner import OccurrenceRecord, ScanReport


def stable_ref(kind: str, *parts: str) -> str:
    payload = json.dumps(parts, ensure_ascii=True, separators=(',', ':')).encode()
    return f'{kind}-' + hashlib.sha256(payload).hexdigest()


def source_line(ecosystem: str, occurrence: OccurrenceRecord) -> int | None:
    match = re.fullmatch(r'line:([1-9][0-9]*)', occurrence.location)
    return int(match[1]) if ecosystem == 'PyPI' and match else None


def provenance(report: ScanReport) -> dict:
    return {
        'scan_id': report.id,
        'verdict_digest': report.verdict_digest(),
        'mode': report.mode,
        'coverage': report.coverage.value,
        'coverage_reasons': list(report.coverage_reasons()),
        'parse_coverage': report.parse_coverage.value,
        'parse_diagnostics': list(report.parse_diagnostics),
        'config': report.config.as_json(),
        'notes': list(report.notes),
        'input_name': report.input_name,
        'input_sha256': report.input_sha256,
        'evidence_manifest': report.manifest,
    }
