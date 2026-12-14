"""Bridge the static browser UI to the Python scanner. No server or shell."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError

from sbom_scanner import baseline
from sbom_scanner.report.cyclonedx import render_cyclonedx
from sbom_scanner.report.html import render_html
from sbom_scanner.report.sarif import render_sarif
from sbom_scanner.scanner import PublicPolicy, ScanConfig, scan_input
from sbom_scanner.vulndb.osv import OsvClient
from sbom_scanner.vulndb.snapshot import SnapshotStore


def evaluate(name, text, consent, transport, previous=None):
    policy = PublicPolicy('all' if consent is True else 'none')
    config = ScanConfig(workers=1, policy=policy)
    with TemporaryDirectory() as directory:
        store = SnapshotStore(Path(directory))
        client = OsvClient(store, transport=transport, workers=1, attempts=1)
        report = scan_input(text, name, store=store, config=config, client=client,
                            store_path='browser:temporary')
        if previous:
            diff = baseline.compare(baseline.baseline_from_payload(previous), report)
            report = baseline.attach(report, diff)
        return {'report': report.payload(), 'html': render_html(report),
                'cdx': render_cyclonedx(report), 'sarif': render_sarif(report)}


def browser_request(method, path, payload, timeout):
    from js import requestOSV
    reply = requestOSV(method, path, json.dumps(payload), timeout)
    if not reply.status:
        raise TimeoutError()
    if reply.status != 200:
        raise HTTPError('OSV', reply.status, 'OSV request failed', {}, None)
    return bytes(reply.body.to_py())


def run(raw):
    item = json.loads(raw)
    result = evaluate(item['name'], item['text'], item['consent'],
                      browser_request, item.get('baseline'))
    return json.dumps(result, ensure_ascii=False)
