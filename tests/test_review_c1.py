import json
from dataclasses import replace

from test_cli import Base, SIMPLE, LOCK
from sbom_scanner.models import Component, Ecosystem, Source, Occurrence, ParsedGraph
from sbom_scanner.scanner import replay_input, ScanError, MANIFEST_SOURCE, PublicPolicy, _group, load_manifest
from sbom_scanner.vulndb.osv import save_result, load_result


class ReviewTests(Base):
    def test_replay_rejects_result_for_another_package_or_version(self):
        report, _ = self.scan()
        body = json.loads(self.store.get(report.manifest).raw)
        original = load_result(self.store, body['components'][0]['result'])
        for changed in (replace(original, package=('npm', 'other')),
                        replace(original, query_version='99.0.0')):
            body['components'][0]['result'] = save_result(self.store, changed)
            key = self.store.put(MANIFEST_SOURCE, json.dumps(body).encode())
            with self.assertRaises(ScanError):
                replay_input(key, SIMPLE, LOCK, store=self.store)

    def test_empty_query_refresh_changes_id_not_verdict_digest(self):
        self.store.clock = lambda: '2026-01-01T00:00:00Z'
        first, _ = self.scan()
        self.store.clock = lambda: '2026-01-02T00:00:00Z'
        second, _ = self.scan()
        self.assertNotEqual(first.id, second.id)
        self.assertEqual(first.verdict_digest(), second.verdict_digest())

    def test_explicit_private_is_not_overridden_by_public_policy(self):
        component = Component(Ecosystem.NPM, 'private', '1.0.0', Source.PRIVATE)
        graph = ParsedGraph((Occurrence('a', component, LOCK),))
        grouped = _group(graph, PublicPolicy('all'))
        self.assertIs(next(iter(grouped.values()))[0].source, Source.PRIVATE)

    def test_private_duplicate_wins_in_both_orders(self):
        public = Component(Ecosystem.NPM, 'private', '1.0.0', Source.PUBLIC)
        private = replace(public, source=Source.PRIVATE)
        for first, second in ((public, private), (private, public)):
            graph = ParsedGraph((Occurrence('a', first, LOCK), Occurrence('b', second, LOCK)))
            grouped = _group(graph, PublicPolicy('all'))
            self.assertIs(next(iter(grouped.values()))[0].source, Source.PRIVATE)

    def test_legacy_version_evidence_requires_rescan(self):
        report, _ = self.scan()
        body = json.loads(self.store.get(report.manifest).raw)
        old = self.store.get(body['components'][0]['result'])
        data = json.loads(old.raw)
        del data['query_version']
        body['components'][0]['result'] = self.store.put(old.source, json.dumps(data).encode())
        key = self.store.put(MANIFEST_SOURCE, json.dumps(body).encode())
        with self.assertRaisesRegex(ScanError, 'evidence_component_mismatch'):
            replay_input(key, SIMPLE, LOCK, store=self.store)

    def test_nontext_manifest_allowlist_is_rejected(self):
        report, _ = self.scan()
        body = json.loads(self.store.get(report.manifest).raw)
        body['config']['public']['packages'] = [123]
        key = self.store.put(MANIFEST_SOURCE, json.dumps(body).encode())
        with self.assertRaisesRegex(ScanError, 'invalid_manifest'):
            load_manifest(self.store, key)

    def test_json_exposes_verdict_digest(self):
        report, _ = self.scan()
        self.assertEqual(report.payload()['scan']['verdict_digest'], report.verdict_digest())
