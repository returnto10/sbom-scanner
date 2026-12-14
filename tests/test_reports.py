"""C2: official offline schema validation plus report semantics."""

from copy import deepcopy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import socket
from unittest import mock

from jsonschema import ValidationError
from packageurl import PackageURL

from test_cli import Base, FakeOsv, SIMPLE, LOCK, advisory, client, lockfile
from schema_validation import SCHEMAS, validate_report
from sbom_scanner import cli
from sbom_scanner.models import Verdict
from sbom_scanner.report.sarif import render_sarif
from sbom_scanner.report.cyclonedx import render_cyclonedx
from sbom_scanner.scanner import PublicPolicy, ScanConfig, scan_input


class StandardReportTests(Base):
    def three_states(self):
        unknown = advisory('TEST-UNKNOWN')
        unknown['affected'][0]['ranges'][0]['type'] = 'GIT'
        return self.scan(fake=FakeOsv(advisory('TEST-AFFECTED'),
                                     advisory('TEST-CLEAR', introduced='9.0.0'), unknown))[0]

    def validate_both(self, report):
        sarif, cdx = render_sarif(report), render_cyclonedx(report)
        with mock.patch.object(socket, 'socket', side_effect=AssertionError('network')):
            validate_report(sarif, 'sarif-2.1.0.json')
            validate_report(cdx, 'bom-1.6.schema.json')
        return sarif, cdx

    def test_three_states_schema_and_semantics(self):
        report = self.three_states()
        sarif, cdx = self.validate_both(report)
        results = {r['ruleId']: r for r in sarif['runs'][0]['results']}
        self.assertEqual({k: v['kind'] for k, v in results.items()},
                         {'TEST-AFFECTED': 'fail', 'TEST-CLEAR': 'pass', 'TEST-UNKNOWN': 'review'})
        self.assertEqual(results['TEST-CLEAR']['level'], 'none')
        statuses = {v['id']: v['affects'][0]['versions'][0]['status'] for v in cdx['vulnerabilities']}
        self.assertEqual(statuses, {'TEST-AFFECTED':'affected', 'TEST-CLEAR':'unaffected', 'TEST-UNKNOWN':'unknown'})
        for vulnerability in cdx['vulnerabilities']:
            self.assertNotIn('ratings', vulnerability)
            self.assertNotIn('state', vulnerability['analysis'])
        self.assertNotIn('dependencies', cdx)
        self.assertEqual(cdx['compositions'][0]['aggregate'], 'incomplete')
        self.assertEqual(sarif['runs'][0]['properties']['coverage'], 'partial')

    def test_empty_clean_and_blocked_are_valid_but_distinguishable(self):
        empty = lockfile({}, {})
        for text, config in ((empty, self.config), (SIMPLE, self.config),
                             (SIMPLE, ScanConfig(policy=PublicPolicy('none')))):
            with self.subTest(text=text, policy=config.policy):
                report, _ = self.scan(text=text, config=config)
                sarif, cdx = self.validate_both(report)
                self.assertEqual(sarif['runs'][0]['results'], [])
                self.assertEqual(len(cdx['components']), len(report.components))
                invocation = sarif['runs'][0]['invocations'][0]
                self.assertEqual(bool(invocation.get('toolExecutionNotifications')), bool(report.coverage_reasons()))
                props = {p['name']:p['value'] for p in cdx['metadata']['properties']}
                self.assertEqual(props['sbom:coverage'], report.coverage.value)

    def test_npm_occurrences_do_not_invent_source_lines(self):
        report, _ = self.scan(fake=FakeOsv(advisory('TEST')))
        sarif, cdx = self.validate_both(report)
        location = sarif['runs'][0]['results'][0]['locations'][0]
        self.assertEqual(location['physicalLocation']['artifactLocation']['uri'], 'package-lock.json')
        self.assertNotIn('region', location['physicalLocation'])
        occurrence = cdx['components'][0]['evidence']['occurrences'][0]
        self.assertNotIn('line', occurrence)
        self.assertEqual(occurrence['location'], LOCK)
        self.assertIn('node_modules/lodash', occurrence['additionalContext'])

    def test_requirements_actual_logical_start_line_and_quoted_filename(self):
        raw = '# comment\nRequests==2.0 \\\n --hash=sha256:' + 'a'*64 + '\n'
        adv = advisory('TEST', package='requests', ecosystem='PyPI')
        adv['affected'][0]['ranges'][0]['type'] = 'ECOSYSTEM'
        report = scan_input(raw, 'req #中文.txt', store=self.store, config=self.config,
                            client=client(self.store, FakeOsv(adv)))
        sarif, cdx = self.validate_both(report)
        physical = sarif['runs'][0]['results'][0]['locations'][0]['physicalLocation']
        self.assertEqual(physical['region']['startLine'], 2)
        self.assertEqual(physical['artifactLocation']['uri'], 'req%20%23%E4%B8%AD%E6%96%87.txt')
        component = cdx['components'][0]
        self.assertEqual(component['purl'], 'pkg:pypi/requests@2.0')
        self.assertEqual(component['evidence']['occurrences'][0]['line'], 2)

    def test_refs_distinguish_versions_and_preserve_duplicate_instances(self):
        text = lockfile({'a':'1','lodash':'4'}, {
            'node_modules/a':{'version':'1.0.0','dependencies':{'lodash':'3'}},
            'node_modules/lodash':{'version':'4.17.20'},
            'node_modules/a/node_modules/lodash':{'version':'3.0.0'},
            'node_modules/b/node_modules/lodash':{'name':'lodash','version':'4.17.20'}})
        report, _ = self.scan(text=text, fake=FakeOsv(advisory('TEST')))
        sarif, cdx = self.validate_both(report)
        refs = [c['bom-ref'] for c in cdx['components']]
        self.assertEqual(len(refs), len(set(refs)))
        self.assertTrue(all(a['ref'] in refs for v in cdx['vulnerabilities'] for a in v['affects']))
        duplicated = next(c for c in cdx['components'] if c.get('purl') == 'pkg:npm/lodash@4.17.20')
        self.assertEqual(len(duplicated['evidence']['occurrences']), 2)
        self.assertEqual(len({v['bom-ref'] for v in cdx['vulnerabilities']}), 2)

    def test_scope_and_reserved_version_characters_roundtrip(self):
        report, _ = self.scan()
        component = replace(report.components[0], name='@team/lib', version='1.0.0+build', key='npm:@team/lib@1.0.0+build')
        report = replace(report, components=(component,))
        _, cdx = self.validate_both(report)
        purl = PackageURL.from_string(cdx['components'][0]['purl'])
        self.assertEqual((purl.namespace, purl.name, purl.version), ('@team','lib','1.0.0+build'))

    def test_unrepresentable_name_is_preserved_without_fabricating_purl(self):
        report, _ = self.scan()
        component = replace(report.components[0], name='bad/name/extra', key='npm:bad/name/extra@1.0.0')
        _, cdx = self.validate_both(replace(report, components=(component,)))
        self.assertEqual(cdx['components'][0]['name'], 'bad/name/extra')
        self.assertNotIn('purl', cdx['components'][0])

    def test_references_survive_evidence_refresh_and_conclusion_change(self):
        report = self.three_states()
        component = report.components[0]
        changed = replace(report, id='a'*64, generated_at='2030-01-01T00:00:00Z',
                          components=(replace(component, assessments=tuple(
                              replace(a, snapshot='b'*64, verdict=Verdict.UNKNOWN) for a in component.assessments)),))
        first_s, first_c = self.validate_both(report)
        second_s, second_c = self.validate_both(changed)
        def fingerprints(doc):
            return {r['ruleId']:r['partialFingerprints'] for r in doc['runs'][0]['results']}
        self.assertEqual(fingerprints(first_s), fingerprints(second_s))
        self.assertEqual([c['bom-ref'] for c in first_c['components']], [c['bom-ref'] for c in second_c['components']])
        self.assertEqual([v['bom-ref'] for v in first_c['vulnerabilities']], [v['bom-ref'] for v in second_c['vulnerabilities']])

    def test_invalid_documents_fail_official_schemas(self):
        report, _ = self.scan(fake=FakeOsv(advisory('TEST')))
        sarif, cdx = self.validate_both(report)
        bad = deepcopy(sarif)
        bad['runs'][0]['results'][0]['locations'][0]['physicalLocation']['region'] = {'startLine':0}
        with self.assertRaises(ValidationError):
            validate_report(bad, 'sarif-2.1.0.json')
        bad = deepcopy(cdx)
        bad['vulnerabilities'][0]['affects'][0]['versions'][0]['status'] = 'safe'
        with self.assertRaises(ValidationError):
            validate_report(bad, 'bom-1.6.schema.json')
        bad = deepcopy(cdx)
        bad['metadata']['timestamp'] = 'not-a-time'
        with self.assertRaises(ValidationError):
            validate_report(bad, 'bom-1.6.schema.json')
        bad = deepcopy(sarif)
        bad['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation']['uri'] = 'bad path'
        with self.assertRaises(ValidationError):
            validate_report(bad, 'sarif-2.1.0.json')

    def test_same_advisory_on_multiple_ecosystems_has_separate_refs(self):
        report, _ = self.scan(fake=FakeOsv(advisory('TEST')))
        first = report.components[0]
        second = replace(first, key='PyPI:lodash@4.17.20', ecosystem='PyPI')
        sarif, cdx = self.validate_both(replace(report, components=(first,second)))
        self.assertEqual(len(sarif['runs'][0]['tool']['driver']['rules']), 1)
        self.assertEqual(len(cdx['vulnerabilities']), 2)
        self.assertNotEqual(cdx['components'][0]['bom-ref'], cdx['components'][1]['bom-ref'])
        self.assertNotEqual(cdx['vulnerabilities'][0]['bom-ref'], cdx['vulnerabilities'][1]['bom-ref'])

    def test_record_without_occurrence_does_not_fabricate_location(self):
        report, _ = self.scan(fake=FakeOsv(advisory('TEST')))
        report = replace(report, components=(replace(report.components[0], occurrences=()),))
        sarif, cdx = self.validate_both(report)
        self.assertEqual(sarif['runs'][0]['results'][0]['locations'], [])
        self.assertNotIn('evidence', cdx['components'][0])

    def test_vendored_schema_hashes_and_external_spdx_are_offline(self):
        manifest = json.loads((SCHEMAS/'manifest.json').read_text(encoding='utf-8'))
        for entry in manifest['files']:
            self.assertEqual(hashlib.sha256((SCHEMAS/entry['file']).read_bytes()).hexdigest(), entry['sha256'])
        report, _ = self.scan()
        cdx = render_cyclonedx(report)
        cdx['components'][0]['licenses'] = [{'license':{'id':'MIT'}}]
        with mock.patch.object(socket, 'socket', side_effect=AssertionError('network')):
            validate_report(cdx, 'bom-1.6.schema.json')

    def test_cli_scan_and_replay_all_formats_without_network_on_replay(self):
        paths = {flag:str(self.root/(flag+'.json')) for flag in ('json','sarif','cyclonedx')}
        html = str(self.root/'report.html')
        output_args = [x for flag,path in paths.items() for x in ('--'+flag,path)] + ['--html',html]
        code, _, err = self.run_main(self.scan_argv(*output_args), FakeOsv(advisory('TEST')))
        self.assertEqual((code, err), (1, ''))
        original = {flag:json.loads(Path(path).read_text(encoding='utf-8')) for flag,path in paths.items()}
        validate_report(original['sarif'], 'sarif-2.1.0.json')
        validate_report(original['cyclonedx'], 'bom-1.6.schema.json')
        self.assertTrue(Path(html).is_file())
        with mock.patch.object(cli, 'OsvClient', side_effect=AssertionError('client')), \
             mock.patch.object(socket, 'socket', side_effect=AssertionError('network')):
            code = cli.main(['replay',original['json']['evidence']['manifest'],'--input',str(self.lock),
                             '--store',str(self.store_path),'--quiet',*output_args])
        self.assertEqual(code, 1)
        for flag, path in paths.items():
            self.assertTrue(Path(path).is_file())
        replay = json.loads(Path(paths['sarif']).read_text(encoding='utf-8'))
        self.assertEqual(replay['runs'][0]['results'], original['sarif']['runs'][0]['results'])

    def test_renderers_are_pure_and_deterministic(self):
        report = self.three_states()
        original = report.payload()
        for render in (render_sarif, render_cyclonedx):
            self.assertEqual(render(report), render(report))
        self.assertEqual(original, report.payload())
