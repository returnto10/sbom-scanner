import unittest
from sbom_scanner.models import Coverage, Source, ContractError
from sbom_scanner.parsers.pypi import parse_requirements
from test_cli import Base, FakeOsv, client
from sbom_scanner.scanner import scan_input, replay_input


class RequirementsTests(unittest.TestCase):
    def test_pins_normalize_names_and_preserve_occurrences(self):
        r = parse_requirements('My_Pkg==1.0\nmy.pkg==1.0\n')
        self.assertEqual([x.component.name for x in r.graph.occurrences], ['my-pkg', 'my-pkg'])
        self.assertEqual(len({x.id for x in r.graph.occurrences}), 2)
        self.assertEqual(r.direct_ids, ())
        self.assertEqual(r.graph.edges, ())
        self.assertEqual(r.graph.coverage, Coverage.PARTIAL)
        self.assertTrue(all(x.component.source is Source.UNKNOWN for x in r.graph.occurrences))

    def test_continuation_hash_and_comments(self):
        text = '# generated\nrequests==2.0 \\\n --hash=sha256:' + 'a'*64 + ' # note\n'
        r = parse_requirements(text)
        self.assertEqual(len(r.graph.occurrences), 1)
        self.assertEqual(r.graph.occurrences[0].location, 'line:2')

    def test_unsupported_inputs_do_not_hide_supported_pins(self):
        for line in ('django>=2', 'django==2.*', 'django', '-r secret.txt', '-e ./repo',
                     'pkg @ https://secret.example/file.whl', 'git+ssh://private/repo',
                     'pkg===bad', '--index-url https://user:token@example.org', 'pkg==1 --weird=x'):
            with self.subTest(line=line):
                r = parse_requirements(line + '\nvalid==1.0')
                self.assertEqual(len(r.graph.occurrences), 1)
                self.assertGreater(len(r.graph.diagnostics), 1)
                self.assertNotIn('token', str(r.graph.diagnostics))

    def test_markers_are_not_evaluated_against_host(self):
        r = parse_requirements('pkg==1.0; python_version < "2.0"')
        self.assertEqual(len(r.graph.occurrences), 1)
        self.assertTrue(any('conditional' in d for d in r.graph.diagnostics))

    def test_extras_and_pep440(self):
        r = parse_requirements('Pkg[security]==1!2.0rc1\npkg2===1.0')
        self.assertEqual(len(r.graph.occurrences), 2)
        self.assertTrue(any('extras' in d for d in r.graph.diagnostics))

    def test_empty_input_does_not_claim_complete(self):
        self.assertEqual(parse_requirements('# empty').graph.coverage, Coverage.PARTIAL)

    def test_dangling_continuation(self):
        r = parse_requirements('pkg==1.0 \\')
        self.assertEqual(r.graph.occurrences, ())
        self.assertTrue(any('continuation' in d for d in r.graph.diagnostics))

    def test_invalid_hash_not_silently_ignored(self):
        r = parse_requirements('pkg==1.0 --hash=sha256:no')
        self.assertEqual(r.graph.occurrences, ())

    def test_conflicting_pins_flagged(self):
        r = parse_requirements('pkg==1.0\npkg==2.0')
        self.assertEqual(len(r.graph.occurrences), 2)
        self.assertTrue(any('conflicting' in d for d in r.graph.diagnostics))

    def test_bad_input_type_and_limit(self):
        for value in (None, ' ' * (8*1024*1024+1)):
            with self.assertRaises(ContractError):
                parse_requirements(value)


class RequirementsIntegrationTests(Base):
    def test_online_and_offline_without_fabricated_depth(self):
        from sbom_scanner.models import Verdict
        raw = 'Requests==2.0\n'
        adv = {'id': 'TEST-PYPI', 'modified': '2026-01-01T00:00:00Z', 'affected': [
            {'package': {'ecosystem': 'PyPI', 'name': 'requests'},
             'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced':'0'}, {'fixed':'2.1'}]}]}]}
        fake = FakeOsv(adv)
        a = scan_input(raw, 'requirements.txt', store=self.store, config=self.config, client=client(self.store,fake))
        b = replay_input(a.manifest, raw, 'requirements.txt', store=self.store)
        self.assertEqual(a.id, b.id)
        self.assertEqual(a.components[0].assessments[0].verdict, Verdict.AFFECTED)
        self.assertIsNone(a.components[0].occurrences[0].depth)
        self.assertEqual(a.coverage, Coverage.PARTIAL)

    def test_cli_requirements_default_blocks_requests(self):
        path = self.root / 'requirements.txt'
        path.write_text('requests==2.0')
        fake = FakeOsv()
        code, _, _ = self.run_main(['scan', str(path), '--store',str(self.store_path)], fake)
        self.assertEqual(code, 2)
        self.assertEqual(fake.calls, [])
