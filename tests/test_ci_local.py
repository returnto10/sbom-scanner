"""The local CI runner: does it read the workflow it claims to read, and refuse safely."""

import contextlib
import io
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import ci_local  # noqa: E402


def quiet(function, *args):
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
        code = function(*args)
    return code, buffer.getvalue()


class WorkflowParsingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.steps, cls.env = ci_local.load_steps(ci_local.WORKFLOW)
        cls.by_name = {ci_local.label(step): step for step in cls.steps}

    def test_it_reads_the_workflow_in_the_repository(self):
        names = [ci_local.label(step) for step in self.steps]
        self.assertIn('tests', names)
        self.assertIn('coverage floor', names)
        self.assertIn('committed evidence still adds up', names)
        self.assertEqual([step['uses'] for step in self.steps
                          if step.get('uses')], ['actions/checkout@v4',
                                                'actions/setup-python@v5'])

    def test_a_block_command_keeps_every_line(self):
        install = self.by_name['install']
        self.assertEqual(len(ci_local.commands(install)), 2)
        self.assertIn('requirements-dev.txt', ci_local.commands(install)[0])
        self.assertIn(".[postgres]", ci_local.commands(install)[1])

    def test_an_inline_command_is_one_command(self):
        commands = ci_local.commands(self.by_name['committed evidence still adds up'])
        self.assertEqual(commands, ['python tools/benchmark.py report > /dev/null'])

    def test_the_job_env_names_the_variable_the_suite_reads(self):
        self.assertIn('SBOM_TEST_DSN', self.env)
        self.assertTrue(self.env['SBOM_TEST_DSN'].startswith('postgresql://'))

    def test_comment_lines_are_not_commands(self):
        for step in self.steps:
            for command in ci_local.commands(step):
                self.assertFalse(command.lstrip().startswith('#'), command)

    def test_a_step_with_neither_run_nor_uses_is_ignored(self):
        steps, _ = ci_local.load_steps(Path(self._write('''
jobs:
  test:
    steps:
      - name: empty
        with:
          foo: bar
      - name: real
        run: python -V
''')))
        self.assertEqual([ci_local.label(step) for step in steps], ['empty', 'real'])
        self.assertEqual(ci_local.commands(steps[0]), [])

    def _write(self, text):
        import tempfile
        handle = tempfile.NamedTemporaryFile('w', suffix='.yml', delete=False, encoding='utf-8')
        handle.write(text)
        handle.close()
        self.addCleanup(Path(handle.name).unlink)
        return handle.name


class CommandShapeTests(unittest.TestCase):
    def test_python_is_replaced_by_the_interpreter_we_pass(self):
        argv, discard = ci_local._argv('python -m coverage report -m --fail-under=90', '/x/python')
        self.assertEqual(argv, ['/x/python', '-m', 'coverage', 'report', '-m', '--fail-under=90'])
        self.assertFalse(discard)

    def test_only_a_leading_python_is_replaced(self):
        argv, _ = ci_local._argv('python tools/benchmark.py report', '/x/python')
        self.assertEqual(argv[:2], ['/x/python', 'tools/benchmark.py'])
        self.assertEqual(argv.count('/x/python'), 1)

    def test_a_redirect_becomes_discarded_output(self):
        argv, discard = ci_local._argv('python tools/benchmark.py report > /dev/null', '/x/python')
        self.assertTrue(discard)
        self.assertNotIn('>', argv)
        self.assertNotIn('/dev/null', argv)


class RefusalTests(unittest.TestCase):
    def test_a_missing_dsn_is_refused_before_any_step(self):
        with mock.patch.object(ci_local, 'execute') as runner, \
                mock.patch.dict(os.environ, {}, clear=True):
            code, text = quiet(ci_local.main, [])
        self.assertEqual(code, 2)
        self.assertIn('SBOM_TEST_DSN', text)
        self.assertEqual(runner.call_count, 0)

    @unittest.skipUnless(__import__('importlib').util.find_spec('psycopg'), 'needs psycopg')
    def test_an_unreachable_database_is_refused_before_any_step(self):
        with mock.patch.object(ci_local, 'execute') as runner:
            code, text = quiet(ci_local.main, ['--dsn', 'postgresql://x:y@127.0.0.1:1/z'])
        self.assertEqual(code, 2)
        self.assertIn('does not connect', text)
        self.assertEqual(runner.call_count, 0)


class ExecutionTests(unittest.TestCase):
    def test_a_failing_step_stops_the_run(self):
        with mock.patch.object(ci_local, 'execute', return_value=(1, 0.0)) as runner, \
                mock.patch.object(ci_local, '_probe_database', return_value=None):
            code, text = quiet(ci_local.main, ['--dsn', 'postgresql://x'])
        self.assertEqual(code, 1)
        self.assertEqual(runner.call_count, 1)
        self.assertIn('stopping at the first failure', text)

    def test_every_step_is_tried_when_they_pass(self):
        with mock.patch.object(ci_local, 'execute', return_value=(0, 0.0)) as runner, \
                mock.patch.object(ci_local, '_probe_database', return_value=None):
            code, text = quiet(ci_local.main, ['--dsn', 'postgresql://x'])
        self.assertEqual(code, 0)
        # install is skipped by default: three executing steps remain.
        self.assertEqual(runner.call_count, 3)
        self.assertIn('not a green build on a runner', text)

    def test_install_runs_only_when_asked(self):
        with mock.patch.object(ci_local, 'execute', return_value=(0, 0.0)) as runner, \
                mock.patch.object(ci_local, '_probe_database', return_value=None):
            quiet(ci_local.main, ['--dsn', 'postgresql://x', '--with-install'])
        self.assertEqual(runner.call_count, 5)  # two pip lines + three steps

    def test_a_dry_run_executes_nothing(self):
        with mock.patch.object(ci_local, 'execute') as runner:
            code, text = quiet(ci_local.main, ['--dry-run'])
        self.assertEqual(code, 0)
        self.assertEqual(runner.call_count, 0)
        self.assertIn('coverage report', text)

    def test_the_dsn_flag_wins_over_the_environment(self):
        seen = {}

        def capture(command, python, env):
            seen['dsn'] = env.get('SBOM_TEST_DSN')
            return 0, 0.0

        with mock.patch.object(ci_local, 'execute', side_effect=capture), \
                mock.patch.object(ci_local, '_probe_database', return_value=None), \
                mock.patch.dict(os.environ, {'SBOM_TEST_DSN': 'postgresql://from-env'}):
            quiet(ci_local.main, ['--dsn', 'postgresql://from-flag'])
        self.assertEqual(seen['dsn'], 'postgresql://from-flag')


if __name__ == '__main__':
    unittest.main()
