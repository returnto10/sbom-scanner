"""The watcher around the gate: it may wait, it may start, it may not sneak."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'tools'))

import gate_watch  # noqa: E402

QUIET = {'create_median_us': 90.0, 'create_p95_us': 240.0, 'read_median_us': 40.0,
         'cpu_iterations_per_second': 24_000_000, 'samples': [{}]}
BUSY = dict(QUIET, create_median_us=1833.2, create_p95_us=3478.3)
COMPLAINT = ['creating a 480 B file takes 1833 us (ceiling 1000)']


class WatchTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.out = self.root / 'runs.json'
        self.recorder = gate_watch.Recorder(self.root / 'watch.log', self.root / 'watch.jsonl')
        self.addCleanup(self.recorder.close)
        # The recorder mirrors every line to stdout; the transcript is the file.
        quiet = mock.patch('builtins.print')
        quiet.start()
        self.addCleanup(quiet.stop)

    def test_a_quiet_host_starts_the_run_once_and_stops(self):
        started = []

        def runner(only, repeats, out, recorder):
            started.append((only, repeats, out))
            return 0

        code = gate_watch.watch('real-axios', 30, 0, 1, self.out, self.recorder,
                                prober=lambda: (QUIET, []), runner=runner)
        self.assertEqual(code, 0)
        self.assertEqual(started, [('real-axios', 30, self.out)])
        self.assertIn('done', (self.root / 'watch.log').read_text(encoding='utf-8'))

    def test_a_busy_host_never_starts_the_run(self):
        def runner(only, repeats, out, recorder):
            raise AssertionError('the run must not start while the gate is closed')

        code = gate_watch.watch('real-axios', 30, 0, 0, self.out, self.recorder,
                                prober=lambda: (BUSY, COMPLAINT), runner=runner)
        self.assertEqual(code, 2)
        self.assertFalse(self.out.exists())
        self.assertIn('giving up', (self.root / 'watch.log').read_text(encoding='utf-8'))

    def test_every_probe_is_written_down(self):
        gate_watch.watch('real-axios', 30, 0, 0, self.out, self.recorder,
                         prober=lambda: (BUSY, COMPLAINT), runner=None)
        lines = (self.root / 'watch.jsonl').read_text(encoding='utf-8').splitlines()
        self.assertTrue(lines)
        record = json.loads(lines[0])
        self.assertEqual(record['attempt'], 1)
        self.assertEqual(record['probe']['create_median_us'], 1833.2)
        self.assertEqual(record['complaints'], COMPLAINT)

    def test_a_run_that_refuses_between_probe_and_start_goes_back_to_waiting(self):
        # The watcher's probe is a pre-check; `run` probes again. A host that
        # goes busy in between must not be measured, and the wait resumes.
        codes = [2, 0]
        calls = []

        def runner(only, repeats, out, recorder):
            calls.append(1)
            return codes[len(calls) - 1]

        code = gate_watch.watch('real-axios', 30, 0, 1, self.out, self.recorder,
                                prober=lambda: (QUIET, []), runner=runner)
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 2)
        log = (self.root / 'watch.log').read_text(encoding='utf-8')
        self.assertIn('the run refused', log)

    def test_a_finished_table_is_not_measured_twice(self):
        self.out.write_text(json.dumps({
            'repeats': 30,
            'samples': [{'states': {'cold': {'runs': [{'seconds': 8.1}]}}}],
        }), encoding='utf-8')
        probed = []
        code = gate_watch.watch('real-axios', 30, 0, 1, self.out, self.recorder,
                                prober=lambda: probed.append(1) or (QUIET, []), runner=None)
        self.assertEqual(code, 2)
        self.assertEqual(probed, [])

    def test_partial_records_are_preserved_for_diagnosis(self):
        self.out.write_text(json.dumps({
            'repeats': 30,
            'samples': [{'states': {'cold': {'runs': []}}}],
        }), encoding='utf-8')
        codes = [0]
        code = gate_watch.watch('real-axios', 30, 0, 1, self.out, self.recorder,
                                prober=lambda: (QUIET, []), runner=lambda *a: codes[0])
        self.assertEqual(code, 2)


class LaunchTests(unittest.TestCase):
    def test_the_child_is_run_with_its_own_gate_and_the_requested_output(self):
        quiet = mock.patch('builtins.print')
        quiet.start()
        self.addCleanup(quiet.stop)
        with tempfile.TemporaryDirectory() as tmp:
            recorder = gate_watch.Recorder(Path(tmp) / 'watch.log', Path(tmp) / 'w.jsonl')
            try:
                with mock.patch.object(gate_watch.subprocess, 'call', return_value=0) as call:
                    gate_watch.launch('real-axios', 30, Path(tmp) / 'out.json', recorder)
                command = call.call_args[0][0]
                self.assertEqual(Path(command[1]), gate_watch.BENCHMARK)
                self.assertIn('run', command)
                self.assertIn('--out', command)
                self.assertEqual(command[command.index('--out') + 1], str(Path(tmp) / 'out.json'))
                self.assertNotIn('--accept-host', command)
            finally:
                # Windows cannot delete a directory whose log file is still open.
                recorder.close()


if __name__ == '__main__':
    unittest.main()
