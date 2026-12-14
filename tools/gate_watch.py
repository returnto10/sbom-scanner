"""Watch the host until it is quiet enough to measure, then start the run.

The gate inside `run` is the only authority on whether a measurement is allowed;
this script only decides **when to ask**. It probes at an interval, and on the
first pass with no complaints it launches `run` as a child process -- which
probes again on its own. A host that goes busy between our probe and the start
is refused by that second gate, and the watcher goes back to waiting instead of
measuring under load.

Two reasons it is a loop and not a cron entry:

  * the thing being waited for is minutes to hours of drift, not a schedule
  * every probe is written down (`--evidence`), so the wait is data: how the
    file-create cost moved, and when the gate finally opened

Exit codes: 0 the run finished, 1 the run failed, 2 still not quiet when the
deadline passed (or the output already exists).

    python tools/gate_watch.py --only real-axios --repeats 30

The default output path is `.build-tmp/`, never the committed records: a
one-sample thirty-repeat table belongs beside the work, not on top of a
twenty-sample published one. `report --runs <that file>` reads it.
"""

from __future__ import annotations

import argparse
import math
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import benchmark  # noqa: E402  (the gate lives there; this must not copy it)

BENCHMARK = ROOT / 'tools' / 'benchmark.py'
DEFAULT_OUT = ROOT / '.build-tmp' / 'e1-runs-{only}-n{repeats}.json'
DEFAULT_LOG = ROOT / '.build-tmp' / 'gate-watch.log'
DEFAULT_EVIDENCE = ROOT / '.build-tmp' / 'gate-watch.jsonl'


class Recorder:
    """One log for the watcher and the run it starts, plus one line per probe."""

    def __init__(self, log_path: Path, evidence_path: Path):
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = log_path.open('a', encoding='utf-8', buffering=1)
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        self.evidence_path = evidence_path

    def say(self, text: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {text}"
        print(line, flush=True)
        self.handle.write(line + '\n')

    def probe(self, attempt: int, probe: dict, complaints: list[str]) -> None:
        record = {'at': time.strftime('%Y-%m-%dT%H:%M:%S'), 'attempt': attempt,
                  'probe': probe, 'complaints': complaints}
        with self.evidence_path.open('a', encoding='utf-8') as handle:
            handle.write(json.dumps(record) + '\n')

    def close(self) -> None:
        self.handle.close()


def probe_once() -> tuple[dict, list[str]]:
    """The same probe, the same ceiling, the same words as `run` uses."""
    probe = benchmark.host_probe(samples=benchmark.PROBE_SAMPLES,
                                 spacing=benchmark.PROBE_SPACING_SECONDS)
    return probe, benchmark.host_complaints(probe)


def already_measured(out: Path, repeats: int) -> bool:
    """Protect all checkpoints, including interrupted runs and different repeat counts."""
    try:
        return out.stat().st_size > 0
    except FileNotFoundError:
        return False
    except OSError:
        return True  # preserve unreadable evidence



def watch(only: str, repeats: int, interval: float, hours: float, out: Path,
          recorder: Recorder, prober=probe_once, runner=None) -> int:
    """Probe, and on the first quiet pass hand over to `run`. Returns its code."""
    if already_measured(out, repeats):
        recorder.say(f'{out} contains existing records or unreadable data; choose another output')
        return 2
    deadline = time.monotonic() + hours * 3600
    attempt = 0
    while True:
        attempt += 1
        probe, complaints = prober()
        recorder.probe(attempt, probe, complaints)
        recorder.say(f'attempt {attempt}: {benchmark._probe_text(probe)}')
        if not complaints:
            recorder.say(f'host quiet: starting {repeats} repeats of {only}, writing {out}')
            code = (runner or launch)(only, repeats, out, recorder)
            if code == 0:
                recorder.say(f'done: {out}')
                return 0
            if code != 2:
                recorder.say(f'the run failed with {code}; not retrying')
                return 1
            recorder.say('the run refused: the host changed between the probe and the start')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            recorder.say(f'still not quiet after {attempt} attempt(s); giving up without '
                         'measuring')
            return 2
        time.sleep(min(interval, remaining))


def launch(only: str, repeats: int, out: Path, recorder: Recorder) -> int:
    """Start `run`, with the child's own gate intact, and stream it to the log."""
    command = [sys.executable, str(BENCHMARK), 'run', '--only', only,
               '--repeats', str(repeats), '--out', str(out)]
    recorder.say('$ ' + ' '.join(command))
    return subprocess.call(command, cwd=str(ROOT), stdout=recorder.handle,
                           stderr=subprocess.STDOUT)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog='gate_watch.py', description='wait for a quiet host, then measure')
    parser.add_argument('--only', default='real-axios', help='sample id (default real-axios)')
    parser.add_argument('--repeats', type=int, default=30, help='runs per state (default 30)')
    parser.add_argument('--interval', type=float, default=300.0,
                        help='seconds between probes (default 300)')
    parser.add_argument('--hours', type=float, default=4.0,
                        help='give up after this many hours (default 4)')
    parser.add_argument('--out', default=None,
                        help='where the records go (default .build-tmp/e1-runs-<only>-n<n>.json)')
    parser.add_argument('--log', default=str(DEFAULT_LOG), help='where the transcript goes')
    parser.add_argument('--evidence', default=str(DEFAULT_EVIDENCE),
                        help='one JSON line per probe')
    args = parser.parse_args(argv)
    if args.repeats < 1:
        raise SystemExit('--repeats must be at least 1')
    if not (0 < args.interval < math.inf and 0 < args.hours < math.inf):
        raise SystemExit('interval and hours must be finite and positive')
    if args.only not in {s['id'] for s in benchmark.load_manifest()['samples']}:
        raise SystemExit('choose a single sample id from the manifest')
    out = Path(args.out).resolve() if args.out else Path(
        str(DEFAULT_OUT).format(only=args.only, repeats=args.repeats))
    paths = {out.resolve(), Path(args.log).resolve(), Path(args.evidence).resolve()}
    if len(paths) != 3 or benchmark.RUNS.resolve() in paths:
        raise SystemExit('use distinct, unpublished paths')
    recorder = Recorder(Path(args.log), Path(args.evidence))
    try:
        recorder.say(f'watching for a quiet host: {args.interval:.0f}s interval, '
                     f'{args.hours:.1f}h deadline, threshold '
                     f'{benchmark.HOST_CREATE_LIMIT_US:.0f} us file create')
        return watch(args.only, args.repeats, args.interval, args.hours, out, recorder)
    finally:
        recorder.close()


if __name__ == '__main__':
    raise SystemExit(main())
