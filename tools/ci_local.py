"""Run `.github/workflows/ci.yml` locally, step by step, from the file itself.

The repository has no remote, so GitHub Actions has never executed that workflow.
Writing steps nobody has ever run is how a gate becomes decoration: the first
green build is usually where the typos are found. This script closes that gap
without pretending to replace the runner -- it reads the `run:` steps out of the
workflow and executes them here, in the same order, so "the CI steps pass" is
something you can check on this machine instead of asserting.

What it deliberately does **not** do:

  * run `uses:` steps (checkout, setup-python) -- they are the runner's job, and
    a local clone plus a prepared venv is the equivalent
  * install dependencies unless asked (`--with-install`), because that reaches
    the network and the venv is usually already built
  * guess a database. Without `SBOM_TEST_DSN` the PostgreSQL half of the suite
    skips silently, which is exactly the failure the workflow exists to prevent,
    so a missing DSN is a refusal (exit 2), not a warning.

Exit codes: 0 every step passed, 1 a step failed, 2 refused before running.
"""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github' / 'workflows' / 'ci.yml'
SKIP_BY_DEFAULT = {'install'}


def load_steps(path: Path) -> tuple[list[dict], dict]:
    """Return (steps, job env) from a workflow file we wrote ourselves.

    Only the shapes this file actually uses: a `steps:` list under a job, step
    keys at eight spaces, and `run:` as either an inline command or a `|` block.
    A full YAML parser would be more general and would also be a dependency this
    repository does not need for one file it controls.
    """

    lines = path.read_text(encoding='utf-8').splitlines()
    steps: list[dict] = []
    env: dict[str, str] = {}
    section = None
    current: dict | None = None
    block: list[str] | None = None
    block_indent = 0

    for line in lines:
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())

        if block is not None:
            if stripped and indent <= block_indent:
                block = None
            else:
                block.append(line[block_indent + 2:].rstrip() if stripped else '')
                continue

        if not stripped or stripped.startswith('#'):
            continue

        if indent == 4 and stripped.endswith(':'):
            section = stripped[:-1]
            current = None
            continue

        if section == 'env' and indent == 6 and ':' in stripped:
            key, _, value = stripped.partition(':')
            env[key.strip()] = value.strip().strip("'\"")
            continue

        if section == 'steps' and indent == 6 and stripped.startswith('- '):
            current = {'name': None, 'uses': None, 'run': None}
            steps.append(current)
            body = stripped[2:]
            _step_key(current, body)
            continue

        if section == 'steps' and current is not None and indent == 8:
            if stripped.startswith('run:'):
                value = stripped[len('run:'):].strip()
                if value in ('|', '>', '|-', '>-'):
                    block, block_indent = [], indent
                    current['run'] = block
                    current['_block'] = True
                else:
                    current['run'] = [value]
                continue
            _step_key(current, stripped)
            continue

    for step in steps:
        run = step.get('run')
        if isinstance(run, list):
            step['run'] = [line for line in run if line.strip()]
    return steps, env


def _step_key(step: dict, body: str) -> None:
    key, _, value = body.partition(':')
    key = key.strip()
    value = value.strip().strip("'\"")
    if key in ('name', 'uses'):
        step[key] = value
    elif key == 'run':
        step['run'] = [value]


def label(step: dict) -> str:
    return step.get('name') or (f"uses: {step['uses']}" if step.get('uses') else '(unnamed step)')


def commands(step: dict) -> list[str]:
    return [line for line in (step.get('run') or [])]


def _argv(command: str, python: str) -> tuple[list[str], bool]:
    """Split one workflow command into argv, honouring a single `> target`."""

    argv = shlex.split(command)
    if argv and argv[0] == 'python':
        argv[0] = python
    discard = False
    if '>' in argv:
        index = argv.index('>')
        discard = True
        argv = argv[:index]
    return argv, discard


def execute(command: str, python: str, env: dict[str, str]) -> tuple[int, float]:
    argv, discard = _argv(command, python)
    started = time.perf_counter()
    outcome = subprocess.run(argv, cwd=ROOT, env=env,
                             stdout=subprocess.DEVNULL if discard else None,
                             stderr=None, text=True, encoding='utf-8')
    return outcome.returncode, time.perf_counter() - started


def _probe_database(dsn: str) -> str | None:
    """Why the DSN is unusable, or None if it connects."""

    try:
        import psycopg
    except ImportError:
        return 'PostgreSQL driver unavailable'
    try:
        with psycopg.connect(dsn, connect_timeout=5):
            return None
    except Exception as error:  # noqa: BLE001 - any connect failure is the same answer
        return type(error).__name__


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog='ci_local.py',
        description='Execute the run: steps of .github/workflows/ci.yml on this machine')
    parser.add_argument('--workflow', default=str(WORKFLOW),
                        help='workflow file (default .github/workflows/ci.yml)')
    parser.add_argument('--dsn', help='SBOM_TEST_DSN to use (default: the environment)')
    parser.add_argument('--python', default=sys.executable,
                        help="interpreter standing in for the runner's `python` (default: this one)")
    parser.add_argument('--with-install', action='store_true',
                        help='also run the dependency-install step (needs the network)')
    parser.add_argument('--dry-run', action='store_true',
                        help='list the steps and their commands without executing')
    args = parser.parse_args(argv)

    steps, job_env = load_steps(Path(args.workflow))
    if not steps:
        print(f'no steps found in {args.workflow}', file=sys.stderr)
        return 2

    dsn = args.dsn or os.environ.get('SBOM_TEST_DSN')
    if not args.dry_run:
        if not dsn:
            print('refusing: SBOM_TEST_DSN is not set. Without a database the 52 storage '
                  'cases skip, and a suite that skips its hardest half is not the gate this '
                  'workflow claims to be. Pass --dsn or export SBOM_TEST_DSN.', file=sys.stderr)
            return 2
        problem = _probe_database(dsn)
        if problem:
            print(f'refusing: SBOM_TEST_DSN does not connect -- {problem}', file=sys.stderr)
            return 2

    env = dict(os.environ)
    env.update({key: value for key, value in job_env.items() if value})
    if dsn:
        env['SBOM_TEST_DSN'] = dsn

    print(f'{args.workflow}')
    print(f'  database configured: {bool(dsn)}   python: {args.python}')
    print()

    failures, executed = 0, 0
    results: list[tuple[str, str, float]] = []
    for step in steps:
        name = label(step)
        if step.get('uses') and not step.get('run'):
            results.append((name, 'skip (runner action)', 0.0))
            continue
        if name in SKIP_BY_DEFAULT and not args.with_install:
            results.append((name, 'skip (--with-install)', 0.0))
            continue
        if not commands(step):
            results.append((name, 'skip (no run:)', 0.0))
            continue
        if args.dry_run:
            for command in commands(step):
                print(f'  {name}: {command}')
            continue
        executed += 1
        step_failed = False
        for command in commands(step):
            code, seconds = execute(command, args.python, env)
            print(f'  {"ok  " if code == 0 else "FAIL"} {name}: {command}  ({seconds:.1f}s)')
            results.append((name, 'pass' if code == 0 else f'exit {code}', seconds))
            if code != 0:
                failures += 1
                step_failed = True
                break
        if step_failed:
            break

    if args.dry_run:
        return 0

    print()
    for name, status, seconds in results:
        print(f'  {status:<22} {seconds:6.1f}s  {name}')
    print()
    if failures:
        print(f'{failures} step(s) failed after {executed} executed; stopping at the first '
              'failure, as the workflow would.')
        return 1
    print(f'all {executed} executed step(s) passed. This is a local run of the same commands, '
          'not a green build on a runner.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
