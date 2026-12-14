"""Fetch a lockfile from a Git repository, without secrets in argv or on disk.

Authentication uses the environment form of Git config (``GIT_CONFIG_COUNT``),
so a token never appears in the command line, where every other process on the
machine could read it from the process list.

This module decides three things and nothing else: where the file is, whether
the failure was about credentials, and whether it ran out of time.
"""

from pathlib import Path
import base64
import os
import subprocess
import urllib.parse

from sbom_scanner.parsers.npm import MAX_LOCKFILE_BYTES

# A clone that hangs is worse than a clone that fails: the worker would hold its
# lease until it expired and then be reclaimed while still running.
DEFAULT_TIMEOUT = 60

_AUTH_MARKERS = (
    'authentication failed',
    'could not read username',
    'could not read password',
    'permission denied (publickey)',
    'invalid username or password',
    'http 401',
    'http 403',
    'access denied',
)
_MISSING_MARKERS = (
    'repository not found',
    'not found',
    'does not appear to be a git repository',
    'could not read from remote repository',
    'no such file or directory',
    'http 404',
)


class GitError(RuntimeError):
    """Stable code and safe detail, without remote-supplied error text."""

    def __init__(self, code: str, detail: str = '') -> None:
        self.code = code
        self.detail = detail[:500]
        super().__init__(code)


def basic_header(token: str) -> str:
    """``Authorization: Basic`` for a personal access token over HTTPS."""
    return 'AUTHORIZATION: basic ' + base64.b64encode(f'x-access-token:{token}'.encode()).decode()


def git_env(token: str | None = None, base: dict | None = None, *, origin: str = '') -> dict:
    """Environment that keeps the token out of argv and forbids prompts."""
    env = dict(os.environ if base is None else base)
    env.pop('SBOM_GIT_TOKEN', None)
    env['GIT_TERMINAL_PROMPT'] = '0'
    env['GIT_ASKPASS'] = ''          # an empty askpass fails instead of blocking
    if token and origin:
        env['GIT_CONFIG_COUNT'] = '2'
        env['GIT_CONFIG_KEY_1'] = 'http.followRedirects'
        env['GIT_CONFIG_VALUE_1'] = 'false'
        env['GIT_CONFIG_KEY_0'] = f'http.{origin}/.extraheader'
        env['GIT_CONFIG_VALUE_0'] = basic_header(token)
    return env


def check_url(url: str) -> str:
    """Only schemes a local scanner can reason about; no ssh agent, no helpers."""
    if not isinstance(url, str) or any(ord(c) <= 32 or c in '\\?#' for c in url):
        raise GitError('git_url_unsupported')
    try:
        parsed = urllib.parse.urlsplit(url)
        if parsed.username is not None or parsed.port == 0:
            raise GitError('git_url_unsupported')
    except ValueError:
        raise GitError('git_url_unsupported') from None
    if parsed.scheme not in ('https', 'http', 'file'):
        raise GitError('git_url_unsupported',
                       f'{parsed.scheme or "no"} scheme; use https, http or file')
    if parsed.scheme in ('http', 'https') and not parsed.hostname:
        raise GitError('git_url_unsupported', 'missing host')
    return url


def worker_token(url: str) -> str | None:
    parsed = urllib.parse.urlsplit(check_url(url))
    trusted = os.environ.get('SBOM_GIT_HOST', 'github.com').lower()
    if parsed.scheme == 'https' and parsed.hostname == trusted and parsed.port in (None, 443):
        return os.environ.get('SBOM_GIT_TOKEN') or None
    return None


def classify(stderr: str, returncode: int) -> GitError:
    text = (stderr or '').lower()
    for marker in _AUTH_MARKERS:
        if marker in text:
            return GitError('git_auth_failed')
    for marker in _MISSING_MARKERS:
        if marker in text:
            return GitError('repo_not_found')
    return GitError('git_failed', f'git exited {returncode}')


def clone(url: str, dest: Path, *, ref: str | None = None, depth: int = 1,
          timeout: int = DEFAULT_TIMEOUT, token: str | None = None,
          git_bin: str = 'git', env: dict | None = None) -> Path:
    """Clone ``url`` into ``dest``; return ``dest``. Raises GitError."""
    check_url(url)
    parsed = urllib.parse.urlsplit(url)
    origin = f'https://{parsed.netloc}' if parsed.scheme == 'https' else ''
    argv = [git_bin, 'clone', '--quiet', '--no-tags']
    if depth:
        argv += ['--depth', str(depth)]
    if ref:
        argv += ['--branch', ref]
    argv += [url, str(dest)]

    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                              env=git_env(token, env, origin=origin), stdin=subprocess.DEVNULL, errors='replace')
    except FileNotFoundError:
        raise GitError('git_missing', f'{git_bin} is not on PATH') from None
    except subprocess.TimeoutExpired:
        raise GitError('git_timeout', f'clone exceeded {timeout}s') from None
    if done.returncode != 0:
        raise classify(done.stderr, done.returncode)
    return dest


def read_file(root: Path, relative: str) -> tuple[str, str]:
    """Read one file inside the clone, refusing anything that escapes it."""
    root = Path(root).resolve()
    target = (root / relative).resolve()
    if root not in target.parents and target != root:
        raise GitError('git_path_invalid', 'path escapes the repository')
    if not target.is_file():
        raise GitError('git_path_missing', f'{relative} is not in the repository')
    try:
        with target.open('rb') as stream:
            raw = stream.read(min(os.fstat(stream.fileno()).st_size, MAX_LOCKFILE_BYTES) + 1)
        if len(raw) > MAX_LOCKFILE_BYTES:
            raise GitError('git_file_too_large')
        body = raw.decode('utf-8')
    except (OSError, UnicodeError):
        raise GitError('git_file_unreadable') from None
    if not body.strip():
        raise GitError('git_path_empty', f'{relative} is empty')
    return target.name, body


def materialize(repo: dict, workdir: Path, *, token: str | None = None,
                git_bin: str = 'git', env: dict | None = None) -> tuple[str, str]:
    """Clone and read in one step; return ``(name, content)`` for the scanner."""
    url = repo.get('url') or ''
    relative = repo.get('path') or 'package-lock.json'
    timeout = int(repo.get('timeout_seconds') or DEFAULT_TIMEOUT)
    root = Path(workdir) / 'repo'
    clone(url, root, ref=repo.get('ref'), timeout=timeout, token=token,
          git_bin=git_bin, env=env)
    return read_file(root, relative)
