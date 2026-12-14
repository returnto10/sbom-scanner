"""Verify static Pages output against branch contents without writing to GitHub."""
from pathlib import Path
import sys
from zipfile import ZipFile


def contents(path):
    if path.name == 'scanner.zip':
        # Build timestamps differ between workstations and GitHub runners.
        with ZipFile(path) as archive:
            return {name: (archive.read(name).replace(b'\r\n', b'\n')
                           if name.endswith('.py') else archive.read(name))
                    for name in archive.namelist()}
    return path.read_bytes()


def compare(build, published):
    expected = {p.name for p in build.iterdir()}
    actual = {p.name for p in published.iterdir()} - {'.git', '.nojekyll', 'CNAME'}
    changed = expected ^ actual
    for name in expected & actual:
        a, b = build / name, published / name
        if not a.is_file() or not b.is_file() or contents(a) != contents(b):
            changed.add(name)
    return sorted(changed)


if __name__ == '__main__':
    changed = compare(Path(sys.argv[1]), Path(sys.argv[2]))
    if changed:
        print('Files that differ:', ', '.join(changed))
        raise SystemExit('Pages is in branch mode. Update gh-pages or select GitHub Actions in Settings > Pages.')
    print('Published branch matches the site built from main.')
