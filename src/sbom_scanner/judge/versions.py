"""Strict version ordering; no silent npm version coercion."""

from packaging.version import Version as PythonVersion
from semver import Version as SemVersion

from sbom_scanner.models import Ecosystem


def parse_version(ecosystem: Ecosystem, value: str) -> PythonVersion | SemVersion:
    if not isinstance(value, str) or not value.strip():
        raise ValueError('invalid_version')
    try:
        if ecosystem is Ecosystem.NPM:
            return SemVersion.parse(value)
        if ecosystem is Ecosystem.PYPI:
            return PythonVersion(value)
    except ValueError:
        raise ValueError('invalid_version') from None
    raise ValueError('unsupported_ecosystem')


def compare_versions(ecosystem: Ecosystem, left: str, right: str) -> int:
    a, b = parse_version(ecosystem, left), parse_version(ecosystem, right)
    return (a > b) - (a < b)
