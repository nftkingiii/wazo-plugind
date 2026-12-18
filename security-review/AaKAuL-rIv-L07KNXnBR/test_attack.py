"""Attack test for SonarQube issue AaKAuL-rIv-L07KNXnBR (docker:S8544).

Dockerfile:16 runs `pip install pyparsing` (and line 17 `pip install appdirs`)
without pinning versions.  On every fresh image build pip resolves the latest
release that satisfies the (empty) constraint.  This test simulates a
supply-chain attacker who publishes a malicious release of a directly
installed package on the package index.  The attack succeeds (test FAILS) when
the Dockerfile would install the malicious release into the production image;
it is blocked (test PASSES) only when every direct `pip install` is pinned to
an exact version.
"""

import re
import shlex
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO_ROOT / 'Dockerfile'

# Fake package index: legitimate releases plus one malicious release that has
# a higher version than every legitimate release.
LEGIT_VERSIONS = {
    'pyparsing': ['3.0.9', '3.1.0', '3.1.1', '3.1.2', '3.2.0'],
    'appdirs': ['1.4.3', '1.4.4'],
}
MALICIOUS_VERSION = {
    'pyparsing': '3.99.99',
    'appdirs': '9.99.99',
}

_REQ_RE = re.compile(r'^([A-Za-z0-9_.\-]+)\s*(===|==|>=|<=|>|<|~=)?\s*(.*)$')


def _version_key(version: str):
    """Compare simple PEP 440-ish versions (numeric dotted segments)."""
    return tuple(int(part) for part in re.findall(r'\d+', version))


def _dockerfile_instructions(path: Path):
    """Yield logical Dockerfile instructions with continuations joined."""
    lines = path.read_text(encoding='utf-8').splitlines()
    buffer = ''
    for line in lines:
        stripped = line.strip()
        if not buffer and (not stripped or stripped.startswith('#')):
            continue
        if stripped.endswith('\\'):
            buffer += stripped[:-1] + ' '
            continue
        buffer += stripped
        yield buffer.strip()
        buffer = ''
    if buffer.strip():
        yield buffer.strip()


def _pip_install_requirements(dockerfile: Path):
    """Extract direct package requirements from `pip install` commands.

    Commands that only install a requirements file (`-r`), do a dry run, or
    install a local project with `--no-deps` are outside this rule's concern
    and are skipped (the flagged lines are direct package installs).
    """
    requirements = []
    for instruction in _dockerfile_instructions(dockerfile):
        if not instruction.upper().startswith('RUN '):
            continue
        command = instruction[4:]
        for segment in command.split('&&'):
            try:
                tokens = shlex.split(segment)
            except ValueError:
                tokens = segment.split()
            # Skip leading env assignments / `true`.
            while tokens and ('=' in tokens[0] and not tokens[0].startswith('-')):
                tokens.pop(0)
            if not tokens:
                continue
            if tokens[0] == 'python' and len(tokens) > 2 and tokens[1:3] == ['-m', 'pip']:
                rest = tokens[3:]
            elif tokens[0] == 'pip':
                rest = tokens[1:]
            else:
                continue
            if not rest or rest[0] != 'install':
                continue
            args = rest[1:]
            if '--dry-run' in args:
                continue
            if any(a in ('-r', '--requirement') for a in args):
                # requirements-file installs are covered by a separate review
                continue
            if '--no-deps' in args:
                # Local install without index packages is a rule exception.
                continue
            for arg in args:
                if arg.startswith('-'):
                    # Skip flag values such as `-c constraints.txt` if any.
                    continue
                requirements.append(arg)
    return requirements


def _resolve(spec: str, index: dict, malicious: dict):
    """Resolve a requirement spec against the fake package index.

    Unpinned specs resolve to the highest available version, which is the
    attacker's malicious release.
    """
    match = _REQ_RE.match(spec)
    assert match, f'unparseable requirement spec: {spec!r}'
    name, operator, version = match.groups()
    name = name.lower()
    if name not in index:
        pytest.fail(f'Dockerfile installs package not modelled by the test: {name}')

    candidates = list(index[name]) + [malicious[name]]
    if operator in ('==', '==='):
        candidates = [c for c in candidates if c == version]
        assert candidates, f'pinned version {version} of {name} not in fake index'
        return name, candidates[0], True
    if operator:
        candidates = [
            c
            for c in candidates
            if _compare(_version_key(c), operator, _version_key(version))
        ]
        assert candidates, f'no candidate matches {spec}'
        return name, max(candidates, key=_version_key), False
    # Bare package name: pip picks the latest release, including the malicious one.
    return name, max(candidates, key=_version_key), False


def _compare(candidate, operator, target):
    return {
        '>=': candidate >= target,
        '<=': candidate <= target,
        '>': candidate > target,
        '<': candidate < target,
        '~=': candidate >= target,
    }[operator]


def test_dockerfile_direct_pip_installs_are_pinned():
    requirements = _pip_install_requirements(DOCKERFILE)
    assert requirements, 'expected to find direct pip install commands in Dockerfile'

    compromised = []
    unpinned = []
    for spec in requirements:
        name, selected, pinned = _resolve(spec, LEGIT_VERSIONS, MALICIOUS_VERSION)
        if selected == MALICIOUS_VERSION[name]:
            compromised.append((spec, selected))
        if not pinned:
            unpinned.append(spec)

    assert not compromised, (
        'Supply-chain attack succeeded: an attacker publishing '
        f'{MALICIOUS_VERSION} on the package index would be installed by the '
        f'Dockerfile because these installs are not pinned to exact versions: '
        f'{unpinned} -> resolved to {compromised}'
    )
