"""Attack test for docker:S8544 (unlocked dependency installation in Dockerfile).

The flagged command is `RUN pip install appdirs` (Dockerfile:17). Because it has
no exact version constraint, a fresh image build resolves `appdirs` to whatever
version is latest on the package index at build time. An attacker who publishes
a malicious version of `appdirs` (for example 9999.0.0) would get arbitrary code
execution inside the build container.

This test models that supply-chain attack against the project's real Dockerfile:
it PASSES when the Dockerfile pins the dependency so the malicious version cannot
be selected, and FAILS when the unpinned install would accept it.
"""

from pathlib import Path
import re

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO_ROOT / 'Dockerfile'

# A malicious version an attacker could publish for an unpinned requirement.
MALICIOUS_VERSION = '9999.0.0'


def _pip_install_lines():
    lines = DOCKERFILE.read_text().splitlines()
    result = []
    for lineno, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line.upper().startswith('RUN'):
            continue
        # Split chained shell commands so each pip invocation is inspected.
        for command in re.split(r'&&|;', line[3:]):
            command = command.strip()
            if re.search(r'\bpip3?\s+install\b', command):
                result.append((lineno, command))
    return result


def _requirements(command):
    """Extract package requirement arguments from a pip install command."""
    tokens = command.split()
    # Skip the executable and the `install` subcommand.
    tokens = tokens[2:]
    requirements = []
    skip_next = False
    for token in tokens:
        if skip_next:
            skip_next = False
            continue
        if token in ('-r', '--requirement', '-c', '--constraint', '-i', '--index-url',
                     '--extra-index-url', '--find-links', '-f', '--trusted-host',
                     '--target', '-t', '--prefix'):
            skip_next = True
            continue
        if token.startswith('-'):
            continue
        requirements.append(token)
    return requirements


def _malicious_version_accepted(requirement):
    """Would pip install the attacker's version for this requirement spec?"""
    name = re.split(r'[<>=!~;\[\s]', requirement, maxsplit=1)[0].lower()
    if name != 'appdirs':
        return False
    pinned = re.fullmatch(r'appdirs==[A-Za-z0-9.\-+]+', requirement, flags=re.IGNORECASE)
    return pinned is None


def test_malicious_appdirs_version_cannot_be_selected_by_dockerfile():
    installs = _pip_install_lines()
    appdirs_installs = [
        (lineno, command, requirement)
        for lineno, command in installs
        for requirement in _requirements(command)
        if re.split(r'[<>=!~;\[\s]', requirement, maxsplit=1)[0].lower() == 'appdirs'
    ]

    # The Dockerfile must install appdirs (the flagged command must still exist).
    assert appdirs_installs, 'Dockerfile no longer installs appdirs; attack target missing'

    accepted = [
        (lineno, requirement)
        for lineno, _command, requirement in appdirs_installs
        if _malicious_version_accepted(requirement)
    ]
    assert not accepted, (
        'Unpinned appdirs install accepts attacker-published version '
        f'{MALICIOUS_VERSION}: {accepted}'
    )
