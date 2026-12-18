"""Attack test for SonarQube docker:S6500 in the wazo-plugind Dockerfile.

When ``apt-get install`` (or ``apt install`` / ``aptitude install``) runs
without ``--no-install-recommends``, the package manager silently installs
every package listed as a recommendation by the requested packages. Those
packages are not required for the service's purpose, enlarge the image's
attack surface, and may carry vulnerabilities or unwanted code.

The test parses the repository's Dockerfile, extracts every package-manager
install invocation (including those spanning backslash-continued RUN lines),
and fails if any of them would automatically install recommended packages.
It passes only when every install is constrained to required packages.
"""

import re
import shlex
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO_ROOT / 'Dockerfile'

APT_PROGRAMS = {'apt', 'apt-get', 'aptitude'}
NO_RECOMMENDS_FLAGS = {'--no-install-recommends', '--without-recommends'}


def _instructions(path):
    """Yield (starting_line_number, logical_instruction) pairs."""
    buffer = ''
    start_line = None
    for lineno, raw in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        stripped = raw.strip()
        if not buffer:
            start_line = lineno
        if stripped.endswith('\\'):
            buffer += stripped[:-1] + ' '
            continue
        buffer += stripped
        if buffer.strip():
            yield start_line, buffer.strip()
        buffer = ''
    if buffer.strip():
        yield start_line, buffer.strip()


def _shell_parts(instruction):
    if not instruction.upper().startswith('RUN '):
        return []
    command = instruction[4:]
    return [part.strip() for part in re.split(r'&&|\|\||;', command) if part.strip()]


def _apt_install_invocations(instruction):
    """Yield token lists for apt/apt-get/aptitude install commands in a RUN."""
    for part in _shell_parts(instruction):
        try:
            tokens = shlex.split(part)
        except ValueError:
            tokens = part.split()
        for index, token in enumerate(tokens):
            if Path(token).name not in APT_PROGRAMS:
                continue
            # Only invocations that actually install packages matter.
            if 'install' not in tokens[index + 1 :]:
                continue
            yield tokens[index:]
            break


def test_apt_install_blocks_recommended_packages():
    checked = 0
    violations = []
    for lineno, instruction in _instructions(DOCKERFILE):
        for tokens in _apt_install_invocations(instruction):
            checked += 1
            if not (set(tokens) & NO_RECOMMENDS_FLAGS):
                violations.append(f'Dockerfile:{lineno}: {" ".join(tokens)}')

    assert checked > 0, 'No apt install commands found in Dockerfile; test is vacuous'
    assert not violations, (
        'Attack succeeded: the Dockerfile automatically installs recommended '
        'packages because --no-install-recommends is missing:\n'
        + '\n'.join(violations)
    )
