"""Attack test for SonarQube issue AaKAuL9YIv-L07KNXnBG (docker:S6471).

Rule docker:S6471 flags Docker images whose final build stage does not set a
non-privileged USER, so the container runs as root (uid 0).

Attack model
------------
The flagged artifact is integration_tests/Dockerfile (built as image
'wazo-plugind-test').  An attacker who obtains code execution inside that
container inherits uid 0 because the Dockerfile sets no USER.  This test
first confirms that pattern exists, then attempts the real attack path: to
get that container in front of an attacker, it would have to be part of a
deployed production artifact (built by the root Dockerfile, shipped by the
Debian package, or started by the production service).

PASS == the flagged image cannot be reached from any production deployment
        path (attack blocked / false positive).
FAIL == the flagged image is wired into a production artifact (attack
        reachable).
"""

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
FLAGGED_DOCKERFILE = REPO_ROOT / 'integration_tests' / 'Dockerfile'
PRODUCTION_DOCKERFILE = REPO_ROOT / 'Dockerfile'
DOCKERIGNORE = REPO_ROOT / '.dockerignore'
DEBIAN_INSTALL = REPO_ROOT / 'debian' / 'wazo-plugind.install'
DEBIAN_SERVICE = REPO_ROOT / 'debian' / 'wazo-plugind.service'
TEST_COMPOSE = REPO_ROOT / 'integration_tests' / 'assets' / 'docker-compose.yml'
TEST_MAKEFILE = REPO_ROOT / 'integration_tests' / 'Makefile'

PRIVILEGED_USERS = {'root', '0', 'containeradministrator'}
FLAGGED_IMAGE_NAME = 'wazo-plugind-test'


def _logical_instructions(text):
    """Join Dockerfile line continuations and drop comments/blank lines."""
    instructions = []
    buffer = ''
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not buffer and (not stripped or stripped.startswith('#')):
            continue
        if stripped.endswith('\\'):
            buffer += stripped[:-1] + ' '
            continue
        line = (buffer + stripped).strip()
        buffer = ''
        if line:
            instructions.append(line)
    if buffer.strip():
        instructions.append(buffer.strip())
    return instructions


def _final_stage_user(dockerfile_text):
    """Return the USER directive of the final stage, or None if unset."""
    user = None
    for instruction in _logical_instructions(dockerfile_text):
        parts = instruction.split(None, 1)
        keyword = parts[0].upper()
        argument = parts[1].strip() if len(parts) > 1 else ''
        if keyword == 'FROM':
            # Docker does not carry USER over between build stages.
            user = None
        elif keyword == 'USER':
            user = argument
    return user


def _dockerignore_patterns(text):
    patterns = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        patterns.append(line)
    return patterns


def _path_excluded_by_dockerignore(rel_path, patterns):
    """Approximate Docker .dockerignore matching for a repo-relative path."""
    for pattern in patterns:
        if pattern.startswith('!'):
            continue
        normalized = pattern.rstrip('/')
        if normalized.endswith('/*'):
            prefix = normalized[:-1]
            if rel_path.startswith(prefix):
                return True
        elif normalized == rel_path or rel_path.startswith(normalized + '/'):
            return True
        elif re.fullmatch(re.escape(normalized).replace(r'\*', '.*'), rel_path):
            return True
    return False


def test_flagged_pattern_exists_in_test_only_image():
    """Confirm the rule's precondition: the flagged image defaults to root."""
    user = _final_stage_user(FLAGGED_DOCKERFILE.read_text())
    assert user is None or user.split(':', 1)[0].strip().lower() in PRIVILEGED_USERS, (
        'Expected integration_tests/Dockerfile to lack a non-root USER, as flagged.'
    )


def test_attack_cannot_reach_flagged_image_from_production():
    """Attack attempt: pull the root image into a deployed production artifact."""
    # 1. The production image build must not include integration_tests/.
    rel_flagged = str(FLAGGED_DOCKERFILE.relative_to(REPO_ROOT))
    patterns = _dockerignore_patterns(DOCKERIGNORE.read_text())
    assert _path_excluded_by_dockerignore(rel_flagged, patterns), (
        'Attack path found: the production Docker build context is not ignoring '
        f'{rel_flagged} (.dockerignore), so the flagged Dockerfile could be '
        'baked into a deployed image.'
    )

    # 2. The production Dockerfile must not reference the flagged image/Dockerfile.
    production_dockerfile = PRODUCTION_DOCKERFILE.read_text()
    assert 'integration_tests' not in production_dockerfile, (
        'Attack path found: production Dockerfile references integration_tests.'
    )
    assert FLAGGED_IMAGE_NAME not in production_dockerfile, (
        f'Attack path found: production Dockerfile references {FLAGGED_IMAGE_NAME}.'
    )

    # 3. The Debian package must not ship the flagged Dockerfile.
    debian_install = DEBIAN_INSTALL.read_text()
    assert 'integration_tests' not in debian_install, (
        'Attack path found: debian/wazo-plugind.install ships integration_tests.'
    )
    assert 'Dockerfile' not in debian_install, (
        'Attack path found: debian/wazo-plugind.install ships a Dockerfile.'
    )

    # 4. The production service must not launch the flagged image/container.
    debian_service = DEBIAN_SERVICE.read_text()
    assert FLAGGED_IMAGE_NAME not in debian_service
    assert 'integration_tests' not in debian_service
    assert 'docker' not in debian_service.lower()

    # 5. The flagged image is only consumed by the integration test harness.
    test_compose = TEST_COMPOSE.read_text()
    test_makefile = TEST_MAKEFILE.read_text()
    assert FLAGGED_IMAGE_NAME in test_compose
    assert FLAGGED_IMAGE_NAME in test_makefile
