"""Attack test for docker:S6470 in integration_tests/Dockerfile.

The Dockerfile is built with the repository root as the build context:

    docker build --no-cache -t wazo-plugind-test -f Dockerfile ..

The flagged instruction ``COPY . /usr/src/wazo-plugind`` copies every file in
that context which is not excluded by the root ``.dockerignore``.  This test
models Docker's build-context filtering and COPY matching, then checks whether
sensitive files that a developer or CI runner may leave in the repository root
(credentials, private keys, review artifacts) would be baked into the image.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO_ROOT / 'integration_tests' / 'Dockerfile'
DOCKERIGNORE = REPO_ROOT / '.dockerignore'


def _dockerfile_instructions(text: str) -> list[str]:
    instructions: list[str] = []
    buffer = ''
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not buffer and (not line or line.startswith('#')):
            continue
        if line.endswith('\\'):
            buffer += line[:-1].rstrip() + ' '
            continue
        buffer += line
        if buffer.strip():
            instructions.append(buffer.strip())
        buffer = ''
    if buffer.strip():
        instructions.append(buffer.strip())
    return instructions


def _copy_sources(text: str) -> list[str]:
    sources: list[str] = []
    for instruction in _dockerfile_instructions(text):
        parts = instruction.split(None, 1)
        if len(parts) != 2 or parts[0].upper() not in ('COPY', 'ADD'):
            continue
        rest = parts[1].strip()
        flags: list[str] = []
        while rest.startswith('--'):
            flag_parts = rest.split(None, 1)
            flags.append(flag_parts[0])
            rest = flag_parts[1] if len(flag_parts) == 2 else ''
        # A COPY --from reads another stage/image, not the build context.
        if any(flag.startswith('--from') for flag in flags):
            continue
        if rest.startswith('['):
            args = json.loads(rest)
        else:
            args = rest.split()
        if len(args) >= 2:
            sources.extend(args[:-1])
    return sources


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    result = ''
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == '*':
            if index + 1 < len(pattern) and pattern[index + 1] == '*':
                index += 2
                if index < len(pattern) and pattern[index] == '/':
                    index += 1
                    result += '(?:.*/)?'
                else:
                    result += '.*'
                continue
            result += '[^/]*'
        elif char == '?':
            result += '[^/]'
        elif char == '[':
            end = pattern.find(']', index + 1)
            if end == -1:
                result += re.escape(char)
            else:
                result += '[' + pattern[index + 1 : end] + ']'
                index = end
        else:
            result += re.escape(char)
        index += 1
    return re.compile('^' + result + '$')


def _clean_pattern(raw: str) -> tuple[bool, str] | None:
    pattern = raw.strip()
    if not pattern or pattern.startswith('#'):
        return None
    negated = pattern.startswith('!')
    if negated:
        pattern = pattern[1:].strip()
    pattern = pattern.replace('\\', '/').lstrip('/').rstrip('/')
    while pattern.startswith('./'):
        pattern = pattern[2:]
    if not pattern:
        return None
    return negated, pattern


def _matches(pattern: re.Pattern[str], relpath: str) -> bool:
    candidates = [relpath]
    parts = relpath.split('/')
    for length in range(1, len(parts)):
        candidates.append('/'.join(parts[:length]))
    return any(pattern.match(candidate) for candidate in candidates)


def _is_excluded(relpath: str, ignore_rules: list[tuple[bool, re.Pattern[str]]]) -> bool:
    excluded = False
    for negated, pattern in ignore_rules:
        if _matches(pattern, relpath):
            excluded = not negated
    return excluded


def _source_matches(source: str, relpath: str) -> bool:
    cleaned = source.replace('\\', '/').lstrip('/')
    while cleaned.startswith('./'):
        cleaned = cleaned[2:]
    cleaned = cleaned.rstrip('/')
    if cleaned in ('', '.'):
        return True
    if any(char in cleaned for char in '*?['):
        return _matches(_glob_to_regex(cleaned), relpath)
    return relpath == cleaned or relpath.startswith(cleaned + '/')


def _would_be_copied(relpath: str) -> bool:
    dockerignore = DOCKERIGNORE.read_text(encoding='utf-8')
    rules: list[tuple[bool, re.Pattern[str]]] = []
    for line in dockerignore.splitlines():
        parsed = _clean_pattern(line)
        if parsed is not None:
            negated, pattern = parsed
            rules.append((negated, _glob_to_regex(pattern)))
    if _is_excluded(relpath, rules):
        return False
    sources = _copy_sources(DOCKERFILE.read_text(encoding='utf-8'))
    return any(_source_matches(source, relpath) for source in sources)


SENSITIVE_PATHS = [
    '.env',
    'id_rsa',
    '.aws/credentials',
    'local-secrets/token.json',
    'security-review/AaKAuL9YIv-L07KNXnBF/test_attack.py',
    '.git',
]


def test_sensitive_build_context_files_are_not_copied_into_image():
    leaked = [path for path in SENSITIVE_PATHS if _would_be_copied(path)]
    assert not leaked, (
        'integration_tests/Dockerfile would copy sensitive files from the '
        f'repository build context into the image: {leaked}'
    )


def test_required_package_files_are_still_copied_into_image():
    required = [
        'setup.py',
        'bin/wazo-plugind',
        'wazo_plugind/__init__.py',
        'wazo_plugind/openapi/api.yml',
    ]
    missing = [path for path in required if not _would_be_copied(path)]
    assert not missing, f'integration_tests/Dockerfile no longer copies: {missing}'
