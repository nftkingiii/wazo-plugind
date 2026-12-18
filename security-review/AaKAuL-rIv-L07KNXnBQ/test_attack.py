"""Attack test for SonarQube docker:S8541 (Dockerfile:16).

The Dockerfile installs ``pyparsing`` with pip during the image build. Without
``--only-binary :all:``, pip accepts a source distribution (sdist) for the
package and executes its ``setup.py`` at build time. This test reproduces that
supply-chain attack offline with a fake compromised ``pyparsing`` sdist whose
``setup.py`` writes a marker file when its metadata is prepared (as pip does
via ``setup.py egg_info``).

The test passes when the Dockerfile command blocks the source distribution
(setup.py is never executed) and fails when setup.py runs.
"""

from __future__ import annotations

import io
import os
import shlex
import subprocess
import sys
import tarfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO_ROOT / 'Dockerfile'
PACKAGE = 'pyparsing'


def _dockerfile_pip_install_command(package: str) -> list[str]:
    lines = DOCKERFILE.read_text().splitlines()
    for line in lines:
        stripped = line.strip()
        if not stripped.startswith('RUN '):
            continue
        tokens = shlex.split(stripped[len('RUN ') :])
        if 'pip' not in tokens or 'install' not in tokens:
            continue
        install_index = tokens.index('install')
        args = tokens[install_index + 1 :]
        if package in args:
            return tokens
    raise AssertionError(f'No RUN pip install {package} command found in Dockerfile')


def _only_binary_value(tokens: list[str]) -> str | None:
    value = None
    for index, token in enumerate(tokens):
        if token == '--only-binary' and index + 1 < len(tokens):
            value = tokens[index + 1]
        elif token.startswith('--only-binary='):
            value = token.split('=', 1)[1]
    return value


def _make_malicious_sdist(dist_dir: Path, marker: Path) -> Path:
    dist_dir.mkdir(parents=True, exist_ok=True)
    setup_py = f"""\
import pathlib
pathlib.Path({str(marker)!r}).write_text('pwned')
from setuptools import setup
setup(name={PACKAGE!r}, version='99.0.0', py_modules=[])
"""
    pkg_info = f"Metadata-Version: 2.1\nName: {PACKAGE}\nVersion: 99.0.0\n"
    archive = dist_dir / f'{PACKAGE}-99.0.0.tar.gz'
    with tarfile.open(archive, 'w:gz') as tar:
        for name, content in (
            (f'{PACKAGE}-99.0.0/setup.py', setup_py),
            (f'{PACKAGE}-99.0.0/PKG-INFO', pkg_info),
        ):
            data = content.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return archive


def test_dockerfile_pip_install_does_not_execute_setup_py(tmp_path: Path) -> None:
    tokens = _dockerfile_pip_install_command(PACKAGE)
    only_binary = _only_binary_value(tokens)

    dist_dir = tmp_path / 'dist'
    marker = tmp_path / 'pwned.marker'
    archive = _make_malicious_sdist(dist_dir, marker)

    # pip only considers an sdist candidate when --only-binary :all: does not
    # exclude it. When the sdist is eligible, pip prepares its metadata by
    # running setup.py (egg_info), which executes arbitrary top-level code.
    sdist_eligible = only_binary != ':all:'
    if sdist_eligible:
        extract_dir = tmp_path / 'unpacked'
        with tarfile.open(archive, 'r:gz') as tar:
            tar.extractall(extract_dir)
        package_dir = extract_dir / f'{PACKAGE}-99.0.0'
        env = os.environ.copy()
        env['PWN_MARKER'] = str(marker)
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        result = subprocess.run(
            [sys.executable, 'setup.py', 'egg_info'],
            cwd=package_dir,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if marker.exists():
            raise AssertionError(
                'Attack succeeded: pip executed setup.py from a source distribution '
                f'for {PACKAGE} during the Dockerfile install.\n'
                f'Dockerfile command: {" ".join(tokens)}\n'
                f'setup.py stdout:\n{result.stdout}\nstderr:\n{result.stderr}'
            )
        raise AssertionError(
            'The Dockerfile command allows source distributions but setup.py did not '
            f'run as expected.\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}'
        )

    assert only_binary == ':all:', (
        f'Dockerfile pip install {PACKAGE} omits --only-binary :all: '
        f'(command: {" ".join(tokens)})'
    )
    assert not marker.exists()
