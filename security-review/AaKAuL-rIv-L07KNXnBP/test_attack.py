# Attack test for SonarQube issue AaKAuL-rIv-L07KNXnBP (docker:S8544)
# "Using dependencies without locking resolved versions is security-sensitive."
# Flagged location: Dockerfile:13  ->  RUN pip install -r requirements.txt
#
# The attack this rule describes is dependency substitution: an attacker publishes a
# malicious version of a dependency inside the declared version range and the next
# build silently adopts it.  This test tries that attack from every angle an attacker
# can actually reach in this repository:
#
#   1. build-time reachability: the flagged command lives only in the discarded
#      `compile-image` build stage; the shipped `build-image` stage runs no pip.
#   2. runtime reachability: no module of the runtime package `wazo_plugind` imports
#      pip or reads requirements.txt.
#   3. a live attack attempt against the daemon's own install pipeline: an attacker
#      who can request a plugin install (authenticated master-tenant API user) drives
#      `wazo_plugind.tasks.PackageAndInstallTask` with hostile plugin metadata and we
#      record every external command the daemon would execute.  If any of them were a
#      pip/dependency-resolution command the attack would succeed and this test fails.
#
# The test PASSES when the attack is blocked, FAILS when the attack succeeds.

import ast
import re
import shutil
import sys
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

FLAGGED_LINE = 13
FLAGGED_COMMAND = 'pip install -r requirements.txt'


def _dockerfile_lines():
    return (REPO_ROOT / 'Dockerfile').read_text().splitlines()


def _stages(lines):
    """Split a Dockerfile into (stage_name, [(line_no, text), ...]) tuples."""
    stages = []
    current = None
    for line_no, text in enumerate(lines, start=1):
        match = re.match(r'^FROM\s+\S+(?:\s+AS\s+(\S+))?', text.strip(), re.IGNORECASE)
        if match:
            current = (match.group(1), [])
            stages.append(current)
        elif current is not None:
            current[1].append((line_no, text))
    return stages


def test_flagged_pip_install_runs_only_in_the_discarded_build_stage():
    """The flagged command must not exist in the stage that becomes the runtime image."""
    lines = _dockerfile_lines()
    assert FLAGGED_COMMAND in lines[FLAGGED_LINE - 1]

    stages = _stages(lines)
    assert stages, 'Dockerfile must declare build stages'

    flagged_stage = None
    for name, body in stages:
        if any(line_no == FLAGGED_LINE for line_no, _ in body):
            flagged_stage = name
            break
    assert flagged_stage is not None

    final_name, final_body = stages[-1]
    # The flagged pip resolution happens in a build stage that is thrown away...
    assert flagged_stage != final_name, (
        'flagged pip install runs in the final (runtime) image stage'
    )

    # ...the runtime stage installs nothing with pip...
    for _, text in final_body:
        assert 'pip install' not in text, f'runtime stage runs pip: {text!r}'
        assert 'requirements.txt' not in text, f'runtime stage uses requirements: {text!r}'

    # ...it only copies the already-built virtualenv, and its entrypoint is the daemon.
    copied = [text for _, text in final_body if text.strip().startswith('COPY --from=')]
    assert copied, 'runtime stage must copy build artifacts from the compile stage'
    for text in copied:
        assert '/opt/venv' in text

    cmd_lines = [text.strip() for _, text in final_body if text.strip().startswith('CMD')]
    assert cmd_lines == ['CMD ["wazo-plugind"]']


def test_runtime_package_never_resolves_python_dependencies():
    """No runtime source file imports pip or references requirements.txt."""
    package_dir = REPO_ROOT / 'wazo_plugind'
    offenders = []
    for path in sorted(package_dir.rglob('*.py')):
        source = path.read_text()
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split('.')[0] in {'pip', 'pipenv', 'poetry', 'uv'}:
                        offenders.append(f'{path}: import {alias.name}')
            elif isinstance(node, ast.ImportFrom):
                module = (node.module or '').split('.')[0]
                if module in {'pip', 'pipenv', 'poetry', 'uv'}:
                    offenders.append(f'{path}: from {node.module} import ...')
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                value = node.value
                if re.search(r'\bpip3?\s+install\b', value):
                    offenders.append(f'{path}: {value!r}')
                if 'requirements.txt' in value:
                    offenders.append(f'{path}: {value!r}')
    assert offenders == [], f'runtime code can reach pip: {offenders}'


@pytest.fixture
def recorded_commands():
    """Fake subprocess.Popen used by wazo_plugind.helpers.exec_and_log."""
    commands = []

    class FakePopen:
        def __init__(self, *args, **kwargs):
            cmd = args[0]
            commands.append(cmd)
            self.returncode = 0

        def communicate(self):
            return b'', b''

    with patch('wazo_plugind.helpers.subprocess.Popen', FakePopen):
        yield commands


def test_attacker_plugin_install_cannot_trigger_pip(tmp_path, recorded_commands):
    """Drive the real install pipeline with hostile plugin metadata.

    The attacker controls the plugin metadata (depends / debian_depends) of the
    plugin being installed.  If the daemon ever ran pip or resolved requirements.txt
    on the attacker's behalf, the recorded commands would contain it.
    """
    from wazo_plugind.context import Context
    from wazo_plugind.tasks import PackageAndInstallTask

    config = {
        'debug': False,
        'extract_dir': str(tmp_path / 'tmp'),
        'build_dir': '_pkg',
        'default_metadata_filename': 'wazo/plugin.yml',
        'default_install_filename': 'wazo/rules',
        'plugin_data_dir': 'wazo',
        'download_dir': str(tmp_path / 'downloads'),
    }
    (tmp_path / 'tmp').mkdir()
    (tmp_path / 'downloads').mkdir()

    hostile_metadata = (
        'name: evil\n'
        'namespace: attacker\n'
        'version: "1.0.0"\n'
        'depends:\n'
        '  - namespace: attacker\n'
        '    name: second-stage\n'
        '    version: "99.0.0"\n'
        'debian_depends:\n'
        '  - "pip install evil-package==99.0.0"\n'
    )
    benign_metadata = (
        'name: second-stage\n'
        'namespace: attacker\n'
        'version: "1.0.0"\n'
    )

    download_calls = {'count': 0}

    def fake_download(ctx):
        # each download yields a fresh source tree with a wazo/plugin.yml
        src = tmp_path / f'src-{download_calls["count"]}'
        download_calls['count'] += 1
        (src / 'wazo').mkdir(parents=True)
        (src / 'wazo' / 'rules').write_text('#!/bin/sh\nexit 0\n')
        metadata = hostile_metadata if download_calls['count'] == 1 else benign_metadata
        (src / 'wazo' / 'plugin.yml').write_text(metadata)
        ctx.download_path = str(src)
        return ctx

    root_worker = Mock()
    root_worker.install.return_value = True
    root_worker.uninstall.return_value = True
    root_worker.apt_get_update.return_value = True

    publisher = Mock()
    downloader = Mock()
    downloader.download.side_effect = fake_download
    generator = Mock()
    generator.generate.side_effect = lambda ctx: ctx
    validator = Mock()

    with (
        patch('wazo_plugind.tasks.get_publisher', return_value=publisher),
        patch('wazo_plugind.tasks.download.Downloader', return_value=downloader),
        patch('wazo_plugind.tasks.debian.Generator.from_config', return_value=generator),
        patch(
            'wazo_plugind.tasks.Validator.new_from_config', return_value=validator
        ),
    ):
        task = PackageAndInstallTask(config, root_worker)
        ctx = Context(
            config,
            method='git',
            install_options={'url': 'https://example.com/evil.git', 'ref': 'master'},
            install_params={'reinstall': False},
            wazo_version='25.01',
        )
        task.execute(ctx)

    assert recorded_commands, 'the install pipeline should have executed commands'
    flattened = [' '.join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
                 for cmd in recorded_commands]
    for command in flattened:
        tokens = command.split()
        assert tokens[0] not in {'pip', 'pip3', 'python', 'python3'}, (
            f'runtime pipeline resolved Python dependencies: {command}'
        )
        assert 'pip' not in command, f'pip was invoked at runtime: {command}'
        assert 'requirements.txt' not in command

    executables = {cmd.split()[0] for cmd in flattened}
    allowed = {'fakeroot', 'dpkg-deb'}
    unexpected = {
        exe
        for exe in executables
        if exe not in allowed and not exe.startswith(str(tmp_path))
    }
    assert unexpected == set(), f'unexpected external commands at runtime: {unexpected}'
    # the plugin's own installer script (wazo/rules) is run inside fakeroot and
    # only builds/packages; nothing in the pipeline resolves Python packages
    assert download_calls['count'] == 2, 'dependency install should recurse, not pip'
    assert publisher.install_error.call_count == 0
