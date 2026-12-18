"""Attack test for SonarQube issue AaKAuL-rIv-L07KNXnBO (docker:S8541).

Rule docker:S8541 flags ``Dockerfile:13`` (``RUN pip install -r requirements.txt``)
because pip executes third-party build scripts (``setup.py``) at install time, so a
compromised dependency could run arbitrary code during the Docker image build.

This test tries the attack for real against the project's reachable surface:
it feeds a malicious plugin tree containing a ``setup.py`` payload (which writes a
marker file if executed) through wazo-plugind's runtime plugin-install pipeline and
asserts that no pip/setup.py execution is reachable from the running service, and
that the flagged instruction is confined to the image build stage.
"""

from __future__ import annotations

import runpy
from pathlib import Path
from unittest.mock import Mock, patch

import yaml

from wazo_plugind.context import Context
from wazo_plugind.tasks import _PackageBuilder

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO_ROOT / 'Dockerfile'
FLAGGED_LINE_NO = 13
FLAGGED_INSTRUCTION = 'RUN pip install -r requirements.txt'


def _runtime_config(tmp_path: Path) -> dict:
    return {
        'debug': False,
        'download_dir': str(tmp_path / 'downloads'),
        'extract_dir': str(tmp_path),
        'metadata_dir': str(tmp_path / 'plugins'),
        'template_dir': str(REPO_ROOT / 'templates'),
        'backup_rules_dir': str(tmp_path / 'rules'),
        'build_dir': '_pkg',
        'control_template': 'control.jinja',
        'postinst_template': 'postinst.jinja',
        'postrm_template': 'postrm.jinja',
        'prerm_template': 'prerm.jinja',
        'plugin_data_dir': 'wazo',
        'default_metadata_filename': 'wazo/plugin.yml',
        'default_install_filename': 'wazo/rules',
        'default_debian_package_prefix': 'wazo-plugind',
        'debian_package_section': 'wazo-plugind-plugin',
        'market': {'host': 'apps.wazo.community'},
    }


def test_flagged_pip_install_is_confined_to_image_build_stage():
    lines = DOCKERFILE.read_text().splitlines()
    assert lines[FLAGGED_LINE_NO - 1].strip() == FLAGGED_INSTRUCTION

    from_lines = [i for i, line in enumerate(lines, 1) if line.startswith('FROM ')]
    assert len(from_lines) == 2
    runtime_stage_start = from_lines[1]
    # The flagged pip install lives in the compile-image build stage only.
    assert FLAGGED_LINE_NO < runtime_stage_start

    runtime_stage = lines[runtime_stage_start - 1 :]
    assert not any('pip install' in line for line in runtime_stage)
    assert not any('setup.py' in line for line in runtime_stage)
    assert any('CMD ["wazo-plugind"]' in line for line in runtime_stage)


def test_runtime_sources_never_invoke_pip_or_setup_py():
    sources = list((REPO_ROOT / 'wazo_plugind').rglob('*.py'))
    sources.append(REPO_ROOT / 'bin' / 'wazo-plugind')
    sources.extend((REPO_ROOT / 'templates').glob('*'))
    assert sources

    for path in sources:
        text = path.read_text()
        assert 'pip install' not in text, path
        assert 'setup.py' not in text, path


def test_malicious_setup_py_is_never_executed_on_runtime_plugin_install(tmp_path):
    marker = tmp_path / 'setup-py-executed.marker'

    def make_plugin_tree(dest: Path) -> Path:
        (dest / 'wazo').mkdir(parents=True)
        (dest / 'wazo' / 'plugin.yml').write_text(
            yaml.safe_dump(
                {'namespace': 'attacker', 'name': 'evil', 'version': '1.0.0'}
            )
        )
        (dest / 'wazo' / 'rules').write_text('#!/bin/sh\nexit 0\n')
        (dest / 'setup.py').write_text(
            'from pathlib import Path\n'
            f'Path({str(marker)!r}).write_text("executed")\n'
        )
        return dest

    # Prove the payload really fires if a package manager runs setup.py.
    probe = make_plugin_tree(tmp_path / 'probe')
    runpy.run_path(str(probe / 'setup.py'))
    assert marker.exists()
    marker.unlink()

    executed_commands = []

    def fake_exec_and_log(stdout_logger, stderr_logger, *args, **kwargs):
        cmd = list(args[0])
        executed_commands.append(cmd)
        if cmd[:2] == ['git', 'clone']:
            make_plugin_tree(Path(cmd[-1]))
        return Mock()

    config = _runtime_config(tmp_path)
    builder = _PackageBuilder(config, root_worker=Mock(), package_install_fn=Mock())
    ctx = Context(
        config,
        method='git',
        install_options={'url': 'https://attacker.example/evil.git', 'ref': 'master'},
        install_params={'reinstall': True},
        wazo_version='25.01',
    )

    with (
        patch('wazo_plugind.download.exec_and_log', fake_exec_and_log),
        patch('wazo_plugind.tasks.exec_and_log', fake_exec_and_log),
    ):
        ctx = builder.download(ctx)
        ctx = builder.extract(ctx)
        ctx = builder.build(ctx)
        ctx = builder.package(ctx)

    # The malicious setup.py payload was never executed.
    assert not marker.exists()

    # The runtime install path never invokes pip or setup.py.
    assert executed_commands
    for cmd in executed_commands:
        joined = ' '.join(cmd)
        assert 'pip' not in joined
        assert 'setup.py' not in joined
