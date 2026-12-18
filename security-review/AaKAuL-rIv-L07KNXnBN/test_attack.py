"""Attack test for SonarQube issue AaKAuL-rIv-L07KNXnBN (docker:S6500).

The flagged line (Dockerfile:9) is `RUN apt-get -yq install gcc` in the
throwaway `compile-image` build stage. The attack we model is an attacker
being able to reach/trigger that apt-get install (without
--no-install-recommends) at runtime through the service's code paths.

The test PASSES when the flagged pattern is confined to image build time and
no runtime path can invoke an equivalent apt-get install. It FAILS if runtime
code gains a reachable apt-get install path or the flagged build recipe is
shipped into the runtime image.
"""

import ast
import re
from pathlib import Path

from wazo_plugind import root_worker

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO_ROOT / 'Dockerfile'
PACKAGE_DIR = REPO_ROOT / 'wazo_plugind'


class _FakeProc:
    returncode = 0


def test_flagged_apt_get_install_is_build_time_only():
    lines = DOCKERFILE.read_text().splitlines()
    flagged = lines[8]  # Dockerfile:9
    assert 'apt-get' in flagged and 'install' in flagged
    assert flagged.strip().startswith('RUN ')

    stages = [
        (lineno, line)
        for lineno, line in enumerate(lines, start=1)
        if line.startswith('FROM ')
    ]
    compile_stage = next(
        (stage for stage in stages if 'compile-image' in stage[1]), None
    )
    assert compile_stage is not None, 'expected the compile-image build stage'
    final_stage_lineno = stages[-1][0]

    # The flagged instruction belongs to the intermediate compile stage only;
    # its filesystem is discarded except for /opt/venv copied into the final
    # image. It is never executed by a running container.
    assert compile_stage[0] < 9 < final_stage_lineno

    final_stage_lines = lines[final_stage_lineno - 1 :]
    copy_lines = [l.strip() for l in final_stage_lines if l.strip().startswith('COPY')]
    assert copy_lines, 'expected the runtime stage to copy the venv'
    for copy_line in copy_lines:
        assert 'Dockerfile' not in copy_line
        assert not copy_line.startswith('COPY . ')


def test_runtime_source_has_no_apt_get_install_command():
    offenders = []
    for path in sorted(PACKAGE_DIR.rglob('*.py')):
        text = path.read_text()
        # Match an apt-get invocation whose argument list includes "install".
        if re.search(r"apt-get['\"]\s*,\s*['\"]install['\"]", text):
            offenders.append(str(path))
        # Also catch any shell-string form.
        if re.search(r"apt-get\s+(-[^\s]+\s+)*install\b", text):
            offenders.append(str(path))
    assert offenders == []

    # No runtime module references the Dockerfile either.
    for path in sorted(PACKAGE_DIR.rglob('*.py')):
        assert 'Dockerfile' not in path.read_text()


def test_runtime_root_worker_cannot_run_apt_get_install(monkeypatch):
    recorded = []

    def fake_exec_and_log(stdout_logger, stderr_logger, cmd, **kwargs):
        recorded.append(cmd)
        return _FakeProc()

    monkeypatch.setattr(root_worker, 'exec_and_log', fake_exec_and_log)
    executor = root_worker._CommandExecutor()

    # Attacker-controlled plugin install still goes through gdebi, never
    # apt-get install (the flagged pattern).
    assert executor.install('uuid-1', '/tmp/attacker.deb') is True
    assert recorded == [['gdebi', '--quiet', '--non-interactive', '/tmp/attacker.deb']]

    # All remaining whitelisted root-worker commands are exercised to confirm
    # none of them invokes apt-get install.
    recorded.clear()
    assert executor.update('uuid-1') is True
    assert executor.uninstall('uuid-1', 'package-name; rm -rf /') is True
    assert executor.execute('update', 'uuid-1') is True
    assert executor.execute('install', 'uuid-1', '/tmp/attacker.deb') is True
    assert executor.execute('uninstall', 'uuid-1', 'package-name') is True

    for cmd in recorded:
        assert not (
            isinstance(cmd, list) and cmd[:2] == ['apt-get', 'install']
        ), f'apt-get install reachable at runtime: {cmd}'
        assert not (
            isinstance(cmd, str) and re.search(r'apt-get\s+.*\binstall\b', cmd)
        ), f'apt-get install reachable at runtime: {cmd}'


def test_only_known_root_worker_commands_are_dispatchable():
    executor = root_worker._CommandExecutor()
    methods = {
        name
        for name in dir(executor)
        if not name.startswith('_') and callable(getattr(executor, name))
    }
    assert methods == {'execute', 'update', 'install', 'uninstall'}

    # Sanity check the runtime module imports cleanly as Python.
    tree = ast.parse((PACKAGE_DIR / 'root_worker.py').read_text())
    assert tree is not None
