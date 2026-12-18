# Attack test for SonarQube issue AaKAuL78Iv-L07KNXnBE (python:S5443)
# Flagged: integration_tests/suite/helpers/base.py:133
#   self.docker_exec(['rm', '-rf', '/tmp/results'], service_name='plugind')
#
# The rule protects against temp files created with predictable names in
# publicly writable directories (/tmp, TMPDIR, ...), which an attacker can
# pre-create or race to read/tamper with.
#
# Each test PASSES when the attack is blocked and FAILS when it succeeds.

import ast
import importlib
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
FLAGGED_FILE = REPO_ROOT / 'integration_tests' / 'suite' / 'helpers' / 'base.py'
PROD_PACKAGE = REPO_ROOT / 'wazo_plugind'


def _stub_external_modules():
    """Stub third-party test dependencies that are not installed in this venv."""
    import types

    def _ensure(name, attrs):
        if name in sys.modules:
            return
        top = name.split('.')[0]
        if top not in sys.modules:
            try:
                if importlib.util.find_spec(top) is not None:
                    return
            except (ImportError, ValueError):
                pass
        module = types.ModuleType(name)
        for attr, value in attrs.items():
            setattr(module, attr, value)
        sys.modules[name] = module

    class _Client:
        def __init__(self, *args, **kwargs):
            pass

    class _AssetLaunchingTestCase:
        @classmethod
        def setUpClass(cls):
            pass

        @classmethod
        def service_port(cls, *args, **kwargs):
            raise RuntimeError('stubbed out')

        def docker_exec(self, *args, **kwargs):
            raise RuntimeError('stubbed out')

    _ensure('wazo_plugind_client', {'Client': _Client})
    _ensure('wazo_test_helpers', {'until': types.SimpleNamespace()})
    _ensure('wazo_test_helpers.until', {'assert_': lambda *a, **k: None})
    _ensure(
        'wazo_test_helpers.asset_launching_test_case',
        {
            'AssetLaunchingTestCase': _AssetLaunchingTestCase,
            'NoSuchPort': type('NoSuchPort', (Exception,), {}),
            'NoSuchService': type('NoSuchService', (Exception,), {}),
            'WrongClient': type('WrongClient', (Exception,), {}),
        },
    )
    _ensure(
        'wazo_test_helpers.auth',
        {
            'AuthClient': _Client,
            'MockCredentials': _Client,
            'MockUserToken': _Client,
        },
    )
    _ensure('wazo_test_helpers.bus', {'BusClient': _Client})


def _load_base_module():
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    _stub_external_modules()
    return importlib.import_module('integration_tests.suite.helpers.base')


class _FakeTest:
    """Minimal stand-in for BaseIntegrationTest that records docker_exec calls."""

    def __init__(self):
        self.calls = []

    def docker_exec(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return ''


def test_production_package_never_reaches_flagged_test_helper():
    """Attack: reach the flagged helper through the shipped application code."""
    hits = []
    for path in PROD_PACKAGE.rglob('*.py'):
        text = path.read_text(encoding='utf-8')
        if 'integration_tests' in text or 'suite.helpers' in text:
            hits.append(str(path))
    assert hits == [], f'production code references integration test helper: {hits}'

    # find_packages() only collects directories containing __init__.py;
    # integration_tests/ has none, so integration_tests.suite.helpers is not
    # part of the installed distribution.
    assert not (REPO_ROOT / 'integration_tests' / '__init__.py').exists(), (
        'integration_tests became an importable top-level package; re-check packaging'
    )


def test_teardown_command_is_fixed_literal_not_attacker_influenced():
    """Attack: steer the /tmp path via TMPDIR/TEMP/TMP env vars or instance state."""
    base = _load_base_module()
    attacker_dir = '/tmp/attacker-controlled'
    old_env = {k: os.environ.get(k) for k in ('TMPDIR', 'TEMP', 'TMP')}
    try:
        for key in old_env:
            os.environ[key] = attacker_dir
        fake = _FakeTest()
        base.BaseIntegrationTest.tearDown(fake)
    finally:
        for key, value in old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    assert len(fake.calls) == 1, f'expected one docker_exec call, got {fake.calls}'
    args, kwargs = fake.calls[0]
    assert args == (['rm', '-rf', '/tmp/results'],), (
        f'teardown command changed under attacker env: {args!r}'
    )
    assert kwargs == {'service_name': 'plugind'}, (
        f'unexpected docker_exec kwargs: {kwargs!r}'
    )
    joined = ' '.join(args[0])
    assert attacker_dir not in joined, 'attacker env path leaked into teardown command'


def test_no_temp_file_creation_or_env_read_in_flagged_module():
    """Attack: exploit the module reading TMPDIR/TEMP/TMP or opening a /tmp file."""
    tree = ast.parse(FLAGGED_FILE.read_text(encoding='utf-8'))
    env_names = {'TMPDIR', 'TEMP', 'TMP'}
    file_openers = {'open', 'TemporaryFile', 'NamedTemporaryFile', 'mkstemp', 'mkdtemp'}
    tmp_strings = []
    problems = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in env_names:
            problems.append(f'line {node.lineno}: env var {node.attr} referenced')
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value.startswith('/tmp'):
                tmp_strings.append((node.lineno, node.value))
        if isinstance(node, ast.Call):
            func = node.func
            name = (
                func.id if isinstance(func, ast.Name)
                else func.attr if isinstance(func, ast.Attribute)
                else None
            )
            if name in file_openers:
                problems.append(f'line {node.lineno}: file opener {name}() used')
                for arg in node.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.startswith('/tmp'):
                        problems.append(f'line {node.lineno}: opens {arg.value} in public dir')

    assert problems == [], f'unsafe temp-file pattern found: {problems}'
    # Only the hardcoded cleanup literal from line 133 may mention /tmp
    assert tmp_strings == [(133, '/tmp/results')], (
        f'unexpected /tmp literals in flagged module: {tmp_strings}'
    )


def test_symlink_precreation_attack_in_shared_tmp_does_not_touch_victim(tmp_path):
    """Attack: pre-create /tmp/results as a symlink to a victim directory/file,
    then let the flagged `rm -rf /tmp/results` run.

    If rm followed the symlink, the victim data would be deleted (data tampering).
    """
    shared_tmp = tmp_path / 'tmp'
    shared_tmp.mkdir()
    victim_dir = tmp_path / 'victim'
    victim_dir.mkdir()
    secret = victim_dir / 'credentials'
    secret.write_text('top-secret', encoding='utf-8')

    link = shared_tmp / 'results'
    link.symlink_to(victim_dir, target_is_directory=True)

    # Same command as flagged line 133, applied to the sandboxed path
    result = subprocess.run(
        ['rm', '-rf', str(link)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f'rm failed: {result.stderr}'

    # The symlink itself is gone, but the attacker's target is untouched
    assert not link.exists() and not link.is_symlink()
    assert secret.exists() and secret.read_text(encoding='utf-8') == 'top-secret', (
        'rm -rf followed attacker-planted symlink and deleted victim data'
    )
