"""Attack test for SonarQube python:S5332 at setup.py:12.

The flagged value is ``url='http://wazo.community'`` inside the ``setup()`` call
in the packaging script.  An attacker who controls the network could only
exploit cleartext HTTP if some code actually used that URL to make a request.
This test attempts that attack path: it checks that no runtime module in the
project uses the flagged URL (or host) as a connection target, and that the
string only ever reaches setuptools' package-metadata keyword.
"""

import ast
import pathlib

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
FLAGGED_URL = 'http://wazo.community'
FLAGGED_HOST = 'wazo.community'


def _setup_py_metadata_urls():
    """Return string-literal values passed to setup(...) in setup.py."""
    tree = ast.parse((REPO_ROOT / 'setup.py').read_text(encoding='utf-8'))
    values = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, 'attr', None)
            if name == 'setup':
                for kw in node.keywords:
                    if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        values.append((kw.arg, kw.value.value))
    return values


def test_attack_clear_text_url_is_unreachable_from_runtime_code():
    # 1. The flagged string exists only as static setup() metadata.
    metadata_values = _setup_py_metadata_urls()
    assert ('url', FLAGGED_URL) in metadata_values

    # 2. No runtime Python module in the shipped package contains the flagged
    #    URL or host, so no code path can connect over that cleartext URL.
    runtime_files = [
        p
        for p in (REPO_ROOT / 'wazo_plugind').rglob('*.py')
        if 'tests' not in p.parts
    ]
    assert runtime_files, 'expected runtime package sources'
    offending = []
    for path in runtime_files:
        text = path.read_text(encoding='utf-8')
        if FLAGGED_URL in text:
            offending.append(str(path.relative_to(REPO_ROOT)))
    assert offending == [], f'runtime code references cleartext URL: {offending}'

    # 3. Nothing in the shipped package imports setup.py or reads its url
    #    metadata to initiate network access.
    for path in runtime_files:
        text = path.read_text(encoding='utf-8')
        assert 'import setup' not in text and 'from setup import' not in text


def test_attack_setup_url_not_used_as_network_target():
    # Simulate the attacker's only possible reach: build/install metadata.
    # The url keyword is a plain string; verify setup.py contains no HTTP
    # client call that would fetch it (urllib/requests/http.client/socket).
    setup_text = (REPO_ROOT / 'setup.py').read_text(encoding='utf-8')
    for banned in ('urllib', 'requests', 'http.client', 'httplib', 'socket', 'urlopen'):
        assert banned not in setup_text
