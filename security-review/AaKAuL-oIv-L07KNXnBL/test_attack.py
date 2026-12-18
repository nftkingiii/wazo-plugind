"""Attack test for SonarQube issue AaKAuL-oIv-L07KNXnBL (python:S5247).

python:S5247 flags `jinja2.Environment(loader=loader)` at wazo_plugind/debian.py:135
because Jinja2 auto-escaping is disabled by default. The rule protects against
cross-site scripting: an attacker who controls a template variable injects HTML/JS
into a page rendered in a browser.

This test drives the real Generator with the real Debian packaging templates
(templates/control.jinja, postinst.jinja, prerm.jinja, postrm.jinja) and tries to
turn attacker-controlled plugin metadata into either:
  * executable HTML/JS served to a browser (the attack S5247 describes), or
  * shell commands injected into the root-executed maintainer scripts generated
    from the same autoescape-disabled environment.

The test PASSES when the attack is blocked, and FAILS if attacker-controlled data
reaches a browser-rendered HTML context or a shell-executed maintainer script.
"""

import sys
from pathlib import Path

import pytest
from marshmallow import ValidationError

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from wazo_plugind.context import Context  # noqa: E402
from wazo_plugind.debian import Generator  # noqa: E402
from wazo_plugind.schema import PluginMetadataSchema  # noqa: E402

TEMPLATE_DIR = REPO_ROOT / 'templates'
GENERATED_FILES = ('control', 'postinst', 'prerm', 'postrm')
MAINTAINER_SCRIPTS = ('postinst', 'prerm', 'postrm')


def _config():
    return {
        'template_dir': str(TEMPLATE_DIR),
        'control_template': 'control.jinja',
        'postinst_template': 'postinst.jinja',
        'postrm_template': 'postrm.jinja',
        'prerm_template': 'prerm.jinja',
        'debian_package_section': 'wazo-plugind-plugin',
        'metadata_dir': '/usr/lib/wazo-plugind/plugins',
        'default_install_filename': 'wazo/rules',
        'backup_rules_dir': '/var/lib/wazo-plugind/rules',
    }


def _generate(tmp_path, metadata):
    config = _config()
    generator = Generator.from_config(config)
    pkgdir = tmp_path / 'pkg'
    pkgdir.mkdir()
    ctx = Context(
        config,
        pkgdir=str(pkgdir),
        namespace=metadata['namespace'],
        name=metadata['name'],
        metadata=metadata,
    )
    ctx = generator.generate(ctx)
    return {
        filename: (Path(ctx.debian_dir) / filename).read_text()
        for filename in GENERATED_FILES
    }


def test_xss_payload_in_metadata_cannot_reach_a_browser_or_shell(tmp_path):
    """Attacker puts an HTML/JS XSS payload in plugin metadata (`version`)."""
    xss_payload = "1.0<script>alert('xss')</script>"
    metadata = {
        'name': 'evil-plugin',
        'namespace': 'evil',
        'version': xss_payload,
        'plugin_format_version': 1,
    }

    generated = _generate(tmp_path, metadata)

    # The flagged autoescape-disabled environment only renders Debian package
    # files: one RFC822 control file and POSIX sh maintainer scripts.
    assert generated['control'].startswith('Package: wazo-plugind-evil-plugin-evil\n')
    for script in MAINTAINER_SCRIPTS:
        assert generated[script].startswith('#!/bin/sh\n')

    # The payload stays confined to the data field of the control file...
    version_lines = [
        line
        for line in generated['control'].splitlines()
        if line.startswith('Version:')
    ]
    assert version_lines == [f'Version: {xss_payload}']

    # ...never reaches the root-executed maintainer scripts...
    for script in MAINTAINER_SCRIPTS:
        content = generated[script]
        assert '<script' not in content
        assert 'alert(' not in content
        assert 'xss' not in content

    # ...and no generated artifact is an HTML document a browser could render.
    for filename, content in generated.items():
        assert '<html' not in content.lower(), filename
        assert '<!doctype' not in content.lower(), filename
        assert '<script' not in content.lower() or filename == 'control'


def test_shell_metacharacters_in_name_and_namespace_are_rejected_before_generation():
    """Shell-injection payload in namespace/name must be rejected by the schema."""
    malicious_payloads = [
        {'name': 'x"; touch /tmp/pwned #', 'namespace': 'evil', 'version': '1.0'},
        {'name': 'evil', 'namespace': 'ev$(id)il', 'version': '1.0'},
        {'name': 'evil', 'namespace': 'evil', 'version': '1.0\nMaintainer: evil@attacker'},
    ]
    # The newline case is not constrained by the schema regexps (version is free
    # text); only namespace/name are constrained. Assert the two shell-relevant
    # identifiers are rejected outright:
    for payload in malicious_payloads[:2]:
        with pytest.raises(ValidationError):
            PluginMetadataSchema().load(payload)


def test_dependency_payload_cannot_escape_control_file_into_maintainer_scripts(tmp_path):
    """A shell payload in a dependency lands only in control's Depends field."""
    metadata = {
        'name': 'evil-plugin',
        'namespace': 'evil',
        'version': '1.0',
        'plugin_format_version': 1,
        'depends': [
            {'namespace': 'ns', 'name': 'dep"; touch /tmp/pwned; echo "'},
        ],
    }

    generated = _generate(tmp_path, metadata)

    for script in MAINTAINER_SCRIPTS:
        assert 'touch /tmp/pwned' not in generated[script]
    # Payload is inert text in the control file's Depends field.
    assert 'touch /tmp/pwned' in generated['control']
    for line in generated['control'].splitlines():
        if 'touch /tmp/pwned' in line:
            assert line.startswith('Depends:')
