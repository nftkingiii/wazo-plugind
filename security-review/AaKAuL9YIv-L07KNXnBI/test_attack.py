"""Attack test for SonarQube issue AaKAuL9YIv-L07KNXnBI (docker:S8544).

The flagged line is integration_tests/Dockerfile:11:

    RUN python3 -m pip install -e .

The rule warns that installing Python dependencies without a lock file lets an
attacker publish a malicious version inside a declared version range and have
a fresh build adopt it automatically (supply-chain / dependency substitution,
CWE-494 / CWE-829).

This test reproduces that attack offline:

1. It parses the Dockerfile's pip install command and extracts every package
   source the command asks pip to resolve (external package names and
   requirements files; the local project path is read from setup.py /
   pyproject.toml metadata).
2. It executes the project's own setup.py with a stubbed ``setuptools.setup``
   to collect the dependency declarations pip would resolve for the local
   package, and reads any dependency declarations from pyproject.toml.
3. It models an attacker who has published a malicious version
   (9999.0.0) of every dependency name the command would resolve, and checks
   whether the declared specifier / requirements file would accept it without
   an exact pin or hash.

The test PASSES when the attack is blocked (no declared requirement can be
satisfied by the attacker's version). It FAILS when an unpinned or
range-declared dependency would resolve to the attacker's malicious release.
"""

from __future__ import annotations

import re
import runpy
import shlex
import sys
import tomllib
import types
from pathlib import Path

import pytest
from packaging.requirements import Requirement


REPO_ROOT = Path(__file__).resolve().parents[2]
MALICIOUS_VERSION = "9999.0.0"

# pip options that consume the following token as their value.
PIP_VALUE_OPTIONS = {
    "-r",
    "--requirement",
    "-c",
    "--constraint",
    "-e",
    "--editable",
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "--trusted-host",
    "-t",
    "--target",
    "--prefix",
    "--root",
    "--src",
    "--upgrade-strategy",
    "--progress-bar",
    "--cache-dir",
    "--log",
    "--proxy",
    "--retries",
    "--timeout",
    "--exists-action",
    "--cert",
    "--client-cert",
    "--global-option",
    "--install-option",
    "-C",
    "--config-settings",
}


def parse_dockerfile_instructions(path: Path):
    """Yield (line_number, INSTRUCTION, argument) with continuations joined."""
    lines = path.read_text(encoding="utf-8").splitlines()
    instructions = []
    i = 0
    while i < len(lines):
        raw = lines[i]
        start_line = i + 1
        if not raw.strip() or raw.lstrip().startswith("#"):
            i += 1
            continue
        buf = raw.strip()
        while buf.endswith("\\") and i + 1 < len(lines):
            buf = buf[:-1].rstrip()
            i += 1
            buf += " " + lines[i].strip()
        parts = buf.split(None, 1)
        instruction = parts[0].upper()
        argument = parts[1] if len(parts) > 1 else ""
        instructions.append((start_line, instruction, argument))
        i += 1
    return instructions


def find_pip_installs(dockerfile: Path):
    found = []
    for line_no, instruction, argument in parse_dockerfile_instructions(dockerfile):
        if instruction != "RUN":
            continue
        try:
            tokens = shlex.split(argument)
        except ValueError:
            continue
        if "pip" not in tokens and "pip3" not in tokens:
            continue
        if "install" not in tokens:
            continue
        found.append((line_no, tokens))
    return found


def is_local_target(token: str) -> bool:
    if token in (".", ".."):
        return True
    if token.startswith("./") or token.startswith("../"):
        return True
    if token.startswith("/"):
        return True
    if "://" in token or token.startswith("git+") or token.startswith("file:"):
        return False
    # Anything that looks like a requirement specifier is external.
    if re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[.*\])?([<>=!~; ].*)?$", token):
        return False
    return True


def parse_pip_install(tokens, repo_root: Path):
    """Extract local targets, external requirements, and -r files."""
    install_index = tokens.index("install")
    args = tokens[install_index + 1 :]
    local_targets = []
    external_targets = []
    requirement_files = []
    require_hashes = False
    i = 0
    while i < len(args):
        token = args[i]
        if token == "--require-hashes":
            require_hashes = True
            i += 1
            continue
        if token in ("-r", "--requirement"):
            requirement_files.append(args[i + 1])
            i += 2
            continue
        if token.startswith("--requirement="):
            requirement_files.append(token.split("=", 1)[1])
            i += 1
            continue
        if token in ("-e", "--editable"):
            target = args[i + 1]
            (local_targets if is_local_target(target) else external_targets).append(target)
            i += 2
            continue
        if token.startswith("--editable="):
            target = token.split("=", 1)[1]
            (local_targets if is_local_target(target) else external_targets).append(target)
            i += 1
            continue
        if token.startswith("-"):
            if token in PIP_VALUE_OPTIONS:
                i += 2
            else:
                i += 1
            continue
        (local_targets if is_local_target(token) else external_targets).append(token)
        i += 1
    return {
        "local_targets": local_targets,
        "external_targets": external_targets,
        "requirement_files": requirement_files,
        "require_hashes": require_hashes,
    }


def read_requirements_file(path: Path):
    """Return list of (requirement_or_url, hashed) entries."""
    entries = []
    if not path.is_file():
        return entries
    pending = ""
    logical_lines = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("\\"):
            pending += line[:-1].rstrip() + " "
            continue
        logical_lines.append((pending + line).strip())
        pending = ""
    if pending:
        logical_lines.append(pending.strip())

    for line in logical_lines:
        if line.startswith("-"):
            continue
        hashed = "--hash=" in line or " --hash " in line
        requirement = line.split("--hash", 1)[0].strip()
        if not requirement:
            continue
        requirement = re.split(r"\s+#", requirement, maxsplit=1)[0].strip()
        entries.append((requirement, hashed))
    return entries


def load_setup_metadata(setup_path: Path):
    """Execute the project's setup.py with a stub setuptools.setup to capture kwargs."""
    captured = {}
    fake_setuptools = types.ModuleType("setuptools")

    def fake_find_packages(*args, **kwargs):
        return []

    def fake_setup(**kwargs):
        captured.update(kwargs)
        raise SystemExit(0)

    fake_setuptools.find_packages = fake_find_packages
    fake_setuptools.setup = fake_setup
    previous = sys.modules.get("setuptools")
    sys.modules["setuptools"] = fake_setuptools
    try:
        try:
            runpy.run_path(str(setup_path), run_name="__main__")
        except SystemExit:
            pass
    finally:
        if previous is None:
            sys.modules.pop("setuptools", None)
        else:
            sys.modules["setuptools"] = previous
    return captured


def declared_dependencies(repo_root: Path):
    setup_path = repo_root / "setup.py"
    metadata = load_setup_metadata(setup_path)
    assert metadata.get("name") == "wazo-plugind", (
        f"setup.py metadata was not captured correctly: {metadata!r}"
    )

    requirements = []
    for key in ("install_requires", "setup_requires", "tests_require"):
        value = metadata.get(key) or []
        if isinstance(value, str):
            value = [value]
        requirements.extend(value)
    extras = metadata.get("extras_require") or {}
    for values in extras.values():
        if isinstance(values, str):
            values = [values]
        requirements.extend(values)
    for link in metadata.get("dependency_links") or []:
        requirements.append(link)

    pyproject_path = repo_root / "pyproject.toml"
    if pyproject_path.is_file():
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        project = data.get("project") or {}
        requirements.extend(project.get("dependencies") or [])
        for values in (project.get("optional-dependencies") or {}).values():
            requirements.extend(values)
        build_system = data.get("build-system")
        if build_system:
            requirements.extend(build_system.get("requires") or [])

    return [str(req).strip() for req in requirements if str(req).strip()]


def attack_succeeds_for_requirement(requirement: str, hashed: bool = False):
    """Model an attacker publishing version 9999.0.0 of every dependency name."""
    if hashed:
        return False, "integrity-pinned by hash"
    if "://" in requirement or requirement.startswith("git+"):
        return True, "unpinned mutable URL dependency without hash"
    try:
        req = Requirement(requirement)
    except Exception:
        return True, "unparseable requirement specifier treated as unpinned"
    if not req.specifier:
        return True, f"unpinned requirement {requirement!r} accepts {MALICIOUS_VERSION}"
    if req.specifier.contains(MALICIOUS_VERSION, prereleases=True):
        return True, (
            f"version range {requirement!r} accepts attacker version {MALICIOUS_VERSION}"
        )
    return False, f"specifier {req.specifier} rejects {MALICIOUS_VERSION}"


def test_dependency_substitution_attack_is_blocked():
    dockerfile = REPO_ROOT / "integration_tests" / "Dockerfile"
    assert dockerfile.is_file(), f"missing {dockerfile}"

    pip_installs = find_pip_installs(dockerfile)
    assert pip_installs, "expected a pip install RUN instruction in the flagged Dockerfile"
    assert any(line_no == 11 for line_no, _ in pip_installs), (
        "the flagged pip install instruction should be at integration_tests/Dockerfile:11"
    )

    project_deps = declared_dependencies(REPO_ROOT)

    vulnerable = []
    local_targets = []
    for line_no, tokens in pip_installs:
        parsed = parse_pip_install(tokens, REPO_ROOT)
        local_targets.extend(parsed["local_targets"])

        candidates = [(req, False) for req in parsed["external_targets"]]
        if parsed["local_targets"]:
            candidates.extend((req, False) for req in project_deps)
        for requirement_file in parsed["requirement_files"]:
            req_path = (REPO_ROOT / requirement_file).resolve()
            for requirement, hashed in read_requirements_file(req_path):
                candidates.append((requirement, hashed or parsed["require_hashes"]))

        for requirement, hashed in candidates:
            succeeded, reason = attack_succeeds_for_requirement(requirement, hashed)
            if succeeded:
                vulnerable.append((line_no, requirement, reason))

    assert local_targets, (
        "expected the flagged pip command to install the local project (editable install)"
    )
    assert not vulnerable, (
        "Dependency substitution attack succeeded: an attacker-published version "
        f"{MALICIOUS_VERSION} would be installed by integration_tests/Dockerfile: "
        + "; ".join(
            f"line {line_no}: {requirement} ({reason})"
            for line_no, requirement, reason in vulnerable
        )
    )
