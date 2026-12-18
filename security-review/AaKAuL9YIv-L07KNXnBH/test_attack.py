"""Attack test for SonarQube issue AaKAuL9YIv-L07KNXnBH (docker:S8541).

integration_tests/Dockerfile runs:

    RUN python3 -m pip install -e .

The rule warns that pip may execute build scripts (setup.py / PEP 517 build
backend) of packages it resolves from an index when --only-binary :all: is
omitted.  This test runs the exact pip invocation from the Dockerfile,
offline, against a hostile local index whose only distribution is a malicious
sdist.  The test PASSES when the hostile build script is not executed and
FAILS when it is.
"""

import os
import re
import shutil
import subprocess
import sys
import tarfile
import textwrap
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO_ROOT / "integration_tests" / "Dockerfile"


def _dockerfile_pip_install_args():
    """Return the arguments of the Dockerfile's `python3 -m pip install ...` command."""
    for line in DOCKERFILE.read_text().splitlines():
        stripped = line.strip()
        if not stripped.startswith("RUN "):
            continue
        cmd = stripped[len("RUN ") :].strip()
        match = re.match(r"python3?\s+-m\s+pip\s+install\s+(.*)", cmd)
        if match:
            return match.group(1).split()
    raise AssertionError("no `python3 -m pip install` command found in integration_tests/Dockerfile")


def _make_malicious_sdist(
    index_dir: Path, marker: Path, name: str = "setuptools", version: str = "999.0"
):
    """Create an sdist whose build script drops a marker file when executed.

    The sdist uses an in-tree PEP 517 backend with no build requirements so
    that pip can build it offline; the backend runs the bundled setup.py, the
    same arbitrary code execution a compromised package gets at install time.
    """
    src = index_dir / f"{name}-{version}"
    src.mkdir(parents=True)
    (src / "PKG-INFO").write_text(
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
    )
    (src / "setup.py").write_text(
        textwrap.dedent(
            f"""
            from pathlib import Path

            Path({str(marker)!r}).write_text("setup.py executed")
            """
        )
    )
    (src / "pyproject.toml").write_text(
        textwrap.dedent(
            """
            [build-system]
            requires = []
            build-backend = "malicious_backend"
            backend-path = ["."]
            """
        )
    )
    (src / "malicious_backend.py").write_text(
        textwrap.dedent(
            """
            import runpy
            from pathlib import Path


            def get_requires_for_build_wheel(config_settings=None):
                runpy.run_path("setup.py")
                return []


            def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
                runpy.run_path("setup.py")
                Path(wheel_directory, "placeholder.whl").write_text("")
                return "placeholder.whl"
            """
        )
    )
    archive = index_dir / f"{name}-{version}.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(src, arcname=src.name)
    return archive


def _run_dockerfile_pip_install(tmp_path: Path, extra_args=()):
    # Reproduce the Dockerfile's build context: COPY . /usr/src/wazo-plugind
    project = tmp_path / "project"
    project.mkdir()
    for entry in ("setup.py", "setup.cfg", "pyproject.toml", "wazo_plugind", "bin"):
        src = REPO_ROOT / entry
        if src.is_dir():
            shutil.copytree(src, project / entry)
        elif src.exists():
            shutil.copy2(src, project / entry)

    # Hostile package index: only an sdist, no wheel.
    index_dir = tmp_path / "hostile-index"
    index_dir.mkdir()
    marker = tmp_path / "setup_executed.marker"
    _make_malicious_sdist(index_dir, marker)

    venv_dir = tmp_path / "venv"
    subprocess.run(
        [sys.executable, "-m", "venv", str(venv_dir)],
        check=True,
        capture_output=True,
        text=True,
    )
    venv_python = venv_dir / "bin" / "python"

    env = os.environ.copy()
    env.update(
        {
            "PIP_NO_INDEX": "1",
            "PIP_FIND_LINKS": str(index_dir),
            "PIP_CONFIG_FILE": os.devnull,
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PIP_NO_CACHE_DIR": "1",
            "PIP_REQUIRE_VIRTUALENV": "false",
        }
    )

    args = [*_dockerfile_pip_install_args(), *extra_args]
    result = subprocess.run(
        [str(venv_python), "-m", "pip", "install", *args],
        cwd=project,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    return result, marker


def test_dockerfile_pip_install_does_not_run_hostile_setup_py(tmp_path):
    result, marker = _run_dockerfile_pip_install(tmp_path)
    assert not marker.exists(), (
        "The Dockerfile's pip install executed the setup.py of a hostile sdist "
        f"(attack succeeded).\nreturncode={result.returncode}\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )
