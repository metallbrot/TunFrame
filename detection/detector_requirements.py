"""Packages a detector declares in ``detection/detectors/<Name>/requirements.txt``.

The file is optional and separate from TunFrame's own ``requirements.txt``;
``scripts/install_detectors.py`` installs it. ``load_detectors()`` checks it
before it imports a detector. See documentation/detectors.md#requirements.
"""
import re
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from packaging.requirements import Requirement

REQUIREMENTS_FILE = "requirements.txt"


def read_requirements(folder) -> list:
    """Parse the requirements file in ``folder`` (no file: no requirements).

    Only named requirements that apply to this Python and platform are
    returned. pip options (``-r``, ``--index-url``, ...) and bare paths or URLs
    are left out, because they name no package that could be looked up.

    Raises:
        ValueError: A line is not a valid requirement.
    """
    path = Path(folder) / REQUIREMENTS_FILE
    if not path.is_file():
        return []
    requirements = []
    for line in path.read_text(encoding="utf-8").replace("\\\n", " ").splitlines():
        line = re.sub(r"(^|\s)#.*$", "", line)
        line = re.sub(r"\s--\w.*$", "", line).strip()  # options after a requirement, e.g. --hash
        named_url = re.match(r"[\w.-]+\s*(\[[^\]]*\])?\s*@", line)  # name @ https://...
        if not line or line.startswith("-") or (re.search(r"[/\\]", line) and not named_url):
            continue
        requirement = Requirement(line)
        if requirement.marker is None or requirement.marker.evaluate():
            requirements.append(requirement)
    return requirements


def _installed(name: str):
    try:
        return version(name)
    except PackageNotFoundError:
        return None


def missing_requirements(folder) -> list:
    """Describe every declared package that is not installed in the required version."""
    problems = []
    for requirement in read_requirements(folder):
        installed = _installed(requirement.name)
        if installed is None:
            problems.append(f"{requirement.name}{requirement.specifier} (not installed)")
        elif not requirement.specifier.contains(installed, prereleases=True):
            problems.append(f"{requirement.name}{requirement.specifier} (installed: {installed})")
    return problems


def installed_versions(folder) -> dict:
    """Installed version of every declared package, for the run's metadata."""
    return {requirement.name: _installed(requirement.name) or "" for requirement in read_requirements(folder)}
