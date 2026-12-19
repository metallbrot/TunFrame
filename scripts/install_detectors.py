"""Install the packages the detectors declare, into the Python environment that runs this script.

Usage: python3 scripts/install_detectors.py [NAME ...] [--dry-run]

Without names, the detectors in ``detectors.active`` of config.yaml are
installed, or all detectors if there is no such list. A detector declares its
packages in ``detection/detectors/<NAME>/requirements.txt``.

TunFrame's own requirements.txt goes into the same pip call: packages that are
already installed stay as they are, but pip refuses detector packages that
contradict TunFrame's pins or each other, instead of replacing the pinned ones.
"""
import argparse
import subprocess
import sys
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DETECTOR_PATH = PROJECT_ROOT / "detection" / "detectors"
CONFIG_PATH = PROJECT_ROOT / "config.yaml"


def active_detectors():
    """``detectors.active`` from config.yaml, or None (no config, no list)."""
    if not CONFIG_PATH.is_file():
        return None
    config = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}
    return (config.get("detectors") or {}).get("active")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Install the packages the detectors declare.")
    parser.add_argument("names", nargs="*", metavar="NAME",
                        help="detector directory names (default: detectors.active in config.yaml, otherwise all)")
    parser.add_argument("--dry-run", action="store_true", help="only show what pip would install")
    args = parser.parse_args(argv)

    available = sorted(path.parent.name for path in DETECTOR_PATH.glob("*/detector.py"))
    names = args.names or active_detectors()
    if names is None:
        names = available
    unknown = [name for name in names if name not in available]
    if unknown:
        parser.error(f"no such detector: {', '.join(map(str, unknown))} (available: {', '.join(available)})")

    files = []
    for name in dict.fromkeys(names):
        path = DETECTOR_PATH / name / "requirements.txt"
        if path.is_file():
            files.append(path)
        print(f"{name}: {path.relative_to(PROJECT_ROOT) if path.is_file() else 'no requirements.txt'}", flush=True)
    if not files:
        print("Nothing to install.")
        return 0

    command = [sys.executable, "-m", "pip", "install"] + (["--dry-run"] if args.dry_run else [])
    for path in [PROJECT_ROOT / "requirements.txt"] + files:
        command += ["-r", str(path)]
    # pip resolves local packages (./detection/detectors/...) against the working directory.
    return subprocess.run(command, cwd=PROJECT_ROOT).returncode


if __name__ == "__main__":
    sys.exit(main())
