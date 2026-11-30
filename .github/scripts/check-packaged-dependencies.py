"""Verify exact shared tool versions in an installed CertLord package."""
import importlib.metadata
from pathlib import Path
import re
import sys

PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9.+!-]*)")


def check(path, version_reader=importlib.metadata.version):
    expected = {}
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = PIN.fullmatch(line)
        if match is None:
            raise ValueError("packaged dependency must use an exact pin")
        name, wanted = match.groups()
        canonical = re.sub(r"[-_.]+", "-", name).lower()
        if canonical in expected:
            raise ValueError("duplicate packaged dependency")
        expected[canonical] = wanted
    if not expected:
        raise ValueError("empty packaged dependency list")
    for name, wanted in expected.items():
        actual = version_reader(name)
        if actual != wanted:
            raise ValueError(f"installed {name} version {actual} does not match {wanted}")
    return len(expected)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: check-packaged-dependencies.py REQUIREMENTS")
    print(f"Verified {check(sys.argv[1])} installed packaged dependencies.")
