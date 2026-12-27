# Checks that a release tag, the version and the change log agree, and prints the release notes (2026-12-27)
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
NO_RELEASE = re.compile(r"isn't there yet|no releases yet|no package to download from PyPI|not on PyPI|There are no releases")


def notes(tag, root=ROOT):
    said = re.search(r'__version__ = "([^"]+)"', (root / "awaf" / "__init__.py").read_text(encoding="utf-8"))
    version = said.group(1) if said else "missing"
    if tag != f"v{version}":
        raise SystemExit(f"The tag is {tag}, but awaf/__init__.py says {version}. The tag must be v{version}.")
    log = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    part = re.search(rf"^## {re.escape(version)}, \d{{4}}-\d\d-\d\d\n(.*?)(?=^## |\Z)", log, re.M | re.S)
    if not part or not part.group(1).strip():
        raise SystemExit(f'CHANGELOG.md needs a heading "## {version}, <date>" with at least one line below it.')
    waiting = re.search(r"^## Not released yet\n(.*?)(?=^## |\Z)", log, re.M | re.S)
    if waiting and waiting.group(1).strip():
        raise SystemExit(f'CHANGELOG.md still has lines under "Not released yet". Move them under {version}.')
    for page in [*sorted(root.glob("*.md")), *sorted((root / "docs").glob("*.md"))]:
        for number, line in enumerate(page.read_text(encoding="utf-8").splitlines(), 1):
            if page.name != "CHANGELOG.md" and (old := NO_RELEASE.search(line)):
                raise SystemExit(f'{page.name} line {number} still says "{old.group()}". Change it, because this release makes it untrue.')
    return part.group(1).strip()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python tools/release.py v<version>")
    print(notes(sys.argv[1]))
