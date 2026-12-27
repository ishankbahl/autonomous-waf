# Gives the project a new name in one command: python tools/rename.py <name> (2026-12-27)
import re
import subprocess
import sys

import evidence

# Results stay as they were written, and requirement IDs (AWAF-...) are permanent.
KEEP = ("evidence/", "bench/final/", "bench/tries/", "bench/frozen.txt", "bench/RESULT.md", "tools/rename.py")


def renamed(text, old, new):
    text = re.sub(r"(?<!cloudflare\.com/)autonomous[-_]waf", new, text)
    text = text.replace(f"{old.upper()}_", f"{new.upper()}_")
    return re.sub(rf"(?<!specs/){old}", new, text)


def git(*words):
    return subprocess.run(["git", *words], cwd=evidence.ROOT, capture_output=True, text=True, check=True).stdout


def rename(new):
    root, old = evidence.ROOT, evidence.NAME
    if not re.fullmatch(r"[a-z][a-z0-9]{2,29}", new):
        raise SystemExit("Use 3 to 30 small letters and digits, starting with a letter. The same word becomes the command and the package.")
    if git("status", "--porcelain", "--untracked-files=no"):
        raise SystemExit("Some files have changes that are not committed. Commit them first, so that you can undo the rename.")
    count = 0
    for name in git("ls-files").splitlines():
        path = root / name
        if name.startswith(KEEP) or not path.is_file():
            continue
        try:
            text = path.read_bytes().decode()
        except UnicodeDecodeError:
            continue
        changed = renamed(text, old, new)
        # The new name changes the order that the import check wants. Sorting would make measured files look changed.
        if name == "pyproject.toml" and '["I001", ' not in changed:
            changed = re.sub(r'^("(?:specs|bench|tools)/\*\*" = \[)', r'\1"I001", ', changed, flags=re.M)
        # Two command names become the same word, and a TOML file may hold it only once.
        changed = changed.replace(f'{new} = "{new}.cli:main"\n' * 2, f'{new} = "{new}.cli:main"\n')
        if changed != text:
            path.write_bytes(changed.encode())
            count += 1
    git("mv", old, new)
    return count


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python tools/rename.py <new name>")
    old, new = evidence.NAME, sys.argv[1]
    print(f"{rename(new)} files changed. The command is now `{new}`.")
    print("Next: uv lock, then all tests, then git commit. To undo it before the commit: git reset --hard")
    print(f"People who used the old name must move ~/.{old} to ~/.{new}, and rename their {old}-data and {old}-live folders and {old.upper()}_ settings.")
