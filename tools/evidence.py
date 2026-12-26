# Saves test results with a hash of the code they were measured on, so old results can't be shown for new code (2026-12-27)
import datetime as dt
import hashlib
import json
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]


def files(patterns):
    found = {p for pattern in patterns for p in ROOT.glob(pattern) if p.is_file() and "__pycache__" not in p.parts}
    if not found:
        raise ValueError(f"no files match {patterns}")
    return sorted(found, key=lambda p: p.relative_to(ROOT).as_posix())


def code_hash(patterns):
    out = hashlib.sha256()
    for path in files(patterns):
        text = path.read_bytes().replace(b"\r\n", b"\n")
        out.update(f"{path.relative_to(ROOT).as_posix()}\0{len(text)}\0".encode() + text)
    return out.hexdigest()


def commit():
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def changed():
    """Tracked files that differ from the last commit, other than evidence itself."""
    out = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [line[3:] for line in out.splitlines() if not line[3:].startswith("evidence/")]


def save(name, covers, command, result):
    path = ROOT / "evidence" / f"{name}.json"
    path.parent.mkdir(exist_ok=True)
    held = {
        "made": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "commit": commit(),
        "changed_since_commit": changed(),
        "command": command,
        "covers": list(covers),
        "code": code_hash(covers),
        "result": result,
    }
    path.write_text(json.dumps(held, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    return path


def load(name, must_cover):
    """The saved result, or an error that says why it can't be used."""
    path = ROOT / "evidence" / f"{name}.json"
    if not path.exists():
        raise LookupError(f"evidence/{name}.json isn't there")
    held = json.loads(path.read_text(encoding="utf-8"))
    missing = {p.relative_to(ROOT) for p in files(must_cover)} - {p.relative_to(ROOT) for p in files(held["covers"])}
    if missing:
        raise LookupError(f"evidence/{name}.json doesn't cover {', '.join(sorted(p.as_posix() for p in missing)[:3])}")
    if code_hash(held["covers"]) != held["code"]:
        raise LookupError(f"evidence/{name}.json was measured on older code: run again: {held['command']}")
    return held["result"]
