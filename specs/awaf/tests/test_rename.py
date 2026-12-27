# Traces: AWAF-PROOF
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tomllib

# Not one of the names on offer, so this also passes after a rename.
NEW, NAME = "othername", "awaf"
ROOT = pathlib.Path(__file__).resolve().parents[3]
PATTERNS = ["awaf/**/*.py", "tools/evidence.py", "specs/awaf/spec.md"]
HASH = "import sys; sys.path.insert(0, 'tools'); import evidence, json; print(evidence.code_hash(json.loads(sys.argv[1])))"


def run(folder, *words):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")} | {"PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, *words], cwd=folder, capture_output=True, text=True, env=env)


def git(folder, *words):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.autocrlf=false", *words], cwd=folder, capture_output=True, check=True)


def test_one_command_gives_the_project_a_new_name_and_keeps_its_results(tmp_path):
    listed = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.splitlines()
    for name in listed:
        if (ROOT / name).is_file() and not name.startswith("bench/final/"):
            (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, tmp_path / name)
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-qm", "before")
    before = run(tmp_path, "-c", HASH, json.dumps(PATTERNS)).stdout
    assert len(before.strip()) == 64

    done = run(tmp_path, "tools/rename.py", NEW)
    assert done.returncode == 0, done.stderr
    assert not (tmp_path / "awaf" / "cli.py").exists()

    said = run(tmp_path, "-c", f"from {NEW}.cli import main; main()", "--help")
    assert said.returncode == 0, said.stderr
    assert NEW in said.stdout and NAME not in said.stdout
    assert run(tmp_path, "-c", HASH, json.dumps(PATTERNS)).stdout == before
    scripts = tomllib.loads((tmp_path / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]
    assert scripts == {NEW: f"{NEW}.cli:main"}

    with open(tmp_path / NEW / "rules.py", "a", encoding="utf-8") as f:
        f.write("X = 1\n")
    assert run(tmp_path, "-c", HASH, json.dumps(PATTERNS)).stdout != before
    again = run(tmp_path, "tools/rename.py", "other")
    assert again.returncode != 0 and "not committed" in again.stderr


def test_the_package_name_is_also_a_command():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["scripts"][project["name"]] == project["scripts"][NAME]
