# Adds up what the test machines ran and prints it as GitHub notices, which anyone can read without signing in (2026-12-27)
import json
import pathlib
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict

SYSTEMS = {"ubuntu-latest": "Linux", "windows-latest": "Windows", "macos-latest": "Mac"}


def say(kind, title, text):
    for a, b in (("%", "%25"), ("\r", ""), ("\n", "%0A")):
        text = text.replace(a, b)
    print(f"::{kind} title={title}::{text}")


def read(path):
    """Test name -> passed, skipped or failed, with the reason."""
    out = {}
    for case in ET.parse(path).iter("testcase"):  # noqa: S314 - written by our own test run
        bad = case.find("failure") if case.find("failure") is not None else case.find("error")
        skipped = case.find("skipped")
        state = "failed" if bad is not None else "skipped" if skipped is not None else "passed"
        why = (bad.text or "") if bad is not None else skipped.get("message", "") if skipped is not None else ""
        out[f"{case.get('classname')}::{case.get('name')}"] = (state, why)
    return out


def one(path):
    ran = read(path)
    for name, (state, why) in ran.items():
        if state == "failed":
            say("error", name.replace(",", " ").replace(":", " "), why[-3000:])
    print(json.dumps({s: sum(state == s for state, _ in ran.values()) for s in ("passed", "skipped", "failed")}))
    return 0


def everything(folder, collected):
    lines = [x.strip() for x in pathlib.Path(collected).read_text(encoding="utf-8").splitlines()]
    wanted = {x.split("::")[0].removesuffix(".py").replace("/", ".") + "::" + "::".join(x.split("::")[1:]) for x in lines if "::" in x}
    machines = defaultdict(dict)
    for part in sorted(pathlib.Path(folder).glob("tests-*/results.xml")):
        system, python, _ = part.parent.name.removeprefix("tests-").rsplit("-", 2)
        machines[f"{SYSTEMS[system]}, Python {python}"] |= read(part)
    good = {"Linux, Python 3.12", "Windows, Python 3.12", "Mac, Python 3.12"} <= machines.keys()
    for name, ran in sorted(machines.items()):
        count = {s: sum(state == s for state, _ in ran.values()) for s in ("passed", "skipped", "failed")}
        missing = sorted(wanted - ran.keys())
        fine = not missing and not count["failed"] and wanted
        good = good and bool(fine)
        skipped = sorted(f"{n.rpartition('::')[2]}: {why}" for n, (state, why) in ran.items() if state == "skipped")
        say("notice" if fine else "error", f"Tests on {name}", json.dumps({"tests": len(wanted), **count, "missing": missing[:5], "why skipped": skipped}))
    return 0 if good else 1


def codeql(folder):
    found = []
    for path in pathlib.Path(folder).rglob("*.sarif"):
        for run in json.loads(path.read_text(encoding="utf-8"))["runs"]:
            for r in run["results"]:
                at = r["locations"][0]["physicalLocation"]
                found.append(f"{r['ruleId']} {at['artifactLocation']['uri']}:{at.get('region', {}).get('startLine')} {r['message']['text'][:200]}")
    files = len(list(pathlib.Path(folder).rglob("*.sarif")))
    say("error" if found or not files else "notice", "CodeQL", "\n".join(found) or f"{files} result file, nothing found")
    return 1 if found or not files else 0


def scorecard(result, page):
    found = json.loads(pathlib.Path(result).read_text(encoding="utf-8"))
    page = pathlib.Path(page)
    rows = {line.split("|")[1].strip() for line in page.read_text(encoding="utf-8").splitlines() if line.startswith("|")}
    checks = sorted(found["checks"], key=lambda c: c["name"])
    lines = [f"Overall {found['score']} of 10"]
    lines += [f"{c['name']}: {c['score'] if c['score'] >= 0 else 'not measured'} ({c['reason']})" for c in checks]
    missing = [c["name"] for c in checks if c["score"] < 10 and c["name"] not in rows]
    if missing:
        lines.insert(0, f"Not explained in {page.name}: {', '.join(missing)}")
    say("error" if missing else "notice", "Scorecard", "\n".join(lines))
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit({"one": one, "all": everything, "codeql": codeql, "scorecard": scorecard}[sys.argv[1]](*sys.argv[2:]))
