# Lets a locked part be scored once: checks first, a record before the first number, the same numbers ever after (2026-12-27)
import hashlib
import json
from datetime import UTC, datetime

from bench import parts
from tools import evidence, prove

LOCKS = parts.ROOT / "bench/final"
TRIES = parts.ROOT / "bench/tries"
COVERS = [*prove.DETECTOR, *prove.SCORER, "bench/final/*.json"]
CODE = ("awaf", "bench", "tools", "pyproject.toml", "uv.lock")


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def differences(name):
    """What is wrong with the data of one locked part, compared with its committed fingerprints. Only names of files, never what is in them."""
    lock, folder = LOCKS / f"{name}.json", parts.DATA / "parts" / name
    if not lock.exists():
        return [f"bench/final/{name}.json isn't there, so there are no fingerprints to compare with"]
    held = json.loads(lock.read_text(encoding="utf-8"))
    want = {"campaigns.json": held["campaigns_sha256"]} | {f"{site}.parquet": facts["sha256"] for site, facts in held["sites"].items()}
    have = {p.name for p in folder.glob("*.parquet")} | {"campaigns.json"}
    wrong = [f"{name}/{file} isn't in the committed fingerprints" for file in sorted(have - want.keys())]
    for file, stamp in sorted(want.items()):
        if not (folder / file).exists():
            wrong.append(f"{name}/{file} is missing")
        elif sha256(folder / file) != stamp:
            wrong.append(f"{name}/{file} differs from its committed fingerprint")
    return wrong


def write(part, held):
    (TRIES / f"{part}.json").write_text(json.dumps(held, indent=1) + "\n", encoding="utf-8", newline="\n")


def begin(part, idea):
    """Stops unless this part may be scored now. If it may, writes that down before anything is scored."""
    path = TRIES / f"{part}.json"
    held = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
    run = {"started": datetime.now(UTC).isoformat(timespec="seconds"), "commit": evidence.commit(), "idea": idea, "outcome": "started"}
    code = evidence.code_hash(COVERS)
    wrong = [*differences(part), *differences(f"stages-{part}")]
    # The records of tries are the only files here that a run itself changes.
    loose = [name for name in evidence.not_committed(*CODE) if not name.startswith("bench/tries/")]
    why = None
    if wrong:
        why = "The data is not the data that was locked: " + "; ".join(wrong)
    elif loose:
        why = f"Commit these first, so that the result can be tied to its code: {', '.join(loose[:5])}"
    elif held and held["idea"] != idea:
        why = f"{part} counts once, and it was already used for another idea: {held['idea']}"
    elif held and held["result"] is None and held["code"] != code:
        why = f"{part} counts once, and a try was started with other code and never finished"
    if why:
        if held:
            held["runs"].append(run | {"outcome": f"refused: {why}"})
            write(part, held)
        raise SystemExit(f"Nothing was scored. {why}." + (f" This is noted in bench/tries/{part}.json." if held else ""))
    if held:
        held["runs"].append(run)
        write(part, held)
        return held
    held = {"idea": idea, "locked_part": part, "commit": run["commit"], "code": code, "passed": None, "missed": [], "result": None, "runs": [run]}
    TRIES.mkdir(exist_ok=True)
    # "x" stops the second of two runs that start at the same moment.
    with path.open("x", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(held, indent=1) + "\n")
    return held


def finish(part, held, result, missed):
    """Saves the first result. A later one has to be the same, and either way the record says so before a number is shown."""
    result = json.loads(json.dumps(result))
    first = held["result"] is None
    other = [] if first else sorted(k for k in held["result"].keys() | result.keys() if held["result"].get(k) != result.get(k))
    if first:
        held |= {"passed": not missed, "missed": missed, "result": result}
    held["runs"][-1]["outcome"] = "first numbers" if first else f"other numbers in: {', '.join(other)}" if other else "the same numbers"
    write(part, held)
    if other:
        raise SystemExit(f"{part} was scored before and now gives other numbers in: {', '.join(other)}. A locked part counts once, so the first numbers stay and the new ones are not shown. "
                         f"This is noted in bench/tries/{part}.json.")
