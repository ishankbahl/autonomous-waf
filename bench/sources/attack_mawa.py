# Turns the MAWA scenarios with two attackers into staged campaigns (2026-12-27)
import csv
import io
import pathlib
import re
import sys
import zipfile
from datetime import UTC, datetime

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import attack_common as c

LINE = re.compile(r"^http_request: (\S+) (\S+) HTTP/[\d.]+ from: (\S+) code: (\d+)(?: referer: .*?)? user_agent: (.*)$", re.S)


def kind(step):
    if step.endswith("scan"):
        return "scan"
    return "password guessing" if step.startswith("brute_force") else "exploit" if step.startswith("upload") else "web shell"


def found(raw):
    csv.field_size_limit(10**9)
    for f in sorted(pathlib.Path(raw).glob("*sim-*.zip")):
        z = zipfile.ZipFile(f)
        truth = next(n for n in z.namelist() if n.endswith("low-level-ground-truth.csv"))
        by = {}
        for x in csv.DictReader(io.TextIOWrapper(z.open(truth), "utf8", errors="replace")):
            m = LINE.match(x["decoded"])
            step = x["ground_truth_label"]
            if step == "benign" or not x["decoded"].startswith("http_request:"):
                continue
            if not m:
                raise SystemExit(f"{f.stem}: a labelled web request could not be read")
            # The dataset adds its own decoded copy of the attack after the User-Agent.
            ua = re.split(r"\s+\W?DECODED:", m[5])[0].strip() or "-"
            t = datetime.fromisoformat(x["datetime"]).astimezone(UTC).replace(tzinfo=None)
            name = step.removesuffix("_scan") if step.endswith("_scan") else c.tool(ua)
            # In sim-1 the second attacker uses the shell the first one left, so both are one campaign.
            who = "both" if "sim-1" in f.stem else x["actor"]
            by.setdefault(who, []).append({"ts": t, "client": x["actor"], "ua": ua, "method": m[1], "path": c.clean(m[2]), "status": int(m[4]),
                                           "tool": name, "kind": kind(step), "step": step, "label_from": f"dataset: ground truth label and actor, {f.stem}"})
        yield from (c.staged(rows) for rows in by.values())


c.write("mawa", found(sys.argv[1]), sys.argv[2])
