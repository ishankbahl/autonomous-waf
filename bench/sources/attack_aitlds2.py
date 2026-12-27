# Turns the labelled web server logs of the AIT v2.1 test networks into staged campaigns (2026-12-27)
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import attack_common as c

KIND = {"webshell_upload": "exploit", "webshell_cmd": "web shell"}


def found(raw):
    for d in sorted(p for p in pathlib.Path(raw).iterdir() if p.is_dir()):
        rows = []
        for lf in sorted((d / "labels/intranet_server/logs/apache2").glob("*access.log*")):
            labels = {}
            for line in open(lf, encoding="utf8"):
                x = json.loads(line)
                labels[x["line"]] = x["labels"]
            with open(d / "gather/intranet_server/logs/apache2" / lf.name, encoding="utf8", errors="replace") as h:
                for n, r in c.combined(h):
                    if n not in labels:
                        continue
                    steps = [s for s in labels[n] if s not in ("attacker_http", "foothold", "escalate")]
                    r["step"] = steps[0] if steps else "step not named"
                    r["kind"] = KIND.get(r["step"], "scan")
                    # This scanner sends an old browser name, so only the label names it.
                    r["tool"] = "dirb" if r["step"] == "dirb" else c.tool(r["ua"])
                    r["label_from"] = f"dataset: label per log line, test network {d.name}"
                    rows.append(r)
        yield c.staged(rows)


c.write("aitlds2", found(sys.argv[1]), sys.argv[2])
