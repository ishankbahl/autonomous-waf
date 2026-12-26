# Turns the two CAM-LDS runs that attack a web site into staged campaigns (2026-12-27)
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import attack_common as c


def found(raw):
    for f in sorted(pathlib.Path(raw).rglob("videoserver/logs/access.log.1")):
        rows, last = [], None
        for _, r in c.combined(open(f, encoding="utf8", errors="replace")):
            if r["client"] == "::1":
                continue
            r["tool"] = c.tool(r["ua"])
            if r["tool"] == "no User-Agent" and last:
                r["tool"] = last
            last = r["tool"]
            browser = r["tool"].startswith("browser name")
            r["step"] = "web exploit" if browser else "scan with " + r["tool"]
            r["kind"] = "exploit" if browser else "scan"
            r["label_from"] = "dataset: its attack script log gives the steps and times; our rule ties log lines to a step by User-Agent and time"
            rows.append(r)
        if len(rows) > 1000:
            yield c.staged(rows)


c.write("camlds", found(sys.argv[1]), sys.argv[2])
