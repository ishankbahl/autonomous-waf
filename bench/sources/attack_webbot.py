# Turns the labelled web bot logs into scraping campaigns (2026-12-27)
import io
import pathlib
import sys
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import attack_common as c


def rows(raw):
    z = zipfile.ZipFile(next(pathlib.Path(raw).glob("*.zip")))
    names = z.namelist()
    label = {}
    for n in names:
        if "phase2/annotations/" in n and "moderate_and_advanced" in n and not n.endswith("/"):
            for line in z.read(n).decode("utf8", "replace").splitlines():
                if len(line.split()) == 2:
                    sid, who = line.split()
                    label[sid.rsplit("_", 1)[0]] = who
    for n in names:
        if "/web_logs/bots/" not in n or not n.endswith(".log"):
            continue
        fixed = None if "_and_" in n else "advanced_bot" if "advanced" in n else "moderate_bot"
        lines = ("- " + line for line in io.TextIOWrapper(z.open(n), "utf8", errors="replace"))
        for _, r in c.combined(lines):
            # Both bots carry one Opera name; other names in these files are the owners' own checks.
            if "OPR/" not in r["ua"] or r["sid"] in (None, "-"):
                continue
            who = fixed or label.get(r["sid"])
            if who not in ("moderate_bot", "advanced_bot"):
                continue
            yield r | {"client": "session " + r["sid"], "tool": f"{who.split('_')[0]} web bot (dataset name)", "kind": "scraping", "label_from": "dataset: bot type per log file or session", "file": n}


c.write("webbot", c.runs(rows(sys.argv[1]), key=lambda r: (r["file"], r["tool"])), sys.argv[2])
