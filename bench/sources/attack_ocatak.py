# Turns three recorded scanner runs into campaigns (2026-12-27)
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import attack_common as c

found = []
for f in sorted(pathlib.Path(sys.argv[1]).glob("*.txt")):
    if f.stem.lower() in ("readme", "license"):
        continue
    rows = []
    for _, r in c.combined(open(f, encoding="utf8", errors="replace")):
        r.update(tool=f.stem, kind="scan", label_from="dataset: file named after the scanner")
        rows.append(r)
    found += c.runs(rows, key=lambda r: r["tool"])
c.write("ocatak", found, sys.argv[2])
