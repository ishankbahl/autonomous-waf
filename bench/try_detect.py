# Flags on background traffic only, to see what a normal week looks like (2026-12-25)
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from awaf import detect, store

con = store.connect(); con.execute(f"CREATE VIEW events AS SELECT * FROM '{sys.argv[1]}'")
day = sys.argv[2]; t = time.time()
base = detect.build_baseline(con, day); print(base, round(time.time() - t, 1))
end = con.execute(f"SELECT TIMESTAMP '{day}' + INTERVAL 1 DAY").fetchone()[0]
flags = detect.score_range(con, day, end, base, {"threshold": float(sys.argv[3])}); print(len(flags), round(time.time() - t, 1))
m = detect.merge(con, flags); print(len(m), round(time.time() - t, 1))
for f in m[:25]:
    print(f.window.strftime("%d %H:%M"), f.kind, round(f.score, 2), f.n, {k: str(v)[:50] for k, v in f.keys.items()}, f.facts["clients"], f.facts["paths"], round(f.facts["unseen"], 2), round(f.facts["errors"], 2), f.facts["peak"])
