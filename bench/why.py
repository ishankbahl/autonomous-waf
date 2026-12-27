# Shows the best score and drafted rule for each tuning attack, to see why some are missed (2026-12-25)
import pathlib
import pickle
import sys
from datetime import datetime, timedelta

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from awaf import detect, rules
from bench import score

folder = sys.argv[1]
con, start, end, camps = score.load(folder, "tune")
res = pickle.load(open(f"{folder}/tune.pkl", "rb"))["res"]
for c in camps:
    if res[c["id"]]["caught"] and "all" not in sys.argv:
        continue
    con.execute(f"CREATE OR REPLACE VIEW one AS SELECT * EXCLUDE (label) FROM mixed WHERE label IS NULL OR label = {c['id']}")
    t0 = datetime.fromisoformat(c["start"])
    day = t0.replace(hour=0, minute=0, second=0, microsecond=0)
    base = detect.build_baseline(con, day, "one")
    flags = detect.score_range(con, t0 - timedelta(minutes=10), min(end, t0 + timedelta(hours=6)), base, {"threshold": 0.3}, "one")
    best = None
    for f in flags[:400]:
        cond, vals = f.sql()
        own = con.execute(f"SELECT avg((label IS NOT NULL)::INT) FROM cur JOIN mixed USING (rid) WHERE w = ? AND {cond.replace('client', 'cur.client').replace('ua', 'cur.ua').replace('method', 'cur.method').replace('tmpl', 'cur.tmpl')}", [f.window] + vals).fetchone()[0]
        if own >= 0.5 and (best is None or f.score > best.score):
            best = f
    line = f"{c['source'][:5]} {c['kind'][:9]:9} n={c['n']:<6}ip={c['clients']:<4}{c['shape'][:28] or c['tool'][:28]:29}"
    if best:
        rule, rep = rules.suggest(con, best, base, events="one")
        x = best.facts
        line += f" {best.kind[:8]:8} s={best.score:.2f} n={best.n:<5} vol={x['volume']:.2f} uns={x['unseen']:.2f} err={x['errors']:.2f} brd={x['breadth']} pk={x['peak']:.0f} | "
        line += str(rule.as_dict())[:90] if rule else f"no safe rule or limit, best hits {rep.normal_hits if rep else '-'}"
    print(line)
