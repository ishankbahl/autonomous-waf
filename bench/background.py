# Counts and lists alerts on library traffic alone, over days already used for tuning (2026-12-25)
import pathlib
import sys
from datetime import datetime

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from awaf import run, store

con = store.connect()
file, first, days, wv, ws, thr = sys.argv[1], datetime.fromisoformat(sys.argv[2]), int(sys.argv[3]), *map(float, sys.argv[4:7])
con.execute(f"CREATE TABLE events AS SELECT * FROM '{file}'")
alerts = run.run(con, first, days, {"w_volume": wv, "w_size": ws, "threshold": thr})
print(len(alerts), "alerts in", days, "days,", sum(a.rule is not None for a in alerts), "with a rule,", sum(a.limit is not None for a in alerts), "with a limit")
for a in alerts:
    f, x = a.flag, a.flag.facts
    print(f"{f.window:%m-%d %H:%M} {f.kind[:7]:7} {f.score:.2f} n={f.n:<5}c={x['clients']:<4}uns={x['unseen']:.2f} err={x['errors']:.2f} vol={x['volume']:.2f} foc={x['focus']:.2f} pk={x['peak']:.0f} {str(f.keys)[:110]} -> {'rule ' + '+'.join(a.rule.as_dict()) if a.rule else f'limit {a.limit.most} in {a.limit.minutes} minutes' if a.limit else 'none'}")
