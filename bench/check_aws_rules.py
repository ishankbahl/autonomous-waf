# Checks that the AWS version of each stage 1 rule hits the same requests as the replay counted (2026-12-25)
import pathlib
import pickle
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from awaf import aws_rules, store
from bench.aws_match import matches

folder = sys.argv[1]
drafted = [a.rule for part in ("tune", "held") for a in pickle.load(open(f"{folder}/{part}.pkl", "rb"))["alerts"] if a.rule]
found = list(dict.fromkeys(drafted))
fit = [r for r in found if aws_rules.fits(r)]
print(len(drafted), "rules,", len(found), "different,", len(fit), "fit in AWS;", "do not fit:", [str(r.as_dict())[:90] for r in found if r not in fit][:5])
con = store.connect()
con.execute(f"CREATE TABLE d AS SELECT row_number() OVER () AS id, * FROM (SELECT DISTINCT ua, method, path, tmpl, NULL::VARCHAR AS ja4 FROM '{folder}/mixed.parquet')")
total, wrong = 0, 0
sample = con.execute("SELECT id, ua, method, path FROM d USING SAMPLE reservoir(40000 ROWS) REPEATABLE (3)").fetchall()
for r in fit:
    s, v = r.sql()
    hits = {x[0]: x for x in con.execute(f"SELECT id, ua, method, path FROM d WHERE {s}", v).fetchall()}
    st = aws_rules.statement(r)
    rows = {x[0]: x for x in sample} | hits
    bad = [x for i, x in rows.items() if matches(st, {"ua": x[1], "method": x[2], "path": x[3]}) != (i in hits)]
    total += len(hits); wrong += len(bad)
    if bad:
        print("DIFFERENT", str(r.as_dict())[:200], len(bad), str(bad[0])[:200])
print(total, "kinds of request hit,", wrong, "treated differently by the AWS version")
