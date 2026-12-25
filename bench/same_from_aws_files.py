# Writes stage 1's traffic as AWS log files, reads it back and checks the alerts are the same (2026-12-25)
import json
import pathlib
import pickle
import shutil
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from awaf import aws_logs, good_bots, run, store
from bench import aws_files

# The library data hides the last part of each address as one number, so it is turned back into a valid address.
ADDRESS = "CASE WHEN try_cast(split_part(client, '.', 3) AS INTEGER) IS NULL THEN client ELSE split_part(client, '.', 1) || '.' || split_part(client, '.', 2) || '.' || (split_part(client, '.', 3)::INTEGER // 256) || '.' || (split_part(client, '.', 3)::INTEGER % 256) END"


def write_day(folder, out, part, day, shape):
    meta = json.load(open(f"{folder}/campaigns.json"))
    ids = ",".join(str(c["id"]) for c in meta["campaigns"] if c["part"] == part)
    b = meta["cut"] if part == "tune" else meta["last"]
    rows = store.connect("1GB", 1).execute(f"""SELECT rid, ts, {ADDRESS}, ua, method, path, status FROM '{folder}/mixed.parquet'
        WHERE ts >= ? AND ts < ? AND ((label IS NULL AND ts < TIMESTAMP '{b}') OR label IN ({ids})) ORDER BY ts""", [day, day + timedelta(days=1)]).fetchall()
    rows = [dict(zip(("i", "ts", "ip", "ua", "method", "path", "status"), r)) for r in rows]
    aws_files.write_access(out, rows, shape)
    aws_files.write_waf(out, [r | {"ts": r["ts"].replace(tzinfo=timezone.utc)} for r in rows], source="ALB" if shape == "alb" else "CF")
    return len(rows)


def main(folder, part, shape):
    out = pathlib.Path(folder) / f"as-aws-{part}-{shape}"
    meta = json.load(open(f"{folder}/campaigns.json"))
    a, b = (meta["start"], meta["cut"]) if part == "tune" else (meta["cut"], meta["last"])
    start, end = datetime.fromisoformat(a), datetime.fromisoformat(b)
    clock = time.time()
    if not out.exists():
        first = start - timedelta(days=8)
        days = [first + timedelta(days=i) for i in range((end - first).days + 2)]
        with ProcessPoolExecutor(8) as pool:
            n = sum(pool.map(write_day, *zip(*((folder, out, part, d, shape) for d in days))))
        print(part, shape, n, "requests written in", round(time.time() - clock), "s"); clock = time.time()
    good_bots.sql = store.good_bot_sql
    logs = aws_logs.load(out, memory="5GB", threads=6)
    print("read in", round(time.time() - clock), "s", logs.facts, [n["name"] for n in logs.notes]); clock = time.time()
    key = lambda x: (x.flag.window, x.flag.kind, tuple(sorted((k, v) for k, v in x.flag.keys.items() if k != "client")), round(x.flag.score, 6), x.flag.n, str(x.rule and x.rule.as_dict()), x.replay and (x.replay.normal_hits, x.replay.covers))
    old = [key(x) for x in pickle.load(open(f"{folder}/{part}.pkl", "rb"))["alerts"]]
    new = [key(x) for x in run.run(logs.con, start, (end - start).days)]
    print(part, len(old), len(new), "same" if old == new else "DIFFERENT", round(time.time() - clock), "s")
    for x in [("only before", k) for k in old if k not in new][:6] + [("only now", k) for k in new if k not in old][:6]:
        print(str(x)[:260])


if __name__ == "__main__":
    main(*sys.argv[1:4])
