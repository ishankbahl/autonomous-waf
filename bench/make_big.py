# Makes a big folder of AWS log files from the library traffic, to see what a busy site costs to read (2026-12-25)
import gzip
import json
import pathlib
import random
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta

import duckdb

from aws_files import ACCOUNT, ACL, FIELDS, cloudfront_tsv, waf

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "data/mixed/mixed.parquet"
# Headers a normal browser sends, so each log line is about as long as a real one.
EXTRA = [("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"), ("Accept-Encoding", "gzip, deflate, br, zstd"),
         ("Accept-Language", "en-GB,en;q=0.9,el;q=0.8"), ("Referer", "https://shop.example.com/catalogue/search"), ("sec-ch-ua-platform", '"Windows"'),
         ("sec-fetch-site", "same-origin"), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "document"), ("upgrade-insecure-requests", "1"), ("priority", "u=0, i")]


def hour(job):
    folder, start, copies = job
    con = duckdb.connect()
    con.execute("SET threads=1")
    rows = con.execute(f"SELECT rid, ts, client, ua, method, path, status FROM '{SOURCE.as_posix()}' WHERE ts >= ? AND ts < ?", [start, start + timedelta(hours=1)]).fetchall()
    rng, groups, lines, made = random.Random(start.timestamp()), defaultdict(list), [], 0
    for copy in range(copies):
        for rid, ts, client, ua, method, path, status in rows:
            at = start + timedelta(seconds=((ts - start).total_seconds() + copy * 37) % 3600)
            who = random.Random(f"{client}{copy}")
            r = {"i": f"{rid}-{copy}", "ts": at, "ip": f"{who.randint(11, 220)}.{who.randint(0, 255)}.{who.randint(0, 255)}.{who.randint(1, 254)}", "ua": ua, "method": method, "path": path,
                 "status": status, "ja4": f"t13d1516h2_{hash_of(ua)}_{who.choice(('02713d6af862', 'b1ff8ab2d16f', '97f8aa674fc9'))}"}
            groups[at.minute // 5 * 5].append(waf(r, headers=EXTRA))
            lines.append(cloudfront_tsv(r))
            made += 1
    for minute, group in groups.items():
        t = start.replace(minute=minute)
        path = folder / f"AWSLogs/{ACCOUNT}/WAFLogs/cloudfront/{ACL}/{t:%Y/%m/%d/%H/%M}/{ACCOUNT}_waflogs_cloudfront_{ACL}_{t:%Y%m%dT%H%MZ}_ab12.log.gz"
        write(path, group)
    write(folder / f"cdn/EDFDVBD6EXAMPLE.{start:%Y-%m-%d-%H}.a1b2c3d4.gz", [f"#Version: 1.0\n#Fields: {' '.join(FIELDS)}", *lines])
    return made


def hash_of(text):
    return f"{abs(int.from_bytes((text or '-').encode()[-8:], 'big')) % 16**12:012x}"


def write(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8", newline="\n", compresslevel=5) as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    folder, first, days, wanted = pathlib.Path(sys.argv[1]), datetime.fromisoformat(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
    have = duckdb.execute(f"SELECT count(*) FROM '{SOURCE.as_posix()}' WHERE ts >= ? AND ts < ?", [first, first + timedelta(days=days)]).fetchone()[0]
    copies = max(1, round(wanted / have))
    with ProcessPoolExecutor(10) as pool:
        made = sum(pool.map(hour, [(folder, first + timedelta(hours=h), copies) for h in range(24 * days)]))
    size = sum(f.stat().st_size for f in folder.rglob("*.gz"))
    print(json.dumps({"requests": made, "copies": copies, "gb": round(size / 1e9, 2)}))
