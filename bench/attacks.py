# Builds the labelled attack set and mixes it into the library log (2026-12-25)
import json
import pathlib
import random
import sys
import zipfile
import zlib
from collections import defaultdict
from datetime import datetime, timedelta

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from awaf import store

SEED = 20261225
LOGIN = "/MyResearch/Home"
APP_ONLY = {"rest", "api", "assets", "socket.io", "main.js", "runtime.js", "polyfills.js", "vendor.js", "styles.css", "i18n", "profile", "b2b", "file-upload"}


def h(text, mod):
    return zlib.crc32(text.encode("utf8", "replace")) % mod


def finch(path):
    # Only this file is packed with zstandard, so everything else runs without it.
    try:
        import zstandard
    except ImportError:
        raise SystemExit("This file is packed with zstandard. Run it with: uv run --group bench python ...") from None
    groups = defaultdict(list)
    with open(path, "rb") as f:
        text = zstandard.ZstdDecompressor().stream_reader(f).read().decode("utf8", "replace")
    for line in text.splitlines():
        r = json.loads(line)
        groups[(r.get("userAgent") or "-", r.get("ja4") or "")].append((datetime.fromisoformat(r["eventTime"][:19]), r))
    for (ua, _), rows in groups.items():
        rows.sort(key=lambda x: x[0])
        run = []
        for t, r in rows + [(datetime.max, None)]:
            if run and (r is None or t - run[-1][0] > timedelta(hours=1)):
                if len(run) >= 20:
                    ev = [(x[0] - run[0][0], ".".join(x[1]["srcIP_prefix"].split(".")[:2]) + f".{h(x[1]['srcIP_hash'], 65025)}", ua, x[1]["method"], x[1]["request"].split("?")[0], None) for x in run]
                    yield {"source": "honeypot", "kind": "scan", "tool": ua, "events": ev}
                run = []
            if r is not None:
                run.append((t, r))


def artex(path, pages, rng):
    kinds = {"1_scanner": "scan", "2_human": "manual", "3_agentic_artex": "ai agent"}
    z = zipfile.ZipFile(path)
    for name in z.namelist():
        group = name.split("/")[2] if name.count("/") > 3 else ""
        if not name.endswith("nginx_access.json") or group not in kinds:
            continue
        client = f"{rng.randint(20, 220)}.{rng.randint(1, 250)}.{rng.randint(1000, 60000)}"
        ev, start = [], None
        for line in z.read(name).decode("utf8", "replace").splitlines():
            r = json.loads(line)
            t = datetime.fromtimestamp(float(r["timestamp_msec"]))
            start = start or t
            p = r["request_uri"].split("?")[0]
            first = p.split("/")[1] if p.count("/") else ""
            status = None
            if p == "/rest/user/login":
                p, status = LOGIN, r["status"]
            elif first in APP_ONLY:
                p, status = pages[h(p, len(pages))], r["status"]
            ev.append((max(t - start, timedelta(0)), client, r["http_user_agent"] or "-", r["request_method"], p, status))
        yield {"source": "lab", "kind": kinds[group], "tool": name.split("/")[3], "events": ev}


def generated(rng, common_uas):
    tools = ["python-requests/2.19.1", "Go-http-client/1.1", "okhttp/3.9.0", "Java/1.8.0_151", "Scrapy/1.5.0 (+https://scrapy.org)", "axios/0.18.0", "curl/7.58.0", "Ruby", "libwww-perl/6.31", "PostmanRuntime/7.1.1", "node-fetch/1.0", "aiohttp/3.0.6"]
    i = 0
    for kind in ("password guessing", "scraping"):
        for clients in (1, 40, 400):
            for style in ("tool", "rare browser", "common browser"):
                ua = {"tool": tools[i % len(tools)], "common browser": common_uas[i % len(common_uas)],
                      "rare browser": f"Mozilla/5.0 (Windows NT 6.1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{41 + i}.0.{2200 + 7 * i}.{80 + i} Safari/537.36"}[style]
                i += 1
                ips = [f"{rng.randint(20, 220)}.{rng.randint(1, 250)}.{rng.randint(1000, 60000)}" for _ in range(clients)]
                n = rng.choice([600, 1500, 4000]); secs = rng.choice([1800, 7200, 14400])
                ev = []
                for t in sorted(rng.uniform(0, secs) for _ in range(n)):
                    if kind == "scraping":
                        ev.append((timedelta(seconds=t), rng.choice(ips), ua, "GET", f"/Record/{rng.getrandbits(256):064x}", 200))
                    else:
                        ev.append((timedelta(seconds=t), rng.choice(ips), ua, "POST", LOGIN, 200 if rng.random() > 0.01 else 302))
                yield {"source": "generated", "kind": kind, "tool": ua, "shape": f"{clients} visitors, {style}", "events": ev}


def main(library, finch_file, artex_file, out, history=7):
    gone = [f for f in (library, finch_file, artex_file) if not pathlib.Path(f).exists()]
    if gone:
        raise SystemExit(f"{', '.join(gone)} missing. bench/DATA.md says what to download, and from where.")
    rng = random.Random(SEED)
    con = store.connect()
    first, last = con.execute(f"SELECT date_trunc('day', min(ts)) + INTERVAL 1 DAY, date_trunc('day', max(ts)) FROM '{library}'").fetchone()
    start = first + timedelta(days=int(history))
    cut = start + timedelta(days=round((last - start).days * 0.4))
    pages = [r[0] for r in con.execute(f"SELECT path FROM (SELECT path, count(*) n FROM '{library}' WHERE status = 200 AND method = 'GET' AND NOT starts_with(tmpl, '/MyResearch') GROUP BY 1 ORDER BY n DESC, path LIMIT 300)").fetchall()]
    uas = [r[0] for r in con.execute(f"SELECT ua FROM '{library}' WHERE ts < TIMESTAMP '{start}' AND NOT good_bot AND ua LIKE 'Mozilla/5.0 (Windows%' GROUP BY 1 ORDER BY count(DISTINCT client) DESC, ua LIMIT 6").fetchall()]
    known = {r[0] for r in con.execute(f"SELECT DISTINCT path FROM '{library}' WHERE status < 400 AND path NOT LIKE '/Record/%'").fetchall()}
    camps = list(finch(finch_file)) + list(artex(artex_file, pages, rng)) + list(generated(rng, uas))
    # Splitting by tool within each kind keeps both parts mixed and stops one tool appearing in both.
    side, by_kind = {}, defaultdict(list)
    for c in camps:
        if (c["source"], c["tool"]) not in side:
            side[(c["source"], c["tool"])] = None
            by_kind[(c["source"], c["kind"])].append((c["source"], c["tool"]))
    for keys in by_kind.values():
        rng.shuffle(keys)
        for i, k in enumerate(keys):
            side[k] = "tune" if i % 5 in (1, 3) else "held"
    con.execute("CREATE TABLE a (ts TIMESTAMP, client VARCHAR, ua VARCHAR, method VARCHAR, path VARCHAR, status INTEGER, label INTEGER)")
    meta, rows = [], []
    for i, c in enumerate(camps):
        s = side[(c["source"], c["tool"])]
        lo, hi = (start, cut) if s == "tune" else (cut, last)
        length = c["events"][-1][0]
        t0 = lo + timedelta(seconds=rng.uniform(0, max(1, ((hi - lo) - length).total_seconds())))
        for off, client, ua, method, path, status in c["events"]:
            if status is None:
                status = 200 if path in known else (405 if method not in ("GET", "HEAD", "POST", "OPTIONS") else 404)
            rows.append((t0 + off, client, ua, method, path, status, i))
        meta.append({"id": i, "part": s, "source": c["source"], "kind": c["kind"], "tool": c["tool"][:120], "shape": c.get("shape", ""), "start": t0.isoformat(), "n": len(c["events"]), "clients": len({e[1] for e in c["events"]})})
    tmp = pathlib.Path(out) / "attacks.csv"
    import csv
    with open(tmp, "w", newline="", encoding="utf8", errors="replace") as f:
        csv.writer(f).writerows(rows)
    con.execute(f"INSERT INTO a SELECT * FROM read_csv('{tmp.as_posix()}', header=false, auto_detect=false, columns={{'ts':'TIMESTAMP','client':'VARCHAR','ua':'VARCHAR','method':'VARCHAR','path':'VARCHAR','status':'INTEGER','label':'INTEGER'}}, quote='\"', escape='\"', delim=',')")
    con.execute(f"""COPY (SELECT row_number() OVER (ORDER BY ts) AS rid, * FROM (
        SELECT *, NULL::INTEGER AS label FROM '{library}'
        UNION ALL BY NAME {store.finish('SELECT * FROM a', ', label')}
        ) ORDER BY ts) TO '{pathlib.Path(out).as_posix()}/mixed.parquet' (FORMAT parquet)""")
    json.dump({"first": first.isoformat(), "start": start.isoformat(), "cut": cut.isoformat(), "last": last.isoformat(), "campaigns": meta}, open(pathlib.Path(out) / "campaigns.json", "w"), indent=1)
    from collections import Counter
    print(start, cut, last, len(rows)); print(Counter((m["part"], m["source"], m["kind"]) for m in meta))


if __name__ == "__main__":
    main(*sys.argv[1:6])
