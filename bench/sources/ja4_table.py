# Builds one table of User-Agent and JA4 pairs from public sources (2026-12-27)
# Use: ja4_table.py <data/ja4 folder> <honeypot events file> <out parquet>
import csv
import io
import json
import pathlib
import sys
import tempfile

try:
    import zstandard
except ImportError:
    raise SystemExit("This needs zstandard. Run it with: uv run --group bench python ...") from None

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from awaf import store

COLS = ["source", "ua", "ja4", "count", "first_seen", "last_seen", "ua_from"]


def finch(path):
    seen = {}
    with open(path, "rb") as h:
        for line in io.TextIOWrapper(zstandard.ZstdDecompressor().stream_reader(h), "utf8", errors="replace"):
            r = json.loads(line)
            if r.get("ja4"):
                k, t = (r.get("userAgent") or "-", r["ja4"]), r["eventTime"]
                n, a, b = seen.get(k, (0, t, t))
                seen[k] = (n + 1, min(a, t), max(b, t))
    for (ua, ja4), (n, a, b) in seen.items():
        yield ["finch", ua, ja4, n, a, b, "seen in traffic"]


def agentfp(path):
    for x in json.load(open(path, encoding="utf8")):
        who = x.get("identity") or {}
        tls = who.get("tls") or {}
        names = [s for p in who.get("user_agents") or [] for s in p.get("samples") or [] if isinstance(s, str)]
        for o in [tls] + (tls.get("observations") or []) + (tls.get("other_captures") or []):
            if not o.get("ja4") or (o is tls and tls.get("observations")):
                continue
            version = o.get("client_version") or ""
            ua = next((s for s in names if version and version in s), names[0] if names else None)
            for ja4 in [o["ja4"]] + (o.get("alternate_ja4") or []):
                yield ["agentfp", ua or x["id"], ja4, None, o.get("captured_on"), o.get("captured_on"), "first documented User-Agent of this client" if ua else "name in the table"]


def northweb(path):
    x = json.load(open(path, encoding="utf8"))
    for b in x["browsers"].values():
        yield ["northweb", b["user_agent"], b["tls"]["ja4"], None, x["metadata"]["updated"], x["metadata"]["updated"], "a library's imitation of this browser"]
    for b in x["live"]["engines"].values():
        if b.get("tls", {}).get("ja4"):
            yield ["northweb", b["user_agent"], b["tls"]["ja4"], None, x["live"]["updated"], x["live"]["updated"], "curl itself, driven by a script" if b["user_agent"].startswith("curl/") else "test build of the browser, driven by a script"]


def foxio(path):
    # Only the ja4 column is read: the other columns are JA4+ kinds under a different licence.
    for r in csv.DictReader(open(path, encoding="utf8")):
        name = " / ".join(r[k] for k in ("Application", "Library", "Device", "OS") if r[k])
        if r["ja4"]:
            yield ["foxio", name or "-", r["ja4"], None, None, None, "name in the table"]


base = pathlib.Path(sys.argv[1])
rows = [*finch(sys.argv[2]), *agentfp(base / "agentfp/raw/agents.json"), *northweb(base / "northweb/raw/fingerprints.json"), *foxio(base / "foxio/raw/ja4plus-mapping.csv")]
con = store.connect()
with tempfile.TemporaryDirectory() as tmp:
    f = pathlib.Path(tmp) / "ja4.csv"
    with open(f, "w", newline="", encoding="utf8", errors="replace") as h:
        w = csv.writer(h, quoting=csv.QUOTE_ALL)
        w.writerows([["\\N" if v is None else str(v).replace("\n", " ").replace("\r", " ").replace("\0", " ") for v in r] for r in rows])
    types = ", ".join(f"'{c}': 'VARCHAR'" for c in COLS)
    con.execute(f"""COPY (SELECT * REPLACE (CAST("count" AS BIGINT) AS "count", CAST(first_seen AS TIMESTAMP) AS first_seen, CAST(last_seen AS TIMESTAMP) AS last_seen)
        FROM read_csv('{f.as_posix()}', header=false, auto_detect=false, delim=',', quote='"', escape='"', nullstr='\\N', allow_quoted_nulls=true, max_line_size=10000000, columns={{{types}}})
        ORDER BY source, "count" DESC NULLS LAST, ua) TO '{pathlib.Path(sys.argv[3]).as_posix()}' (FORMAT parquet, COMPRESSION zstd)""")
for r in con.execute(f"SELECT source, count(*), count(DISTINCT ua), count(DISTINCT ja4), sum(\"count\"), min(first_seen)::VARCHAR, max(last_seen)::VARCHAR FROM '{pathlib.Path(sys.argv[3]).as_posix()}' GROUP BY 1 ORDER BY 1").fetchall():
    print(*r)
print(len(rows), "rows written")
