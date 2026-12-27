# EClog, a Polish online shop, Dec 2019 to May 2020 (zip) to parquet (2026-12-27)
import pathlib
import sys
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from awaf import store

src, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
if not src.exists():
    raise SystemExit(f"{src} isn't there. bench/DATA.md says what to download, and from where.")
tmp = out.parent / "tmp"
tmp.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(src) as z:
    z.extract("eclog.csv", tmp)
csv = tmp / "eclog.csv"
con = store.connect()
con.execute(f"SET preserve_insertion_order=false; SET temp_directory='{tmp.as_posix()}'")
names = ["IpId", "UserId", "TimeStamp", "HttpMethod", "Uri", "HttpVersion", "ResponseCode", "Bytes", "Referrer", "UserAgent"]
cols = "{" + ", ".join(f"'{n}': 'VARCHAR'" for n in names) + "}"
con.execute(f"""CREATE VIEW raw AS SELECT * FROM read_csv('{csv.as_posix()}', columns={cols}, header=true, auto_detect=false, delim=',', quote='"', escape='"', max_line_size=4000000, store_rejects=true)""")
# The time counts tenths of a microsecond since year 1, in UTC.
select = """
    SELECT make_timestamp(try_cast("TimeStamp" AS BIGINT) // 10 - 62135596800000000) AS ts, IpId AS client,
        CASE WHEN UserAgent = '-' THEN '' ELSE UserAgent END AS ua, HttpMethod AS method, split_part(Uri, '?', 1) AS path, try_cast(ResponseCode AS INTEGER) AS status
    FROM raw
"""
con.execute(f"COPY (SELECT * FROM ({store.finish(select)}) WHERE ts IS NOT NULL ORDER BY ts) TO '{out.as_posix()}' (FORMAT parquet)")
print("rejected lines", con.execute("SELECT count(DISTINCT line) FROM reject_errors").fetchone()[0])
print("kept", con.execute(f"SELECT count(*), min(ts), max(ts), count(DISTINCT client), count(DISTINCT tmpl), count(*) FILTER (good_bot) FROM '{out.as_posix()}'").fetchone())
csv.unlink()
