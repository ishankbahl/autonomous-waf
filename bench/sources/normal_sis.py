# Charles University student information system, access log of 2018, the days before a given one (UTC) to parquet (2026-12-27)
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from awaf import store

src, out, end = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
if not src.exists():
    raise SystemExit(f"{src} isn't there. bench/DATA.md says what to download, and from where.")
con = store.connect()
con.execute(f"SET preserve_insertion_order=false; SET temp_directory='{(out.parent / 'tmp').as_posix()}'")
con.execute(f"""CREATE VIEW raw AS SELECT l FROM read_csv('{src.as_posix()}', columns={{'l':'VARCHAR'}}, delim='\\x01', quote='', escape='', header=false, auto_detect=false, max_line_size=4000000, ignore_errors=true)""")
line = r'^(\S+) \S+ .*?\[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) \S+ "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)"'
select = f"""
    SELECT try_strptime(p.t, '%d/%b/%Y:%H:%M:%S %z')::TIMESTAMP AS ts, p.client AS client, CASE WHEN p.ua = '-' THEN '' ELSE p.ua END AS ua,
        CASE WHEN regexp_matches(p.req, '^[A-Z]+ ') THEN split_part(p.req, ' ', 1) ELSE '' END AS method,
        split_part(CASE WHEN regexp_matches(p.req, '^[A-Z]+ ') THEN split_part(p.req, ' ', 2) ELSE p.req END, '?', 1) AS path, try_cast(p.status AS INTEGER) AS status
    FROM (SELECT regexp_extract(l, '{line}', ['client', 't', 'req', 'status', 'ua']) AS p FROM raw)
"""
con.execute(f"COPY (SELECT * FROM ({store.finish(select)}) WHERE ts < TIMESTAMP '{end}' ORDER BY ts) TO '{out.as_posix()}' (FORMAT parquet)")
print("lines", con.execute("SELECT count(*) FROM raw").fetchone()[0])
print("kept", con.execute(f"SELECT count(*), min(ts), max(ts), count(DISTINCT client), count(DISTINCT tmpl), count(*) FILTER (good_bot) FROM '{out.as_posix()}'").fetchone())
