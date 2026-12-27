# Library log (Zenodo 3477932) to parquet, one JSON record per line (2026-12-25)
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from awaf import store

src, out = sys.argv[1], sys.argv[2]
if not pathlib.Path(src).exists():
    raise SystemExit(f"{src} isn't there. bench/DATA.md says what to download, and from where.")
con = store.connect()
con.execute("SET preserve_insertion_order=false; SET temp_directory='" + str(pathlib.Path(out).parent / "tmp").replace("\\", "/") + "'")
raw = f"""
    SELECT regexp_replace(regexp_extract(l, '(\\{{"[a-z]+":.*\\}}?)', 1), '\\}}+,?\\s*$', '}}') AS j
    FROM read_csv('{src}', columns={{'l':'VARCHAR'}}, delim='\\x01', quote='', escape='', header=false, auto_detect=false, max_line_size=4000000, ignore_errors=true)
"""
# Rows with no page are broken connections the dataset's own parser could not read; a firewall never sees them.
select = f"""
    SELECT (j->>'timestamp')::TIMESTAMP AS ts, coalesce(j->>'ip','') AS client, coalesce(j->>'useragent','') AS ua,
           coalesce(j->>'method','') AS method,
           split_part(j->>'resource', '?', 1) AS path,
           try_cast(j->>'response' AS INTEGER) AS status
    FROM ({raw}) WHERE json_valid(j) AND coalesce(j->>'resource', '') <> ''
"""
con.execute(f"COPY (SELECT * FROM ({store.finish(select)}) WHERE ts IS NOT NULL ORDER BY ts) TO '{out}' (FORMAT parquet)")
print("kept", con.execute(f"SELECT count(*), min(ts), max(ts), count(DISTINCT client), count(DISTINCT tmpl), count(*) FILTER (good_bot) FROM '{out}'").fetchone())
