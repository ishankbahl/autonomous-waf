# IBM Cloud container registry (an API) request traces, one data centre at a time, tar.gz of JSON to parquet (2026-12-27)
import pathlib
import shutil
import sys
import tarfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from awaf import store

src, centre, out = pathlib.Path(sys.argv[1]), sys.argv[2], pathlib.Path(sys.argv[3])
if not src.exists():
    raise SystemExit(f"{src} isn't there. bench/DATA.md says what to download, and from where.")
tmp = out.parent / f"tmp-{centre}"
tmp.mkdir(parents=True)
seen = {}
with tarfile.open(src, "r|gz") as tar:
    for m in tar:
        name = pathlib.PurePosixPath(m.name)
        if not m.isfile() or name.suffix != ".json":
            continue
        files, size = seen.get(name.parent.name, (0, 0))
        seen[name.parent.name] = (files + 1, size + m.size)
        # Files get a new number as their name, so an odd path in the archive can't write elsewhere.
        if name.parent.name == centre and m.size > 2:
            with tar.extractfile(m) as f, open(tmp / f"{files:05d}.json", "wb") as g:
                shutil.copyfileobj(f, g, 1 << 20)
print("files and bytes in archive", seen)
con = store.connect()
con.execute(f"SET preserve_insertion_order=false; SET temp_directory='{(tmp / 'duck').as_posix()}'")
cols = {"http.request.method": "VARCHAR", "http.request.remoteaddr": "VARCHAR", "http.request.uri": "VARCHAR", "http.request.useragent": "VARCHAR", "http.response.status": "INTEGER", "timestamp": "VARCHAR"}
select = f"""
    SELECT try_cast(replace("timestamp", 'Z', '') AS TIMESTAMP) AS ts, "http.request.remoteaddr" AS client, "http.request.useragent" AS ua,
        "http.request.method" AS method, '/' || split_part("http.request.uri", '?', 1) AS path, "http.response.status" AS status
    FROM read_json('{tmp.as_posix()}/*.json', columns={cols}, format='array', maximum_object_size=16000000)
"""
con.execute(f"COPY (SELECT * FROM ({store.finish(select)}) WHERE ts IS NOT NULL ORDER BY ts) TO '{out.as_posix()}' (FORMAT parquet)")
print("kept", con.execute(f"SELECT count(*), min(ts), max(ts), count(DISTINCT client), count(DISTINCT tmpl), count(*) FILTER (good_bot) FROM '{out.as_posix()}'").fetchone())
con.close()
shutil.rmtree(tmp)
