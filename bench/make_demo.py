# Cuts the demo sample out of the public library logs and adds four made-up bursts (2026-12-25)
import pathlib
import random
import sys
from datetime import datetime, timedelta

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from awaf import store

START, DAYS, SHARE = datetime(2018, 3, 5), 9, 9
TOOL, GUESS, SCANNER, HARVEST = "t13d190900_9dc949149365_97f8aa674fc9", "t13d181100_e8a523a41297_d267a5f792d4", "t12d290600_11b08e233c4b_016a4d6ffb4f", "t13d301000_1d37bd780c83_ef7df7f74e48"
PROBES = ["/.env", "/.git/config", "/backup.zip", "/config.php.bak", "/wp-login.php", "/wp-config.php~", "/admin.php", "/phpinfo.php", "/server-status", "/actuator/env", "/debug/default/view", "/db.sql", "/old/index.php", "/test.php", "/.aws/credentials", "/xmlrpc.php"]

mixed, out = sys.argv[1:3]
pick = random.Random(20261225)
con = store.connect("6GB", 8)
con.execute(f"""CREATE TABLE cut AS SELECT ts, 'c' || dense_rank() OVER (ORDER BY hash(client, 71)) AS client, ua, method, path, status, good_bot,
    't13d1516h2_' || substr(md5({store.family_sql('ua')}), 1, 12) || '_' || substr(md5({store.family_sql('ua')} || '.'), 1, 12) AS ja4
    FROM '{mixed}' WHERE label IS NULL AND ts >= ? AND ts < ? AND hash(client, 5) % {SHARE} = 0""", [START, START + timedelta(days=DAYS)])
common = [r[0] for r in con.execute("SELECT ua FROM cut WHERE ua LIKE 'Mozilla/5.0 (Windows%Chrome/%' GROUP BY 1 ORDER BY count(*) DESC LIMIT 2").fetchall()]
day = START + timedelta(days=7)
rows = []


def burst(at, minutes, n, visitors, name, ua, method, path, status, ja4):
    for i in range(n):
        rows.append((at + timedelta(seconds=pick.uniform(0, minutes * 60)), f"{name}{pick.randrange(visitors)}", ua, method, path(i), status, False, ja4))


burst(day + timedelta(hours=9, minutes=11), 8, 640, 120, "a", common[0], "GET", lambda i: PROBES[i % 16] if i % 3 else f"/{pick.choice(['old', 'new', 'dev', 'bak'])}{pick.choice(PROBES)}", 404, TOOL)
burst(day + timedelta(hours=20, minutes=31), 8, 900, 260, "b", common[1], "POST", lambda i: "/MyResearch/Home", 200, GUESS)
burst(day + timedelta(days=1, hours=3, minutes=2), 7, 1100, 1, "s", "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:map_codes)", "GET", lambda i: f"/cgi-bin/{pick.choice('abcdefgh')}{i % 90}.cgi", 404, SCANNER)
burst(day + timedelta(days=1, hours=13, minutes=41), 8, 700, 2, "h", "CatalogueHarvester/2.1 (partner library)", "GET", lambda i: f"/Record/{100000 + i}", 200, HARVEST)
con.executemany("INSERT INTO cut VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)
names = [r[0] for r in con.execute("SELECT DISTINCT client FROM cut ORDER BY 1").fetchall()]
fake = pick.sample(range(1, 1 << 24), len(names))
con.execute("CREATE TABLE who AS SELECT unnest(?) AS client, unnest(?) AS new", [names, [f"10.{n >> 16}.{n >> 8 & 255}.{n & 255}" for n in fake]])
con.execute(f"COPY (SELECT ts, new AS client, ua, method, path, status, ja4, good_bot FROM cut JOIN who USING (client) ORDER BY ts) TO '{out}' (FORMAT parquet, COMPRESSION zstd, COMPRESSION_LEVEL 19)")
print(con.execute("SELECT count(*), count(DISTINCT client) FROM cut").fetchone(), pathlib.Path(out).stat().st_size)
