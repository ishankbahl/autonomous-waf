# Facts and a rough scanner count for each normal.parquet (2026-12-27)
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from awaf import store

CRAWLERS = r"(?i)bot\b|bot/|crawl|spider|slurp|facebookexternalhit|mediapartners|bingpreview|archiver|feedfetcher"
TOOLS = r"(?i)^(curl|wget|python|go-http|java/|okhttp|libwww|ruby|perl|php|axios|node|scrapy|httpx|aiohttp|masscan|zgrab|nmap|nikto|sqlmap)|censys|zgrab|masscan|nmap|nikto|sqlmap|nuclei|l9explore|wpscan"
PROBES = r"(?i)/\.(env|git|aws|svn|ssh|ds_store|vscode)|wp-login|wp-admin|xmlrpc\.php|wp-includes|wp-content|wlwmanifest|phpmyadmin|/pma/|adminer|phpunit|eval-stdin|/cgi-bin/|/shell|/boaform|/hnap1|/manager/html|/vendor/|/actuator|/solr/|\.\./|etc/passwd|/setup\.php|/config\.(php|json|yml)|/backup|\.sql$|\.bak$|/telescope|/owa/|/autodiscover|/autoload_classmap|/alfa|/wso"

con = store.connect()
for f in sys.argv[1:]:
    p = pathlib.Path(f)
    print("\n=====", p.parent.name)
    con.execute(f"CREATE OR REPLACE VIEW e AS SELECT * FROM '{p.as_posix()}'")
    n, a, b, clients, uas, tmpls = con.execute("SELECT count(*), min(ts), max(ts), count(DISTINCT client), count(DISTINCT ua), count(DISTINCT tmpl) FROM e").fetchone()
    print(f"requests {n}  first {a}  last {b}  visitors {clients}  browser names {uas}  page shapes {tmpls}")
    print("share failed (400+), 4xx, 5xx, known crawler by name, known crawler by name and network, tool by name, empty browser name, known probe path:", con.execute(f"""
        SELECT round(100*avg((status>=400)::INT),2), round(100*avg((status BETWEEN 400 AND 499)::INT),2), round(100*avg((status>=500)::INT),2),
            round(100*avg(regexp_matches(ua, '{CRAWLERS}')::INT),2), round(100*avg(good_bot::INT),2), round(100*avg(regexp_matches(ua, '{TOOLS}')::INT),2),
            round(100*avg((ua='-')::INT),2), round(100*avg(regexp_matches(path, '{PROBES}')::INT),2) FROM e""").fetchone())
    days = con.execute("SELECT ts::DATE d, count(*) n, count(DISTINCT client) c, count(DISTINCT date_part('hour', ts)) h FROM e GROUP BY 1 ORDER BY 1").fetchall()
    counts = sorted(x[1] for x in days)
    print("days with traffic", len(days), " days with all 24 hours (UTC)", sum(x[3] == 24 for x in days), " missing days", (days[-1][0] - days[0][0]).days + 1 - len(days), " per day min/median/max", counts[0], counts[len(counts) // 2], counts[-1])
    gaps = con.execute("SELECT ts, lead(ts) OVER (ORDER BY ts) - ts g FROM e QUALIFY g > INTERVAL 3 HOUR ORDER BY g DESC LIMIT 6").fetchall()
    print("gaps over 3 hours:", [(str(x[0]), str(x[1])) for x in gaps])
    print("status", con.execute("SELECT status, count(*) FROM e GROUP BY 1 ORDER BY 2 DESC LIMIT 10").fetchall())
    print("methods", con.execute("SELECT method, count(*) FROM e GROUP BY 1 ORDER BY 2 DESC LIMIT 7").fetchall())
    for what, col in (("browser names", "ua"), ("paths", "path"), ("visitors", "client")):
        print("top", what)
        for v, k in con.execute(f"SELECT {col}, count(*) FROM e GROUP BY 1 ORDER BY 2 DESC LIMIT 15").fetchall():
            print("  ", k, str(v)[:170])
    con.execute(f"""CREATE OR REPLACE TEMP TABLE bursts AS
        WITH s AS (SELECT *, sum((gap IS NULL OR gap > INTERVAL 30 MINUTE)::INT) OVER (PARTITION BY client ORDER BY ts) AS k
            FROM (SELECT ts, client, ua, path, status, ts - lag(ts) OVER (PARTITION BY client ORDER BY ts) AS gap FROM e))
        SELECT client, k, min(ts) AS t0, max(ts) AS t1, count(*) AS n, any_value(ua) AS ua, avg((status >= 400)::INT) AS bad,
            count(DISTINCT path) FILTER (status >= 400) AS badpaths, count(*) FILTER (regexp_matches(path, '{PROBES}')) AS probes
        FROM s GROUP BY 1, 2 HAVING probes >= 10 OR (badpaths >= 20 AND bad >= 0.5)""")
    print("scanner-like bursts (one visitor, 30 quiet minutes ends it, 10+ probe paths or 20+ different failed paths with half failing):", con.execute(f"SELECT count(*), round(count(*) / {len(days)}, 2), count(DISTINCT client), sum(n) FROM bursts").fetchone(), "total, per day, visitors, requests")
    for x in con.execute("SELECT t0, client, n, round(bad, 2), badpaths, probes, left(ua, 90) FROM bursts ORDER BY n DESC LIMIT 8").fetchall():
        print("  ", *x)
