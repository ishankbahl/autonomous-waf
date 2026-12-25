# Works out what a simple failed-request limit would have stopped by itself (2026-12-25)
from datetime import timedelta

from . import detect

LIMIT, MINUTES, HOURS = 50, 5, 4


def block(con, events="events"):
    con.execute(f"CREATE OR REPLACE TEMP TABLE failed AS SELECT client, ts FROM {events} WHERE status >= 400 AND NOT good_bot AND client IN (SELECT client FROM {events} WHERE status >= 400 AND NOT good_bot GROUP BY 1 HAVING count(*) > {LIMIT})")
    con.execute(f"""CREATE OR REPLACE TEMP TABLE hits AS SELECT client, ts FROM (SELECT client, ts,
        count(*) OVER (PARTITION BY client ORDER BY ts RANGE BETWEEN INTERVAL {MINUTES} MINUTE PRECEDING AND CURRENT ROW) AS n FROM failed) WHERE n > {LIMIT}""")
    con.execute(f"""CREATE OR REPLACE TEMP TABLE spans AS WITH s AS (SELECT client, ts,
        coalesce(ts > lag(ts) OVER (PARTITION BY client ORDER BY ts) + INTERVAL {HOURS} HOUR, TRUE) AS fresh FROM (SELECT DISTINCT client, ts FROM hits)),
        g AS (SELECT *, sum(fresh::INT) OVER (PARTITION BY client ORDER BY ts) AS k FROM s)
        SELECT client, min(ts) AS a, max(ts) + INTERVAL {HOURS} HOUR AS b FROM g GROUP BY client, k""")


def stopped(con, flag, events="events"):
    cond, vals = detect.where(flag.keys)
    end = flag.window + timedelta(minutes=10)
    return con.execute(f"""SELECT count(*) FROM (SELECT client, ts FROM {events} WHERE ts >= ? AND ts < ? AND NOT good_bot AND {cond}) e
        WHERE EXISTS (SELECT 1 FROM spans s WHERE s.client = e.client AND e.ts BETWEEN s.a AND s.b)""", [flag.window, end] + vals).fetchone()[0]


# Visitors the limit stops that none of our alerts touched. No address leaves this function.
def only_limit(con, flags, start, end, events="events", top=5):
    con.execute("CREATE OR REPLACE TEMP TABLE ours (client VARCHAR)")
    for f in flags:
        cond, vals = detect.where(f.keys)
        con.execute(f"INSERT INTO ours SELECT DISTINCT client FROM {events} WHERE ts >= ? AND ts < ? AND NOT good_bot AND {cond}", [f.window, f.window + timedelta(minutes=10)] + vals)
    con.execute("CREATE OR REPLACE TEMP TABLE missed AS SELECT client, a, b FROM spans WHERE b > ? AND a < ? AND client NOT IN (SELECT client FROM ours)", [start, end])
    total = con.execute("SELECT count(DISTINCT client) FROM missed").fetchone()[0]
    rows = con.execute(f"""SELECT min(m.a), count(*), count(*) FILTER (e.status >= 400), mode(e.ua), mode(e.tmpl)
        FROM missed m JOIN {events} e ON e.client = m.client AND e.ts BETWEEN m.a - INTERVAL {MINUTES} MINUTE AND m.b
        WHERE NOT e.good_bot GROUP BY m.client ORDER BY 2 DESC, 1 LIMIT {top}""").fetchall()
    return total, [dict(zip(("at", "requests", "failed", "browser", "page"), r)) for r in rows]
