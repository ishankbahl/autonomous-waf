# Compares each 10-minute window with the same site's past week and scores what stands out (2026-12-27)
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from awaf.store import family_sql, major_sql

WINDOW = "INTERVAL 10 MINUTE"
TEN = timedelta(minutes=10)
HOUR = timedelta(hours=1)
BASE_DAYS = 7
DAY = timedelta(days=1)
# With fingerprints on fewer requests than this, a normal one would look new.
MIN_JA4_SHARE = 0.5
FOLD_FROM = 3
# A day with 300 requests shows every name that sends 1 in 100 of them. On a small site a twentieth of the busiest day will do.
FULL_DAY = 300
FULL_SHARE = 0.05
# Three days in a row always hold a working day, so fewer can't show how busy a page gets.
MIN_DAYS = 3
# A tool may load the form before each try and one page after it. A person at work loads far more: about 50 for each form.
PER_FORM = 3
# When a name has more than this many requests for each form, its visitors mostly read.
READS_TOO = 2

# Programs that open web pages all begin like a browser. Only a tool that says "compatible" and names no browser or engine is told apart.
BROWSER = ("regexp_matches({0}, '^(Mozilla|Opera)/') AND NOT (regexp_matches({0}, '^Mozilla/[0-9.]+ [(]compatible;') "
    "AND NOT regexp_matches({0}, '(?i)MSIE|Trident|Chrom|Safari|Firefox|Edg|WebKit|Gecko|KHTML|Opera|Presto|Konqueror|Android|iPhone|iPad|Mobile'))")

# Tuned only on the tuning part of the benchmark, never on a locked part.
DEFAULTS = {
    "min_requests": 10,
    "w_volume": 1.5,
    "w_unseen": 1.5,
    "w_errors": 1.0,
    "w_newagent": 0.5,
    "w_size": 1.0,
    "threshold": 1.4,
    "probes": 8,
    "fails": 30,
    # Times the usual day. In 128 days no ordinary refused requests got there, even counting from 10 on; five times happened six times.
    "fails_over": 10,
    "surge": 1.0,
    # Also for a name seen before: from 30 on, two more self-named crawlers were false alarms.
    "surge_from": 50,
    # Together with w_newagent this flags 30 requests for up to 10 pages, or 42 that are all for different pages.
    "w_crowd": 0.5,
    # Fewer visitors can be one office or one class; the smallest spread-out attack we tuned on had 12.
    "crowd_from": 12,
    # With fewer requests, a crawler that says its own name was a false alarm.
    "crowd_sends": 30,
    # With this weight, 30 forms at 3 times the page's peak just reach the threshold.
    "w_posts": 0.6,
    # Ordinary forms passed both lines twice in 128 days, and nine times with 1.5 times the peak.
    "posts_from": 30,
    "posts_over": 3,
    # At least four forms an hour, day and night. Slower guessing can't be told from people.
    "day_from": 100,
    # One page every six seconds for ten minutes is more than a person at work loads or sends.
    "one_from": 100,
    # Times the busiest reader. In 128 days two crawlers got past twice, and nobody else whose name was new.
    "copy_over": 2,
    "slow_from": 20,
}

GROUPS = {
    "client": ("client",),
    "ua": ("ua",),
    "tmpl": ("tmpl",),
    "ua_tmpl": ("ua", "tmpl"),
    "method_tmpl": ("method", "tmpl"),
    "ja4": ("ja4",),
    "ja4_tmpl": ("ja4", "tmpl"),
}
KEYS = ("client", "ua", "method", "tmpl", "ja4")


@dataclass
class Flag:
    window: datetime
    kind: str
    keys: dict
    score: float
    n: int
    facts: dict = field(default_factory=dict)
    # Set when the requests are spread over up to a day instead of one window.
    since: datetime | None = None
    # Its part in a longer attack ("look", "guess" or "use"), and plain reasons why it belongs, never an address.
    role: str = ""
    because: tuple = ()
    # Its own condition and values, when the keys alone don't pick out the requests.
    match: tuple | None = None

    def sql(self):
        return self.match or where(self.keys)

    @property
    def peak_minutes(self):
        """The length of time that the busiest one of the days before, in `facts`, was counted over."""
        return self.facts.get("peak_minutes") or round((self.window + TEN - (self.since or self.window)).total_seconds() / 60)


def at(t):
    return f"TIMESTAMP '{t}'"


def names(con, events, span):
    """The family and main version of each browser name, worked out once per name because it is slow."""
    con.execute("CREATE TEMP TABLE IF NOT EXISTS names (ua VARCHAR, fam VARCHAR, major INTEGER)")
    con.execute(f"""INSERT INTO names SELECT ua, {family_sql('ua')}, {major_sql('ua')} FROM (
        SELECT DISTINCT ua FROM {events} WHERE ua IS NOT NULL AND {span} EXCEPT SELECT ua FROM names)""")


# A big file fetched in pieces (answer 206) is one request for it, so that watching a film is not a flood.
ASKS = "count(*) FILTER (status IS DISTINCT FROM 206) + count(DISTINCT path) FILTER (status = 206)"
# Missing pages have a count of their own, and answers from 500 up are the site's own trouble.
# The log has no status, or 0, for a request whose answer is not known yet.
ANSWER = "nullif(status, 0)"
REFUSED = "status BETWEEN 400 AND 499 AND status NOT IN (404, 410)"
SUMMARIES = {
    "d_day": "day TIMESTAMP, requests BIGINT, bad BIGINT, with_ja4 BIGINT, with_asn BIGINT, a TIMESTAMP, z TIMESTAMP",
    "d_hist": "day TIMESTAMP, ua VARCHAR, fam VARCHAR, method VARCHAR, tmpl VARCHAR, ja4 VARCHAR, asn BIGINT, good_bot BOOLEAN, n BIGINT, bad BIGINT",
    "d_page": "day TIMESTAMP, tmpl VARCHAR, lo VARCHAR, hi VARCHAR",
    "d_peak": "day TIMESTAMP, kind VARCHAR, a VARCHAR, b VARCHAR, peak BIGINT, one BIGINT",
    "d_visit": "day TIMESTAMP, n BIGINT, windows BIGINT",
    "d_apart": "day TIMESTAMP, w TIMESTAMP, client VARCHAR, heavy BOOLEAN",
}


def set_apart(con, day, events, bursts):
    """Keeps probing and earlier alerts out of what counts as normal. Otherwise an attacker could teach us an attack."""
    d = at(day)
    con.execute("CREATE OR REPLACE TEMP TABLE burst (w TIMESTAMP, client VARCHAR, n BIGINT)")
    for flag in bursts:
        began = flag.since or flag.window
        if began < day + DAY and flag.window >= day:
            cond, vals = flag.sql()
            con.execute(f"INSERT INTO burst SELECT time_bucket({WINDOW}, ts), client, count(*) FROM {events} WHERE ts >= ? AND ts < ? AND NOT good_bot AND {cond} GROUP BY ALL", [max(began, day), min(flag.window + TEN, day + DAY), *vals])
    # A visitor who sent only a few of the burst's requests may be a real one, so a rule must still answer for hitting them.
    con.execute(f"""INSERT INTO d_apart SELECT {d}, w, client, bool_or(heavy) FROM (
        SELECT w, client, n >= {DEFAULTS['min_requests']} AS heavy FROM burst UNION ALL
        SELECT w, client, TRUE FROM cell WHERE bad > 0 AND NOT good_bot
            AND tmpl NOT IN (SELECT tmpl FROM cell GROUP BY tmpl HAVING sum(n) > sum(bad)) AND tmpl NOT IN (SELECT tmpl FROM d_page WHERE day = {d} AND lo <> hi)
        GROUP BY w, client HAVING count(DISTINCT tmpl) >= {DEFAULTS['probes']}) GROUP BY w, client""")


def summarise(con, day, events, bursts=()):
    """Adds one day to the summaries, so a week never has to be read again for every new day."""
    span = f"ts >= {at(day)} AND ts < {at(day + DAY)}"
    names(con, events, span)
    d = at(day)
    con.execute(f"""CREATE OR REPLACE TEMP TABLE cell AS SELECT time_bucket({WINDOW}, ts) AS w, client, e.ua, fam, method, tmpl, ja4, asn, good_bot, count(*) AS n, count(*) FILTER (status >= 400) AS bad, count(*) FILTER ({REFUSED}) AS refused, {ASKS} AS asks
        FROM {events} e LEFT JOIN names USING (ua) WHERE {span} GROUP BY ALL""")
    con.execute(f"INSERT INTO d_day SELECT {d}, count(*), count(*) FILTER (status >= 400), count(ja4), count(asn), min(ts), max(ts) FROM {events} WHERE {span}")
    con.execute(f"""INSERT INTO d_page SELECT {d}, tmpl, min(client), max(client) FROM cell
        WHERE client IN (SELECT client FROM cell GROUP BY client HAVING sum(bad) <= 0.2 * sum(n)) GROUP BY tmpl""")
    set_apart(con, day, events, bursts)
    con.execute(f"INSERT INTO d_hist SELECT {d}, ua, fam, method, tmpl, ja4, asn, good_bot, sum(n), sum(bad) FROM cell ANTI JOIN (SELECT * FROM d_apart WHERE heavy) USING (w, client) GROUP BY ALL")
    con.execute("CREATE OR REPLACE TEMP TABLE cell_normal AS SELECT * EXCLUDE (n, asks), asks AS n FROM cell ANTI JOIN d_apart USING (w, client)")
    con.execute(f"INSERT INTO d_visit SELECT {d}, n, count(*) FROM (SELECT sum(n) AS n FROM cell_normal WHERE NOT good_bot GROUP BY client, w) GROUP BY n")
    for kind, cols in {**GROUPS, "fam": ("fam",), "fam_tmpl": ("fam", "tmpl")}.items():
        a, b = cols[0], cols[1] if len(cols) > 1 else "NULL"
        only = f" WHERE {a} IS NOT NULL"
        if kind == "client":
            continue
        if kind == "method_tmpl":
            inner = f"SELECT {a} AS a, {b} AS b, sum(n) AS n, max(n) AS one FROM (SELECT method, tmpl, w, client, sum(n) AS n FROM cell_normal{only} GROUP BY ALL) GROUP BY method, tmpl, w"
        else:
            inner = f"SELECT {a} AS a, {b} AS b, sum(n) AS n, NULL AS one FROM cell_normal{only} GROUP BY {', '.join(cols)}, w"
        con.execute(f"INSERT INTO d_peak SELECT {d}, '{kind}', a, b, max(n), max(one) FROM ({inner}) GROUP BY a, b")
    con.execute(f"INSERT INTO d_peak SELECT {d}, 'refused', tmpl, NULL, max(n), NULL FROM (SELECT tmpl, sum(refused) AS n FROM cell_normal GROUP BY tmpl, w) WHERE n > 0 GROUP BY tmpl")
    con.execute(f"INSERT INTO d_peak SELECT {d}, 'hour', method, tmpl, max(n), NULL FROM ({trailing('cell_normal', 'method, tmpl')}) GROUP BY method, tmpl")
    con.execute(f"INSERT INTO d_peak SELECT {d}, 'fam_hour', fam, NULL, max(n), NULL FROM ({trailing('cell_normal', 'fam')}) WHERE fam IS NOT NULL GROUP BY fam")
    con.execute(f"INSERT INTO d_peak SELECT {d}, 'day', method, tmpl, sum(n), NULL FROM cell_normal WHERE method NOT IN ('GET', 'HEAD') GROUP BY method, tmpl")


def trailing(rows, cols, w="w", back="50 MINUTE"):
    """Forms sent to each page, or under each name, in the hour or the day that ends with each window."""
    return f"""SELECT {w} AS w, {cols}, n AS now, sum(n) OVER (PARTITION BY {cols} ORDER BY {w} RANGE BETWEEN INTERVAL {back} PRECEDING AND CURRENT ROW) AS n
        FROM (SELECT {w}, {cols}, sum(n) AS n FROM {rows} WHERE method NOT IN ('GET', 'HEAD') GROUP BY ALL)"""


def build_baseline(con, day, events="events", again_from=None, bursts=()):
    """What the past week looked like, without the bursts we raised an alert for. Days before `again_from` that are already summed up are not read again."""
    first = day - BASE_DAYS * DAY
    for table, cols in SUMMARIES.items():
        con.execute(f"CREATE TEMP TABLE IF NOT EXISTS {table} ({cols})")
        con.execute(f"DELETE FROM {table} WHERE day < {at(first)} OR day >= {at(again_from or first)}")
    have = {d for (d,) in con.execute("SELECT day FROM d_day").fetchall()}
    for d in (first + i * DAY for i in range(BASE_DAYS)):
        if d not in have:
            summarise(con, d, events, bursts)
    con.execute("CREATE OR REPLACE TEMP VIEW hist AS SELECT * FROM d_hist")
    # A page counts as known when two ordinary visitors asked for it, even if it is missing (browsers ask for missing icons).
    con.execute("CREATE OR REPLACE TEMP TABLE b_page AS SELECT tmpl FROM d_page GROUP BY tmpl HAVING min(lo) <> max(hi)")
    # The level that half of the days reach, because one or two days can be an attacker getting us used to more.
    full = con.execute(f"SELECT count(*) FROM (SELECT sum(n) AS n FROM d_hist GROUP BY day QUALIFY sum(n) >= least({FULL_DAY}, {FULL_SHARE} * max(sum(n)) OVER ()))").fetchone()[0]
    half = full // 2 + 1 if full >= MIN_DAYS else 1
    # The past 24 hours reach into yesterday, so for them yesterday can't be the usual level too.
    con.execute(f"CREATE OR REPLACE TEMP TABLE b_peak AS SELECT kind, a, b, max(peak) FILTER (kind <> 'day' OR day < {at(day - DAY)}) AS peak, max(one) AS one, min(day) AS first, coalesce(max(peak, {half})[{half}], 0) AS usual FROM d_peak GROUP BY kind, a, b")
    con.execute("CREATE OR REPLACE TEMP TABLE b_newest AS SELECT fam, max(major) AS major FROM names WHERE ua IN (SELECT a FROM b_peak WHERE kind = 'ua') GROUP BY fam")
    peak = con.execute("""SELECT coalesce(min(n), 0) FROM (SELECT n, sum(sum(windows)) OVER (ORDER BY n) / sum(sum(windows)) OVER () AS upto FROM d_visit GROUP BY n) WHERE upto >= 0.999""").fetchone()[0]
    n, bad, ja4, asn, a, z = con.execute("SELECT coalesce(sum(requests), 0), sum(bad), sum(with_ja4), sum(with_asn), min(a), max(z) FROM d_day").fetchone()

    def share(x):
        return float(x / n) if n else 0.0

    return {"client_peak": float(peak), "error_rate": share(bad), "days": min(round((z - a) / DAY, 1), float(full)) if n else 0.0, "requests": int(n), "ja4_share": share(ja4), "asn_share": share(asn), "day": day}


# True when a browser name claims a newer version than any seen last week. Its fingerprint may be new for that reason alone.
def newer_sql(ua):
    return f"coalesce({major_sql(ua)} > (SELECT v.major FROM b_newest v WHERE v.fam = {family_sql(ua)}), FALSE)"


def rows_sql(events, span):
    return f"""SELECT e.*, k.fam, k.major, time_bucket({WINDOW}, e.ts) AS w, (g.tmpl IS NULL) AS unseen, (g.tmpl IS NULL AND coalesce(e.status >= 400, FALSE)) AS missing
        FROM {events} e LEFT JOIN names k ON k.ua = e.ua LEFT JOIN b_page g ON g.tmpl = e.tmpl WHERE {span} AND NOT e.good_bot"""


def keys_of(kind):
    return ", ".join(k if k in GROUPS[kind] else f"NULL AS {k}" for k in KEYS)


FACTS = ("clients", "nets", "paths", "uas", "unseen", "errors", "peak", "volume", "focus", "newagent", "stranger", "breadth", "probes", "fine", "known")


def copy_line(base, p):
    """From how many requests on a program with a new name counts as copying the site. On a quiet site the busiest reader is no measure."""
    return max(p["one_from"], p["copy_over"] * (base["client_peak"] + 1))


def copying(con, start, end, base, p, events):
    """A program with a new name on one to three visitors that reads far more in an hour than the busiest reader does in ten minutes."""
    least = copy_line(base, p)
    con.execute(f"""CREATE OR REPLACE TEMP TABLE new_names AS SELECT * FROM ({rows_sql(events, f'e.ts >= {at(start - HOUR + TEN)} AND e.ts < {at(end)}')}) r
        WHERE r.method IN ('GET', 'HEAD') AND r.ua IS NOT NULL AND NOT ({BROWSER.format('r.ua')}) AND NOT EXISTS (FROM b_peak b WHERE b.kind = 'fam' AND b.a = r.fam)""")
    con.execute(f"""CREATE OR REPLACE TEMP TABLE busy_copy AS SELECT w, ua, n FROM (SELECT w, ua, n AS now, sum(n) OVER (PARTITION BY ua ORDER BY w RANGE BETWEEN INTERVAL 50 MINUTE PRECEDING AND CURRENT ROW) AS n
        FROM (SELECT w, ua, {ASKS} AS n FROM new_names GROUP BY ALL)) WHERE w >= {at(start)} AND least(n, now * 6) >= {least}""")
    con.execute("CREATE OR REPLACE TEMP TABLE cur_copy AS SELECT c.* REPLACE (s.w AS w), c.w AS ten FROM busy_copy s JOIN new_names c ON c.ua = s.ua AND c.w BETWEEN s.w - INTERVAL 50 MINUTE AND s.w")
    con.execute(f"""CREATE OR REPLACE TEMP TABLE strong_copy AS SELECT 'ua' AS kind, w, {keys_of('ua')}, any_value(s.n) AS n, 0 AS probes, 0 AS fails, TRUE AS newagent, FALSE AS crowd, FALSE AS posts, {base['client_peak']} AS peak,
        least(2, ln((any_value(s.n) + 1.0) / ({base['client_peak']} + 1.0)) / ln(20)) AS volume FROM busy_copy s JOIN cur_copy c USING (w, ua) GROUP BY w, ua HAVING count(DISTINCT client) <= 3""")
    flags = scored(con, "ua", base, p, "strong_copy", "cur_copy", "(SELECT *, 1 AS n FROM cur_copy)")
    for f in flags:
        f.since = f.window - HOUR + TEN
        f.facts["busiest"] = con.execute("SELECT max(n) FROM (SELECT count(*) AS n FROM cur_copy WHERE w = ? AND ua = ? GROUP BY ten)", [f.window, f.keys["ua"]]).fetchone()[0]
        f.facts["line"] = least
        f.facts["peak_minutes"] = 10
    return flags


def failing(con, start, end, base, p, events):
    """A new name on many visitors that asks for little but missing pages, too slowly for ten minutes to show it. It must still be going on."""
    # Looked at once an hour, like the forms of a day.
    if start + (HOUR - TEN - timedelta(minutes=start.minute)) % HOUR >= end:
        return []
    con.execute(f"""CREATE OR REPLACE TEMP TABLE new_long AS SELECT *, time_bucket(INTERVAL 1 HOUR, ts) + INTERVAL 50 MINUTE AS part FROM ({rows_sql(events, f'e.ts >= {at(start - DAY + TEN)} AND e.ts < {at(end)}')}) r
        WHERE r.ua IS NOT NULL AND NOT EXISTS (FROM b_peak b WHERE b.kind = 'fam' AND b.a = r.fam AND b.usual > 0)""")
    con.execute(f"""CREATE OR REPLACE TEMP TABLE cur_slow AS SELECT c.* REPLACE (s.part AS w), c.w AS ten FROM (SELECT DISTINCT part, ua FROM new_long WHERE part >= {at(start)} AND part < {at(end)}) s
        JOIN new_long c ON c.ua = s.ua AND c.part BETWEEN s.part - INTERVAL 23 HOUR AND s.part""")
    con.execute(f"""CREATE OR REPLACE TEMP TABLE strong_slow AS SELECT 'ua' AS kind, w, {keys_of('ua')}, count(*) AS n, 0 AS probes, 0 AS fails, TRUE AS newagent, TRUE AS crowd, FALSE AS posts, 0 AS peak, 0 AS volume
        FROM cur_slow GROUP BY w, ua HAVING count(DISTINCT client) >= {p['crowd_from']} AND count(*) >= {p['slow_from']} AND avg(missing::INT) >= 0.8
            AND (w, ua) NOT IN (SELECT (w, ua) FROM cur_slow GROUP BY w, ua, ten HAVING count(*) >= {p['crowd_sends']})""")
    flags = scored(con, "ua", base, p, "strong_slow", "cur_slow", "(SELECT *, 1 AS n FROM cur_slow)")
    for f in flags:
        f.since = f.window - DAY + TEN
        f.facts["busiest"] = con.execute("SELECT max(n) FROM (SELECT count(*) AS n FROM cur_slow WHERE w = ? AND ua = ? GROUP BY ten)", [f.window, f.keys["ua"]]).fetchone()[0]
        f.facts["line"] = p["slow_from"]
    return flags


def strongest(f):
    """The order in which bursts are taken. A name says more to a person than a fingerprint, so it wins a tie."""
    return -f.score, -f.n, f.kind.startswith("ja4"), f.kind, str(f.keys)


def score_range(con, start, end, base, params=None, events="events"):
    p = {**DEFAULTS, **(params or {})}
    names(con, events, f"ts >= {at(start)} AND ts < {at(end)}")
    con.execute(f"CREATE OR REPLACE TEMP TABLE cur AS {rows_sql(events, f'e.ts >= {at(start)} AND e.ts < {at(end)}')}")
    con.execute(f"CREATE OR REPLACE TEMP TABLE cells AS SELECT w, client, ua, method, tmpl, ja4, missing, {ASKS} AS n, count(*) FILTER ({REFUSED}) AS refused FROM cur GROUP BY ALL")
    kinds = [k for k in GROUPS if base["ja4_share"] >= MIN_JA4_SHARE or not k.startswith("ja4")]
    first = []
    for kind in kinds:
        cols = ", ".join(GROUPS[kind])
        probes = "0" if "tmpl" in GROUPS[kind] else "count(DISTINCT tmpl) FILTER (missing)"
        # One visitor asking again and again for a few pages that don't exist.
        fails = "coalesce(sum(n) FILTER (missing), 0)" if kind == "client" else "0"
        refused = "sum(refused)" if kind == "tmpl" else "0"
        only = f" WHERE {GROUPS[kind][0]} IS NOT NULL"
        if kind == "method_tmpl":
            inner = "SELECT w, method, tmpl, sum(n) AS n, max(n) AS one, count(*) AS clients FROM (SELECT w, method, tmpl, client, sum(n) AS n FROM cells GROUP BY ALL) GROUP BY w, method, tmpl"
            first.append(f"SELECT '{kind}' AS kind, w, {keys_of(kind)}, n, 0 AS probes, 0 AS fails, 0 AS refused, clients, one FROM ({inner}) WHERE n >= {p['min_requests']}")
        else:
            first.append(f"SELECT '{kind}' AS kind, w, {keys_of(kind)}, sum(n) AS n, {probes} AS probes, {fails} AS fails, {refused} AS refused, count(DISTINCT client) AS clients, 0 AS one FROM cells{only} GROUP BY w, {cols} HAVING sum(n) >= {p['min_requests']}")
    con.execute(f"CREATE OR REPLACE TEMP TABLE groups AS {' UNION ALL '.join(first)}")
    # A new fingerprint on a new browser version is an update, and not a tool.
    con.execute("""CREATE OR REPLACE TEMP TABLE update_ja4 AS SELECT w, ja4 FROM cells c LEFT JOIN names k ON k.ua = c.ua LEFT JOIN b_newest v ON v.fam = k.fam
        WHERE ja4 IS NOT NULL GROUP BY w, ja4 HAVING sum(n) FILTER (k.major > v.major) >= 0.5 * sum(n)""")
    con.execute(f"""CREATE OR REPLACE TEMP TABLE strangers AS SELECT DISTINCT k.ua FROM names k LEFT JOIN b_peak f ON f.kind = 'fam' AND f.a = k.fam
        WHERE f.a IS NULL AND NOT ({BROWSER.format('k.ua')})""")
    # Many visitors at once with a new name or fingerprint are one tool on many addresses. A few smaller days do not make a name old.
    # Forms are sent far less often than pages are read, so a smaller jump already means guessing.
    # Forms from many visitors are also compared with the usual day, or guessing that doubles every day would look normal. A form that is new this week has no usual day.
    # A browser version not seen before is compared with the rest of its family, so an update is not a spike.
    con.execute(f"""CREATE OR REPLACE TEMP TABLE strong AS
        WITH g AS (SELECT g.*, k.fam FROM groups g LEFT JOIN names k ON k.ua = g.ua),
        j AS (SELECT g.*, coalesce(CASE WHEN g.ua IS NOT NULL AND o.a IS NULL THEN f.peak ELSE b.peak END, 0) AS before, coalesce(b.one, 0) AS one_before, coalesce(b.usual, 0) AS usual,
                CASE WHEN known.tmpl IS NOT NULL AND g.refused >= {p['fails']} AND g.refused > coalesce(r.peak, 0) AND g.refused >= {p['fails_over']} * (coalesce(r.usual, 0) + 1) THEN ln((g.refused + 1.0) / (coalesce(r.usual, 0) + 1.0)) / ln(20) END AS refusals,
                (g.kind = 'ua' AND ff.a IS NULL AND (g.clients > 3 OR g.n >= {copy_line(base, p)} AND NOT ({BROWSER.format('g.ua')}))) AS newagent,
                (g.clients >= {p['crowd_from']} AND g.n >= {p['crowd_sends']} AND ((g.kind = 'ua' AND (ff.a IS NULL OR (ff.usual = 0 AND g.n > ff.peak AND g.n >= {p['surge_from']}))) OR (g.kind = 'ja4' AND b.a IS NULL AND u.ja4 IS NULL))) AS crowd
            FROM g LEFT JOIN b_peak b ON b.kind = g.kind AND b.a = coalesce(g.ua, g.ja4, g.method, g.tmpl) AND b.b IS NOT DISTINCT FROM CASE WHEN g.kind IN ('ua', 'tmpl', 'ja4') THEN NULL ELSE g.tmpl END
            LEFT JOIN b_peak o ON o.kind = 'ua' AND o.a = g.ua
            LEFT JOIN b_peak f ON f.kind = replace(g.kind, 'ua', 'fam') AND f.a = g.fam AND f.b IS NOT DISTINCT FROM g.tmpl
            LEFT JOIN b_peak ff ON ff.kind = 'fam' AND ff.a = g.fam
            LEFT JOIN b_page known ON known.tmpl = g.tmpl AND g.kind = 'tmpl'
            LEFT JOIN b_peak r ON r.kind = 'refused' AND r.a = known.tmpl
            LEFT JOIN update_ja4 u ON u.w = g.w AND u.ja4 = g.ja4),
        v AS (SELECT * EXCLUDE (before), (kind = 'method_tmpl' AND method NOT IN ('GET', 'HEAD') AND n >= {p['posts_from']}
                AND (n >= {p['posts_over']} * (before + 1) OR (clients >= {p['crowd_from']} AND usual > 0 AND n > before AND n >= {p['fails_over']} * (usual + 1)))) AS posts, CASE WHEN kind = 'client' OR clients <= 3 THEN greatest(before, {base['client_peak']}) ELSE before END AS peak FROM j)
        SELECT *, greatest(0, least(2, ln((n + 1.0) / (peak + 1.0)) / ln(20)), least(2, coalesce(refusals, 0)), CASE WHEN kind = 'method_tmpl' AND one >= {p['one_from']} THEN least(2, ln((one + 1.0) / (one_before + 1.0)) / ln(20)) ELSE 0 END) AS volume
        FROM v WHERE probes >= {p['probes']} OR (fails >= {p['fails']} AND fails >= 0.8 * n) OR (n >= {p['surge_from']} AND volume >= {p['surge']}) OR posts OR crowd OR refusals IS NOT NULL OR (newagent AND n >= {copy_line(base, p)})""")
    flags = [f for kind in kinds for f in scored(con, kind, base, p)] + over_longer(con, start, end, base, p, events) + copying(con, start, end, base, p, events) + failing(con, start, end, base, p, events)
    return sorted(flags, key=lambda f: (f.window, *strongest(f)))


def over_longer(con, start, end, base, p, events):
    """Guessing that stays too small in every ten minutes, but not over the hour or the day. It must still be going on at that pace."""
    page, name = "b.a = h.method AND b.b = h.tmpl", "b.a = h.fam"
    # One person can send many forms at work, so a name needs many visitors. The busiest hour of its whole family counts, so an update is not new.
    todo = [(HOUR, TEN, "method_tmpl", f"b.kind = 'hour' AND {page}", p["posts_from"], 1), (HOUR, TEN, "ua", f"b.kind = 'fam_hour' AND {name}", p["posts_from"], p["crowd_from"])]
    if base["days"] >= MIN_DAYS:
        todo.append((DAY, HOUR, "method_tmpl", f"b.kind = 'day' AND {page}", p["day_from"], 1))
    made, flags = None, []
    for long, step, kind, before, least, people in todo:
        # A day is looked at once an hour, in the last ten minutes of that hour.
        if start + (step - TEN - timedelta(minutes=start.minute)) % step >= end:
            continue
        if made != long:
            made, part = long, f"time_bucket(INTERVAL {minutes(step)}, ts) + INTERVAL {minutes(step - TEN)}"
            con.execute(f"CREATE OR REPLACE TEMP TABLE forms_long AS SELECT *, {part} AS part FROM ({rows_sql(events, f'e.ts >= {at(start - long + TEN)} AND e.ts < {at(end)}')} AND e.method NOT IN ('GET', 'HEAD'))")
        flags += by_the(long, step, con, kind, before, least, people, start, end, base, p, events)
    return flags


def minutes(t):
    return f"{int(t.total_seconds()) // 60} MINUTE"


def by_the(long, step, con, kind, before, least, people, start, end, base, p, events):
    cols = ", ".join(GROUPS[kind])
    same = " AND ".join(f"c.{k} = s.{k}" for k in GROUPS[kind])
    parts, back = minutes(long - step), minutes(long - TEN)
    # As many as in the last ten minutes all hour long, or as in the last hour all day long.
    pace = f"now * {long // step}"
    enough = f"least(n, {pace}) >= greatest({least}, {p['posts_over']} * (peak + 1))"
    con.execute(f"""CREATE OR REPLACE TEMP TABLE busy_long AS SELECT * FROM (SELECT h.*, coalesce(b.peak, 0) AS peak
        FROM ({trailing('(SELECT *, 1 AS n FROM forms_long)', cols + (', fam' if kind == 'ua' else ''), 'part', parts)}) h LEFT JOIN b_peak b ON {before}) WHERE w >= {at(start)} AND w < {at(end)} AND {enough}""")
    con.execute(f"""CREATE OR REPLACE TEMP TABLE cur_long AS WITH sent AS (SELECT c.* REPLACE (s.w AS w), c.w AS ten, s.peak FROM busy_long s JOIN forms_long c ON {same} AND c.part BETWEEN s.w - INTERVAL {parts} AND s.w),
            who AS (SELECT DISTINCT w, client FROM sent), everything AS (SELECT o.w, client, count(*) AS total FROM {events} e JOIN who o USING (client) WHERE e.ts >= o.w - INTERVAL {back} AND e.ts < o.w + INTERVAL 10 MINUTE GROUP BY ALL)
        SELECT s.* FROM sent s JOIN everything a ON a.w = s.w AND a.client = s.client QUALIFY {PER_FORM} * count(*) OVER (PARTITION BY s.w, s.client, {', '.join('s.' + k for k in GROUPS[kind])}) >= a.total""")
    if kind == "ua":
        # A name whose visitors mostly read describes the readers too, so only the page can tell the forms apart.
        con.execute(f"""DELETE FROM cur_long WHERE (w, ua) IN (SELECT o.w, o.ua FROM (SELECT w, ua, count(*) AS n FROM cur_long GROUP BY w, ua) o JOIN {events} e ON e.ua = o.ua
            AND e.ts >= o.w - INTERVAL {back} AND e.ts < o.w + INTERVAL 10 MINUTE GROUP BY o.w, o.ua HAVING count(*) > {READS_TOO} * any_value(o.n))""")
    # One person's job on a page that got no forms all week is not guessing.
    alone = "" if long == HOUR else " AND (clients >= 3 OR peak > 0)"
    con.execute(f"""CREATE OR REPLACE TEMP TABLE strong_long AS SELECT '{kind}' AS kind, w, {keys_of(kind)}, n, 0 AS probes, 0 AS fails, FALSE AS newagent, {people > 1} AS crowd, TRUE AS posts, peak, least(2, ln((n + 1.0) / (peak + 1.0)) / ln(20)) AS volume
        FROM (SELECT w, {cols}, any_value(peak) AS peak, count(*) AS n, count(*) FILTER (part = w) AS now, count(DISTINCT client) AS clients FROM cur_long GROUP BY w, {cols}) WHERE clients >= {people}{alone} AND {enough}""")
    busiest = {tuple(k): n for *k, n in con.execute(f"SELECT w, {cols}, max(n) FROM (SELECT w, {cols}, count(*) AS n FROM cur_long GROUP BY w, {cols}, ten) GROUP BY ALL").fetchall()}
    flags = scored(con, kind, base, p, "strong_long", "cur_long", "(SELECT *, 1 AS n FROM cur_long)")
    for f in flags:
        f.since = f.window - long + TEN
        f.facts["busiest"] = busiest[(f.window, *f.keys.values())]
        f.facts["line"] = max(least, p["posts_over"] * (f.facts["peak"] + 1))
    return flags


def scored(con, kind, base, p, strong="strong", rows="cur", cells="cells"):
    cols = GROUPS[kind]
    same = " AND ".join(f"c.{k} IS NOT DISTINCT FROM s.{k}" for k in cols)
    if not con.execute(f"SELECT count(*) FROM {strong} WHERE kind = '{kind}'").fetchone()[0]:
        return []
    # People load many different pages and files; tools tend to hit one, so a spike counts for more when it is on one page.
    who = cols[0] if kind in ("client", "ua", "ua_tmpl", "ja4", "ja4_tmpl") else None
    focus = "1"
    if who and len(cols) == 1:
        focus = f"(SELECT max(x) FROM (SELECT sum(n) AS x FROM {cells} c WHERE c.w = s.w AND {same} GROUP BY c.tmpl)) / s.n"
    elif who:
        focus = f"s.n / (SELECT sum(n) FROM {cells} c WHERE c.w = s.w AND c.{who} IS NOT DISTINCT FROM s.{who})"
    cur = con.execute(f"""
        WITH t AS (SELECT s.w, {', '.join('s.' + k for k in KEYS)}, any_value(s.n) AS n, count(DISTINCT c.client) AS clients, any_value(s.probes) AS probes, any_value(s.fails) AS fails, any_value(s.peak) AS peak, any_value(s.volume) AS volume,
                any_value(s.newagent)::INT AS newagent, (avg(coalesce(c.ua IN (SELECT ua FROM strangers), FALSE)::INT) >= 0.9)::INT AS stranger, any_value(s.posts)::INT AS posts, any_value(s.crowd)::INT AS crowd, count(DISTINCT c.net) AS nets, count(DISTINCT c.path) AS paths, count(DISTINCT c.ua) AS uas, avg(c.unseen::INT) AS unseen, coalesce(avg((c.status >= 400)::INT), 0) AS errors, coalesce(avg(({ANSWER} < 400)::INT), 0) AS fine, count({ANSWER}) / count(*) AS known,
                greatest(count(DISTINCT c.path) FILTER (c.unseen OR c.status >= 400), count(DISTINCT c.client) FILTER (c.unseen OR c.status >= 400)) AS breadth
            FROM {strong} s JOIN {rows} c ON c.w = s.w AND {same} WHERE s.kind = '{kind}' GROUP BY s.w, {', '.join('s.' + k for k in KEYS)}),
        s AS (SELECT *, greatest(0, errors - {base['error_rate']}) AS err, least(1, ln(1 + greatest(breadth, fails / 10.0)) / ln(11)) AS spread, least(1, ln(n / {p['min_requests']}.0) / ln(50)) AS size FROM t),
        x AS (SELECT *, {focus} AS focus FROM s)
        SELECT *, round({p['w_volume']} * volume * focus + ({p['w_unseen']} * unseen + {p['w_errors']} * err) * spread + {p['w_newagent']} * greatest(newagent, crowd) + {p['w_crowd']} * crowd + {p['w_posts']} * posts + {p['w_size']} * size, 6) AS score FROM x WHERE score >= {p['threshold']}""")
    named = [d[0] for d in cur.description]
    found = [dict(zip(named, r)) for r in cur.fetchall()]
    return [Flag(d["w"], kind, {k: d[k] for k in cols}, d["score"], int(d["n"]), {k: float(d[k]) if k in ("volume", "focus", "peak") else int(d[k]) if k in ("newagent", "stranger") else d[k] for k in FACTS}) for d in found]


def where(keys):
    return " AND ".join(f"{k} = ?" for k in keys), list(keys.values())


def inside(flag, events=None):
    """The table that holds the requests of a flag, and the condition and values that pick them out."""
    cond, vals = flag.sql()
    if events is None and flag.since is None:
        return "cur", f"w = ? AND {cond}", [flag.window, *vals]
    return f"({rows_sql(events or 'events', f'e.ts >= {at(flag.since or flag.window)} AND e.ts < {at(flag.window + TEN)}')})", cond, vals


def merge(con, flags):
    kept = []
    by_window: dict = {}
    for f in flags:
        by_window.setdefault(f.window, []).append(f)
    for w, both in by_window.items():
        group, taken = [f for f in both if not f.since], []  # type: tuple[list, list]
        for f in sorted(group, key=strongest):
            cond, vals = where(f.keys)
            if taken:
                seen = " OR ".join(f"({where(t.keys)[0]})" for t in taken)
                seen_vals = [v for t in taken for v in t.keys.values()]
                overlap = con.execute(f"SELECT avg(coalesce({seen}, false)::INT) FROM cur WHERE w = ? AND {cond}", seen_vals + [w] + vals).fetchone()[0]
                if overlap >= 0.5:
                    continue
            taken.append(f)
        taken = fold(con, w, group, taken)
        kept.extend(taken)
        # What this window already shows by itself needs no second alert for the hour.
        for f in sorted((f for f in both if f.since), key=strongest):
            if not told(con, w, f, taken):
                taken.append(f)
                kept.append(f)
    return kept


def told(con, w, f, taken):
    parts = [where(t.keys) for t in taken]
    seen = " OR ".join(cond for cond, _ in parts) or "false"
    cond, vals = where(f.keys)
    return con.execute(f"SELECT coalesce(avg(coalesce({seen}, false)::INT), 0) FROM cur WHERE w = ? AND {cond}", [*(v for _, vs in parts for v in vs), w, *vals]).fetchone()[0] >= 0.5


# A scan over many new pages flags every page, so show one wider flag instead. Never one visitor: rules cannot use addresses.
def fold(con, w, group, taken):
    while len(taken) >= FOLD_FROM:
        best = None
        parts = [where(t.keys) for t in taken]
        for f in group:
            if f.kind == "client" or any(f is t for t in taken):
                continue
            cond, vals = where(f.keys)
            sel = ", ".join(f"avg(coalesce({cond}, false)::INT) FILTER ({c})" for c, _ in parts)
            shares = con.execute(f"SELECT {sel} FROM cur WHERE w = ?", [x for _, vs in parts for x in vals + vs] + [w]).fetchone()
            held = [t for t, share in zip(taken, shares) if share is not None and share >= 0.8 and t.n <= f.n]
            if len(held) >= FOLD_FROM and (best is None or (len(held), f.score) > (len(best[1]), best[0].score)):
                best = (f, held)
        if best is None:
            break
        taken = [t for t in taken if not any(t is i for i in best[1])] + [best[0]]
    return taken
