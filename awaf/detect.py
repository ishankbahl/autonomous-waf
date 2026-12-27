# Compares each 10-minute window with the same site's past week and scores what stands out (2026-12-25)
from dataclasses import dataclass, field

from awaf.store import family_sql, major_sql

WINDOW = "INTERVAL 10 MINUTE"
BASE_DAYS = 7
# With fingerprints on fewer requests than this, a normal one would look new.
MIN_JA4_SHARE = 0.5
FOLD_FROM = 3

# Hand-set starting values. Tuned only on the tuning days, never on the held-out days.
DEFAULTS = {
    "min_requests": 10,
    "w_volume": 1.5,
    "w_unseen": 1.5,
    "w_errors": 1.0,
    "w_newagent": 0.5,
    "w_size": 1.0,
    "threshold": 1.4,
}


@dataclass
class Flag:
    window: object
    kind: str
    keys: dict
    score: float
    n: int
    facts: dict = field(default_factory=dict)


def build_baseline(con, day, events="events"):

    span = f"ts >= TIMESTAMP '{day}' - INTERVAL {BASE_DAYS} DAY AND ts < TIMESTAMP '{day}'"
    con.execute(f"CREATE OR REPLACE TEMP TABLE hist AS SELECT *, {family_sql('ua')} AS fam, time_bucket({WINDOW}, ts) AS w FROM {events} WHERE {span}")
    # A page counts as known when two ordinary visitors asked for it, even if it is missing (browsers ask for missing icons).
    con.execute("""CREATE OR REPLACE TEMP TABLE b_page AS
        WITH ordinary AS (SELECT client FROM hist GROUP BY client HAVING avg((status >= 400)::INT) <= 0.2)
        SELECT tmpl FROM hist WHERE client IN (SELECT client FROM ordinary) GROUP BY tmpl HAVING count(DISTINCT client) >= 2""")
    for name, cols in (("ua", "ua"), ("fam", "fam"), ("fam_tmpl", "fam, tmpl"), ("tmpl", "tmpl"), ("ua_tmpl", "ua, tmpl"), ("method_tmpl", "method, tmpl"), ("ja4", "ja4"), ("ja4_tmpl", "ja4, tmpl")):
        only = " WHERE ja4 IS NOT NULL" if name.startswith("ja4") else ""
        con.execute(f"""CREATE OR REPLACE TEMP TABLE b_{name} AS
            SELECT {cols}, max(n) AS peak, sum(n) AS total FROM (SELECT {cols}, w, count(*) AS n FROM hist{only} GROUP BY {cols}, w) GROUP BY {cols}""")
    con.execute(f"CREATE OR REPLACE TEMP TABLE b_newest AS SELECT fam, max({major_sql('ua')}) AS major FROM (SELECT DISTINCT ua, fam FROM hist) GROUP BY fam")
    row = con.execute("""
        SELECT coalesce((SELECT quantile_cont(n, 0.999) FROM (SELECT count(*) AS n FROM hist WHERE NOT good_bot GROUP BY client, w)), 0),
               coalesce(avg((status >= 400)::INT), 0), coalesce(date_diff('second', min(ts), max(ts)) / 86400.0, 0), count(*), coalesce(avg((ja4 IS NOT NULL)::INT), 0) FROM hist
    """).fetchone()
    return {"client_peak": row[0], "error_rate": row[1], "days": round(row[2], 1), "requests": row[3], "ja4_share": row[4]}


# True when a browser name claims a newer version than any seen last week. Its fingerprint may be new for that reason alone.
def newer_sql(ua):
    return f"coalesce({major_sql(ua)} > (SELECT v.major FROM b_newest v WHERE v.fam = {family_sql(ua)}), FALSE)"


def score_range(con, start, end, base, params=None, events="events"):

    p = {**DEFAULTS, **(params or {})}
    con.execute(f"""CREATE OR REPLACE TEMP TABLE cur AS
        SELECT e.*, {family_sql('e.ua')} AS fam, time_bucket({WINDOW}, e.ts) AS w, (g.tmpl IS NULL) AS unseen,
            count(*) OVER (PARTITION BY time_bucket({WINDOW}, e.ts), e.ua, e.tmpl) / count(*) OVER (PARTITION BY time_bucket({WINDOW}, e.ts), e.ua) AS ua_focus,
            count(*) OVER (PARTITION BY time_bucket({WINDOW}, e.ts), e.client, e.tmpl) / count(*) OVER (PARTITION BY time_bucket({WINDOW}, e.ts), e.client) AS client_focus,
            count(*) OVER (PARTITION BY time_bucket({WINDOW}, e.ts), e.ja4, e.tmpl) / count(*) OVER (PARTITION BY time_bucket({WINDOW}, e.ts), e.ja4) AS ja4_focus
        FROM {events} e LEFT JOIN b_page g ON e.tmpl = g.tmpl
        WHERE e.ts >= TIMESTAMP '{start}' AND e.ts < TIMESTAMP '{end}' AND NOT e.good_bot""")
    stats = """count(*) AS n, count(DISTINCT client) AS clients, count(DISTINCT net) AS nets, count(DISTINCT path) AS paths,
               count(DISTINCT ua) AS uas, avg(unseen::INT) AS unseen, avg((status >= 400)::INT) AS errors,
               greatest(count(DISTINCT path) FILTER (unseen OR status >= 400), count(DISTINCT client) FILTER (unseen OR status >= 400)) AS breadth,
               {focus} AS focus"""
    groups = {
        "client": ("client", "client, NULL AS ua, NULL AS method, NULL AS tmpl, NULL AS ja4", None),
        "ua": ("ua", "NULL AS client, ua, NULL AS method, NULL AS tmpl, NULL AS ja4", "b.ua = g.ua"),
        "tmpl": ("tmpl", "NULL AS client, NULL AS ua, NULL AS method, tmpl, NULL AS ja4", "b.tmpl = g.tmpl"),
        "ua_tmpl": ("ua, tmpl", "NULL AS client, ua, NULL AS method, tmpl, NULL AS ja4", "b.ua = g.ua AND b.tmpl = g.tmpl"),
        "method_tmpl": ("method, tmpl", "NULL AS client, NULL AS ua, method, tmpl, NULL AS ja4", "b.method = g.method AND b.tmpl = g.tmpl"),
    }
    if base["ja4_share"] >= MIN_JA4_SHARE:
        groups["ja4"] = ("ja4", "NULL AS client, NULL AS ua, NULL AS method, NULL AS tmpl, ja4", "b.ja4 = g.ja4")
        groups["ja4_tmpl"] = ("ja4, tmpl", "NULL AS client, NULL AS ua, NULL AS method, tmpl, ja4", "b.ja4 = g.ja4 AND b.tmpl = g.tmpl")
    parts = []
    for kind, (cols, sel, join) in groups.items():
        # People load many different pages and files; tools tend to hit one, so a spike counts for more when it is on one page.
        focus = {"client": "max(client_focus)", "ua": "max(ua_focus)", "ua_tmpl": "max(ua_focus)", "ja4": "max(ja4_focus)", "ja4_tmpl": "max(ja4_focus)"}.get(kind, "1")
        inner = f"SELECT w, {sel}, {stats.format(focus=focus)}, mode(ua) AS top_ua FROM cur{' WHERE ja4 IS NOT NULL' if kind.startswith('ja4') else ''} GROUP BY w, {cols} HAVING count(*) >= {p['min_requests']}"
        if join:
            # A browser version not seen before is compared with the rest of its family, so an update is not a spike.
            fam, peak = "", "b.peak"
            if kind in ("ua", "ua_tmpl"):
                same_page = " AND f.tmpl = g.tmpl" if kind == "ua_tmpl" else ""
                fam, peak = f" LEFT JOIN b_{kind.replace('ua', 'fam')} f ON f.fam = {family_sql('g.ua')}{same_page}", "CASE WHEN g.ua IN (SELECT ua FROM b_ua) THEN b.peak ELSE f.peak END"
            if kind in ("ja4", "ja4_tmpl"):
                same_page = " AND f.tmpl = g.tmpl" if kind == "ja4_tmpl" else ""
                fam = f" LEFT JOIN b_{kind.replace('ja4', 'fam')} f ON f.fam = {family_sql('g.top_ua')}{same_page}"
                peak = f"CASE WHEN g.ja4 NOT IN (SELECT ja4 FROM b_ja4) AND {newer_sql('g.top_ua')} THEN f.peak ELSE b.peak END"
            parts.append(f"SELECT '{kind}' AS kind, g.*, greatest(coalesce({peak}, 0), CASE WHEN clients <= 3 THEN {base['client_peak']} ELSE 0 END) AS peak FROM ({inner}) g LEFT JOIN b_{kind} b ON {join}{fam}")
        else:
            parts.append(f"SELECT '{kind}' AS kind, g.*, {base['client_peak']} AS peak FROM ({inner}) g")
    sql = f"""
        WITH g AS ({' UNION ALL '.join(parts)}),
        s AS (SELECT *,
            greatest(0, least(2, ln((n + 1.0) / (peak + 1.0)) / ln(20))) AS volume,
            greatest(0, errors - {base['error_rate']}) AS err,
            least(1, ln(1 + breadth) / ln(11)) AS spread,
            (ua IS NOT NULL AND {family_sql('ua')} NOT IN (SELECT fam FROM b_fam) AND clients > 3)::INT AS newagent,
            least(1, ln(n / {p['min_requests']}.0) / ln(50)) AS size FROM g)
        SELECT *, {p['w_volume']} * volume * focus + ({p['w_unseen']} * unseen + {p['w_errors']} * err) * spread + {p['w_newagent']} * newagent + {p['w_size']} * size AS raw, round(raw, 6) AS score
        FROM s WHERE score >= {p['threshold']} ORDER BY w, score DESC, n DESC, kind, client, ua, method, tmpl, ja4"""
    cur = con.execute(sql)
    names = [d[0] for d in cur.description]
    flags = []
    for r in cur.fetchall():
        d = dict(zip(names, r))
        keys = {k: d[k] for k in ("client", "ua", "method", "tmpl", "ja4") if d[k] is not None}
        facts = {k: d[k] for k in ("clients", "nets", "paths", "uas", "unseen", "errors", "peak", "volume", "focus", "newagent", "breadth")}
        flags.append(Flag(d["w"], d["kind"], keys, d["score"], d["n"], facts))
    return flags


def where(keys):

    return " AND ".join(f"{k} = ?" for k in keys), list(keys.values())


def merge(con, flags):

    kept = []
    by_window: dict = {}
    for f in flags:
        by_window.setdefault(f.window, []).append(f)
    for w, group in by_window.items():
        taken: list = []
        for f in sorted(group, key=lambda f: (-f.score, -f.n, f.kind, str(f.keys))):
            cond, vals = where(f.keys)
            if taken:
                seen = " OR ".join(f"({where(t.keys)[0]})" for t in taken)
                seen_vals = [v for t in taken for v in t.keys.values()]
                overlap = con.execute(f"SELECT avg(coalesce({seen}, false)::INT) FROM cur WHERE w = ? AND {cond}", seen_vals + [w] + vals).fetchone()[0]
                if overlap >= 0.5:
                    continue
            taken.append(f)
        kept.extend(fold(con, w, group, taken))
    return kept


# A scan over many new pages flags every page, so show one wider flag instead. Never one visitor: rules cannot use addresses.
def fold(con, w, group, taken):
    while len(taken) >= FOLD_FROM:
        best = None
        parts = [where(t.keys) for t in taken]
        for f in group:
            if f.kind == "client" or any(f is t for t in taken) or f.n <= max(t.n for t in taken):
                continue
            cond, vals = where(f.keys)
            sel = ", ".join(f"avg(coalesce({cond}, false)::INT) FILTER ({c})" for c, _ in parts)
            shares = con.execute(f"SELECT {sel} FROM cur WHERE w = ?", [x for _, vs in parts for x in vals + vs] + [w]).fetchone()
            inside = [t for t, share in zip(taken, shares) if share >= 0.8]
            if len(inside) >= FOLD_FROM and (best is None or (len(inside), f.score) > (len(best[1]), best[0].score)):
                best = (f, inside)
        if best is None:
            break
        taken = [t for t in taken if not any(t is i for i in best[1])] + [best[0]]
    return taken
