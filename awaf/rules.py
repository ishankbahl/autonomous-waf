# Drafts the smallest rule that covers an attack, then replays it over the stored week (2026-12-25)
from dataclasses import dataclass
from itertools import combinations

from awaf.detect import newer_sql, where
from awaf.store import family_sql

MAX_HIT_SHARE = 0.0001
MIN_COVER = 0.8
MAX_PATHS = 10
# Blocking on the fingerprint alone needs proof of harm, because one program can serve both good and bad visitors.
MIN_BROKEN = 0.5
# AWS logs the visitor's network only once a rule asks for it, and a week without it would make any network look new.
MIN_ASN_SHARE = 0.9


@dataclass(frozen=True)
class Rule:
    ua: str | None = None
    method: str | None = None
    paths: tuple = ()
    prefix: str | None = None
    ja4: str | None = None
    asn: int | None = None

    def sql(self, family=False):
        parts: list[str] = []
        vals: list = []
        if self.ua is not None:
            parts.append(f"fam = (SELECT {family_sql('x')} FROM (SELECT ?::VARCHAR AS x))" if family else "ua = ?")
            vals.append(self.ua)
        if self.method is not None:
            parts.append("method = ?")
            vals.append(self.method)
        if self.paths:
            parts.append(f"tmpl IN ({', '.join('?' * len(self.paths))})")
            vals += list(self.paths)
        if self.prefix is not None:
            parts.append("starts_with(tmpl, ?)")
            vals.append(self.prefix)
        if self.ja4 is not None:
            parts.append("coalesce(ja4 = ?, FALSE)")
            vals.append(self.ja4)
        if self.asn is not None:
            parts.append("coalesce(asn = ?, FALSE)")
            vals.append(self.asn)
        return "(" + " AND ".join(parts) + ")", vals

    def size(self):
        return sum(x is not None for x in (self.ua, self.method, self.prefix, self.ja4, self.asn)) + bool(self.paths)

    def as_dict(self):
        return {k: v for k, v in (("user_agent", self.ua), ("method", self.method), ("paths", list(self.paths)), ("path_starts_with", self.prefix), ("tls_fingerprint", self.ja4), ("network", self.asn)) if v not in (None, [])}


@dataclass
class Replay:
    days: float
    normal_requests: int
    normal_hits: int
    good_bot_hits: int
    covers: float
    worst_page_share: float = 0.0

    @property
    def share(self):
        return self.normal_hits / self.normal_requests if self.normal_requests else 1.0

    @property
    def passed(self):
        return self.normal_requests > 0 and self.good_bot_hits == 0 and self.share <= MAX_HIT_SHARE


def candidates(con, window, keys):
    cond, vals = where(keys)
    vals = [window] + vals
    con.execute(f"CREATE OR REPLACE TEMP TABLE suspects AS SELECT * FROM cur WHERE w = ? AND {cond}", vals)
    total = con.execute("SELECT count(*) FROM suspects").fetchone()[0]
    parts = []
    for col in ("ua", "method"):
        v, n = con.execute(f"SELECT {col}, count(*) FROM suspects GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1").fetchone()
        if n >= MIN_COVER * total:
            parts.append({col: v})
    top, run = [], 0
    for t, n in con.execute(f"SELECT tmpl, count(*) FROM suspects GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT {MAX_PATHS}").fetchall():
        top.append(t)
        run += n
        if run >= MIN_COVER * total:
            parts.append({"paths": tuple(top)})
            break
    row = con.execute("SELECT '/' || split_part(tmpl, '/', 2) || '/', count(*), count(DISTINCT tmpl) FROM suspects WHERE length(tmpl) - length(replace(tmpl, '/', '')) >= 2 GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1").fetchone()
    if row and row[1] >= MIN_COVER * total and row[2] > 1:
        parts.append({"prefix": row[0]})
    ja4, n, broken, newer = con.execute(f"SELECT ja4, count(*), (SELECT avg((unseen OR status >= 400)::INT) FROM suspects), (SELECT {newer_sql('mode(ua)')} FROM suspects) FROM suspects GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1").fetchone()
    if ja4 is not None and n >= MIN_COVER * total and not newer:
        parts.append({"ja4": ja4})
    asn, n = con.execute("SELECT asn, count(*) FROM suspects GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1").fetchone()
    if asn and n >= MIN_COVER * total and con.execute("SELECT coalesce(avg((asn IS NOT NULL)::INT), 0) FROM hist").fetchone()[0] >= MIN_ASN_SHARE:
        parts.append({"asn": asn})
    out = []
    for k in range(1, len(parts) + 1):
        for combo in combinations(parts, k):
            merged = {a: b for d in combo for a, b in d.items()}
            if not ("paths" in merged and "prefix" in merged) and set(merged) != {"method"} and (broken >= MIN_BROKEN or not set(merged) <= {"ja4", "asn", "method"}):
                out.append(Rule(**merged))
    return out


def replay(con, rules, days, handled=()):
    skip, skip_vals = "FALSE", []
    if handled:
        sqls = [h.sql() for h in handled]
        skip = "(" + " OR ".join(s for s, _ in sqls) + ")"
        skip_vals = [v for _, vs in sqls for v in vs]
    cols, vals, cover_cols, cover_vals = [], [], [], []
    for r in rules:
        s, v = r.sql()
        wide, wv = r.sql(family=True)
        cols.append(f"count(*) FILTER (NOT good_bot AND {wide}), count(*) FILTER (good_bot AND {s})")
        vals += wv + v
        cover_cols.append(f"avg({s}::INT)")
        cover_vals += v
    row = con.execute(f"SELECT count(*) FILTER (NOT good_bot), {', '.join(cols)} FROM hist WHERE NOT {skip}", vals + skip_vals).fetchone()
    cov = con.execute(f"SELECT {', '.join(cover_cols)} FROM suspects", cover_vals).fetchone()
    return [Replay(days, row[0], row[1 + 2 * i], row[2 + 2 * i], cov[i]) for i in range(len(rules))]


def page_harm(con, rule):
    s, v = rule.sql(family=True)
    return con.execute(f"SELECT coalesce(max(share), 0) FROM (SELECT avg({s}::INT) AS share FROM hist WHERE NOT good_bot GROUP BY tmpl, method HAVING count(*) >= 50)", v).fetchone()[0]


def draft(con, flag, days, handled=(), fits=None):
    rules = [r for r in candidates(con, flag.window, flag.keys) if fits is None or fits(r)]
    if not rules:
        return None, None
    tests = [t for t in zip(rules, replay(con, rules, days, handled)) if t[1].covers >= MIN_COVER]
    good = sorted((t for t in tests if t[1].passed), key=lambda t: (t[0].size(), t[1].normal_hits, -t[1].covers))
    if good:
        rule, rep = good[0]
        rep.worst_page_share = page_harm(con, rule)
        return rule, rep
    return None, min((t[1] for t in tests), key=lambda r: r.normal_hits, default=None)
