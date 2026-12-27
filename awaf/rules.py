# Drafts the smallest rule that covers a burst, and replays it over the past week (2026-12-27)
import re
from dataclasses import dataclass
from dataclasses import replace as changed
from datetime import timedelta
from functools import cache
from importlib.resources import files
from itertools import combinations

from awaf.detect import ANSWER, BROWSER, DEFAULTS, inside, newer_sql
from awaf.store import family_sql

MAX_HIT_SHARE = 0.0001
# A sign-in page can be a tiny part of a site, and closing it locks everyone out. From 10 good answers a week a page counts as used.
MAX_PAGE_SHARE, PAGE_USED = 0.1, 10
# An attacker can send a few early requests to a page nobody uses, so visitors who look like the burst make a page used only from here on.
OWN_USED = 50
MIN_COVER = 0.8
MAX_PATHS = 10
# Blocking on the fingerprint alone needs proof of harm, because one program can serve both good and bad visitors.
MIN_BROKEN = 0.5
# AWS logs the visitor's network only once a rule asks for it, and a week without it would make any network look new.
MIN_ASN_SHARE = 0.9
# How many of the site's own sections a limit may leave out, and the limits it may use.
SECTIONS = 100
MINUTES = 5
STEPS = (1000, 500, 300, 200, 100, 50, 30, 20, 15, 10)
# Names that many real visitors share, or that a crawler gives itself: not enough for a rule of their own.
CRAWLER = "regexp_matches({0}, '(?i)bot|crawl|spider|slurp|scrap|https?://|[(]\\+')"
SHARED_NAME = "regexp_matches(coalesce({0}, '-'), '^Mozilla/|^Opera/|^-?$') OR " + CRAWLER
# On a site with fewer requests a week than this, a replay without a single hit still doesn't prove that a rule is safe.
QUIET = 3 / MAX_HIT_SHARE
QUIET_LEAST = 20
QUIET_WIDE = 100
# A visitor who sends this many requests in a burst can be slowed down, which harms normal visitors less than a rule on a shared name.
MANY_EACH = 20
# Fewer requests each than this is what someone who reads a few pages sends.
FEW_EACH = 10
# Nearly all: a few broken links are normal on any page.
FINE = 0.9
# How often a name was used in the past week before we say what it is used for, and how much of that use may look like the burst.
KNOWN_USES = 10
OWN_SHARE = 0.01
# Fewer known answer codes than this say nothing about the rest of a burst.
KNOWN_ANSWERS = 10
# Someone who also read this many pages in the week is a reader, so a name they ask for may be a broken link of the site.
READER = 3
# Somebody who tries this many listed names, and none of them this often, is looking for open files.
SWEEP = 3
HALF = 0.5
GOOD = "(status BETWEEN 200 AND 299 OR status = 304)"
NOT_APART = "NOT EXISTS (FROM d_apart x WHERE x.heavy AND x.client = e.client AND x.w = time_bucket(INTERVAL 10 MINUTE, e.ts))"
# AWS lowers only A to Z, and lower() would also turn a few foreign letters into plain ones.
LOWER = "translate({}, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')"
# AWS looks for the listed names in the path alone, without what follows a question mark.
PATH_ONLY = f"split_part({LOWER}, '?', 1)"
MATCH = {"starts": "starts_with({0}, {1})", "ends": "ends_with({0}, {1})", "has": "contains({0}, {1})", "is": "{0} = {1}"}


@dataclass(frozen=True)
class Rule:
    ua: str | None = None
    method: str | None = None
    paths: tuple = ()
    prefix: str | None = None
    ja4: str | None = None
    asn: int | None = None
    # Pieces of page names, each ("starts" | "ends" | "has" | "is", text). One of them has to match.
    parts: tuple = ()
    # Well-known names of files that should never be public. Any one of them has to be in the path, in any case.
    listed: tuple = ()

    def sql(self, family=False, grouped=False):
        """grouped: for tables that hold page names with their numbers taken out, and not the full path."""
        parts: list[str] = []
        vals: list = []
        if self.ua is not None:
            parts.append(f"coalesce(fam = (SELECT {family_sql('x')} FROM (SELECT ?::VARCHAR AS x)), FALSE)" if family else "coalesce(ua = ?, FALSE)")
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
        if self.parts:
            parts.append("(" + " OR ".join(MATCH[how].format("tmpl", "?") for how, _ in self.parts) + ")")
            vals += [text for _, text in self.parts]
        if self.listed:
            parts.append(f"regexp_matches({PATH_ONLY.format('tmpl' if grouped else 'path')}, ?)")
            vals.append("|".join(re.escape(re.sub("[0-9]+", "*", w) if grouped else w) for w in self.listed))
        if self.ja4 is not None:
            parts.append("coalesce(ja4 = ?, FALSE)")
            vals.append(self.ja4)
        if self.asn is not None:
            parts.append("coalesce(asn = ?, FALSE)")
            vals.append(self.asn)
        return "(" + " AND ".join(parts or ["TRUE"]) + ")", vals

    def size(self):
        return sum(x is not None for x in (self.ua, self.method, self.prefix, self.ja4, self.asn)) + bool(self.paths) + bool(self.parts) + bool(self.listed)

    def as_dict(self):
        return {k: v for k, v in (("user_agent", self.ua), ("method", self.method), ("paths", list(self.paths)), ("path_starts_with", self.prefix), ("path_parts", [list(p) for p in self.parts]), ("sensitive_names", list(self.listed)),
                                  ("tls_fingerprint", self.ja4), ("network", self.asn)) if v not in (None, [])}


def inside_sections(sections):
    return "^/($|" + "|".join(re.escape(s[1:]) for s in sections) + ")"


@dataclass(frozen=True)
class Limit:
    """At most so many requests from one address, counted only on the pages in its scope."""
    most: int
    minutes: int = MINUTES
    on: Rule = Rule()
    # Sections of the site that are left out of the count.
    outside: tuple = ()
    # The header whose first address AWS counts by. Without one it counts by the address that connects.
    header: str = ""

    def sql(self, family=False):
        cond, vals = self.on.sql(family)
        if self.outside:
            cond = f"({cond} AND NOT regexp_matches(path, ?))"
            vals = [*vals, inside_sections(self.outside)]
        return cond, vals

    def __str__(self):
        where = f"on {self.on.as_dict()}" if self.on != Rule() else "on the whole site"
        return f"{self.most} requests in {self.minutes} minutes {where}" + (f", not counting {', '.join(self.outside)}" if self.outside else "")

    def as_dict(self):
        return {"requests": self.most, "minutes": self.minutes, "on": self.on.as_dict(), "outside": list(self.outside)}


@dataclass
class Replay:
    days: float
    normal_requests: int
    normal_hits: int
    good_bot_hits: int
    covers: float
    worst_page_share: float = 0.0
    # Bursts people were told about are left out of the normal traffic, so the ones this advice would also have counted are named apart.
    bursts: int = 0
    burst_days: int = 0
    # Good answers it would have hit on pages with too little use to judge: for a rule, by hardly anyone but visitors who look like the burst.
    own_hits: int = 0
    # The rule this is about, when it was turned down.
    refused: Rule | None = None

    @property
    def share(self):
        return self.normal_hits / self.normal_requests if self.normal_requests else 1.0

    @property
    def passed(self):
        return self.normal_requests > 0 and self.good_bot_hits == 0 and self.share <= MAX_HIT_SHARE and self.worst_page_share <= MAX_PAGE_SHARE


def suspects(con, flag, events="events", others=()):
    """The requests of a burst, and of the other stages of the same attack as further parts."""
    parts = [inside(flag, events if flag.since else None), *(inside(f, events) for f in others)]
    con.execute("CREATE OR REPLACE TEMP TABLE suspects AS " + " UNION ALL ".join(f"SELECT *, {i} AS part FROM {table} WHERE {cond}" for i, (table, cond, _) in enumerate(parts)), [v for *_, vals in parts for v in vals])
    con.execute("CREATE OR REPLACE TEMP TABLE pages AS SELECT tmpl, count(*) AS n FROM suspects GROUP BY tmpl")
    return con.execute("SELECT count(*) FROM suspects").fetchone()[0]


# Pieces a rule can look for. A piece never holds a number, because numbers are written as * in the page names we compare.
PIECES = """SELECT tmpl, n, unnest([
    {'how': 'ends', 'text': regexp_extract(tmpl, '[^/.](\\.[A-Za-z_~-]{1,12})$', 1)},
    {'how': 'starts', 'text': regexp_extract(tmpl, '^/[^/]+/')},
    {'how': 'starts', 'text': regexp_extract(tmpl, '^/[^/]+/[^/]+/')},
    {'how': 'has', 'text': CASE WHEN contains(tmpl, '/.') THEN '/.' ELSE '' END},
    {'how': 'is', 'text': tmpl}]) AS p FROM pages"""


def pieces(con, total, ua=None, only_good=False, outside=()):
    """The fewest pieces of page names that cover the burst and that normal visitors do not ask for, or get no good answer on."""
    con.execute(f"""CREATE OR REPLACE TEMP TABLE piece AS SELECT p.how AS how, p.text AS text, sum(n) AS n FROM ({PIECES})
        WHERE p.text <> '' AND (p.how = 'is' OR NOT contains(p.text, '*')) GROUP BY ALL ORDER BY n DESC, how, text LIMIT 60""")
    fam, vals = Rule(ua=ua).sql(family=True)
    match = "CASE how " + " ".join(f"WHEN '{how}' THEN {sql.format('x.tmpl', 'text')}" for how, sql in MATCH.items()) + " END"
    allowed = MAX_HIT_SHARE * con.execute("SELECT coalesce(sum(n), 0) FROM hist WHERE NOT good_bot").fetchone()[0]
    where, where_vals = ("WHERE NOT regexp_matches(tmpl, ?)", [inside_sections(outside)]) if outside else ("", [])
    # A browser or crawler name comes back next week, so good answers to anyone count against the piece, not only that name's requests.
    hits = {(how, text): n for how, text, n in con.execute(f"""SELECT how, text, {'sum(x.good)' if only_good else 'greatest(sum(x.n), sum(x.good))'} FROM piece JOIN (
        SELECT tmpl, coalesce(sum(n) FILTER ({fam}), 0) AS n, coalesce(sum(n - bad) FILTER (NOT good_bot), 0) AS good FROM hist {where} GROUP BY tmpl) x ON {match} GROUP BY ALL""", vals + where_vals).fetchall()}
    covers: dict = {}
    for how, text, tmpl, n in con.execute(f"SELECT how, text, x.tmpl, x.n FROM piece JOIN pages x ON {match}").fetchall():
        covers.setdefault((how, text), {})[tmpl] = n
    found: list = []
    left, done, spent = dict(covers), 0, 0
    while left and len(found) < MAX_PATHS and done < MIN_COVER * total:
        # Many requests for few normal hits first; on a tie the shorter kind of piece, then the text, so a run can be repeated.
        best = max(left, key=lambda p: (hits.get(p, 0) == 0, sum(left[p].values()), p[0] != "is", -len(p[1]), p))
        got = left.pop(best)
        if not got:
            break
        if spent + hits.get(best, 0) > allowed:
            continue
        found.append(best)
        done += sum(got.values())
        spent += hits.get(best, 0)
        left = {p: {t: n for t, n in pages.items() if t not in got} for p, pages in left.items()}
    return tuple(sorted(found)) if done >= MIN_COVER * total else ()


def in_use(con, rule):
    """Whether visitors got a good answer on these pages in the past week."""
    cond, vals = rule.sql(family=True)
    good, every = con.execute(f"SELECT coalesce(sum(n - bad) FILTER ({cond}), 0), coalesce(sum(n), 0) FROM hist WHERE NOT good_bot", vals).fetchone()
    return good > MAX_HIT_SHARE * every


def shared_name(con, ua):
    return con.execute(f"SELECT {SHARED_NAME.format('x')} FROM (SELECT ?::VARCHAR AS x)", [ua]).fetchone()[0]


def known_name(con, ua):
    return con.execute(f"SELECT count(*) > 0 FROM hist WHERE fam = (SELECT {family_sql('x')} FROM (SELECT ?::VARCHAR AS x))", [ua]).fetchone()[0]


def only_sends(con, total, p):
    """Whether nearly all of it is forms sent to one page, in far bigger numbers than that page got at any time last week."""
    row = con.execute("""SELECT sum(w.n), max(w.n), coalesce(any_value(b.peak), 0)
        FROM (SELECT method, tmpl, w, count(*) AS n FROM suspects WHERE method NOT IN ('GET', 'HEAD') GROUP BY ALL) w
        LEFT JOIN b_peak b ON b.kind = 'method_tmpl' AND b.a = w.method AND b.b = w.tmpl GROUP BY w.method, w.tmpl ORDER BY 1 DESC LIMIT 1""").fetchone()
    return row is not None and row[0] >= MIN_COVER * total and row[1] >= p["posts_over"] * (row[2] + 1)


def one_tool(con, ua, p):
    """Whether many visitors at once share a name this site never saw and do what readers don't; it is neither a browser nor a crawler that says who it is."""
    if ua in (None, "", "-") or known_name(con, ua):
        return False
    visitors, total, asked, new, known, failed, unseen = con.execute(f"""SELECT count(DISTINCT client), count(*), count(DISTINCT path), count(DISTINCT tmpl) FILTER (unseen),
        count({ANSWER}), avg(({ANSWER} >= 400)::INT), avg(coalesce({ANSWER} >= 400, unseen)::INT) FROM suspects""").fetchone()
    # Visitors who get what they ask for, all from the same few pages, may be using the site's own new app.
    # Without answers in the log, pages that nobody read last week count as failing. One new page can be the site's own.
    failing = failed >= MIN_BROKEN if known >= KNOWN_ANSWERS else unseen >= MIN_BROKEN and new >= p["probes"]
    return visitors >= p["crowd_from"] and (failing or (total < 2 * visitors and asked >= p["crowd_from"])) and tool_name(con, ua)


def tool_name(con, ua):
    return not con.execute(f"SELECT {BROWSER.format('x')} OR {CRAWLER.format('x')} FROM (SELECT ?::VARCHAR AS x)", [ua]).fetchone()[0]


def tool_sends(con, ua, visitors, total, p):
    """Whether many visitors at once use one tool's name to send forms to one page, which that name was not used for last week.
    The name alone may have good uses, so a rule needs the page or the method too."""
    if ua in (None, "", "-") or visitors < p["crowd_from"] or not only_sends(con, total, p) or not tool_name(con, ua):
        return False
    cond, vals = Rule(ua=ua).sql(family=True)
    uses, sent = con.execute(f"SELECT sum(n), sum(n) FILTER (method NOT IN ('GET', 'HEAD') AND tmpl IN (SELECT tmpl FROM pages)) FROM hist WHERE {cond}", vals).fetchone()
    return (uses or 0) >= KNOWN_USES and (sent or 0) <= OWN_SHARE * uses


@cache
def known_names():
    return tuple(files("awaf").joinpath("sensitive_names.txt").read_text(encoding="utf-8").split("\n")[:-1])


def weekly(con):
    return int(con.execute("SELECT coalesce(sum(n), 0) FROM hist WHERE NOT good_bot").fetchone()[0])


def quiet_names(con, base, events):
    """The well-known sensitive names this site can do without, and how many normal requests of the past week they would still have met."""
    if "names" not in base:
        day = base["day"]
        page = PATH_ONLY.format("path")
        rows = con.execute(f"""WITH e AS (SELECT * FROM {events} e WHERE ts >= ? AND ts < ? AND {NOT_APART}),
            ask AS (SELECT {page} AS page, client, count(*) AS n, count(*) FILTER ({GOOD}) AS good, count(*) FILTER ({ANSWER} IS NULL) AS unknown, bool_or(good_bot) AS bot FROM e WHERE regexp_matches({page}, ?) GROUP BY ALL),
            sweeps AS (SELECT client AS sweeper FROM ask GROUP BY client HAVING count(*) >= {SWEEP} AND max(n) < {SWEEP}),
            readers AS (SELECT client AS reader FROM e WHERE {GOOD} AND client IN (SELECT client FROM ask) GROUP BY client HAVING count(DISTINCT tmpl) >= {READER}),
            asked AS (SELECT *, good + CASE WHEN sweeper IS NULL THEN unknown ELSE 0 END AS fine FROM ask LEFT JOIN sweeps ON client = sweeper LEFT JOIN readers ON client = reader)
            SELECT page, bool_or(bot) OR count(reader) >= 3 OR sum(fine) >= {PAGE_USED}, sum(fine)::BIGINT, sum(CASE WHEN reader IS NULL THEN fine ELSE n END)::BIGINT FROM asked GROUP BY page""",
            [day - timedelta(days=7), day, Rule(listed=known_names()).sql()[1][0]]).fetchall()

        def without(names, pages):
            return [w for w in names if not any(w in page for page in pages)]

        def met(names, col):
            return sum(row[col] for row in rows if any(w in row[0] for w in names))

        kept = without(known_names(), [page for page, needed, *_ in rows if needed])
        if met(kept, 2) >= PAGE_USED:
            kept = without(kept, [page for page, _, fine, _ in rows if fine])
        if met(kept, 3) > MAX_HIT_SHARE * weekly(con):
            kept = without(kept, [page for page, *_, n in rows if n])
        base["names"] = tuple(kept), met(kept, 3)
    return base["names"]


def names_rule(con, base, events, fits=None):
    """One rule for the whole list: attackers change which file they try, and readers ask for none of them."""
    kept, hits = quiet_names(con, base, events)
    rule = Rule(listed=kept)
    if not kept or (fits is not None and not fits(rule)):
        return None, None
    cond, vals = rule.sql()
    cover = con.execute(f"SELECT coalesce(avg({cond}::INT), 0) FROM suspects", vals).fetchone()[0]
    rep = Replay(base["days"], weekly(con), hits, 0, cover)
    return (rule, rep) if rep.passed and cover >= HALF else (None, None)


def candidates(con, total, p=DEFAULTS):
    parts: list[dict] = []
    for col in ("ua", "method"):
        v, n = con.execute(f"SELECT {col}, count(*) FROM suspects GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1").fetchone()
        if v is not None and n >= MIN_COVER * total:
            parts.append({col: v})
    top, run = [], 0
    for t, n in con.execute(f"SELECT tmpl, n FROM pages ORDER BY 2 DESC, 1 LIMIT {MAX_PATHS}").fetchall():
        top.append(t)
        run += n
        if run >= MIN_COVER * total:
            parts.append({"paths": tuple(top)})
            break
    row = con.execute("SELECT '/' || split_part(tmpl, '/', 2) || '/', sum(n), count(*) FROM pages WHERE length(tmpl) - length(replace(tmpl, '/', '')) >= 2 GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1").fetchone()
    if row and row[1] >= MIN_COVER * total and row[2] > 1:
        parts.append({"prefix": row[0]})
    ja4, n, broken, newer = con.execute(f"SELECT ja4, count(*), (SELECT avg((unseen OR coalesce(status >= 400, FALSE))::INT) FROM suspects), (SELECT {newer_sql('mode(ua)')} FROM suspects) FROM suspects GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1").fetchone()
    if ja4 is not None and n >= MIN_COVER * total and not newer:
        parts.append({"ja4": ja4})
    asn, n = con.execute("SELECT asn, count(*) FROM suspects GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1").fetchone()
    if asn and n >= MIN_COVER * total and con.execute("SELECT coalesce(sum(n) FILTER (asn IS NOT NULL) / sum(n), 0) FROM hist").fetchone()[0] >= MIN_ASN_SHARE:
        parts.append({"asn": asn})
    ua = next((p["ua"] for p in parts if "ua" in p), None)
    visitors = con.execute("SELECT count(DISTINCT client) FROM suspects").fetchone()[0]
    swarm, sends = one_tool(con, ua, p), tool_sends(con, ua, visitors, total, p)
    shared = ua is None or (shared_name(con, ua) and not swarm)
    if len(top) > 3:
        parts += [{"parts": p} for p in dict.fromkeys((pieces(con, total), pieces(con, total, ua) if ua else ())) if p]
    out = []
    pages = {"paths", "prefix", "parts"}
    # A browser or crawler name comes back next week, so it may only be stopped on pages this site does not have.
    used = [p for p in parts if pages & set(p) and in_use(con, Rule(**p))]
    few = broken < MIN_BROKEN and total < FEW_EACH * visitors and not swarm
    # A name whose requests work can be the site's own app, or a program library that other people use too: only a page nobody reads makes it safe to stop.
    reads = broken <= 1 - FINE and con.execute("SELECT count(DISTINCT path) FROM suspects").fetchone()[0] > MAX_PATHS
    own = not swarm and (visitors >= p["crowd_from"] or reads)
    for k in range(1, len(parts) + 1):
        for combo in combinations(parts, k):
            keys = [a for d in combo for a in d]
            merged = {a: b for d in combo for a, b in d.items()}
            if len(pages & set(merged)) > 1 or len(keys) != len(merged) or set(merged) == {"method"}:
                continue
            if sends and "ua" in merged and ("method" in merged or pages & set(merged)):
                out.append(Rule(**merged))
                continue
            if "ua" in merged and "ja4" not in merged and shared and (not pages & set(merged) or any(p in used for p in combo)):
                continue
            if few and "ja4" not in merged and (set(merged) <= {"ua", "method"} or any(p in used for p in combo)):
                continue
            if own and "ua" in merged and "ja4" not in merged and not any(pages & set(p) and p not in used for p in combo):
                continue
            if broken >= MIN_BROKEN or not set(merged) <= {"ja4", "asn", "method"}:
                out.append(Rule(**merged))
    return out


def replay(con, rules, days, handled=()):
    skip, skip_vals = "FALSE", []
    if handled:
        sqls = [h.sql(grouped=True) for h in handled]
        skip = "(" + " OR ".join(s for s, _ in sqls) + ")"
        skip_vals = [v for _, vs in sqls for v in vs]
    cols, vals, cover_cols, cover_vals = [], [], [], []
    for r in rules:
        s, v = r.sql()
        wide, wv = r.sql(family=True)
        cols.append(f"coalesce(sum(n) FILTER (NOT good_bot AND {wide}), 0), coalesce(sum(n) FILTER (good_bot AND {s}), 0)")
        vals += wv + v
        cover_cols.append(f"avg({s}::INT)")
        cover_vals += v
    row = con.execute(f"SELECT coalesce(sum(n) FILTER (NOT good_bot), 0), {', '.join(cols)} FROM hist WHERE NOT {skip}", vals + skip_vals).fetchone()
    cov = con.execute(f"SELECT {', '.join(cover_cols)} FROM suspects", cover_vals).fetchone()
    return [Replay(days, int(row[0]), int(row[1 + 2 * i]), int(row[2 + 2 * i]), cov[i]) for i in range(len(rules))]


def page_table(con, base):
    """The good answers of the past week for each page as written, with the page and the folder most sites would see in it."""
    if "pages" not in base:
        plain = f"rtrim(regexp_replace({LOWER.format("split_part(tmpl, '?', 1)")}, '/+', '/', 'g'), '/')"
        # Most names are plain already, and rewriting all of them takes ten times as long.
        page = f"CASE WHEN regexp_matches(tmpl, '[A-Z?]|//|/$') THEN {plain} ELSE tmpl END"
        con.execute(f"""CREATE OR REPLACE TEMP TABLE page_good AS SELECT *, hash(regexp_replace(page, '[^/]*$', '')) AS folder FROM (
            SELECT tmpl, method, {page} AS page, good FROM (SELECT tmpl, method, sum(n - bad) AS good FROM hist WHERE NOT good_bot GROUP BY tmpl, method HAVING sum(n - bad) > 0))""")
        base["pages"] = True


def own_look(con, total):
    """What only this burst has: its name, its fingerprint or both together, if hardly any normal request of the past week had it."""
    looks = []
    for col, sql in (("fam", family_sql("ua")), ("ja4", "ja4")):
        value, n = con.execute(f"SELECT {sql}, count(*) FROM suspects GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1").fetchone()
        if value is not None and n >= MIN_COVER * total:
            looks.append((f"{col} = ?", [value]))
    if len(looks) == 2:
        looks.append(("(fam = ? AND ja4 = ?)", [v for _, vals in looks for v in vals]))
    if not looks:
        return "FALSE", []
    uses = con.execute(f"SELECT {', '.join(f'coalesce(sum(n) FILTER ({s}), 0)' for s, _ in looks)}, coalesce(sum(n), 0) FROM hist WHERE NOT good_bot", [v for _, vals in looks for v in vals]).fetchone()
    mine = [look for look, n in zip(looks, uses, strict=False) if n <= MAX_HIT_SHARE * uses[-1]]
    return " OR ".join(s for s, _ in mine) or "FALSE", [v for _, vals in mine for v in vals]


def worst_page(con, base, hits, vals, own=None):
    """The largest part of the good answers on any page people use that `hits` (tmpl, method, good) would have taken away,
    and how many good answers were left out of that because hardly anyone but the burst's `own` look used the page. A limit has no `own`."""
    look, look_vals = own or ("FALSE", [])
    # A limit holds one visitor for minutes and closes no page, so pages with little use don't rule it out, one by one or all together.
    used, left = (PAGE_USED, "hit_own") if own else (OWN_USED, "hit")
    con.execute(f"CREATE OR REPLACE TEMP TABLE page_hit AS SELECT tmpl, method, sum(good) AS hit, coalesce(sum(good) FILTER ({look}), 0) AS hit_own FROM ({hits}) GROUP BY ALL HAVING sum(good) > 0", [*look_vals, *vals])
    if not con.execute("SELECT count(*) FROM page_hit").fetchone()[0]:
        return 0.0, 0
    page_table(con, base)
    groups = [(1, "FROM g GROUP BY tmpl, method"), (1, "FROM g GROUP BY page, method"), (1, "FROM g WHERE small GROUP BY folder"), *[(PAGE_USED, "FROM g WHERE small AND hit > 0")] * bool(own)]
    sums = " UNION ALL ".join(f"SELECT {least} AS least, sum(hit) AS hit, sum(hit_own) AS hit_own, sum(good) AS good, sum(own) AS own {x}" for least, x in groups)
    share, spared = con.execute(f"""WITH mine AS (SELECT tmpl, method, sum(n - bad) AS own FROM hist WHERE NOT good_bot AND ({look}) GROUP BY ALL),
        g AS (SELECT p.*, coalesce(h.hit, 0) AS hit, coalesce(h.hit_own, 0) AS hit_own, coalesce(m.own, 0) AS own, sum(p.good - coalesce(m.own, 0)) OVER (PARTITION BY page, method) < {used} AS small
            FROM page_good p LEFT JOIN page_hit h USING (tmpl, method) LEFT JOIN mine m USING (tmpl, method) WHERE folder IN (SELECT folder FROM page_good JOIN page_hit USING (tmpl, method))),
        s AS (SELECT *, if(own < {OWN_USED}, hit - hit_own, hit) AS h, if(own < {OWN_USED}, good - own, good) AS n FROM ({sums}))
        SELECT max(h / n) FILTER (n >= {used} AND h >= least), max({left}) FILTER ({'own' if own else 'good'} < {OWN_USED} AND good >= {PAGE_USED} AND hit >= least AND hit > {MAX_PAGE_SHARE} * good) FROM s""", look_vals).fetchone()
    return float(share or 0), int(spared or 0)


def page_harm(con, rule, base=None, own=("FALSE", [])):
    """`worst_page` for the requests of the past week that this rule would have hit."""
    s, v = rule.sql(family=True)
    return worst_page(con, {} if base is None else base, f"SELECT *, n - bad AS good FROM hist WHERE NOT good_bot AND {s}", v, own)


def draft(con, flag, base, handled=(), fits=None, events="events", p=DEFAULTS):
    total = suspects(con, flag, events)
    rules = [r for r in candidates(con, total, p) if fits is None or fits(r)]
    if weekly(con) < QUIET:
        # A quiet week shows too little of what visitors ask for to trust page names alone.
        rules = [r for r in rules if r.ja4 is not None or r.asn is not None or (r.ua is not None and not shared_name(con, r.ua))]
    if not rules:
        return None, None
    tests = [t for t in zip(rules, replay(con, rules, base["days"], handled), strict=True) if t[1].covers >= MIN_COVER]
    good = sorted((t for t in tests if t[1].passed), key=lambda t: (t[1].normal_hits > 0, t[0].size(), t[1].normal_hits, -t[1].covers))
    own = second = None
    for rule, rep in good:
        # The hits of a rule that is already in are not counted above, but its pages still count.
        if rep.normal_hits or handled:
            own = own or own_look(con, total)
            rep.worst_page_share, rep.own_hits = page_harm(con, rule, base, own)
        if rep.passed and not rep.own_hits:
            return rule, rep
        # The visitors it takes for the attacker can be real ones, and a narrower rule may leave them alone.
        if rep.passed and not second:
            second = rule, rep
    if second:
        return second
    if not tests:
        return None, None
    rule, rep = min(tests, key=lambda t: t[1].normal_hits)
    return None, changed(rep, refused=rule)


SECTION = "CASE WHEN regexp_matches(tmpl, '^/[^/*]+/') THEN regexp_extract(tmpl, '^/[^/*]+/') ELSE regexp_extract(tmpl, '^/[^*]*') END"


def sections(con):
    """The parts of the site where visitors get good answers, the busiest first."""
    return tuple(s for (s,) in con.execute(f"""SELECT {SECTION} AS s FROM hist JOIN b_page USING (tmpl) WHERE NOT good_bot GROUP BY s
        HAVING length(s) > 1 AND sum(bad) < sum(n) ORDER BY sum(n) DESC, s LIMIT {SECTIONS}""").fetchall())


def counted(limit, table, family=False):
    cond, vals = limit.sql(family)
    return f"SELECT *, count(*) OVER (PARTITION BY client ORDER BY ts RANGE BETWEEN INTERVAL {limit.minutes} MINUTE PRECEDING AND CURRENT ROW) AS k FROM {table} WHERE client IS NOT NULL AND {cond}", vals


def handled(advice):
    """Which rows of `suspects` a rule matches, or come from a visitor that a limit would stop."""
    if isinstance(advice, Rule):
        return advice.sql()
    rows, vals = counted(advice, "suspects")
    return f"client IN (SELECT client FROM ({rows}) WHERE k > ?)", [*vals, advice.most]


def scopes(con, total, quiet):
    """What a limit could count, the widest first."""
    known = sections(con)
    out = [Limit(0, outside=known)] if known else []
    for outside in ((known, ()) if known else ((),)):
        if p := pieces(con, total, only_good=True, outside=outside):
            out.append(Limit(0, on=Rule(parts=p), outside=outside))
    top = con.execute("SELECT tmpl, method, count(*) FROM suspects GROUP BY ALL ORDER BY 3 DESC, 1, 2 LIMIT 3").fetchall()
    if len({m for _, m, _ in top}) == 1 and sum(n for *_, n in top) >= MIN_COVER * total:
        out.append(Limit(0, on=Rule(method=top[0][1], paths=tuple(t for t, *_ in top))))
    ua, n = con.execute("SELECT ua, count(*) FROM suspects GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1").fetchone()
    named = [changed(x, on=changed(x.on, ua=ua)) for x in out] if ua is not None and n >= MIN_COVER * total else []
    if named and not known_name(con, ua):
        named.insert(0, Limit(0, on=Rule(ua=ua)))
    return named if quiet else out + named


def slow_down(con, flag, base, events="events", fits=None):
    """The next best step when no rule is safe: a limit per visitor that this burst goes over and last week's visitors did not."""
    total = suspects(con, flag, events)
    day = base["day"]
    normal = weekly(con)
    quiet = normal < QUIET
    best = worst = None
    ua, broken = con.execute("SELECT mode(ua), avg((unseen OR coalesce(status >= 400, FALSE))::INT) FROM suspects").fetchone()
    least = QUIET_LEAST
    if quiet and shared_name(con, ua):
        # A quiet week can't show how fast people with this browser read, so only a burst that mostly failed is slowed down.
        if broken < MIN_BROKEN:
            return None, None
        least = QUIET_WIDE
    # Nobody with this name came last week, so nobody else's reading needs to be counted.
    fresh = ua is not None and broken >= MIN_BROKEN and not known_name(con, ua)
    for scope in scopes(con, total, quiet):
        steps = [m for m in STEPS if (not quiet or m >= least) and (fits is None or fits(changed(scope, most=m)))]
        rows, vals = counted(scope, "suspects")
        got = con.execute(f"SELECT list({{'n': n, 'most': most}}) FROM (SELECT client, count(*) AS n, max(k) AS most FROM ({rows}) GROUP BY client)", vals).fetchone()[0] or []
        share = {m: sum(g["n"] for g in got if g["most"] > m) / total for m in steps}
        # The part above the limit is what gets stopped, so it has to be most of it.
        useful = [m for m in steps if share[m] >= HALF and sum(max(0, g["n"] - m) for g in got) >= 0.5 * sum(g["n"] for g in got)]
        useful.sort(key=lambda m: share[m] < MIN_COVER)
        if not useful:
            continue
        # On pages people do read, the next visitor to read that many may use any browser.
        anyone = changed(scope.on, ua=None)
        read = not (fresh and scope.on.ua == ua) and not scope.outside and in_use(con, anyone)
        if read and quiet and scope.on.method in (None, "GET", "HEAD"):
            continue
        past = changed(scope, on=anyone) if read else scope
        named = f", {family_sql('ua')} AS fam" if past.on.ua is not None else ""
        week = f"(SELECT *{named} FROM {events} e WHERE ts >= ? AND ts < ? AND NOT good_bot AND {NOT_APART} AND {{}})"
        span = [day - timedelta(days=7), day]
        rows, vals = counted(past, week.format("TRUE"), family=True)
        # Only the visitors furthest over are remembered: their pages are looked up in a second step, and only when they are few.
        con.execute(f"""CREATE OR REPLACE TEMP TABLE held AS SELECT [{', '.join(f'count(*) FILTER (k > {m})' for m in useful)}] AS over,
            max_by(client, k, {int(MAX_HIT_SHARE * normal) + 1}) FILTER (k > {min(useful)}) AS top FROM ({rows})""", [*span, *vals])
        tries = []
        for m, hit in zip(useful, con.execute("SELECT over FROM held").fetchone()[0], strict=True):
            rep = Replay(base["days"], normal, hit, 0, share[m])
            if 0 < hit <= MAX_HIT_SHARE * normal:
                rows, vals = counted(past, week.format("client IN (SELECT unnest(top) FROM held)"), family=True)
                hits = f"SELECT tmpl, method, 1 AS good FROM ({rows}) WHERE k > ? AND NOT coalesce(status >= 400, FALSE)"
                rep.worst_page_share, rep.own_hits = worst_page(con, base, hits, [*span, *vals, m])
            tries.append((m, rep))
            if rep.passed:
                break
        # The limit that failed on a page came closest.
        m, rep = next(((m, r) for m, r in tries if r.passed), None) or max(tries, key=lambda x: x[1].worst_page_share)
        if not rep.passed:
            worst = worst or rep
        elif hit <= 0.1 * MAX_HIT_SHARE * normal and rep.covers >= MIN_COVER:
            return changed(scope, most=m), rep
        elif best is None or (rep.covers < MIN_COVER, hit) < (best[1].covers < MIN_COVER, best[1].normal_hits):
            best = changed(scope, most=m), rep
    return best or (None, worst)


def like_readers(con, p):
    """Whether many visitors with a browser each asked for a little and nearly all of it was answered fine, as with a new page of the site itself."""
    fine, known, visitors, total = con.execute(f"SELECT avg(coalesce({ANSWER} < 400 AND {BROWSER.format('ua')}, FALSE)::INT) FILTER ({ANSWER} IS NOT NULL), count({ANSWER}), count(DISTINCT client), count(*) FROM suspects").fetchone()
    return known >= KNOWN_ANSWERS and fine >= FINE and visitors >= p["crowd_from"] and total < FEW_EACH * visitors


def suggest(con, flag, base, handled=(), fits=None, events="events"):
    """The smallest safe rule, or a limit per visitor when that is safer or the only safe step."""
    p = base.get("params", DEFAULTS)
    rule, rep = draft(con, flag, base, handled, fits, events, p)
    names, known = names_rule(con, base, events, fits)
    if names and known.covers >= MIN_COVER:
        return names, known
    if like_readers(con, p):
        return None, rep
    if rule and (rule.ja4 is not None or rule.asn is not None or (rule.ua is not None and (not shared_name(con, rule.ua) or one_tool(con, rule.ua, p)))):
        return rule, rep
    if rule and flag.n < MANY_EACH * flag.facts["clients"]:
        return rule, rep
    limit, found = slow_down(con, flag, base, events, fits)
    if limit and (rule is None or found.normal_hits <= rep.normal_hits) and (found.covers >= MIN_COVER or not (rule or names)):
        return limit, found
    if names and not rule:
        return names, known
    return rule, rep or found
