# The simple methods our tool is compared with, scored on the same mixed traffic (2026-12-27)
import json
import re
import sys

from awaf import store
from bench import data, parts

SETTINGS = parts.ROOT / "bench/simple.json"
BUDGET = 0.0001
HALF = 0.5
WEEK = 7
LIMITS = [5, 10, 15, 20, 30, 50, 75, 100, 150, 200, 300, 500, 750, 1000, 1500, 2000, 3000, 5000, 7500, 10_000, 15_000, 20_000, 30_000, 50_000, 100_000]
WINDOWS = {"5 minutes": "5 MINUTE", "1 hour": "1 HOUR", "24 hours": "24 HOUR"}
COUNTS = {"request limit": "", "failed-request limit": "FILTER (status >= 400)"}
CURVES = {f"{count}, {window}": (only, span) for count, only in COUNTS.items() for window, span in WINDOWS.items()}
ATTACK = "label IS NOT NULL AND label NOT IN ('scanner', 'probe')"
NAMES = "(ua = '-' OR regexp_matches(ua, '(?i)^.?(python|curl|wget|go-http-client|java/|libwww|okhttp|axios|ruby|perl|zgrab|masscan|nmap|nikto|sqlmap|nuclei|zmeu)'))"
METHODS = ("GET", "HEAD", "POST", "OPTIONS")
# AWS stops a visitor while its count is over the limit, and says the stop usually ends less than 30 seconds after the count has dropped.
HOLD = "30 SECOND"
TOGETHER = "simple methods together, within 0.01%"
EVERY = "all simple methods together, no such limit"


def within(span, only=""):
    return f"count(*) {only} OVER (PARTITION BY client ORDER BY ts RANGE BETWEEN INTERVAL {span} PRECEDING AND CURRENT ROW)"


def held(count):
    """What a limit compares with: a visitor's count now, or its highest count in the last seconds. The same line serves awaf's limits."""
    return f"max({count}) OVER (PARTITION BY client ORDER BY ts RANGE BETWEEN INTERVAL {HOLD} PRECEDING AND CURRENT ROW)"


def load(part, site, memory="7GB", threads=5):
    con = store.connect(memory=memory, threads=threads)
    con.execute(f"CREATE TABLE mixed AS SELECT * FROM '{(parts.DATA / 'parts' / part / site).as_posix()}.parquet'")
    return con


def crs(name):
    lines = (parts.DATA / "crs" / name).read_text(encoding="utf-8").splitlines()
    return [x.strip().lower() for x in lines if x.strip() and not x.startswith("#")]


def owasp():
    """The parts of the OWASP Core Rule Set v4.22.0 that need only the address, method and browser name."""
    def any_of(column, words):
        return f"regexp_matches(lower({column}), '" + "|".join(re.sub(r"([^a-z0-9 /_])", r"\\\1", w) for w in words).replace("'", "''") + "')"
    setup = (parts.DATA / "crs/REQUEST-901-INITIALIZATION.conf").read_text(encoding="utf-8")
    endings = sorted(set(re.findall(r"(\.[a-z0-9.]+)/", re.search(r"restricted_extensions=([^']+)'", setup).group(1))))
    quoted = ",".join(f"'{e}'" for e in endings)
    allowed = ",".join(f"'{m}'" for m in METHODS)
    return {
        "scanner names": ("ua", any_of("ua", crs("scanners-user-agents.data"))),
        "protected files": ("path", any_of("path", crs("restricted-files.data"))),
        "system files": ("path", any_of("path", crs("lfi-os-files.data"))),
        "file endings": ("path", rf"regexp_extract(lower(path), '(\.[^./]+)$', 1) IN ({quoted})"),
        "methods": ("method", f"method NOT IN ({allowed})"),
    }


def count(con, first):
    """Table seen: each request's day, what each limit would compare for it (n0, n1, ...) and the lists it is on (b0, b1, ...)."""
    lists = [("ua", NAMES), *owasp().values()]
    # Each different path, browser name and method is looked up once, which is far quicker than once a request.
    for i, (column, test) in enumerate(lists):
        con.execute(f"CREATE OR REPLACE TEMP TABLE listed{i} AS SELECT {column} AS bad FROM (SELECT DISTINCT {column} FROM mixed) WHERE {test}")
    sent = ", ".join(f"{within(span, only)} AS n{i}" for i, (only, span) in enumerate(CURVES.values()))
    most = ", ".join(f"{held(f'n{i}')} AS n{i}" for i in range(len(CURVES)))
    on = ", ".join(f"coalesce({column} IN (SELECT bad FROM listed{i}), false) AS b{i}" for i, (column, _) in enumerate(lists))
    con.execute(f"""CREATE OR REPLACE TEMP TABLE seen AS SELECT label, client, day, {most}, {on} FROM (
        SELECT ts, client, label, ua, path, method, date_diff('day', TIMESTAMP '{first}', ts) AS day, {sent} FROM mixed WHERE NOT good_bot OR ({ATTACK}))""")


def by_day(con):
    """For each day: its normal requests, how many of them each limit stops, and how many are on each list."""
    limits = ", ".join("[" + ", ".join(f"count(*) FILTER (n{i} > {x})" for x in LIMITS) + "]" for i in range(len(CURVES)))
    lists = ", ".join(f"count(*) FILTER (b{i})" for i in range(len(owasp()) + 1))
    return {day: (n, stops, on) for day, n, stops, on in con.execute(f"SELECT day, count(*), [{limits}], [{lists}] FROM seen WHERE label IS NULL GROUP BY 1").fetchall()}


def learned(days, day):
    """The lowest limits and the lists that hit at most 0.01% of the normal requests of the seven days before this one."""
    week = [days[d] for d in range(day - WEEK, day) if d in days]
    most = BUDGET * sum(n for n, _, _ in week)
    if not week:
        return [None] * len(CURVES), []
    limits = [next((x for i, x in enumerate(LIMITS) if sum(stops[c][i] for _, stops, _ in week) <= most), None) for c in range(len(CURVES))]
    return limits, [i for i in range(1, len(week[0][2])) if sum(on[i] for _, _, on in week) <= most]


def curves(con, days):
    """For every limit: the normal requests it stops on the scored days, and the highest limit that still catches each attack."""
    out = {}
    for c, name in enumerate(CURVES):
        catches = dict(con.execute(f"""WITH v AS (SELECT label, client, max(n{c}) AS peak, count(*) AS k FROM seen WHERE {ATTACK} GROUP BY 1, 2),
            r AS (SELECT label, peak, sum(k) OVER (PARTITION BY label ORDER BY peak DESC) AS reached, sum(k) OVER (PARTITION BY label) AS every FROM v)
            SELECT label, max(peak) FROM r WHERE reached >= {HALF} * every GROUP BY 1""").fetchall())
        out[name] = {"hit": [sum(stops[c][i] for d, (_, stops, _) in days.items() if d >= WEEK) for i in range(len(LIMITS))], "catches": catches}
    return out


def stopped_by(masks, bits):
    return sum(n for mask, n in masks if mask & bits)


def safe_covers(con, tests, scored):
    """For each method, how many requests of each attack it covers on the days when it also hit at most 0.01% of the normal requests of the seven days before."""
    hits = ", ".join(f"count(*) FILTER ({test})" for test in tests)
    past = {day: (n, on) for day, n, *on in con.execute(f"""SELECT rules.day, count(*), {hits} FROM seen JOIN rules ON seen.day BETWEEN rules.day - {WEEK} AND rules.day - 1
        WHERE label IS NULL GROUP BY 1""").fetchall()}
    con.execute("CREATE OR REPLACE TEMP TABLE safe (day INTEGER, bits BIGINT)")
    con.executemany("INSERT INTO safe VALUES (?, ?)", [[day, sum(1 << i for i, k in enumerate(past[day][1]) if k <= BUDGET * past[day][0]) if day in past else 0] for day in scored])
    out = [{} for _ in tests]
    asked = ", ".join(f"[count(*) FILTER (kept & {1 << i} > 0), count(*)]" for i in range(len(tests)))
    for label, ever, *found in con.execute(f"SELECT label, bit_or(kept), {asked} FROM (SELECT label, client, mask & bits AS kept FROM marked JOIN safe USING (day) WHERE {ATTACK}) GROUP BY label, client").fetchall():
        for i, (on, every) in enumerate(found):
            # As in `score`, a limit is credited with every request of a visitor it stops at some point, a list only with what is on it.
            out[i][label] = out[i].get(label, 0) + (every * (ever >> i & 1) if "> " in tests[i] else on)
    return out


def score(con, first, end, settings, safe=False):
    """Every simple method on one site: the share of normal requests it stops and the attacks it catches, alone and together."""
    count(con, first)
    days = by_day(con)
    scored = range(WEEK, (end - first).days)
    rules = {day: learned(days, day) for day in scored}
    names = [*(f"{c}, set on the site's own week" for c in CURVES), *(f"{c}, one setting for all" for c in settings["one_setting"]),
             "list of script names", "OWASP lists", "OWASP lists, only those quiet in the site's own week"]
    lists = list(owasp())
    tests = [*(f"n{i} > l{i}" for i in range(len(CURVES))), *(f"n{list(CURVES).index(f'{c}, {window}')} > {limit}" for c, (window, limit) in settings["one_setting"].items()), "b0",
             # The real rule looks for system files in query values, which these logs do not have, so it is only used where the site's own week shows it is harmless.
             " OR ".join(f"b{i + 1}" for i, name in enumerate(lists) if name != "system files"), " OR ".join(f"(b{i + 1} AND q{i + 1})" for i in range(len(lists)))]
    con.execute(f"CREATE OR REPLACE TEMP TABLE rules (day INTEGER, {', '.join(f'l{i} INTEGER' for i in range(len(CURVES)))}, {', '.join(f'q{i + 1} BOOLEAN' for i in range(len(lists)))})")
    con.executemany(f"INSERT INTO rules VALUES ({', '.join('?' * (1 + len(CURVES) + len(lists)))})", [[day, *limits, *(i + 1 in quiet for i in range(len(lists)))] for day, (limits, quiet) in rules.items()])
    mask = " + ".join(f"(coalesce({test}, false)::INT << {i})" for i, test in enumerate(tests))
    con.execute(f"CREATE OR REPLACE TEMP TABLE marked AS SELECT label, client, day, {mask} AS mask FROM seen JOIN rules USING (day)")
    normal = con.execute("SELECT mask, count(*) FROM marked WHERE label IS NULL GROUP BY 1 ORDER BY 1").fetchall()
    masks, visitors = {}, {}
    for label, m, n in con.execute(f"SELECT label, mask, count(*) FROM marked WHERE {ATTACK} GROUP BY 1, 2").fetchall():
        masks.setdefault(label, []).append((m, n))
    # A limit is credited with every request of a visitor it stops at some point.
    for label, m, n in con.execute(f"SELECT label, ever, sum(k) FROM (SELECT label, client, bit_or(mask) AS ever, count(*) AS k FROM marked WHERE {ATTACK} GROUP BY 1, 2) GROUP BY 1, 2").fetchall():
        visitors.setdefault(label, []).append((m, n))
    every, size = sum(n for _, n in normal), {label: sum(n for _, n in ms) for label, ms in masks.items()}

    def of(bits, caught):
        return {"hit": stopped_by(normal, bits) / every, "caught": caught, "stopped": {x: stopped_by(ms, bits) / size[x] for x, ms in masks.items()}}
    alone = {}
    for i, name in enumerate(names):
        credit = visitors if "limit" in name else masks
        alone[name] = of(1 << i, sorted(x for x, ms in credit.items() if stopped_by(ms, 1 << i) >= HALF * size[x]))
        if i < len(CURVES):
            alone[name]["limits"] = [rules[day][0][i] for day in scored]
    if safe:
        for name, covers in zip(names, safe_covers(con, tests, scored), strict=True):
            alone[name]["safe"] = covers

    def joined(some):
        return of(sum(1 << names.index(n) for n in some), sorted({x for n in some for x in alone[n]["caught"]}))
    return {"methods": alone, "beside": {TOGETHER: joined(settings["together"]), EVERY: joined(names)}, "normal": every, "masks": normal}


def look(part, site):
    first, _, _ = parts.window(site, part)
    con = load(part, site)
    count(con, first)
    days = by_day(con)
    return sum(n for d, (n, _, _) in days.items() if d >= WEEK), curves(con, days)


def one_site(part, site, settings, **how):
    first, _, end = parts.window(site, part.removeprefix("stages-"))
    return site, score(load(part, site, **how), first, end, settings, safe=part.startswith("stages-"))


def by_tool(camps, caught):
    """Each tool counts once: the share of its attacks that were caught."""
    held = {}
    for c in camps:
        held.setdefault(c["tool"], []).append(c["id"] in caught)
    return {tool: sum(x) / len(x) for tool, x in held.items()}


def mean(camps, caught):
    tools = by_tool(camps, caught)
    return sum(tools.values()) / len(tools)


def one_setting(camps, looks):
    """One setting for all sites: the most tools caught with at most 0.01% of the normal requests stopped, all sites together."""
    total = sum(n for n, _ in looks)
    best = {}
    for name in COUNTS:
        tried = []
        for window in WINDOWS:
            found = [curve[f"{name}, {window}"] for _, curve in looks]
            for i, limit in enumerate(LIMITS):
                hit = sum(f["hit"][i] for f in found) / total
                if hit <= BUDGET:
                    tried.append((mean(camps, {k for f in found for k, most in f["catches"].items() if most > limit}), -hit, window, limit))
        best[name] = list(max(tried)[2:])
    return best


def together(camps, found):
    """The set of simple methods that catches the most tools while the whole set stops at most 0.01% of the normal requests, all sites together."""
    names = list(found[0]["methods"])
    caught = [{x for f in found for x in f["methods"][n]["caught"]} for n in names]
    total = sum(f["normal"] for f in found)
    best = (0.0, 0.0, 0, 0)
    for bits in range(1, 1 << len(names)):
        hit = sum(stopped_by(f["masks"], bits) for f in found) / total
        if hit <= BUDGET:
            got = set().union(*(c for i, c in enumerate(caught) if bits >> i & 1))
            best = max(best, (mean(camps, got), -hit, -bits.bit_count(), bits))
    return [n for i, n in enumerate(names) if best[3] >> i & 1]


def choose(part):
    data.ready_to_score(part)
    camps = json.loads((parts.DATA / "parts" / part / "campaigns.json").read_text(encoding="utf-8"))
    sites = [site for site in parts.SITES if part in parts.SITES[site][1]]
    settings = {"part": part, "one_setting": one_setting(camps, parts.side_by_side(look, [(part, s) for s in sites])), "together": []}
    done = parts.side_by_side(one_site, [(part, s, settings) for s in sites])
    settings["together"] = together(camps, [f for _, f in done])
    for name in done[0][1]["methods"]:
        print(f"{name:55} {mean(camps, {x for _, f in done for x in f['methods'][name]['caught']}):.3f}", *(f"{s} {f['methods'][name]['hit']:.4%}" for s, f in done), sep=" | ")
    return settings


if __name__ == "__main__":
    settings = choose(sys.argv[1])
    print(json.dumps(settings, indent=1))
    SETTINGS.write_text(json.dumps(settings, indent=1) + "\n", encoding="utf-8", newline="\n")
