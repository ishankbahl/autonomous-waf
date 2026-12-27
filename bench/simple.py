# The simple methods our tool is compared with, scored on the same mixed traffic (2026-12-27)
import json
import re
import sys
from datetime import datetime

from awaf import store
from bench import parts
from bench.score import NAMES

SETTINGS = parts.ROOT / "bench/simple.json"
LISTS = parts.DATA / "crs"
BUDGET = 0.0001
LIMITS = [5, 10, 15, 20, 30, 50, 75, 100, 150, 200, 300, 500, 750, 1000, 1500, 2000, 3000, 5000, 7500, 10_000, 15_000, 20_000, 30_000, 50_000, 100_000]
WINDOWS = {"5 minutes": "5 MINUTE", "1 hour": "1 HOUR", "24 hours": "24 HOUR"}
COUNTS = {"request limit": "", "failed-request limit": "FILTER (status >= 400)"}
ATTACK = "label IS NOT NULL AND label NOT IN ('scanner', 'probe')"
METHODS = ("GET", "HEAD", "POST", "OPTIONS")
BLOCK = "4 HOUR"


def load(part, site, memory="7GB", threads=5):
    con = store.connect(memory=memory, threads=threads)
    con.execute(f"CREATE TABLE mixed AS SELECT * FROM '{(parts.DATA / 'parts' / part / site).as_posix()}.parquet'")
    return con


def crs(name):
    lines = (LISTS / name).read_text(encoding="utf-8").splitlines()
    return [x.strip().lower() for x in lines if x.strip() and not x.startswith("#")]


def owasp():
    """The parts of the OWASP Core Rule Set v4.22.0 that need only the address, method and browser name."""
    def any_of(column, words):
        return f"regexp_matches(lower({column}), '" + "|".join(re.sub(r"([^a-z0-9 /_])", r"\\\1", w) for w in words).replace("'", "''") + "')"
    setup = (LISTS / "REQUEST-901-INITIALIZATION.conf").read_text(encoding="utf-8")
    endings = sorted(set(re.findall(r"(\.[a-z0-9.]+)/", re.search(r"restricted_extensions=([^']+)'", setup).group(1))))
    assert len(endings) > 20
    quoted = ",".join(f"'{e}'" for e in endings)
    allowed = ",".join(f"'{m}'" for m in METHODS)
    return {
        "scanner names": ("ua", any_of("ua", crs("scanners-user-agents.data"))),
        "protected files": ("path", any_of("path", crs("restricted-files.data"))),
        "system files": ("path", any_of("path", crs("lfi-os-files.data"))),
        "file endings": ("path", rf"regexp_extract(lower(path), '(\.[^./]+)$', 1) IN ({quoted})"),
        "methods": ("method", f"method NOT IN ({allowed})"),
    }


def curves(con, begin, end):
    """For every limit: the share of normal requests blocked in the site's own week and later, and what it catches."""
    out = {}
    for count, only in COUNTS.items():
        for window, span in WINDOWS.items():
            con.execute(f"""CREATE OR REPLACE TEMP TABLE counted AS
                SELECT client, ts, label, count(*) {only} OVER (PARTITION BY client ORDER BY ts RANGE BETWEEN INTERVAL {span} PRECEDING AND CURRENT ROW) AS n
                FROM mixed WHERE NOT good_bot""")
            limits = ",".join(f"count(*) FILTER (worst > {x})" for x in LIMITS)
            con.execute(f"""CREATE OR REPLACE TEMP TABLE blocked AS
                SELECT ts, label, max(n) OVER (PARTITION BY client ORDER BY ts RANGE BETWEEN INTERVAL {BLOCK} PRECEDING AND CURRENT ROW) AS worst FROM counted""")
            rows = con.execute(f"SELECT ts >= ?, count(*), {limits} FROM blocked WHERE label IS NULL AND ts < ? GROUP BY 1", [begin, end]).fetchall()
            share = {r[0]: [x / r[1] for x in r[2:]] for r in rows}
            stops = {r[0]: [x / r[1] for x in r[2:]] for r in con.execute(f"SELECT label, count(*), {limits} FROM blocked WHERE {ATTACK} GROUP BY 1").fetchall()}
            catches = dict(con.execute(f"""WITH c AS (SELECT label, client, max(n) AS peak, count(*) AS k FROM counted WHERE {ATTACK} GROUP BY 1, 2),
                r AS (SELECT label, peak, sum(k) OVER (PARTITION BY label ORDER BY peak DESC) AS held, sum(k) OVER (PARTITION BY label) AS every FROM c)
                SELECT label, max(peak) FROM r WHERE held * 2 >= every GROUP BY 1""").fetchall())
            out[f"{count}, {window}"] = {"week": share[False], "hit": share[True], "catches": catches, "stops": stops}
    return out


def by_list(con, begin, end, *conditions):
    # Each different path, browser name and method is looked up once, which is far quicker than once a request.
    for i, (column, test) in enumerate(conditions):
        con.execute(f"CREATE OR REPLACE TEMP TABLE listed{i} AS SELECT {column} AS bad FROM (SELECT DISTINCT {column} FROM mixed) WHERE {test}")
    condition = "(" + " OR ".join(f"{column} IN (SELECT bad FROM listed{i})" for i, (column, _) in enumerate(conditions)) + ")"
    con.execute(f"CREATE OR REPLACE TEMP TABLE listed AS SELECT label, good_bot, ts, coalesce({condition}, false) AS bad FROM mixed")
    hit, = con.execute("SELECT avg(bad::INT) FROM listed WHERE label IS NULL AND NOT good_bot AND ts >= ? AND ts < ?", [begin, end]).fetchone()
    stopped = dict(con.execute(f"SELECT label, avg(bad::INT) FROM listed WHERE {ATTACK} GROUP BY 1").fetchall())
    return {"hit": hit, "caught": sorted(k for k, share in stopped.items() if share >= 0.5), "stopped": stopped}


def at(curve, limit):
    return {"hit": curve["hit"][LIMITS.index(limit)], "limit": limit, "caught": sorted(k for k, most in curve["catches"].items() if most > limit),
            "stopped": {k: x[LIMITS.index(limit)] for k, x in curve["stops"].items()}}


def score(con, begin, end, one_setting):
    """Every simple method on one site: the share of normal requests it blocks, its limit and the attacks it catches."""
    found = curves(con, begin, end)
    out = {}
    for name, curve in found.items():
        fits = [x for x, share in zip(LIMITS, curve["week"], strict=True) if share <= BUDGET]
        out[f"{name}, set on the site's own week"] = at(curve, min(fits)) if fits else {"hit": 0.0, "limit": None, "caught": [], "stopped": {}}
    for count, (window, limit) in one_setting.items():
        out[f"{count}, one setting for all"] = at(found[f"{count}, {window}"], limit)
    out["list of script names"] = by_list(con, begin, end, ("ua", NAMES))
    lists = owasp()
    # The real rule looks for system files in query values, which these logs do not have, so it is only used where the site's own week shows it is harmless.
    out["OWASP lists"] = by_list(con, begin, end, *(x for name, x in lists.items() if name != "system files"))
    week = datetime.min
    quiet = [x for x in lists.values() if by_list(con, week, begin, x)["hit"] <= BUDGET]
    out["OWASP lists, only those quiet in the site's own week"] = by_list(con, begin, end, *quiet) if quiet else {"hit": 0.0, "caught": [], "stopped": {}}
    return out, found


def one_site(part, site):
    _, begin, end = parts.window(site, part)
    con = load(part, site)
    out, found = score(con, begin, end, {})
    normal, = con.execute("SELECT count(*) FROM mixed WHERE label IS NULL AND NOT good_bot AND ts >= ? AND ts < ?", [begin, end]).fetchone()
    return site, normal, out, found


def by_tool(camps, caught):
    """Each tool counts once: the share of its attacks that were caught."""
    held = {}
    for c in camps:
        held.setdefault(c["tool"], []).append(c["id"] in caught)
    return {tool: sum(x) / len(x) for tool, x in held.items()}


def choose(part):
    """One setting for all sites: the most tools caught with at most 0.01% of the normal requests blocked, all sites together."""
    camps = json.loads((parts.DATA / "parts" / part / "campaigns.json").read_text())
    done = list(parts.side_by_side(one_site, [(part, site) for site in parts.SITES if part in parts.SITES[site][1]]))
    total = sum(d[1] for d in done)
    best = {}
    for count in COUNTS:
        tried = []
        for window in WINDOWS:
            for i, limit in enumerate(LIMITS):
                hit = sum(d[1] * d[3][f"{count}, {window}"]["hit"][i] for d in done) / total
                caught = {k for d in done for k, most in d[3][f"{count}, {window}"]["catches"].items() if most > limit}
                tools = by_tool(camps, caught)
                if hit <= BUDGET:
                    tried.append((sum(tools.values()) / len(tools), -hit, window, limit))
        best[count] = max(tried)
    for name in done[0][2]:
        caught = {k for d in done for k in d[2][name]["caught"]}
        tools = by_tool(camps, caught)
        print(f"{name:62} {sum(tools.values()) / len(tools):6.3f}", *(f"{d[0]} {d[2][name]['hit']:.4%} {d[2][name].get('limit', '')}" for d in done), sep=" | ")
    for count, (mean, hit, window, limit) in best.items():
        print(f"{count}, one setting for all: more than {limit} in {window}, {mean:.3f} of the tools, {-hit:.4%} of normal requests")
    return {count: [window, limit] for count, (_, _, window, limit) in best.items()}


if __name__ == "__main__":
    SETTINGS.write_text(json.dumps({"part": sys.argv[1], "one_setting": choose(sys.argv[1])}, indent=1) + "\n", newline="\n")
