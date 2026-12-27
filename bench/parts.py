# Builds the parts of the benchmark: real site logs with recorded attacks planted in them. 2026-12-27.
# python -m bench.parts tune | final1   (see bench/METHOD.md)
import hashlib
import json
import os
import pathlib
import random
import re
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta

from awaf import store
from bench import attacks
from bench.sources import attack_common

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = pathlib.Path(os.environ.get("AWAF_BENCH_DATA") or ROOT / "data")
SEED = 20261227
HISTORY = 7
MOST_ROWS = 20_000
MOST_CAMPAIGNS = 4
KIT = 0.5

# site: (log, {part: (first day of history, days in all)}, login page, address style)
SITES = {
    "library": ("library/full.parquet", {"tune": ("2018-03-01", 30)}, "/MyResearch/Home", "masked"),
    "shop": ("normal/eclog/normal.parquet", {"tune": ("2019-12-08", 28), "final1": ("2020-01-13", 28), "final2": ("2020-02-17", 28), "final3": ("2020-03-23", 28)}, "/inne/logowanie.php", "number"),
    "homepage": ("normal/secrepo/normal.parquet", {"tune": ("2026-01-09", 91), "final1": ("2026-04-13", 91), "final2": ("2026-07-20", 91)}, None, "dotted"),
    "students": ("normal/sis/normal.parquet", {"final1": ("2018-07-31", 15)}, "/studium/verif.php", "dotted"),
    "registry": ("normal/registry/normal.parquet", {"final1": ("2017-07-11", 15), "final2": ("2017-07-28", 14)}, None, "none"),
}
# These sources recorded a real app, so a page that worked there is swapped for a page that works here.
REAL_APPS = {"modsecwp", "ocatak", "webbot", "modsec30", "aitlds2", "camlds", "mawa", "botsv1", "lab"}
STAGED = {"aitlds2", "camlds", "mawa", "botsv1"}
TUNE_STAGED = {"aitlds2", "camlds"}
DISGUISED = ("browser name", "Mozilla only", "no User-Agent", "attack text", "web address", "odd User-Agent")
SAME_TOOL = {"Fuzz Faster U Fool": "ffuf"}
SEEN = {"Go-http-client", "python-requests", "curl", "l9explore", "l9tcpid", "nuclei", "Nikto", "nikto", "crawler name: GenomeCrawlerd", "Custom-AsyncHttpClient"}

OWN_PROBES = [
    "/wp-login.php", "/xmlrpc.php", "/wp-admin", "/wp-includes", "/wp-content/plugins", "/wlwmanifest.xml", "phpmyadmin", "/cgi-bin/", "phpunit", "/actuator", "/boaform", "/hnap1",
    "/server-status", "/geoserver", "eval-stdin", "/solr/", "/jenkins", "/manager/html", "/owa/", "/telescope/", "/_ignition", "/vendor/", "/shell", "/setup.cgi", "/sdk", "/evox/about", "/nmaplowercheck",
]
STATIC = r"(?i)\.(png|jpe?g|gif|ico|svg|webp|css|js|map|woff2?|ttf|eot|mp4|mp3)$"


def restricted():
    lines = (DATA / "crs/restricted-files.data").read_text("utf8").splitlines()
    return [x.strip().lower() for x in lines if x.strip() and not x.startswith("#")]


def tool_row(source, tool):
    tool = SAME_TOOL.get(tool, tool)
    return f"{tool} [{source}]" if tool.startswith(DISGUISED) else tool


def view(con):
    files = (DATA / "attacks").as_posix() + "/*/campaigns.parquet"
    con.execute(f"CREATE VIEW recorded AS SELECT * FROM read_parquet('{files}', union_by_name=true)")


def recorded(con):
    # One entry per campaign: its row in the table, its pages, and where to read its requests.
    view(con)
    found = con.execute("""SELECT source, campaign, tool, any_value(kind), count(*), count(DISTINCT client), list(DISTINCT path ORDER BY path), min(ts)
        FROM recorded WHERE source NOT IN ('mawa', 'botsv1') GROUP BY ALL HAVING count(*) >= 20 ORDER BY source, campaign, tool""").fetchall()
    out = []
    for source, campaign, tool, kind, n, clients, pages, _ in found:
        named = not tool.startswith((*DISGUISED, "crawler name"))
        if source == "modsec30" and not named:
            continue
        if tool.startswith("crawler name") and source != "vps":
            continue
        out.append({"source": source, "campaign": campaign, "raw_tool": tool, "tool": tool_row(source, tool), "named": named, "kind": kind, "n": n, "clients": clients, "pages": frozenset(pages)})
    for i, a in enumerate(attacks.finch(DATA / "finch/events.jsonl.zst")):
        ua, tool = a["tool"], attack_common.tool(a["tool"])
        out.append({"source": "finch", "campaign": f"finch-{i:04d}", "raw_tool": ua, "tool": tool_row("finch", tool), "named": not tool.startswith((*DISGUISED, "crawler name")), "kind": "scan",
                    "n": len(a["events"]), "clients": len({e[1] for e in a["events"]}), "pages": frozenset(e[4] for e in a["events"]), "events": a["events"]})
    return out


def kits(camps):
    # The same list of pages is the same kit, whatever name it wears.
    groups = []
    for c in sorted(camps, key=lambda c: (-len(c["pages"]), c["campaign"], c["tool"])):
        home = None
        if len(c["pages"]) >= 5:
            for g in groups:
                both = len(c["pages"] & g["pages"])
                if both and both / (len(c["pages"]) + len(g["pages"]) - both) >= KIT:
                    home = g
                    break
        if home is None:
            home = {"id": len(groups), "pages": c["pages"] if len(c["pages"]) >= 5 else frozenset()}
            groups.append(home)
        c["kit"] = home["id"]


def split(camps):
    # Tools seen in stage 1 and tools of the tuning side's staged attacks can only be tuned on.
    rng = random.Random(SEED)
    fixed = SEEN | {c["tool"] for c in camps if c["source"] in TUNE_STAGED or c["source"] == "finch"}
    tools = sorted({c["tool"] for c in camps})
    side = {t: "tune" for t in tools if t in fixed}
    for disguised in (False, True):
        rest = [t for t in tools if t not in side and ("[" in t) == disguised]
        rng.shuffle(rest)
        every = [t for t in tools if ("[" in t) == disguised]
        tune = max(0, round(0.35 * len(every)) - sum(side.get(t) == "tune" for t in every))
        final1 = (len(rest) - tune + 1) // 2
        for i, t in enumerate(rest):
            side[t] = "tune" if i < tune else "final1" if i < tune + final1 else "final2"
    return side


def choose(camps, part):
    kits(camps)
    side = split(camps)
    later = {"tune": 0, "final1": 1, "final2": 2}
    last = defaultdict(int)
    for c in camps:
        last[c["kit"]] = max(last[c["kit"]], later[side[c["tool"]]])
    rng = random.Random(f"{SEED}-{part}")
    out = []
    for t in sorted(t for t, p in side.items() if p == part):
        mine = [c for c in camps if c["tool"] == t and last[c["kit"]] == later[part]]
        rng.shuffle(mine)
        first, rest, seen = [], [], set()
        for c in mine:
            (rest if c["kit"] in seen else first).append(c)
            seen.add(c["kit"])
        out += (first + rest)[:MOST_CAMPAIGNS]
    return out, side


class Address:
    # Made-up visitors in the site's own style. 240.x to 254.x never belong to anyone.
    def __init__(self, rng, style, countries):
        self.rng, self.style, self.countries, self.nets, self.used = rng, style, countries, {}, set()

    def new(self, key, client):
        net = (key, ".".join(re.split(r"[.:]", client)[:2]))
        while True:
            if self.style == "number":
                land = self.nets.setdefault(net, self.rng.choice(self.countries))
                made = f"{self.rng.randint(400_000, 999_999)}{land}"
            else:
                a, b = self.nets.setdefault(net, (self.rng.randint(240, 254), self.rng.randint(0, 255)))
                made = f"{a}.{b}.{self.rng.randint(1000, 65000)}" if self.style == "masked" else f"{a}.{b}.{self.rng.randint(0, 255)}.{self.rng.randint(1, 254)}"
            if made not in self.used:
                self.used.add(made)
                return made


def requests_of(con, c):
    if "events" in c:
        return [(at, client, ua, m, p, None) for at, client, ua, m, p, _ in c["events"]][:MOST_ROWS]
    rows = con.execute("SELECT ts, coalesce(client, '-'), coalesce(ua, '-'), method, path, status FROM recorded WHERE source = ? AND campaign = ? AND tool = ? ORDER BY ts LIMIT ?", [c["source"], c["campaign"], c["raw_tool"], MOST_ROWS]).fetchall()
    first = rows[0][0]
    return [(ts - first, *r) for ts, *r in rows]


LOGIN = re.compile(r"(?i)(log-?in|sign-?in|auth|session|xmlrpc|token)")


def plant(c, rows, known, working, login, rng, address):
    # Order and spacing are kept. Only addresses, start time and the pages of the attacked app change.
    swap, clients, out = {}, {}, []
    real = c["source"] in REAL_APPS
    posts = Counter(p for _, _, _, m, p, _ in rows if m == "POST")
    target = posts.most_common(1)[0][0] if c["kind"] == "password guessing" and posts else None
    for at, client, ua, method, path, status in rows:
        if client not in clients:
            clients[client] = address.new(c["id"], client)
        if path == target and login:
            path, status = login, status if status in (200, 302, 401, 403) and real else 200
        elif path in known:
            status = known[path]
        elif real and status and status < 400:
            if c["kind"] not in ("exploit", "web shell"):
                path = swap.setdefault(path, working[len(swap) % len(working)] if c["kind"] == "scraping" else rng.choice(working))
                status = known[path]
        else:
            status = 404 if method in ("GET", "POST", "HEAD") else 405
        out.append((at, clients[client], ua, method, path, status))
    return out


def window(site, part):
    first, days = SITES[site][1][part]
    first = datetime.fromisoformat(first)
    return first, first + timedelta(days=HISTORY), first + timedelta(days=days)


def label_normal(con):
    # The written rule for scanners already in the site's own log. Same labels for every method.
    con.execute("CREATE OR REPLACE TEMP TABLE worked AS SELECT DISTINCT path FROM n WHERE status BETWEEN 200 AND 299")
    con.execute("CREATE OR REPLACE TEMP TABLE words (word VARCHAR)")
    con.executemany("INSERT INTO words VALUES (?)", [[w] for w in sorted({*restricted(), *OWN_PROBES})])
    con.execute("""CREATE OR REPLACE TEMP TABLE probe_page AS SELECT path FROM (SELECT DISTINCT path FROM n WHERE NOT coalesce(status, 0) BETWEEN 200 AND 299)
        WHERE path NOT IN (SELECT path FROM worked) AND EXISTS (SELECT 1 FROM words WHERE contains(lower(path), word))""")
    con.execute("""CREATE OR REPLACE TEMP TABLE visit AS SELECT rid, client, path, tmpl, status, good_bot, sum(gap) OVER (PARTITION BY client ORDER BY ts, rid) AS burst
        FROM (SELECT *, (ts - lag(ts) OVER (PARTITION BY client ORDER BY ts, rid) > INTERVAL 30 MINUTE)::INT AS gap FROM n)""")
    con.execute("UPDATE visit SET burst = 0 WHERE burst IS NULL")
    con.execute(f"""CREATE OR REPLACE TEMP TABLE scanner AS SELECT client, burst FROM visit LEFT JOIN (SELECT path, TRUE AS probe FROM probe_page) USING (path) WHERE NOT good_bot GROUP BY ALL
        HAVING (count(*) FILTER (probe) >= 10 AND count(DISTINCT path) FILTER (probe) >= 5)
            OR (count(DISTINCT tmpl) FILTER (status >= 400 AND NOT regexp_matches(path, '{STATIC}')) >= 20 AND avg((status >= 400)::INT) >= 0.5)""")
    con.execute("""CREATE OR REPLACE TEMP TABLE found AS SELECT rid, CASE WHEN s.client IS NOT NULL THEN 'scanner' ELSE 'probe' END AS label
        FROM visit v LEFT JOIN scanner s ON s.client = v.client AND s.burst = v.burst LEFT JOIN probe_page p ON p.path = v.path
        WHERE s.client IS NOT NULL OR (p.path IS NOT NULL AND NOT v.good_bot)""")


EVENT = ("ts", "client", "ua", "method", "path", "status", "label", "ja4")


# How pages were grouped on the day the first part was locked. A newer grouping here would change every locked fingerprint; the scorer groups them again itself.
def grouped(path):
    return f"""array_to_string(list_transform(string_split({path}, '/'), lambda s: CASE
        WHEN regexp_full_match(s, '[0-9]+|[0-9a-fA-F]{{16,}}') THEN '*'
        WHEN NOT contains(s, '.') AND length(regexp_replace(s, '[^0-9]', '', 'g')) >= 4 THEN '*'
        ELSE regexp_replace(s, '^[0-9a-fA-F]{{16,}}\\.', '*.') END), '/')"""


def load_normal(con, site, part, ja4="NULL::VARCHAR"):
    # Fills table n with the site's own log and says which pages work, for planting.
    log, _, _, style = SITES[site]
    first, begin, end = window(site, part)
    log = (DATA / log).as_posix()
    has = {r[0] for r in con.execute(f"DESCRIBE SELECT * FROM '{log}'").fetchall()}
    drop = "EXCLUDE (ja4)" if "ja4" in has else ""
    asn = "" if "asn" in has else ", NULL::BIGINT AS asn"
    con.execute(f"""CREATE OR REPLACE TABLE n AS SELECT * {drop} REPLACE ({grouped('path')} AS tmpl), {ja4} AS ja4{asn}, row_number() OVER (ORDER BY ts, client, path, ua, method, status) AS rid
        FROM '{log}' WHERE ts >= ? AND ts < ?""", [first, end])
    label_normal(con)
    known = dict(con.execute("""SELECT path, mode(status ORDER BY rid) FROM n WHERE rid NOT IN (SELECT rid FROM found) AND NOT good_bot
        GROUP BY 1 HAVING count(DISTINCT client) >= 2 AND avg((status >= 400)::INT) <= 0.2""").fetchall())
    busiest = con.execute("SELECT path FROM n WHERE status = 200 AND NOT good_bot AND method = 'GET' GROUP BY 1 ORDER BY count(*) DESC, path LIMIT 20000").fetchall()
    lands = con.execute("SELECT regexp_extract(client, '[A-Z]+$') FROM n WHERE ts < ? GROUP BY client ORDER BY client LIMIT 5000", [begin]).fetchall() if style == "number" else []
    address = Address(random.Random(f"{SEED}-{part}-{site}"), style, [r[0] for r in lands])
    return known, [p for p, in busiest if known.get(p) == 200][:3000], address


def save_mixed(con, site, part, out, rows):
    # Writes the site's own requests and the planted ones as one log, and returns its facts.
    batch = out / f"{site}.json"
    batch.write_text("\n".join(json.dumps(dict(zip(EVENT, (r[0].isoformat(), *r[1:]), strict=True))) for r in rows), "utf8")
    columns = "{ts: 'TIMESTAMP', client: 'VARCHAR', ua: 'VARCHAR', method: 'VARCHAR', path: 'VARCHAR', status: 'INTEGER', label: 'VARCHAR', ja4: 'VARCHAR'}"
    con.execute(f"CREATE OR REPLACE TABLE planted AS SELECT * FROM read_json('{batch.as_posix()}', format='newline_delimited', columns={columns})")
    batch.unlink()
    target = out / f"{site}.parquet"
    con.execute(f"""COPY (SELECT *, row_number() OVER (ORDER BY ts, client, path, label, ua, method, status) AS rid FROM (SELECT n.* EXCLUDE (rid), found.label FROM n LEFT JOIN found USING (rid)
        UNION ALL BY NAME SELECT * REPLACE ({grouped('path')} AS tmpl) FROM ({store.finish("SELECT * FROM planted", ", label", ja4="ja4")})) ORDER BY rid) TO '{target.as_posix()}' (FORMAT parquet, COMPRESSION zstd)""")
    counts = dict(con.execute(f"""SELECT CASE WHEN label IS NULL THEN 'normal' WHEN label IN ('scanner', 'probe') THEN label ELSE 'attack' END, count(*)
        FROM '{target.as_posix()}' GROUP BY 1""").fetchall())
    first, begin, end = window(site, part)
    print(site, counts, flush=True)
    return {"first": first.isoformat(), "begin": begin.isoformat(), "end": end.isoformat(), "requests": counts, "sha256": hashlib.sha256(target.read_bytes()).hexdigest()}


def fill(part, site, camps):
    out = DATA / "parts" / part
    con = store.connect(memory="7GB", threads=5)
    known, working, address = load_normal(con, site, part)
    _, begin, end = window(site, part)
    if camps:
        view(con)
    every = []
    for c in camps:
        rng = random.Random(f"{SEED}-{part}-{c['id']}")
        rows = plant(c, requests_of(con, c), known, working, SITES[site][2], rng, address)
        length = min(rows[-1][0], (end - begin) / 2)
        start = begin + (end - begin - length) * rng.random()
        rows = [(start + at, *r, c["id"], None) for at, *r in rows if start + at < end]
        c.update(start=start.isoformat(), end=rows[-1][0].isoformat(), planted=len(rows), visitors=len({r[1] for r in rows}))
        every += rows
    return site, camps, save_mixed(con, site, part, out, every)


def side_by_side(work, jobs):
    # One process a site. Each site has its own random draws, so the order they finish in changes nothing.
    with ProcessPoolExecutor(4) as pool:
        return [f.result() for f in [pool.submit(work, *job) for job in jobs]]


def build(part):
    out = DATA / "parts" / part
    out.mkdir(parents=True, exist_ok=True)
    con = store.connect(memory="12GB")
    camps, side = choose(recorded(con), part)
    con.close()
    hosts = [s for s in SITES if part in SITES[s][1] and SITES[s][3] != "none"]
    turn = Counter()
    # Each tool's attacks go round the sites, starting at a different one for each tool.
    start_at = {t: i for i, t in enumerate(sorted({c["tool"] for c in camps}))}
    for i, c in enumerate(camps):
        c["id"] = f"{part}-{i:03d}"
        c["site"] = hosts[(start_at[c["tool"]] + turn[c["tool"]]) % len(hosts)]
        turn[c["tool"]] += 1
    done = side_by_side(fill, [(part, s, [c for c in camps if c["site"] == s]) for s in SITES if part in SITES[s][1]])
    info = {site: facts | {"attacks": len(mine)} for site, mine, facts in done}
    camps = sorted((c for _, mine, _ in done for c in mine), key=lambda c: c["id"])
    keep = ("id", "site", "source", "campaign", "tool", "kind", "kit", "start", "end", "planted", "visitors")
    listing = json.dumps([{k: c[k] for k in keep} for c in camps], indent=1)
    (out / "campaigns.json").write_text(listing, "utf8", newline="\n")
    summary = {"part": part, "seed": SEED, "tools": sorted({c["tool"] for c in camps}), "attacks": len(camps), "sites": info,
               "campaigns_sha256": hashlib.sha256(listing.encode()).hexdigest(), "tools_in_benchmark": len(side), "tools_a_side": dict(sorted(Counter(side.values()).items()))}
    print(json.dumps({k: v for k, v in summary.items() if k not in ("sites", "tools")}))
    return summary


def main(name, make):
    # Tuning parts can be built again and again. A locked part keeps its first fingerprints, whoever builds it.
    from bench import data
    data.ready_to_build(name.removeprefix("stages-"), name.startswith("stages-"))
    if name.endswith("tune"):
        make()
        return
    lock = ROOT / "bench/final" / f"{name}.json"
    if lock.exists() and (DATA / "parts" / name).exists():
        raise SystemExit(f"{lock.name} and its data are both there. A locked part is built once.")
    made = json.loads(json.dumps(make()))
    if not lock.exists():
        lock.parent.mkdir(exist_ok=True)
        lock.write_text(json.dumps(made, indent=1) + "\n", "utf8", newline="\n")
        return
    held = json.loads(lock.read_text("utf8"))
    other = [k for k in ("campaigns_sha256", "sites") if made[k] != held[k]]
    if other:
        raise SystemExit(f"{name} was built, but it isn't the part that was locked: {' and '.join(other)} differ from bench/final/{lock.name}. It can't be scored.")
    print(f"{name} has the same fingerprints as bench/final/{lock.name}.")


if __name__ == "__main__":
    main(sys.argv[1], lambda: build(sys.argv[1]))
