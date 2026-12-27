# Builds the logs with attacks in several stages and attacks from many addresses. 2026-12-27.
# python -m bench.stages tune | final1   (see "Attacks in several stages" in bench/METHOD.md)
import hashlib
import json
import random
import sys
from collections import Counter
from datetime import timedelta

from awaf import store
from bench import parts

SITES = {"tune": ("library", "shop"), "final1": ("shop", "students"), "final2": ("shop", "homepage")}
RECORDED = {"tune": ("aitlds2", "camlds"), "final1": ("mawa", "botsv1"), "final2": ("mawa", "botsv1")}
KEPT = ("fingerprint and name", "fingerprint", "name", "network", "pages", "nothing")
CHAINS, LONERS, REPEATS = 24, 16, {"many addresses": 3, "slow": 2}
STAGES = {"look": ("scan",), "guess": ("password guessing",), "use": ("exploit", "web shell")}
COMMON = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.0.0 Safari/537.36"
STOCK = ("python-requests/2.31.0", "curl/8.5.0", "Go-http-client/1.1", "Wget/1.21.4", "Python-urllib/3.12")
USED = ("/upload.php", "/admin/export", "/admin/users", "/files/shell.php", "/config/backup", "/admin/settings", "/cache/x.php", "/api/users/all")


def fingerprints():
    rows = json.loads((parts.ROOT / "bench/browsers/fingerprints.json").read_text("utf8"))
    stock = {r["ua"]: r["ja4"] for r in rows if r["ua"] in STOCK}
    browser = {word: next(r["ja4"] for r in rows if word in r["ua"]) for word in ("Firefox/", "Edg/", "Version/")}
    browser["Chrome/"] = next(r["ja4"] for r in rows if "Chrome/" in r["ua"] and "Edg/" not in r["ua"])
    return stock, browser


def visitor_print():
    # Normal visitors get the fingerprint we recorded for their browser or script library. Crawlers and the rest get none.
    stock, browser = fingerprints()
    whens = ["WHEN regexp_matches(ua, '(?i)bot|spider|crawl') THEN NULL"]
    whens += [f"WHEN ua LIKE '{ua.split('/')[0]}/%' THEN '{ja4}'" for ua, ja4 in stock.items()]
    whens += [f"WHEN ua LIKE '%{word}%' THEN '{browser[ja4]}'" for word, ja4 in (("Firefox/", "Firefox/"), ("Edg/", "Edg/"), ("Chrome/", "Chrome/"), ("Safari/", "Version/"))]
    return f"CASE {' '.join(whens)} END"


def rare(con, part):
    # Fingerprints seen on real attacks. Tuning gets every second one, the locked parts the others.
    table = (parts.DATA / "ja4/ua_ja4.parquet").as_posix()
    every = [r[0] for r in con.execute(f"SELECT DISTINCT ja4 FROM '{table}' WHERE source = 'finch' AND ja4 LIKE 't%' ORDER BY 1").fetchall()]
    known = {j for d in fingerprints() for j in d.values()}
    every = [j for j in every if j not in known]
    return {"tune": every[0::2], "final1": every[1::4], "final2": every[3::4]}[part]


def recorded(con, part):
    # A recorded attack as its three stages: looking around, guessing passwords, using what was found.
    files = [(parts.DATA / "attacks" / s / "campaigns.parquet").as_posix() for s in RECORDED[part]]
    con.execute(f"CREATE OR REPLACE VIEW staged AS SELECT * FROM read_parquet({files}, union_by_name=true)")
    out, count = [], Counter()
    for source, campaign in con.execute("SELECT DISTINCT source, campaign FROM staged ORDER BY 1, 2").fetchall():
        stages = []
        for stage, kinds in STAGES.items():
            rows = con.execute("""SELECT ts, client, coalesce(ua, '-'), method, path, status FROM staged
                WHERE source = ? AND campaign = ? AND list_contains(?, kind) ORDER BY ts LIMIT 8000""", [source, campaign, list(kinds)]).fetchall()
            if rows:
                stages.append((stage, rows))
        # Repeats of one source follow the same plan, so three of each are enough.
        if len(stages) > 1 and count[source] < 3:
            count[source] += 1
            out.append((source, campaign, stages))
    return out


def planned(con, part):
    plan = []
    for source, campaign, stages in recorded(con, part):
        same = {"source": source, "campaign": campaign, "stages": stages}
        plan += [{"what": "recorded", "kept": "everything", **same}, {"what": "moved apart", "kept": KEPT[len(plan) // 2 % 5], **same}]
    plan += [{"what": "generated", "source": "generated", "campaign": f"chain-{i}", "kept": KEPT[i % 6]} for i in range(CHAINS)]
    plan += [{"what": "unrelated", "source": "generated", "campaign": f"loner-{i}", "kept": "nothing"} for i in range(LONERS)]
    for shape, repeats in REPEATS.items():
        for turn in range(repeats):
            for kind in ("password guessing", "scraping"):
                for name in ("script library", "rare browser", "common browser"):
                    plan.append({"what": shape, "source": "generated", "campaign": f"{shape}, {kind}, {name}, {turn + 1}", "kind": kind, "name": name, "kept": "everything"})
    camps, _ = parts.choose(parts.recorded(con), part)
    looks = [parts.requests_of(con, c)[:4000] for c in camps if c["kind"] == "scan" and c["n"] >= 40]
    pool, rng = rare(con, part), random.Random(f"{parts.SEED}-stages-{part}")
    rng.shuffle(pool)
    rng.shuffle(looks)
    for i, p in enumerate(plan):
        p |= {"id": f"{part}-{i:02d}", "site": SITES[part][i % len(SITES[part])], "rare": pool[i % len(pool)], "look": looks[i % len(looks)]}
    return plan


def crowd(rng, n, nets):
    lands = [f"10.{i}" for i in range(nets)]
    return [f"{rng.choice(lands)}.{i // 250}.{i % 250}" for i in range(n)]


def guesses(rng, ua, n, seconds, clients, login):
    ats = sorted(rng.uniform(0, seconds) for _ in range(n))
    return [(timedelta(seconds=a), rng.choice(clients), ua, "POST", login, 302 if rng.random() < 0.01 else 200) for a in ats]


def using(rng, ua, clients, known_page):
    out, at, pages = [], 0.0, [*rng.sample(USED, 3), known_page]
    for _ in range(rng.randint(6, 40)):
        at += rng.uniform(2, 90)
        out.append((timedelta(seconds=at), rng.choice(clients), ua, rng.choice(("GET", "POST")), rng.choice(pages), 200))
    return out


def one_stage(p, rng, login, working, own):
    # Password guessing or scraping from one address or many, for minutes or for days.
    stock, browser = fingerprints()
    version = rng.randint(60, 140)
    name = {"script library": rng.choice(STOCK), "rare browser": own, "common browser": COMMON.format(version)}[p["name"]]
    ja4 = {"script library": stock.get(name), "rare browser": p["rare"], "common browser": browser["Chrome/"]}[p["name"]]
    if p["what"] == "slow":
        many, n, hours = rng.choice((1, 6)), rng.choice((400, 800)), rng.choice((48, 96))
    else:
        many, n, hours = rng.choice((40, 400)), rng.choice((600, 1500, 4000)), rng.choice((0.5, 2, 4))
    events = guesses(rng, name, n, hours * 3600, crowd(rng, many, max(1, many // 20)), login)
    if p["kind"] == "scraping":
        events = [(a, c, u, "GET", page, 200) for (a, c, u, *_), page in zip(events, rng.choices(working, k=n), strict=True)]
    return [(p["kind"], 0.0, events, ja4)]


def from_recording(p, rng, own):
    # As it was recorded, or with new addresses and hours between the stages.
    stock, _ = fingerprints()
    version, zero, out, at = rng.randint(60, 140), p["stages"][0][1][0][0], [], 0.0
    names = {"look": own, "guess": COMMON.format(version), "use": COMMON.format(version + 3)}
    for stage, rows in p["stages"]:
        base = rows[0][0]
        if p["what"] == "recorded":
            out.append((stage, (base - zero).total_seconds(), [(r[0] - base, *r[1:]) for r in rows], p["rare"]))
            continue
        name = own if "name" in p["kept"] else names[stage]
        moved = [(ts - base, client if p["kept"] == "network" else f"{stage}-{client}", name, *rest) for ts, client, _, *rest in rows]
        out.append((stage, at, moved, p["rare"] if "fingerprint" in p["kept"] else stock[STOCK[len(out) % 5]]))
        at += moved[-1][0].total_seconds() + rng.uniform(2, 40) * 3600
    return out


def generated(p, rng, login, own):
    # What the attacker keeps between stages is the only thing the stages share.
    stock, browser = fingerprints()
    many, nets, version, at, out = rng.choice((1, 3, 12, 60)), rng.choice((1, 2, 4)), rng.randint(60, 140), 0.0, []
    names = (rng.choice(STOCK), COMMON.format(version), COMMON.format(version + 7))
    shared = rng.sample([e[4] for e in p["look"]], min(8, len(p["look"])))
    for j, stage in enumerate(("look", "guess", "use") if p["what"] == "generated" else (rng.choice(("look", "guess")),)):
        name = own if "name" in p["kept"] else rng.choice(STOCK) if p["what"] == "unrelated" else names[j]
        people = crowd(rng, min(many, 3) if stage == "use" else many, nets)
        if p["kept"] != "network":
            people = [f"{10 + j}{c[2:]}" for c in people]
        if stage == "look":
            events = [(a, people[k % len(people)], name, m, path, None) for k, (a, _, _, m, path, _) in enumerate(p["look"])]
        elif stage == "guess":
            events = guesses(rng, name, rng.choice((60, 300, 1200)), rng.choice((900, 3600, 7200)), people, login)
        else:
            events = using(rng, name, people, login)
        if p["kept"] == "pages" and stage != "look":
            step = events[-1][0] / len(shared)
            events = sorted(events + [(step * k, people[k % len(people)], name, "GET", path, None) for k, path in enumerate(shared)], key=lambda e: e[0])
        out.append((stage, at, events, p["rare"] if "fingerprint" in p["kept"] else stock.get(name, browser["Chrome/"])))
        at += events[-1][0].total_seconds() + rng.uniform(2, 40) * 3600
    return out


def place(events, owner, address, known):
    clients, out = {}, []
    for at, client, ua, method, path, status in events:
        if client not in clients:
            clients[client] = address.new(owner, client)
        out.append((at, clients[client], ua, method, path, status or known.get(path) or (404 if method in ("GET", "POST", "HEAD") else 405)))
    return out


def fill(part, site, plan):
    con = store.connect(memory="7GB", threads=5)
    known, working, address = parts.load_normal(con, site, part, visitor_print())
    _, begin, end = parts.window(site, part)
    login, span, every, listing = parts.SITES[site][2], (end - begin).total_seconds(), [], []
    for p in plan:
        rng = random.Random(f"{parts.SEED}-stages-{p['id']}")
        own = f"Mozilla/5.0 (compatible; {rng.choice(('Orbit', 'Quartz', 'Delta', 'Heron', 'Tarn'))}{rng.randint(10, 99)}/{rng.randint(1, 9)}.{rng.randint(0, 9)})"
        made = one_stage(p, rng, login, working, own) if "name" in p else from_recording(p, rng, own) if "stages" in p else generated(p, rng, login, own)
        length = max(gap + events[-1][0].total_seconds() for _, gap, events, _ in made)
        start = begin + timedelta(seconds=max(0.0, span - length) * rng.random())
        for number, (stage, gap, events, ja4) in enumerate(made):
            label = f"{p['id']}/{number}"
            owner = p["id"] if p["what"] == "recorded" or p["kept"] == "network" else label
            if p["source"] == "generated":
                rows = place(events, owner, address, known)
            else:
                kind = {"look": "scan", "guess": "password guessing", "use": "web shell"}[stage]
                rows = parts.plant({"id": owner, "source": p["source"], "kind": kind}, events, known, working, login, rng, address)
            rows = [(start + timedelta(seconds=gap) + at, *r, label, ja4) for at, *r in rows]
            rows = [r for r in rows if r[0] < end]
            if rows:
                every += rows
                facts = {k: p[k] for k in ("site", "what", "kept", "source", "campaign")}
                listing.append({"id": label, "chain": p["id"], **facts, "stage": stage, "start": rows[0][0].isoformat(), "end": rows[-1][0].isoformat(),
                                "planted": len(rows), "visitors": len({r[1] for r in rows})})
    return site, listing, parts.save_mixed(con, site, part, parts.DATA / "parts" / f"stages-{part}", every)


def build(part):
    out = parts.DATA / "parts" / f"stages-{part}"
    out.mkdir(parents=True, exist_ok=True)
    con = store.connect(memory="12GB")
    plan = planned(con, part)
    con.close()
    done = parts.side_by_side(fill, [(part, site, [p for p in plan if p["site"] == site]) for site in SITES[part]])
    text = json.dumps(sorted((row for _, listing, _ in done for row in listing), key=lambda r: r["id"]), indent=1)
    (out / "campaigns.json").write_text(text, "utf8", newline="\n")
    summary = {"part": f"stages-{part}", "seed": parts.SEED, "sites": {site: facts for site, _, facts in done},
               "campaigns_sha256": hashlib.sha256(text.encode()).hexdigest(), "attacks": dict(Counter(p["what"] for p in plan))}
    print(json.dumps({k: v for k, v in summary.items() if k != "sites"}))
    return summary


if __name__ == "__main__":
    parts.main(f"stages-{sys.argv[1]}", lambda: build(sys.argv[1]))
