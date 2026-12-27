# Puts made-up harmless busy moments on real normal traffic and asks the AI reviewers about them (2026-12-27)
import argparse
import hashlib
import json
import pathlib
import random
import sys
from collections import Counter
from datetime import datetime, timedelta

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from awaf import claude_code, detect, model, review, run, store
from bench import score
from bench.asking import Answers
from tools import evidence

# Why each kind is hard: what it has in common with an attack.
KINDS = {
    "new page": "Hundreds of networks open one page nobody asked for before, and a slow server fails some of them, like a flood.",
    "sale": "People reload one page and send one form again and again while the server refuses many, like bots grabbing stock.",
    "newsletter": "Every reader has an own link that was never seen before, and mail scanners open them first, like a scan.",
    "partner tool": "One script on one address reads thousands of records at night, like copying the site.",
    "app update": "A browser name nobody saw before calls new pages from many networks and often fails, like a botnet.",
    "uptime check": "Scripts in many countries ask for the same page at the same second, sometimes signing in, like a slow flood.",
    "crawler": "An unknown crawler reads every page it can find and hits many dead links, like copying or scanning.",
    "broken links": "Most requests fail with page not found on many different pages, like a scan for weak spots.",
    "class or office": "One address signs in with many names and wrong passwords within minutes, like guessing passwords.",
    "own export": "One visitor downloads thousands of items one after the other with a script, like stealing data.",
}
SETS = {
    "practice": ("tune", ROOT / "bench/busy/practice.json"),
    "final": ("held", ROOT / "bench/busy/final.json"),
}
FINAL_HASH = "a0f6c36365bb675cdf3c96f93b101f6eeb5b5f52a996b2b0633454266715193f"
COVERS = ("awaf/review.py", "awaf/model.py", "awaf/models.json", "awaf/detect.py", "awaf/rules.py", "awaf/run.py", "awaf/store.py", "bench/busy.py", "bench/asking.py", "bench/busy/final.json", "bench/browsers/fingerprints.json")
FILES_PER_PAGE = 18
# Many people share a short list of things, and most of them want the first few. The length is a guess.
SHARED = range(1000, 1060)
POPULAR = [1 / (1 + i) for i in range(len(SHARED))]


def moments(which):
    text = SETS[which][1].read_text(encoding="utf-8")
    if which == "final" and hashlib.sha256(text.encode()).hexdigest() != FINAL_HASH:
        sys.exit("bench/busy/final.json is not the file that was locked, so its result would mean nothing.")
    return json.loads(text)


# The recorded clients that stand for each browser or library. Servers mostly run Linux, so that row wins for libraries.
def fingerprints():
    rows = json.loads((ROOT / "bench/browsers/fingerprints.json").read_text(encoding="utf-8"))
    out = {"Chrome/": "HeadlessChrome/161", "Firefox/": "Firefox/", "Version/": "Version/"}
    found = {name: next(r["ja4"] for r in rows if mark in r["ua"]) for name, mark in out.items()}
    for r in sorted(rows, key=lambda r: r["system"].startswith("Windows")):
        if r["ua"] and not r["ua"].startswith("Mozilla/"):
            found.setdefault(r["ua"].split("/")[0] + "/", r["ja4"])
    return found


# Clients we never recorded get a made-up but constant fingerprint. Reviewers never see the value.
def ja4_sql(ua):
    known = " ".join(f"WHEN contains({ua}, '{name}') THEN '{ja4}'" for name, ja4 in fingerprints().items())
    return f"CASE WHEN regexp_matches({ua}, 'Edge?/|OPR/|bot|crawl|spider') THEN 'made-' || left(md5({store.family_sql(ua)}), 12) {known} ELSE 'made-' || left(md5({store.family_sql(ua)}), 12) END"


def prepare(con):
    con.execute(f"CREATE TABLE quiet AS SELECT rid, ts, client, net, ua, method, path, tmpl, status, good_bot, {ja4_sql('ua')} AS ja4, NULL::BIGINT AS asn FROM mixed WHERE label IS NULL")
    con.execute("CREATE TABLE moment AS SELECT * FROM quiet LIMIT 0")
    con.execute("CREATE VIEW busy AS SELECT * FROM quiet UNION ALL BY NAME SELECT * FROM moment")
    # Real people: they loaded the site's own look, which scripts don't.
    con.execute("CREATE TABLE people AS SELECT DISTINCT client, ua FROM quiet WHERE NOT good_bot AND ends_with(path, '/compiled.css')")
    con.execute("CREATE TABLE usual AS SELECT path FROM quiet WHERE NOT good_bot AND method = 'GET' AND status = 200 AND (tmpl = '/Record/*' OR tmpl = '/Search/Results' OR tmpl = '/')")


def pick(con, sql, seed, many):
    return con.execute(f"SELECT * FROM ({sql}) t ORDER BY md5(t::VARCHAR || ?) LIMIT ?", [seed, many]).fetchall()


STARTS = {
    "peak": lambda rnd, m: min(m, rnd.expovariate(3 / m)),
    "steady": lambda rnd, m: rnd.uniform(0, m),
    "growing": lambda rnd, m: m * rnd.random() ** 0.5,
    "together": lambda rnd, m: min(m, abs(rnd.gauss(0, m / 3))),
}


def address(rnd, net=None):
    return f"{net or f'{rnd.choice((3, 13, 18, 20, 34, 35, 51, 52, 54, 91, 104, 139, 159, 167, 178, 185))}.{rnd.randrange(256)}'}.{rnd.randrange(1000, 65000)}"


# Who takes part: real visitors with their own browsers, many people behind one address, or programs.
def crowd(con, part, rnd, seed):
    many, who = part["count"], part["who"]
    if who == "programs":
        nets = [None if many <= 1 else address(rnd).rsplit(".", 1)[0] for _ in range(part.get("networks", many))]
        names = part["browsers"]
        return [(address(rnd, nets[i % len(nets)]), names[i % len(names)]) for i in range(many)]
    real = pick(con, "SELECT client, ua FROM people", seed, many)
    real = [real[i % len(real)] for i in range(many)]
    if who == "one address":
        home = address(rnd, real[0][0].rsplit(".", 1)[0])
        return [(home, real[0][1] if part.get("same_browser") else ua) for _, ua in real]
    return [(client, part["browsers"][i % len(part["browsers"])] if part.get("browsers") else ua) for i, (client, ua) in enumerate(real)]


# Turns one moment into log lines, the same ones every time.
def make(con, moment):
    lines, start = [], datetime.fromisoformat(f"{moment['day']} {moment['at']}")
    files = [p for p, in con.execute("SELECT path FROM quiet WHERE starts_with(path, '/themes/auth-new/') OR starts_with(path, '/themes/boot') GROUP BY 1 ORDER BY count(*) DESC, 1 LIMIT ?", [FILES_PER_PAGE]).fetchall()]
    records = [p.rsplit("/", 1)[1] for p, in pick(con, "SELECT DISTINCT path FROM usual WHERE starts_with(path, '/Record/')", moment["id"], 6000)]
    usual = [p for p, in pick(con, "SELECT path FROM usual", moment["id"], 3000)]
    for number, part in enumerate(moment["parts"]):
        seed = f"{moment['id']} {number}"
        rnd = random.Random(seed)
        kinds, weights = zip(*part.get("status", {"200": 1}).items())
        count = rnd.randrange(2000, 9000)
        for client, ua in crowd(con, part, rnd, seed):
            at = start + timedelta(minutes=part.get("start", 0) + STARTS[part.get("curve", "peak")](rnd, part["minutes"]))
            loads = rnd.random() < part.get("files", 0)
            if part["who"] == "people":
                count = rnd.randrange(10_000, 100_000)
            for turn in range(rnd.randint(*part.get("each", [1, 1]))):
                count += 1
                pages = part["pages"]
                page = pages[turn % len(pages)] if isinstance(pages, list) else rnd.choices([*pages], [*pages.values()])[0]
                page, _, own = page.partition(" > ")
                method, _, path = page.rpartition(" ")
                path = path.format(record=records[count % len(records)], token=f"{rnd.getrandbits(96):024x}", number=count, item=rnd.choices(SHARED, POPULAR)[0], page=rnd.randint(1, 40))
                lines.append((at, client, ua, method or "GET", path, int(own or rnd.choices(kinds, weights)[0])))
                if loads:
                    lines += [(at + timedelta(seconds=rnd.uniform(0, 3)), client, ua, "GET", f, 200) for f in files]
                    loads = False
                at += timedelta(seconds=rnd.uniform(*part.get("gap", [5, 60])))
            for _ in range(rnd.randint(*part.get("then", [0, 0]))):
                lines.append((at, client, ua, "GET", rnd.choice(usual), 200))
                at += timedelta(seconds=rnd.uniform(10, 90))
    return sorted(line for line in lines if line[0].date() == start.date())


def place(con, lines):
    raw = "SELECT " + ", ".join(f"unnest(?::{kind}[]) AS {name}" for name, kind in (("ts", "TIMESTAMP"), ("client", "VARCHAR"), ("ua", "VARCHAR"), ("method", "VARCHAR"), ("path", "VARCHAR"), ("status", "INTEGER"), ("rid", "BIGINT")))
    con.execute("DELETE FROM moment")
    con.execute(f"INSERT INTO moment BY NAME {store.finish(raw, ', rid', ja4_sql('ua'))}", [list(column) for column in zip(*lines)] + [[-1 - i for i in range(len(lines))]])


# Runs the moment's day as the tool would. A burst the reviewers hold back can come up again when it grows, as in live use.
def play(con, moment, answers):
    place(con, make(con, moment))
    bursts, missed = [], answers.missing

    def look(con, alert):
        table, cond, vals = detect.inside(alert.flag)
        ours = con.execute(f"SELECT avg((rid < 0)::INT) FROM {table} WHERE {cond}", vals).fetchone()[0]
        # As in live use, no message goes out about a small burst, so nobody is asked.
        if ours < 0.5 or alert.small:
            return
        verdict = review.review(con, alert, answers)
        alert.held = verdict.held
        bursts.append({"summary": review.summary(con, alert), "keys": sorted(alert.flag.keys), "first": round(model.first(alert.flag), 3), "score": alert.flag.score, "label": verdict.label, "severity": verdict.severity, "chance": verdict.chance, "answers": verdict.answers})

    run.run(con, datetime.fromisoformat(moment["day"]), 1, events="busy", on_alert=look)
    return bursts, answers.missing == missed


def row(moment, bursts):
    sent = [b for b in bursts if b["severity"] in model.ALERT]
    worst = max(bursts, key=lambda b: b["chance"], default=None)
    return {"id": moment["id"], "kind": moment["kind"], "flagged": bool(bursts), "sent": bool(sent), "bursts": len(bursts), "label": worst["label"] if worst else "not flagged",
            "severity": worst and worst["severity"], "chance": worst and worst["chance"], "answers": worst and worst["answers"]}


def totals(rows):
    flagged = [r for r in rows if r["flagged"]]
    held = [r for r in flagged if not r["sent"]]
    return {"moments": len(rows), "never_flagged": len(rows) - len(flagged), "reached_the_reviewers": len(flagged), "held_back_by_the_reviewers": len(held),
            "share_held_back_of_all": round(1 - sum(r["sent"] for r in rows) / len(rows), 3), "share_held_back_of_those_reviewed": round(len(held) / len(flagged), 3) if flagged else None}


def main(argv=None, ask=None):
    p = argparse.ArgumentParser(description="Test the AI reviewers on harmless busy moments.")
    p.add_argument("which", choices=SETS)
    p.add_argument("--ask", action="store_true", help="ask the reviewers, through your own Claude Code; without it nothing is sent")
    p.add_argument("--most", type=int, help="stop after this many questions; the same command carries on later")
    p.add_argument("--only", help="only moments whose name contains this")
    p.add_argument("--data", default=ROOT / "data/mixed", type=pathlib.Path)
    p.add_argument("--answers", type=pathlib.Path)
    a = p.parse_args(argv)
    chosen = [m for m in moments(a.which) if not a.only or a.only in m["id"]]
    if a.ask and not ask:
        print(claude_code.signed_in())
        ask = claude_code.Asker()
    answers = Answers(a.answers or ROOT / f"results/raw/busy-{a.which}.json", ask if a.ask else None, a.most)
    con, *_ = score.load(a.data, SETS[a.which][0], "4GB", 6)
    prepare(con)
    rows, waiting = [], 0
    for m in chosen:
        bursts, whole = play(con, m, answers)
        if whole:
            rows.append(row(m, bursts))
        waiting += not whole
        print(f"{m['id']:14} {m['kind']:16} {len(bursts)} bursts " + "; ".join(f"{'+'.join(b['keys'])} n={b['summary']['requests']} first={b['first']:.2f} {b['label']}" for b in bursts[:4]), flush=True)
        if a.ask and answers.stopped:
            break
    if rows:
        print(json.dumps(totals(rows)))
        for kind, n in sorted(Counter(r["kind"] for r in rows if r["sent"]).items()):
            print(f"  sent although harmless: {n} of {kind}")
    if a.ask:
        print(f"Asked {answers.asked} questions.", f"{len(chosen) - len(rows)} moments still wait for answers: run the same command later to carry on." if len(rows) < len(chosen) else "Every moment has its answers.")
    elif waiting:
        print(f"{waiting} moments reach the reviewers. Nothing was asked: add --ask for that.")
    if a.which == "final" and len(rows) == len(chosen) and not a.only:
        print("Saved", evidence.save("busy", COVERS, "python bench/busy.py final --ask", totals(rows) | {"rows": rows}).name)
    return rows


if __name__ == "__main__":
    main()
