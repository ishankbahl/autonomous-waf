# Scores our tool and the simple methods on one part of the benchmark (2026-12-27)
import argparse
import hashlib
import json
import pathlib
import time
from datetime import datetime, timedelta

from awaf import detect, model, store
from awaf import run as runner
from bench import data, locked, parts, simple
from tools import evidence, prove
from tools.prove import best_simple, difference, missed_marks

HALF = 0.5
COVERS = [*prove.DETECTOR, *prove.SCORER, "bench/final/*.json"]
# In this checkout, so that two versions of the code never use each other's file.
KEPT = parts.ROOT / "data"


def load(part, site, ja4=True, memory="7GB", threads=4):
    con = store.connect(memory=memory, threads=threads)
    con.execute(f"CREATE TABLE mixed AS SELECT * REPLACE ({store.template_sql('path')} AS tmpl) FROM '{(parts.DATA / 'parts' / part / site).as_posix()}.parquet' ORDER BY ts")
    # The tool only ever sees this view, which has no labels.
    con.execute("CREATE VIEW events AS SELECT * EXCLUDE (label)" + ("" if ja4 else " REPLACE (NULL::VARCHAR AS ja4)") + " FROM mixed")
    return con


def ident(flag):
    return flag.window, tuple(sorted((k, str(v)) for k, v in flag.keys.items()))


def origin(con, flag):
    """What a burst really was: the attack, scanner or normal traffic that at least half of its requests belong to."""
    cond, vals = flag.sql() if hasattr(flag, "sql") else detect.where(flag.keys)
    since = getattr(flag, "since", None) or flag.window
    rows = con.execute(f"SELECT label, count(*) FROM mixed WHERE ts >= ? AND ts < ? AND NOT good_bot AND {cond} GROUP BY 1",
                       [since, flag.window + timedelta(minutes=10), *vals]).fetchall()
    total = sum(n for _, n in rows)
    real = sum(n for label, n in rows if label in ("scanner", "probe"))
    label, n = max(((label, n) for label, n in rows if label not in (None, "scanner", "probe")), key=lambda x: x[1], default=(None, 0))
    return label if n and n >= HALF * total else "scanner" if real and real >= HALF * total else None


def counted(limit):
    """The requests in a rate limit's scope, each with the count the limit compares, held as long as a simple limit's is."""
    cond, vals = limit.sql()
    return f"""SELECT label, good_bot, ts, rid, client, {simple.held('sent')} AS n FROM (
        SELECT label, good_bot, ts, rid, client, {simple.within(f'{int(limit.minutes)} MINUTE')} AS sent FROM mixed WHERE {cond})""", vals


def matched(con, alert):
    """How many requests of each attack the suggested rule counts, or the suggested rate limit stops."""
    if alert.rule:
        cond, vals = alert.rule.sql()
        return dict(con.execute(f"SELECT label, count(*) FROM mixed WHERE {simple.ATTACK} AND {cond} GROUP BY 1", vals).fetchall())
    rows, vals = counted(alert.limit)
    return dict(con.execute(f"SELECT label, sum(k) FROM (SELECT label, client, count(*) AS k, max(n) AS most FROM ({rows}) WHERE {simple.ATTACK} GROUP BY 1, 2) WHERE most > ? GROUP BY 1",
                            [*vals, alert.limit.most]).fetchall())


def collect(con, alert):
    """Notes every request a suggestion would have hit from the moment it was made."""
    if alert.rule:
        cond, vals = alert.rule.sql()
        con.execute(f"INSERT INTO hits SELECT rid, label, good_bot FROM mixed WHERE ts >= ? AND {cond}", [alert.at, *vals])
    else:
        rows, vals = counted(alert.limit)
        con.execute(f"INSERT INTO hits SELECT rid, label, good_bot FROM ({rows}) WHERE ts >= ? AND n > ?", [*vals, alert.at, alert.limit.most])


def no_name_list(advice):
    """Refuses only the rule made from the OWASP name list."""
    return not getattr(advice, "listed", ())


def ours(part, site, camps, ja4, params, names=True):
    """Runs the tool over one site with the AI off and labels every alert it makes."""
    began = time.time()
    _, begin, end = parts.window(site, part.removeprefix("stages-"))
    con = load(part, site, ja4)
    alerts = runner.run(con, begin, (end - begin).days, params, fits=None if names else no_name_list)
    size = {c["id"]: c["planted"] for c in camps}
    start = {c["id"]: datetime.fromisoformat(str(c["start"])) for c in camps}
    con.execute("CREATE TEMP TABLE hits (rid BIGINT, label VARCHAR, good_bot BOOLEAN)")
    seen, rows, done = {}, [], {}
    for a in alerts:
        flags = [a.flag, *getattr(a, "stages", [])]
        for f in flags:
            if ident(f) not in seen:
                seen[ident(f)] = origin(con, f)
        got = {}
        if a.rule or getattr(a, "limit", None):
            key = str((a.rule or a.limit).sql()) + ("" if a.rule else f"{a.limit.minutes} {a.limit.most}")
            if key not in done:
                done[key] = matched(con, a)
                collect(con, a)
            # An older rule still counts, but a rule made for something else after the attack began does not.
            chain = (seen[ident(a.flag)] or "").split("/")[0]
            got = {x: n for x, n in done[key].items() if x.split("/")[0] == chain or a.at <= start[x]}
        rows.append({"at": str(a.at), "kind": a.flag.kind, "keys": {k: str(v) for k, v in a.flag.keys.items()}, "n": a.flag.n, "score": round(a.flag.score, 2), "facts": a.flag.facts,
                     "first": round(model.first(a.flag), 3), "ids": [str(ident(f)) for f in flags], "origins": [seen[ident(f)] for f in flags],
                     "rule": a.rule.as_dict() if a.rule else None, "limit": str(a.limit) if getattr(a, "limit", None) else None, "covers": got, "small": getattr(a, "small", False)})
    told = [r["origins"][0] for r in rows if not r["small"]]
    normal, bots = con.execute("SELECT count(*) FILTER (NOT good_bot), count(*) FILTER (good_bot) FROM mixed WHERE label IS NULL AND ts >= ? AND ts < ?", [begin, end]).fetchone()
    hit, bots_hit = con.execute("SELECT count(DISTINCT rid) FILTER (NOT good_bot), count(DISTINCT rid) FILTER (good_bot) FROM hits WHERE label IS NULL").fetchone()
    stopped = dict(con.execute(f"SELECT label, count(DISTINCT rid) FROM hits WHERE {simple.ATTACK} GROUP BY 1").fetchall())
    caught = sorted({x for r in rows for x, n in r["covers"].items() if n >= HALF * size[x]})
    return {"site": site, "days": (end - begin).days, "requests": normal, "hit": hit, "bots": bots, "bots_hit": bots_hit, "alerts": rows, "caught": caught,
            "alerted": sorted(set(told) & set(size)), "stopped": {x: stopped.get(x, 0) / n for x, n in size.items()},
            "false_alarms": told.count(None), "scanner_alerts": told.count("scanner"), "small": len(rows) - len(told), "small_normal": sum(r["small"] and r["origins"][0] is None for r in rows),
            "seconds": round(time.time() - began)}


def rivals(part, sites, fresh=False):
    """The simple methods on this part. The tuning part keeps them on disk, so that tuning our side does not run them again."""
    settings = json.loads(simple.SETTINGS.read_text(encoding="utf-8"))
    kept = KEPT / f"simple-{part}.json"
    stamp = hashlib.sha256(evidence.code_hash(prove.SCORER).encode() + (parts.DATA / "parts" / part / "campaigns.json").read_bytes()).hexdigest()
    if fresh or not kept.exists() or json.loads(kept.read_text(encoding="utf-8"))["stamp"] != stamp:
        found = dict(parts.side_by_side(simple.one_site, [(part, s, settings) for s in sites]))
        if fresh:
            return found
        KEPT.mkdir(exist_ok=True)
        kept.write_text(json.dumps({"stamp": stamp, "sites": found}), encoding="utf-8")
    return json.loads(kept.read_text(encoding="utf-8"))["sites"]


def camps_of(part):
    return json.loads((parts.DATA / "parts" / part / "campaigns.json").read_text(encoding="utf-8"))


def run_ours(part, sites, ja4, params, names=True):
    camps = camps_of(part)
    return parts.side_by_side(ours, [(part, s, [c for c in camps if c["site"] == s], ja4, params, names) for s in sites])


def tool_rows(camps, mine, theirs):
    """One row for each tool, one for each tool on each site, and how many attacks only one side caught."""
    caught = {x for m in mine for x in m["caught"]}
    some = next(iter(theirs.values()))

    def got(kind, what):
        return {n: [s[kind][n][what] for s in theirs.values()] for n in some[kind]}
    by_simple = {n: set().union(*sites) for n, sites in got("methods", "caught").items()}
    beside = {n: set().union(*sites) for n, sites in got("beside", "caught").items()}
    live = {"ours": [m["stopped"] for m in mine], **got("methods", "stopped"), **got("beside", "stopped")}
    live = {n: {x: share for site in sites for x, share in site.items()} for n, sites in live.items()}

    def rows(key):
        held = {}
        for c in camps:
            held.setdefault(key(c), []).append(c)

        def share(cs, found):
            return sum(c["id"] in found for c in cs) / len(cs)
        return [{"site": ", ".join(sorted({c["site"] for c in cs})), "tool": cs[0]["tool"], "kind": ", ".join(sorted({c["kind"] for c in cs})), "attacks": len(cs),
                 "ours": share(cs, caught), "simple": {n: share(cs, x) for n, x in by_simple.items()}, "beside": {n: share(cs, x) for n, x in beside.items()},
                 "stopped": {n: round(sum(x.get(c["id"], 0) for c in cs) / len(cs), 4) for n, x in live.items()}}
                for _, cs in sorted(held.items())]
    any_simple = set().union(*by_simple.values())
    return rows(lambda c: (c["tool"],)), rows(lambda c: (c["tool"], c["site"])), {"ours only": len(caught - any_simple), "simple only": len(any_simple - caught), "both": len(caught & any_simple),
                                                                                   "neither": len(camps) - len(caught | any_simple)}


def in_chains(camps):
    """The stages of each attack, and those of the attacks that have more than one."""
    chains = {}
    for c in camps:
        chains.setdefault(c["chain"], []).append(c)
    return chains, {k: cs for k, cs in chains.items() if len(cs) > 1}


def covered(camps, caught, covers):
    """The stage lines that need no alert, so awaf and a simple method are counted by the same code. `covers` has, for each rule, how many requests of each stage it covers."""
    size = {c["id"]: c["planted"] for c in camps}
    _, many = in_chains(camps)
    ruled = {k for k, cs in many.items() if any(sum(r.get(c["id"], 0) for c in cs) >= HALF * sum(size[c["id"]] for c in cs) for r in covers)}
    marked = {k: cs for k, cs in many.items() if cs[0]["kept"] in ("everything", "fingerprint and name", "fingerprint", "name")}
    two = {k for k, cs in marked.items() if any(sum(r.get(c["id"], 0) >= HALF * size[c["id"]] for c in cs) >= 2 for r in covers)}

    def share(ids):
        return {"count": sum(x in caught for x in ids), "of": len(ids)}
    found = (share([c["id"] for c in camps if c["what"] == "many addresses"]), share([c["id"] for c in camps if c["what"] == "slow"]), share([c["id"] for cs in many.values() for c in cs]),
             {"count": len(ruled), "of": len(many)}, {"count": len(two), "of": len(marked)})
    return dict(zip(prove.WITHOUT_ALERTS, found, strict=True))


def ours_covered(camps, mine):
    return covered(camps, {x for m in mine for x in m["caught"]}, [r["covers"] for m in mine for r in m["alerts"]])


def stage_lines(camps, mine):
    """The lines about attacks in several stages. Each is (count, of) against a mark set before any tuning."""
    chains, many = in_chains(camps)
    alerts = [r for m in mine for r in m["alerts"]]
    found = {o for r in alerts for o in r["origins"] if o}
    same = ours_covered(camps, mine)
    # Alerts that share a stage belong to one incident.
    incidents = []
    for m in mine:
        groups = []
        for r in m["alerts"]:
            members = dict(zip(r["ids"], r["origins"], strict=True))
            for g in [g for g in groups if g.keys() & members.keys()]:
                members |= g
                groups.remove(g)
            groups.append(members)
        incidents += groups
    joined = lost = links = wrong = scanners = 0
    for g in incidents:
        kinds = [(o or f"normal {i}").split("/")[0] for i, o in enumerate(g.values())]
        most = max(set(kinds), key=lambda k: (kinds.count(k), k != "scanner"))
        if most == "scanner" and set(kinds) == {"scanner"}:
            scanners += len(kinds) - 1
            continue
        links += len(kinds) - 1
        wrong += len(kinds) - kinds.count(most)
    traced = {k: cs for k, cs in many.items() if cs[0]["kept"] != "nothing"}
    for k, cs in traced.items():
        best = max((len({o for o in g.values() if o and o.split("/")[0] == k}) for g in incidents), default=0)
        joined += max(best - 1, 0)
        lost += len(cs) - 1
    stages = [c["id"] for cs in many.values() for c in cs]
    lines = {
        "spread-out attacks caught": same["spread-out attacks caught"],
        "stages found": {"count": sum(x in found for x in stages), "of": len(stages)},
        "stages joined": {"count": joined, "of": lost},
        "wrongly joined": {"count": wrong, "of": links},
        "multi-stage attacks with a safe rule": same["multi-stage attacks with a safe rule"],
        "one rule for two or more stages": same["one rule for two or more stages"],
    }
    recorded = [c["id"] for c in camps if c["what"] in ("recorded", "moved apart")]
    others = {"slow attacks caught": same["slow attacks caught"], "links between the log's own scanners": {"count": scanners, "of": scanners},
              "stages of recorded attacks found": {"count": sum(x in found for x in recorded), "of": len(recorded)}}
    for kept in sorted({cs[0]["kept"] for cs in many.values()}):
        ks = {k for k, cs in many.items() if cs[0]["kept"] == kept}
        whole = sum(any({c["id"] for c in chains[k]} <= {o for o in g.values() if o} for g in incidents) for k in ks)
        others[f"whole attack in one incident, kept {kept}"] = {"count": whole, "of": len(ks)}
    return lines, others


def spread_out(camps, mine):
    caught = {x for m in mine for x in m["caught"]}
    ids = [c["id"] for c in camps if c["visitors"] >= 10]
    return {"count": sum(x in caught for x in ids), "of": len(ids)}


def site_rows(mine):
    keep = ("site", "requests", "hit", "days", "false_alarms", "scanner_alerts", "small", "small_normal", "bots", "bots_hit")
    return [{k: m[k] for k in keep} for m in mine]


def hits(theirs, kind):
    return {s: {n: x["hit"] for n, x in found[kind].items()} for s, found in theirs.items()}


def slowest(mine):
    return max(m["seconds"] for m in mine)


def measure(part, params=None, fresh=False):
    sites = [s for s in parts.SITES if part in parts.SITES[s][1]]
    camps, theirs = camps_of(part), rivals(part, sites, fresh)
    mine = run_ours(part, sites, False, params)
    rows, per_site, beyond = tool_rows(camps, mine, theirs)
    off = run_ours(part, sites, False, params, names=False)
    off_rows, _, off_beyond = tool_rows(camps, off, theirs)
    without = {"tools": [{"tool": r["tool"], "ours": r["ours"], "stopped": r["stopped"]["ours"]} for r in off_rows], "sites": site_rows(off), "beyond": off_beyond}
    return {"tools": rows, "per_site": per_site, "sites": site_rows(mine), "best_simple": best_simple(rows)[0], "simple_hits": hits(theirs, "methods"), "beside_hits": hits(theirs, "beside"),
            "beyond": beyond, "recorded_from_many_addresses": spread_out(camps, mine), "without_name_list": without}, mine


def measure_stages(part, ja4, params=None):
    name = f"stages-{part}"
    camps = camps_of(name)
    mine = run_ours(name, sorted({c["site"] for c in camps}), ja4, params)
    lines, others = stage_lines(camps, mine)
    end = "_with_fingerprints" if ja4 else ""
    return {f"stages{end}": lines, f"stages_other{end}": others, f"stages_sites{end}": site_rows(mine), f"stages_same_yardstick{end}": ours_covered(camps, mine)}, mine


def measure_simple_stages(part, fresh=False):
    """Every simple method on the attacks in several stages. A line that needs an alert is None, because a simple method makes none."""
    name = f"stages-{part}"
    camps = camps_of(name)
    theirs = rivals(name, sorted({c["site"] for c in camps}), fresh)
    lines = {}
    for method in next(iter(theirs.values()))["methods"]:
        got = [s["methods"][method] for s in theirs.values()]
        lines[method] = covered(camps, {x for g in got for x in g["caught"]}, [g["safe"] for g in got]) | dict.fromkeys(prove.NEED_ALERTS)
    return {"stages_simple": lines, "stages_simple_hits": hits(theirs, "methods")}


def site_line(s):
    every = s["false_alarms"] + s["small_normal"]
    return (f"  {s['site']:9} normal hit {s['hit']:6} of {s['requests']:9} = {s['hit'] / s['requests']:.4%}, false alarms {s['false_alarms'] / s['days']:.2f} a day ({every / s['days']:.2f} with the listed ones), "
            f"alerts about the log's own scanners {s['scanner_alerts'] / s['days']:.2f} a day, known search engines hit {s['bots_hit']} of {s['bots']}")


def show(found):
    rows, best, means = found["tools"], *best_simple(found["tools"])
    gap, low, high = difference(rows, best)
    print(f"tools {len(rows)}: ours {sum(r['ours'] for r in rows) / len(rows):.3f}, best simple {means[best]:.3f} ({best}), difference {gap:+.3f} ({low:+.3f} to {high:+.3f})")
    print("  beside it since 2026-12-27, held against no mark:", ", ".join(f"{n} {sum(r['beside'][n] for r in rows) / len(rows):.3f}" for n in rows[0]["beside"]))
    print("  requests stopped from the moment it reacts, each tool once:", ", ".join(f"{n} {sum(r['stopped'][n] for r in rows) / len(rows):.3f}" for n in ("ours", best, *rows[0]["beside"])))
    print("  attacks caught by", found["beyond"], "| recorded attacks from 10 or more addresses", found["recorded_from_many_addresses"])
    for s in found["sites"]:
        print(site_line(s))
        print(f"  {'':9} normal hit by", ", ".join(f"{n} {hit:.4%}" for n, hit in [(best, found["simple_hits"][s["site"]][best]), *found["beside_hits"][s["site"]].items()]))
    off = prove.without_list(found)
    gap, low, high = difference(off, best)
    print("awaf without its rule from the OWASP name list, added 2026-12-27, held against no mark")
    print(f"  tools caught {sum(r['ours'] for r in off) / len(off):.3f}, difference {gap:+.3f} ({low:+.3f} to {high:+.3f}) to the same simple method, "
          f"requests stopped from the moment it reacts {sum(r['stopped'] for r in found['without_name_list']['tools']) / len(off):.3f}")
    print("  attacks caught by", found["without_name_list"]["beyond"])
    for s in found["without_name_list"]["sites"]:
        print(site_line(s))


def show_stages(found):
    for end, words in (("", "without fingerprints, which is what the marks are held against"), ("_with_fingerprints", "with fingerprints")):
        if f"stages{end}" in found:
            print("stages", words)
            for k, v in (found[f"stages{end}"] | found[f"stages_other{end}"]).items():
                print(f"  {k:62} {v['count']:3} of {v['of']}")
            for s in found[f"stages_sites{end}"]:
                print(site_line(s))


def show_simple_stages(found):
    print("the eleven simple methods on attacks in several stages, added 2026-12-27, held against no mark")
    print(f"  {'':68}", *(f"{n[:21]:21}" for n in prove.WITHOUT_ALERTS), "normal hit", sep=" | ")
    ours = {f"awaf {words}": found[f"stages_same_yardstick{end}"] for end, words in (("", "without fingerprints"), ("_with_fingerprints", "with fingerprints"))}
    for name, lines in (ours | found["stages_simple"]).items():
        hit = ", ".join(f"{site} {x[name]:.4%}" for site, x in found["stages_simple_hits"].items()) if name not in ours else "see above"
        print(f"  {name:68}", *(f"{prove.of(lines[n]):21}" for n in prove.WITHOUT_ALERTS), hit, sep=" | ")
    print(f"  {', '.join(prove.NEED_ALERTS)}: not measured for a simple method, because it makes no alerts")


def score_locked(part, idea):
    """Scores a locked part whole. Nothing about it is shown before the record of this try is on disk."""
    for name in (part, f"stages-{part}"):
        data.ready_to_score(name)
    held = locked.begin(part, idea)
    result = measure(part, fresh=True)[0]
    for ja4 in (False, True):
        result |= measure_stages(part, ja4)[0]
    result |= measure_simple_stages(part, fresh=True)
    lock = json.loads((locked.LOCKS / f"{part}.json").read_text(encoding="utf-8"))
    result |= {"part": part, "idea": idea, "tools_in_benchmark": lock["tools_in_benchmark"]}
    missed, _ = missed_marks(result, result["best_simple"])
    locked.finish(part, held, result, missed)
    evidence.save("detection", COVERS, f'python -m bench.measure {part} --idea "{idea}"', result)
    show(result)
    show_stages(result)
    show_simple_stages(result)
    for m in missed:
        print("missed:", m)


def main(words=None):
    a = argparse.ArgumentParser()
    a.add_argument("part")
    a.add_argument("--idea", help="one line on what is new; needed for a locked part")
    a.add_argument("--only", choices=("tools", "stages"))
    a.add_argument("--keep", help="write every alert to this file, tuning part only")
    a = a.parse_args(words)
    if a.part != "tune":
        if a.only or a.keep or not a.idea:
            raise SystemExit("A locked part is scored whole, with --idea, and its alerts are not shown.")
        score_locked(a.part, a.idea)
        return
    for name in [n for n, skip in ((a.part, "stages"), (f"stages-{a.part}", "tools")) if a.only != skip]:
        data.ready_to_score(name)
    alerts = {}
    if a.only != "stages":
        found, alerts["tools"] = measure(a.part)
        show(found)
        print("  seconds", slowest(alerts["tools"]))
    if a.only != "tools":
        both = measure_simple_stages(a.part)
        for ja4 in (False, True):
            found, mine = measure_stages(a.part, ja4)
            both |= found
            show_stages(found)
            print("  seconds", slowest(mine))
            alerts["stages with fingerprints" if ja4 else "stages"] = mine
        show_simple_stages(both)
    if a.keep:
        pathlib.Path(a.keep).write_text(json.dumps(alerts, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
