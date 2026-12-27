# Asks today's reviewers about the bursts saved earlier and compares the answers (2026-12-27)
import argparse
import json
import pathlib
import sys
from collections import Counter
from datetime import datetime, timedelta

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from awaf import claude_code, detect, model, review, run
from bench import ai_review, score
from bench.asking import Answers
from tools import evidence, prove

COVERS = (*prove.REVIEWERS, "bench/old_bursts.py", "bench/score.py", "bench/ai_review.py", "bench/asking.py")
SAME = ("time_utc", "requests", "different_visitors", "different_networks", "different_pages")
# Every mark is off, so each group of requests in the window is counted and none is judged.
EVERY = {"surge": 0, "surge_from": 0, "threshold": -1e9}
# The first detector worked these out, so they stay as they were saved.
STAYS = ("drafted_rule", "most_in_any_10_minutes_last_week", "days_of_history")
CHANGED = " with a trick"


def name(case):
    return (case["part"], case["attack"], *(case["data"][k] for k in SAME))


# Today's texts are cleaned more strictly than the saved ones were.
def cleaned(texts):
    return {k: [t | {"text": review.safe(t["text"])} for t in v] for k, v in texts.items()}


def fits(old, new, texts, own_names):
    seen = new["visitor_text"] | ({} if own_names else {"browser_names": texts["browser_names"]})
    return all(old[k] == new[k] for k in (*SAME, "status_codes")) and seen == texts


# Groups that hold the same requests are one burst, and the one with the saved busiest 10 minutes is closest to what was seen then.
def only_one(old, found):
    if len({rows for rows, _, _ in found}) > 1:
        raise LookupError(f"{name(old)} could be two different bursts")
    return min(found, key=lambda f: f[1])[2]


def rebuild(con, saved, start, days):
    found: dict = {}
    for n in range(days):
        day = start + timedelta(days=n)
        base = detect.build_baseline(con, day, again_from=day if n else None)
        for time in sorted({c["data"]["time_utc"] for c in saved if c["data"]["time_utc"].startswith(f"{day:%A} ")}):
            window = datetime.strptime(f"{day:%Y-%m-%d} {time.split()[1]}", "%Y-%m-%d %H:%M")
            groups = detect.score_range(con, window, window + detect.TEN, base, EVERY)
            for i, case in enumerate(saved):
                old = case["data"]
                for flag in groups if old["time_utc"] == time else ():
                    if [flag.n, *(flag.facts[k] for k in ("clients", "nets", "paths"))] != [old[k] for k in SAME[1:]]:
                        continue
                    new, texts = review.summary(con, run.Alert(window, flag, None, None, base["days"])), cleaned(old["visitor_text"])
                    if not fits(old, new, texts, not case["part"].endswith(CHANGED)):
                        continue
                    table, cond, vals = detect.inside(flag)
                    rows, real = con.execute(f"SELECT bit_xor(hash(rid)), count(l.label) FROM {table} LEFT JOIN labels l USING (rid) WHERE {cond}", vals).fetchone()
                    data = new | {k: old[k] for k in STAYS if k in old} | {"visitor_text": texts}
                    again = {"part": case["part"], "attack": real >= 0.5 * flag.n, "data": data, "first": model.first(flag)}
                    found.setdefault(i, []).append(((window, rows), abs(flag.facts["peak"] - old["most_in_any_10_minutes_last_week"]), again))
    return [only_one(saved[i], found[i]) for i in sorted(found)]


# The traffic is read again, but the detector isn't asked: today's may skip a burst that the first one found.
def again(folder, saved):
    cases = []
    for part in sorted({c["part"].removesuffix(CHANGED) for c in saved}):
        con, start, end, _ = score.load(folder, part, "4GB", 4)
        cases += rebuild(con, [c for c in saved if c["part"].removesuffix(CHANGED) == part], start, (end - start).days)
        con.close()
    return cases


# Pairs each saved burst with the same burst built again today. One that can't be built is an error, never a silent gap.
def pair(saved, today):
    again: dict = {}
    for case in today:
        again.setdefault(name(case), []).append(case)
    pairs = [(old, again[name(old)].pop(0) if again.get(name(old)) else None) for old in saved]
    lost = [name(old) for old, new in pairs if new is None]
    if lost:
        raise LookupError(f"{len(lost)} of the {len(saved)} saved bursts can't be built again, such as {lost[0]}")
    return pairs


def decide(case, answers):
    decided = model.decide(case["first"], answers, case["data"])
    return review.LABELS[decided[1]] if decided else review.NOT_REVIEWED


def compare(pairs, before, ask):
    rows = []
    for i, old, new in pairs:
        now = {}
        for role in review.ROLES:
            try:
                now[role] = ask(role, new["data"])
            except Exception as error:  # noqa: BLE001 - the burst is left for the next run
                print(f"burst {i}: no answer from {role} ({error if isinstance(error, review.NoAnswer) else type(error).__name__})")
                break
        if len(now) < len(review.ROLES):
            if ask.stopped:
                break
            continue
        then = {role: before[f"{i} {role}"] for role in review.ROLES}
        rows.append({"burst": i, "part": old["part"], "attack": old["attack"], "before": decide(new, then), "before_by_plain_vote": ai_review.label(then), "now": decide(new, now), "answers": now})
        print(f"burst {i:3} {'attack' if old['attack'] else 'false alarm':12} before {rows[-1]['before']:14} now {rows[-1]['now']}", flush=True)
    return rows


def totals(rows):
    def normal(which):
        return sum(r["attack"] and r[which] == "likely normal" for r in rows)

    return {"bursts": len(rows), "attacks": sum(r["attack"] for r in rows), "attacks_called_normal": normal("now"), "attacks_called_normal_before": min(normal("before"), normal("before_by_plain_vote")),
            "false_alarms_sent": sum(not r["attack"] and r["now"] == "likely attack" for r in rows), "false_alarms_sent_before": sum(not r["attack"] and r["before"] == "likely attack" for r in rows)}


def main(argv=None, ask=None):
    p = argparse.ArgumentParser(description="Ask today's reviewers about the bursts saved earlier.")
    p.add_argument("--first", type=int, help="only this many bursts, spread over the whole list")
    p.add_argument("--most", type=int, help="stop after this many questions; the same command carries on later")
    p.add_argument("--data", default=ROOT / "data/mixed", type=pathlib.Path)
    p.add_argument("--saved", default=ROOT / "results/raw", type=pathlib.Path, help="the folder with ai-ready.json and ai-answers.json")
    p.add_argument("--answers", default=ROOT / "results/raw/old-bursts.json", type=pathlib.Path)
    a = p.parse_args(argv)
    # Those answers came from somebody's own AI subscription, so they are not in the repository.
    if not all((a.saved / f).exists() for f in ("ai-ready.json", "ai-answers.json")):
        raise SystemExit(f"This compares with answers saved earlier, and {a.saved} has no ai-ready.json and ai-answers.json. bench/ai_review.py makes both, and asks the AI for them.")
    saved, before = (json.loads((a.saved / f).read_text(encoding="utf-8")) for f in ("ai-ready.json", "ai-answers.json"))
    print("Each burst is built again from what was saved: its time, its numbers and its texts. The detector is not asked to find it again.")
    pairs = [(i, old, new) for i, (old, new) in enumerate(pair(saved, again(a.data, saved)))]
    chosen = pairs[::len(pairs) // a.first][:a.first] if a.first else pairs
    if not ask:
        print(claude_code.signed_in())
        ask = claude_code.Asker()
    answers = Answers(a.answers, ask, a.most)
    rows = compare(chosen, before, answers)
    print(json.dumps(totals(rows)), Counter(r["now"] for r in rows))
    print(f"Asked {answers.asked} questions.")
    if len(rows) == len(saved):
        print("Saved", evidence.save("old-bursts", COVERS, "python bench/old_bursts.py", totals(rows) | {"rows": rows}).name)
    return rows


if __name__ == "__main__":
    main()
