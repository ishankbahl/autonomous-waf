# Asks today's reviewers about the bursts saved earlier and compares the answers (2026-12-27)
import argparse
import json
import pathlib
import sys
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from awaf import claude_code, model, review
from bench import ai_review
from bench.asking import Answers
from tools import evidence, prove

COVERS = (*prove.REVIEWERS, "bench/old_bursts.py", "bench/ai_review.py", "bench/asking.py")
SAME = ("time_utc", "requests", "different_visitors", "different_networks", "different_pages")


def name(case):
    return (case["part"], case["attack"], *(case["data"][k] for k in SAME))


# Pairs each saved burst with the same burst found again today. One that isn't found again is an error, never a silent gap.
def pair(saved, today):
    again: dict = {}
    for case in today:
        again.setdefault(name(case), []).append(case)
    pairs = [(old, again[name(old)].pop(0) if again.get(name(old)) else None) for old in saved]
    lost = [name(old) for old, new in pairs if new is None]
    if lost:
        raise LookupError(f"{len(lost)} of the {len(saved)} saved bursts are not found again, such as {lost[0]}")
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
    pairs = [(i, old, new) for i, (old, new) in enumerate(pair(saved, ai_review.build(a.data)))]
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
