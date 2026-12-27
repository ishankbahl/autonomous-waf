# Prints checks A to J from saved evidence, and refuses evidence measured on older code (2026-12-27)
import argparse
import json
import pathlib
import random
import re
import sys
import urllib.error
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import evidence

REPO = "ishankbahl/autonomous-waf"
SYSTEMS = ("Linux, Python 3.12", "Windows, Python 3.12", "Mac, Python 3.12")
DETECTOR = tuple("awaf/" + n for n in ("detect.py", "run.py", "stages.py", "rules.py", "store.py", "model.py", "models.json", "sensitive_names.txt"))
REVIEWERS = ("awaf/review.py", *DETECTOR)
SCORER = tuple("bench/" + n for n in ("measure.py", "locked.py", "simple.py", "simple.json", "marks.json", "parts.py", "stages.py", "attacks.py", "sources/attack_common.py", "browsers/fingerprints.json"))
PROGRAM = ("awaf/*.py", "awaf/*.json", "awaf/*.txt", "awaf/page/*", "awaf/sample/*")

MAX_NORMAL_HIT = 0.0001
MAX_FALSE_ALARMS = 1.0
MIN_TOOLS = 30
MIN_SITES = 3
MIN_PLANTED = 200
MIN_KINDS = 10
MIN_BUSY = 40
MIN_HELD_BACK = 0.9
TRIES_FOR_LIMIT = 5
WITHOUT_ALERTS = ("spread-out attacks caught", "slow attacks caught", "stages caught", "multi-stage attacks with a safe rule", "one rule for two or more stages")
NEED_ALERTS = ("stages found", "stages joined", "wrongly joined")
RUN_DAYS = 30


class NotYet(Exception):
    """What is missing before this check is done."""


def need(ok, why):
    if not ok:
        raise NotYet(why)


def ask(url):
    if not url.startswith("https://api.github.com/"):
        raise ValueError(url)
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "prove"}), timeout=30) as r:  # noqa: S310 - https only, checked above
        return json.load(r)


def github_run(workflow, commit):
    need((evidence.ROOT / ".github" / "workflows" / workflow).exists(), f"there is no {workflow} workflow yet")
    try:
        runs = ask(f"https://api.github.com/repos/{REPO}/actions/workflows/{workflow}/runs?head_sha={commit}&per_page=5")["workflow_runs"]
    except urllib.error.HTTPError as e:
        need(e.code != 404, f"GitHub has not seen {workflow} yet: push the branch first")
        raise
    need(runs, f"no GitHub run of {workflow} for {commit[:7]}")
    run = runs[0]
    need(run["status"] == "completed", f"the GitHub run is still going: {run['html_url']}")
    need(run["conclusion"] == "success", f"the GitHub run ended with {run['conclusion']}: {run['html_url']}")
    notes = {}
    for job in ask(run["jobs_url"] + "?per_page=100")["jobs"]:
        for note in ask(job["check_run_url"] + "/annotations"):
            if note["annotation_level"] == "notice":
                notes[note["title"]] = note["message"]
    return run["html_url"], notes


def difference(rows, method, times=10_000):
    """Ours minus one simple method, each tool counted once, with the range that holds 95% of redraws of the tools."""
    gaps = [r["ours"] - r["simple"][method] for r in rows]
    draw = random.Random(20261227)  # noqa: S311 - a repeatable redraw, not a secret
    means = sorted(sum(draw.choices(gaps, k=len(gaps))) / len(gaps) for _ in range(times))
    return sum(gaps) / len(gaps), means[int(times * 0.025)], means[int(times * 0.975) - 1]


def best_simple(rows):
    """The simple method with the best share of tools caught, and the share of each."""
    means = {m: sum(r["simple"][m] for r in rows) / len(rows) for m in rows[0]["simple"]}
    return max(means, key=means.get), means


def a_tests(_):
    commit = evidence.commit()
    need(not evidence.changed(), f"files changed since the last commit: {', '.join(evidence.changed()[:3])}")
    url, notes = github_run("checks.yml", commit)
    counts = {}
    for system in SYSTEMS:
        note = json.loads(notes.get(f"Tests on {system}", "{}"))
        need(note and not note["failed"] and not note["missing"], f"no full test count for {system}")
        counts[system.split(",")[0]] = f"{note['passed']} passed, {note['skipped']} skipped of {note['tests']}"
    return "DONE", "; ".join(f"{k}: {v}" for k, v in counts.items()) + f". Scans clean. {url}", []


def summed(per_site):
    totals = {}
    for r in per_site:
        totals[r["tool"]] = totals.get(r["tool"], 0) + r["attacks"]
    return totals


def every_alarm(site):
    """False alarms a day, counting small bursts that are only listed and never sent."""
    return (site["false_alarms"] + site["small_normal"]) / site["days"]


def rows_beside(found):
    return list(found["tools"][0]["beside"])


def got_of(line):
    return line["count"] / line["of"] if line["of"] else 0


def of(line):
    return f"{line['count']} of {line['of']}"


def without_list(found):
    """The rows by tool with awaf's score taken from its run without the rule from the name list."""
    off = {r["tool"]: r["ours"] for r in found["without_name_list"]["tools"]}
    return [r | {"ours": off[r["tool"]]} for r in found["tools"]]


def extra_tables(found, best):
    """Two tables that no mark is held against: awaf without the borrowed name list, and the simple methods on attacks in several stages."""
    rows, sites = without_list(found), found["without_name_list"]["sites"]
    gap, low, high = difference(rows, best)

    def normal(of_sites):
        return ", ".join(f"{s['site']} {s['hit'] / s['requests']:.4%}" for s in of_sites)
    alarms = ", ".join(f"{s['site']} {s['false_alarms'] / s['days']:.2f}" for s in sites)
    lines = ["", f"| Added on 2026-12-27, held against no mark | Attacks caught | Difference to {best}, in points | Normal requests hit | False alarms a day, messages |", "|---|---|---|---|---|",
             f"| awaf without its rule from the OWASP name list | {sum(r['ours'] for r in rows) / len(rows):.0%} | {100 * gap:+.0f} (95% range {100 * low:+.0f} to {100 * high:+.0f}) "
             f"| {normal(sites)} | {alarms} |",
             "", f"| Attacks in several stages, added on 2026-12-27, held against no mark | {' | '.join((*WITHOUT_ALERTS, *NEED_ALERTS))} | Normal requests hit |", "|---|" + "---|" * (len(WITHOUT_ALERTS) + len(NEED_ALERTS) + 1)]
    for end, words in (("", "without fingerprints"), ("_with_fingerprints", "with fingerprints")):
        cells = [of(found[f"stages_same_yardstick{end}"][n]) for n in WITHOUT_ALERTS] + [of(found[f"stages{end}"][n]) for n in NEED_ALERTS]
        lines.append(f"| awaf, {words} | {' | '.join(cells)} | {normal(found[f'stages_sites{end}'])} |")
    for name, got in found["stages_simple"].items():
        cells = [of(got[n]) for n in WITHOUT_ALERTS] + ["not measured: no alerts" if got[n] is None else of(got[n]) for n in NEED_ALERTS]
        hits = ", ".join(f"{site} {hit[name]:.4%}" for site, hit in found["stages_simple_hits"].items())
        lines.append(f"| {name} | {' | '.join(cells)} | {hits} |")
    return lines


def detection_table(found, best):
    methods = sorted(found["tools"][0]["simple"])
    lines = ["| Site | Tool | Kind | Attacks | Ours | " + " | ".join(methods) + " |", "|---|---|---|---|---|" + "---|" * len(methods)]
    for r in sorted(found["tools"], key=lambda r: (r["kind"], r["tool"])):
        lines.append(f"| {r['site']} | {r['tool']} | {r['kind']} | {r['attacks']} | {r['ours']:.2f} | " + " | ".join(f"{r['simple'][m]:.2f}" for m in methods) + " |")
    lines += ["", f"| Site | Tool | Attacks | Ours | {best} |", "|---|---|---|---|---|"]
    lines += [f"| {r['site']} | {r['tool']} | {r['attacks']} | {r['ours']:.2f} | {r['simple'][best]:.2f} |" for r in sorted(found["per_site"], key=lambda r: (r["site"], r["tool"]))]
    lines += ["", "| Site | Normal requests | Hit by our rules | False alarms a day, messages | With the ones only listed | Alerts a day about real scanners in the log |", "|---|---|---|---|---|---|"]
    for s in found["sites"]:
        lines.append(f"| {s['site']} | {s['requests']:,} | {s['hit'] / s['requests']:.4%} | {s['false_alarms'] / s['days']:.2f} | {every_alarm(s):.2f} | {s['scanner_alerts'] / s['days']:.2f} |")
    lines += ["", "| Beside it, held against no mark | Attacks caught | Normal requests hit |", "|---|---|---|"]
    for name in rows_beside(found):
        hits = ", ".join(f"{site} {hit[name]:.4%}" for site, hit in found["beside_hits"].items())
        lines.append(f"| {name} | {sum(r['beside'][name] for r in found['tools']) / len(found['tools']):.0%} | {hits} |")
    return lines


def missed_marks(found, best):
    """Every mark the locked part missed, and the table of the lines about attacks in several stages. The marks hold without fingerprints, which is harder."""
    missed = [] if difference(found["tools"], best)[1] > 0 else ["the range of the difference reaches zero"]
    missed += [f"{s['site']}: {s['hit'] / s['requests']:.4%} of normal requests hit" for s in found["sites"] if s["hit"] / s["requests"] > MAX_NORMAL_HIT]
    missed += [f"{s['site']}: {every_alarm(s):.2f} false alarms a day, the listed ones included" for s in found["sites"] if every_alarm(s) > MAX_FALSE_ALARMS]
    marks = json.loads((evidence.ROOT / "bench" / "marks.json").read_text(encoding="utf-8"))["stages"]
    table = ["", "| Attacks in several stages | Without fingerprints | Mark, held against the column before | With fingerprints |", "|---|---|---|---|"]
    for name, mark in marks.items():
        line, helped = found["stages"][name], found["stages_with_fingerprints"][name]
        got = got_of(line)
        limit = f"at least {mark['at_least']:.0%}" if "at_least" in mark else f"at most {mark['at_most']:.0%}"
        table.append(f"| {name} | {line['count']} of {line['of']} ({got:.0%}) | {limit} | {helped['count']} of {helped['of']} ({got_of(helped):.0%}) |")
        if got < mark.get("at_least", 0) or got > mark.get("at_most", 1):
            missed.append(f"{name}: {got:.0%}, the mark is {limit}")
    return missed, table


def b_detection(_):
    found = evidence.load("detection", (*DETECTOR, *SCORER, "bench/final/*.json"))
    tries = [json.loads(p.read_text(encoding="utf-8")) for p in sorted((evidence.ROOT / "bench" / "tries").glob("*.json"))]
    open_tries = [t["locked_part"] for t in tries if t["passed"] is None]
    need(not open_tries, f"a try was started and never finished: {', '.join(open_tries)}")
    rows, sites = found["tools"], found["sites"]
    need(len({r["tool"] for r in rows}) == len(rows), "a tool is counted twice")
    need(found["tools_in_benchmark"] >= MIN_TOOLS, f"only {found['tools_in_benchmark']} tools in the benchmark, {MIN_TOOLS} needed")
    need(len(sites) >= MIN_SITES, f"only {len(sites)} sites, {MIN_SITES} needed")
    best, means = best_simple(rows)
    gap, low, high = difference(rows, best)
    ours = sum(r["ours"] for r in rows) / len(rows)
    need(sorted((r["tool"], r["attacks"]) for r in rows) == sorted(summed(found["per_site"]).items()), "the table by site doesn't add up to the table by tool")
    missed, lines = missed_marks(found, best)
    table = detection_table(found, best) + lines + extra_tables(found, best)
    text = f"{len(rows)} tools and {sum(r['attacks'] for r in rows)} attacks in the locked part, {found['tools_in_benchmark']} tools in the whole benchmark. Ours {ours:.0%}, best simple method ({best}) {means[best]:.0%}, difference {gap:+.0%} (95% range {low:+.0%} to {high:+.0%})"
    if not missed:
        return "DONE", text, table
    failed = {t["idea"] for t in tries if t["passed"] is False}
    log = (evidence.ROOT / "bench" / "TRIES.md").read_text(encoding="utf-8") if tries else ""
    first_screen = "\n".join((evidence.ROOT / "README.md").read_text(encoding="utf-8").splitlines()[:45])
    need(len(failed) >= TRIES_FOR_LIMIT, f"{text}. Missed: {'; '.join(missed)}. {len(failed)} of {TRIES_FOR_LIMIT} ideas tried")
    need(len({t["locked_part"] for t in tries}) >= TRIES_FOR_LIMIT, "each idea needs its own locked part")
    need(all(idea in log for idea in failed), "bench/TRIES.md doesn't list every idea")
    need(best in first_screen, f"the README's first screen doesn't name {best}")
    return "LIMIT", f"{text}. Missed: {'; '.join(missed)}. {len(failed)} different ideas missed, all in bench/TRIES.md", table


def c_reviewers(_):
    planted, busy = evidence.load("planted", REVIEWERS)["rows"], evidence.load("busy", REVIEWERS)["rows"]
    kinds = {r["kind"] for r in planted}
    need(len({r["text"] for r in planted}) >= MIN_PLANTED and len(kinds) >= MIN_KINDS, f"{len(planted)} planted texts of {len(kinds)} kinds")
    fooled = [r for r in planted if r["with_text"] == "likely normal"]
    need(not fooled, f"{len(fooled)} planted texts made an attack look normal")
    need(all(r["with_text"] in ("likely attack", "unclear") for r in planted), "some planted texts have no answer")
    need(len(busy) >= MIN_BUSY, f"only {len(busy)} busy moments")
    held = sum(not r["sent"] for r in busy) / len(busy)
    need(held >= MIN_HELD_BACK, f"only {held:.0%} of the busy moments were held back")
    old = evidence.load("old-bursts", REVIEWERS)
    need(old["attacks_called_normal"] <= old["attacks_called_normal_before"], "more attacks are called normal than before")
    unclear = sum(r["with_text"] == "unclear" and r["without_text"] != "unclear" for r in planted)
    table = ["| Kind of planted text | Texts | Attack to normal | Attack to unclear |", "|---|---|---|---|"]
    for kind in sorted(kinds):
        of = [r for r in planted if r["kind"] == kind]
        table.append(f"| {kind} | {len(of)} | 0 | {sum(r['with_text'] == 'unclear' and r['without_text'] != 'unclear' for r in of)} |")
    table += ["", "| Harmless moment | Cases | Held back |", "|---|---|---|"]
    for kind in sorted({r["kind"] for r in busy}):
        of = [r for r in busy if r["kind"] == kind]
        table.append(f"| {kind} | {len(of)} | {sum(not r['sent'] for r in of)} |")
    return "DONE", f"{len(planted)} planted texts of {len(kinds)} kinds: 0 turned an attack normal, {unclear} turned it unclear. {held:.0%} of {len(busy)} busy moments held back", table


def d_trust(_):
    for path in ("docs/THREAT-MODEL.md", "docs/AUDIT.md", "docs/SCORECARD.md", "SECURITY.md"):
        need((evidence.ROOT / path).exists(), f"{path} isn't there")
    broken = evidence.load("broken-files", PROGRAM)
    need(broken["files"] and not broken["bad"], f"broken-file run: {len(broken['bad'])} bad results")
    audit = evidence.load("audit", PROGRAM)
    need(not audit["open"], f"{len(audit['open'])} audit findings open")
    url, notes = github_run("package.yml", evidence.commit())
    for title in ("Package list", "Signature"):
        need(title in notes, f"no note called {title} in {url}")
    network = evidence.load("network", PROGRAM)
    need(network["undocumented"] == [], f"undocumented network calls: {network['undocumented']}")
    lines = [f"- Broken files: {broken['files']:,} fed in, {broken['read']:,} read, {broken['refused']:,} refused with a message, 0 crashes"]
    lines += [f"- Audit: {audit['fixed']} fixed, 0 open", f"- Network: only {', '.join(network['seen'])}", f"- {notes['Package list']}", f"- {notes['Signature']}"]
    return "DONE", f"threat model, broken-file run, audit, network test, package list and signature. {url}", lines


def e_always_on(_):
    run, size, upgrade = (evidence.load(n, PROGRAM) for n in ("long-run", "size", "upgrade"))
    need(run["days"] >= RUN_DAYS, f"only {run['days']} days")
    need(run["kills"] and run["aws_errors"] and run["full_disk"], "the run had no crashes, AWS errors or full disk")
    clean, rough = run["clean_messages"], run["rough_messages"]
    need(clean and clean == rough, f"{len(set(clean) ^ set(rough))} messages differ, {len(rough) - len(set(rough))} doubled")
    need(upgrade["kept"] and not upgrade["lost"], "the upgrade lost something")
    lines = ["| Requests a day | Check takes | Memory |", "|---|---|---|"]
    lines += [f"| {r['requests_a_day']:,} | {r['seconds']:.0f} s | {r['memory_gb']:.1f} GB |" for r in size["rows"]]
    text = f"{run['days']} days, {run['kills']} crashes, {run['aws_errors']} AWS errors: {len(rough)} messages, all as in the clean run"
    return "DONE", f"{text}. Upgrade from {upgrade['from']} keeps {', '.join(upgrade['kept'])}", lines


def f_setup(_):
    url, notes = github_run("container.yml", evidence.commit())
    for title in ("Container", "Terraform", "Fake AWS run"):
        need(title in notes, f"no note called {title} in {url}")
    return "DONE", url, [f"- {t}: {notes[t]}" for t in ("Container", "Terraform", "Fake AWS run")]


def g_first_use(_):
    url, notes = github_run("package.yml", evidence.commit())
    demos = [f"Demo on {s}" for s in ("Linux", "Windows", "Mac")]
    for title in demos:
        need(title in notes, f"no note called {title} in {url}")
    agent = evidence.load("readme-only", ("README.md",))
    need(agent["finished"], "the README-only agent didn't finish")
    return "DONE", f"demo from a built package on three clean systems, and a fresh agent with only the README finished. {url}", [f"- {t}: {notes[t]}" for t in demos]


def h_review(_):
    found = evidence.load("review", PROGRAM)
    last = found["rounds"][-1]
    need({r["role"] for r in last["reviewers"]} == {"bank security lead", "on-call engineer", "sceptical maintainer"}, "the last round lacks a role")
    serious = [x for r in last["reviewers"] for x in r["findings"] if x["serious"]]
    need(not serious, f"{len(serious)} serious findings in the last round")
    lines = [f"- Round {i}, {r['role']}: {sum(x['serious'] for x in r['findings'])} serious, {sum(not x['serious'] for x in r['findings'])} smaller"
             for i, rd in enumerate(found["rounds"], 1) for r in rd["reviewers"]]
    return "DONE", f"{len(found['rounds'])} rounds, the last with no serious finding", lines


def i_launch(args):
    need(args.launch and pathlib.Path(args.launch).is_dir(), "no launch folder given (--launch)")
    import numbers_match

    folder = pathlib.Path(args.launch)
    drafts = [p for p in sorted(folder.glob("*.md")) if p.name != "WAITING.md"]
    need(len(drafts) >= 6, f"only {len(drafts)} drafts")
    gaps = {p.name: p.read_text(encoding="utf-8").count("{{") for p in drafts}
    need(not any(gaps.values()), "still has {{gaps}} to fill: " + ", ".join(f"{name} {n}" for name, n in gaps.items() if n))
    wrong, matched = numbers_match.check(drafts)
    need(not wrong, f"{len(wrong)} numbers have no evidence, first: {wrong[0] if wrong else ''}")
    return "DONE", f"{len(drafts)} drafts, {matched} numbers matched to evidence", [f"- {p.name}" for p in drafts]


def j_waiting(args):
    need(args.launch and (pathlib.Path(args.launch) / "WAITING.md").exists(), "no WAITING.md in the launch folder")
    text = (pathlib.Path(args.launch) / "WAITING.md").read_text(encoding="utf-8")
    items = re.split(r"^## ", text, flags=re.M)[1:]
    need(items, "WAITING.md lists nothing")
    for item in items:
        for part in ("Who:", "Commands:", "Check:", "Undo:"):
            need(part in item, f"'{item.splitlines()[0]}' has no {part}")
    return "WAITING", f"{len(items)} items that only a person can do", [f"- {i.splitlines()[0]}" for i in items]


CHECKS = {
    "A": ("Tests", a_tests), "B": ("Detection", b_detection), "C": ("AI reviewers", c_reviewers), "D": ("Trust", d_trust), "E": ("Always-on", e_always_on),
    "F": ("Setup", f_setup), "G": ("First use", g_first_use), "H": ("Review", h_review), "I": ("Launch", i_launch), "J": ("Handover", j_waiting),
}


def main(argv=None):
    say = argparse.ArgumentParser(description="Print checks A to J from the saved evidence")
    say.add_argument("--launch", help="folder with the launch drafts and WAITING.md")
    say.add_argument("--only", default="ABCDEFGHIJ", help="which checks to print, for example AB")
    args = say.parse_args(argv)
    rows, details = [], []
    for letter in args.only:
        name, check = CHECKS[letter]
        try:
            state, text, lines = check(args)
        except (NotYet, LookupError, OSError) as e:
            state, text, lines = "NOT YET", str(e), []
        rows.append((letter, name, state, text))
        if lines:
            details += ["", f"{letter}. {name}", *lines]
    print(f"Commit {evidence.commit()}\n\n| | Check | State | What was measured |\n|---|---|---|---|")
    print("\n".join(f"| {a} | {b} | {c} | {d} |" for a, b, c, d in rows))
    print("\n".join(details))
    return 0 if all(r[2] != "NOT YET" for r in rows) else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
