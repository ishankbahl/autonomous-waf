# Writes the benchmark table in the README from the saved result, or says if the two match (2026-12-27)
import argparse
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import evidence
import prove

BEGIN = "<!-- benchmark: made by tools/readme_table.py, so don't edit it here -->"
END = "<!-- end of benchmark -->"
COVERS = (*prove.DETECTOR, *prove.SCORER, "bench/final/*.json")
NAMES_SHOWN = 5
NO_AWS_LISTS = ("There is no comparison with AWS Managed Rules, Amazon's IP reputation list or Bot Control. AWS runs those on live requests and doesn't publish the exact rules, "
                "so nobody can run them on old public logs.")
NOT_YET = f"""Our first test was on 2026-12-25, with 60 recorded attacks in the log of one site. A plain limit on failed requests did about as well as awaf, or better. Such a limit blocks a visitor for 4 hours after too many failed requests in 5 minutes.

| First test | Attacks caught | Normal requests hit |
|---|---|---|
| awaf, as it was then | 24 of 60 | 0.0064% |
| Limit of 50 failed requests, chosen before the test | 15 of 60 | 0% |
| Limit of 20 failed requests, tried after the test | 34 of 60 | 0.0154%, over the 0.01% we allow |

13 of the 24 that awaf caught were one tool that came back 13 times. With each tool counted once, the limit of 50 did better: 7.4 of 17 tools, against 6.0 for awaf. awaf also gave 1.14 false alarms a day, and we had allowed 1. So [our advice at the time](bench/RESULT.md) was to stop working on awaf.

We did go on. awaf now has [a new way to find bursts](CHANGELOG.md), and a new, larger test, with a part that is never used for tuning, is being run now. {NO_AWS_LISTS}"""


def block(found):
    """The text between the two markers. `found` is the saved result, or None while there is none."""
    if found is None:
        return NOT_YET
    rows, sites = found["tools"], found["sites"]
    best, means = prove.best_simple(rows)
    gap, low, high = prove.difference(rows, best)

    def share(of):
        return sum(of(r) for r in rows) / len(rows)

    off, off_sites = prove.without_list(found), found["without_name_list"]["sites"]
    off_gap, off_low, off_high = prove.difference(off, best)
    off_hits = ", ".join(f"{s['hit'] / s['requests']:.4%} at {s['site']}" for s in off_sites)
    off_alarms = ", ".join(f"{s['false_alarms'] / s['days']:.2f} at {s['site']}" for s in off_sites)
    lines = [f"Measured on {len(rows)} attack tools and {sum(r['attacks'] for r in rows)} attacks, mixed into the logs of {len(sites)} sites and kept locked while awaf was tuned. Each tool counts once. "
             "An attack is caught when a rule or limit covers at least half of its requests, also those sent before the method reacted. The last column counts only what is stopped after that. "
             "[How it works](bench/README.md).", "",
             "| | Attacks caught | Requests stopped from the moment it reacts |", "|---|---|---|",
             f"| awaf | {share(lambda r: r['ours']):.0%} | {share(lambda r: r['stopped']['ours']):.0%} |",
             f"| Best simple method: {best} | {means[best]:.0%} | {share(lambda r: r['stopped'][best]):.0%} |",
             f"| Difference, in points | {100 * gap:+.0f} (95% range {100 * low:+.0f} to {100 * high:+.0f}) | {100 * share(lambda r: r['stopped']['ours'] - r['stopped'][best]):+.0f} |"]
    lines.append(f"| awaf without its rule from the OWASP name list | {sum(r['ours'] for r in off) / len(rows):.0%} | {sum(r['stopped'] for r in found['without_name_list']['tools']) / len(rows):.0%} |")
    lines += [f"| {n} | {share(lambda r, n=n: r['beside'][n]):.0%} | {share(lambda r, n=n: r['stopped'][n]):.0%} |" for n in prove.rows_beside(found)]
    only = found["beyond"]
    lines += ["", "The last two rows were added on 2026-12-27 and are held against no mark. They show what a team gets that uses several of the simple methods at once.", "",
              "The row without the name list was added on 2026-12-27, before any new locked part was scored, and is held against no mark. It shows how much of awaf's result comes from a list it borrowed. "
              f"Without that rule the difference to the best simple method is {100 * off_gap:+.0f} points (95% range {100 * off_low:+.0f} to {100 * off_high:+.0f}). "
              f"Normal requests hit without it: {off_hits}. False alarms a day: {off_alarms}.", "", f"Of all attacks, {only['ours only']} were caught only by awaf, {only['simple only']} only by a simple method, {only['both']} by both and {only['neither']} by neither. {NO_AWS_LISTS}", "",
              "| Site | Normal requests | Hit by awaf's rules | Hit by the simple method | False alarms a day | With small ones, which send no message | Alerts a day about real scanners |", "|---|---|---|---|---|---|---|"]
    lines += [f"| {s['site']} | {s['requests']:,} | {s['hit'] / s['requests']:.4%} | {found['simple_hits'][s['site']][best]:.4%} | {s['false_alarms'] / s['days']:.2f} | {prove.every_alarm(s):.2f} "
              f"| {s['scanner_alerts'] / s['days']:.2f} |" for s in sites]
    missed, stages = prove.missed_marks(found, best)
    lines += [*stages, *simple_on_stages(found), "", "Where it fails:", ""]
    lines += [f"- Missed mark: {m}." for m in missed] or ["- It missed none of the marks we set before tuning."]
    worse = sorted(r["tool"] for r in rows if r["ours"] < r["simple"][best])
    more = f" and {len(worse) - NAMES_SHOWN} more" if len(worse) > NAMES_SHOWN else ""
    lines.append(f"- The simple method caught more against {len(worse)} of the {len(rows)} tools{': ' if worse else ''}{', '.join(worse[:NAMES_SHOWN])}{more}.")
    lines.append(f"- awaf caught nothing from {sum(r['ours'] == 0 for r in rows)} of the {len(rows)} tools.")
    return "\n".join(lines)


def simple_on_stages(found):
    """On each stage line that needs no alert, awaf beside the simple method that does best on it."""
    methods, hits = found["stages_simple"], found["stages_simple_hits"].values()
    worst = {m: max(site[m] for site in hits) for m in methods}
    lines = ["", f"| Held against no mark | awaf, without fingerprints | awaf, with fingerprints | Most by any of the {len(methods)} simple methods | Which one, and the normal requests it hits |", "|---|---|---|---|---|"]
    for name in prove.WITHOUT_ALERTS:
        top = min(methods, key=lambda m, name=name: (-methods[m][name]["count"], worst[m]))
        which = f"{top}, up to {worst[top]:.4%}" if methods[top][name]["count"] else "none of them"
        lines.append(f"| {name} | {prove.of(found['stages_same_yardstick'][name])} | {prove.of(found['stages_same_yardstick_with_fingerprints'][name])} | {prove.of(methods[top][name])} | {which} |")
    return [*lines, "", "This table was added on 2026-12-27, before any new locked part was scored. It takes the best simple method anew for each line, which is kind to them. "
            "A simple method makes no alerts, so stages found, stages joined and wrongly joined can't be measured for it."]


def swapped(page, text):
    """The page with `text` between the markers."""
    if page.count(BEGIN) != 1 or page.count(END) != 1 or page.index(BEGIN) > page.index(END):
        raise LookupError(f"README.md needs these two lines, once each and in this order: {BEGIN} and {END}")
    return page[:page.index(BEGIN) + len(BEGIN)] + f"\n{text}\n" + page[page.index(END):]


def main(words=None):
    p = argparse.ArgumentParser(description="Writes the benchmark table in the README from evidence/detection.json.")
    p.add_argument("--check", action="store_true", help="change nothing, and end with 1 if the README doesn't match")
    a = p.parse_args(words)
    readme = evidence.ROOT / "README.md"
    page = readme.read_text(encoding="utf-8")
    try:
        saved = (evidence.ROOT / "evidence" / "detection.json").exists()
        new = swapped(page, block(evidence.load("detection", COVERS) if saved else None))
    except LookupError as e:
        print(e, file=sys.stderr)
        return 1
    source = "evidence/detection.json" if saved else "what we know so far (evidence/detection.json isn't there yet)"
    if new == page:
        print(f"README.md matches {source}.")
        return 0
    if a.check:
        print(f"README.md doesn't match {source}. Next: python tools/readme_table.py", file=sys.stderr)
        return 1
    readme.write_text(new, encoding="utf-8", newline="\n")
    print(f"Wrote the table in README.md from {source}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
