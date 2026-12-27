# Says what each alert message holds: plain text, no links, no visitor addresses (2026-12-26)
import re
from datetime import timedelta

from . import model, report, review

# Endings of files that are not also the ending of a website, so no chat app makes a link of them.
FILES = "php|html?|js|css|aspx?|jsp|json|xml|txt|png|jpe?g|gif|svg|ico|env|git|sql|bak|cgi|woff2?|pdf|csv"
NO_AI = "No AI checked this, so it may be normal traffic."


# Visitors choose these texts, and a chat or mail app would turn an address or a name in them into a link.
def unlinked(text):
    text = text.replace("<", "(").replace(">", ")").replace("://", "[:]//").replace("@", "(at)")
    return re.sub(rf"([a-z]/\d+(?:\.\d+)+(?![\w.]))|(?<=\w)\.(?!(?:{FILES})(?![\w.]))(?=\w)", lambda m: m[1] or "[.]", text, flags=re.I)


def seen(text):
    return unlinked(review.safe(str(text)))


def message(kind, key, title, lines, site, now, severity="info", confirmed=None):
    return {"kind": kind, "key": f"awaf {site} {key}", "title": title, "lines": lines, "severity": severity, "confirmed": confirmed, "site": site, "time": f"{now:%Y-%m-%dT%H:%M:%SZ}"}


def most(rows):
    return ", ".join(f"{unlinked(r['text'])} ({r['requests']:,})" for r in rows)


def about(flag):
    page = flag.keys.get("tmpl")
    return report.KINDS[flag.kind] + (f", {seen(page)}{' (* stands for a number or a long id)' if '*' in page else ''}" if page else "")


def checked(said):
    if not said:
        return [NO_AI]
    if said["label"] == review.NOT_REVIEWED:
        return [f"The AI could not check this one ({unlinked(said.get('why') or 'no reason given')}), so it may be normal traffic."]
    level = f", severity {said['severity']}" if said["severity"] in model.ALERT else ""
    return [f"The AI reviewers say: {said['label']}{level}."] + ([unlinked(said["words"])] if said["words"] else []) + [f"- {unlinked(r)}" for r in said["reasons"][:3]]


def rule(item, folder):
    a = item["alert"]
    if not a.rule:
        return f"The rule from burst {item['older']} counts this too." if item["older"] else "No rule: every rule we tried would also have hit normal visitors, or missed most of this traffic."
    parts = "; ".join(words + (": " + ", ".join(seen(v) for v in values) if values else "") for words, values in report.spoken(a.rule))
    r = a.replay
    return (f"A rule that would count this traffic: {parts}. Tried on the {a.history_days:.0f} days before, it would have hit {r.normal_hits:,} of {r.normal_requests:,} normal requests "
            f"({report.percent(r.share)}), and {r.covers:.0%} of this burst. To paste it into AWS WAF: {folder / 'rules' / item['name']}.json")


def burst(item, site, folder, now):
    f, said, words = item["alert"].flag, item["review"], item["summary"]["visitor_text"]
    sure = bool(said) and said["label"] == "likely attack"
    title = f"Attack confirmed on {site}: {f.n:,} requests in 10 minutes" if sure else f"Unusual traffic on {site}, not confirmed: {f.n:,} requests in 10 minutes"
    lines = [
        f"{f.window:%A %d %B, %H:%M} to {f.window + timedelta(minutes=10):%H:%M} UTC, {report.count(f.facts['clients'], 'visitor')}. What stood out: {about(f)}.",
        *report.reasons(f), *checked(said),
        f"Pages asked for most: {most(words['pages'][:3])}", f"Browser name used most: {most(words['browser_names'][:1])}",
        rule(item, folder), f"Nothing was blocked. The full report: {folder / 'report.html'} (burst {item['n']})",
    ]
    return message("burst", item["name"], title, lines, site, now, said["severity"] if sure else "medium", sure)


def more(items, since, site, folder, now):
    n, sure = len(items), sum(bool(i["review"]) and i["review"]["label"] == "likely attack" for i in items)
    worst = next((s for s in ("critical", "high") if any(i["review"] and i["review"]["severity"] == s for i in items)), "medium")
    title = f"{report.count(n, 'more burst')} on {site} since {since:%H:%M} UTC"
    lines = [f"{'It is' if n == 1 else 'They are'} not sent one by one, because there were many. The AI confirmed {sure} of them.", f"See burst{'' if n == 1 else 's'} {', '.join(str(i['n']) for i in items[:30])} in the report: {folder / 'report.html'}"]
    return message("more", f"more {now:%Y%m%d%H}", title, lines, site, now, worst, sure > 0)


def length(minutes):
    return report.count(round(minutes / 60), "hour") if minutes >= 90 else report.count(minutes, "minute")


def brief(item):
    f, said = item["alert"].flag, item["review"]
    return f"burst {item['n']} at {f.window:%d %b %H:%M} UTC, {f.n:,} requests, {about(f)}" + (f" ({said['label']})" if said else "")


def started(site, folder, now, at, ai):
    lines = [
        f"It checks for new logs every 5 minutes and sends a message here when it finds {'an attack' if ai else 'an unusual burst'}. It never blocks anything.",
        "The AI checks each burst, and only confirmed attacks are sent. The others are in the daily message and the report." if ai else "No AI is on, so every unusual burst is sent, marked as not confirmed.",
        f"A daily message comes at about {at:%H:%M} UTC. If it does not come, the watcher is not running.", f"The report: {folder / 'report.html'}",
    ]
    return message("start", "start", f"Now watching {site}", lines, site, now)


def daily(x, site, folder, now):
    sent, held = x["sent"], x["held"]
    lines = [f"Read {x['requests']:,} new requests since the last daily message. {report.count(sent, 'burst')} sent." if sent else f"Read {x['requests']:,} new requests since the last daily message. {'No attacks to report.' if held else 'No new unusual bursts.'}"]
    if held:
        lines.append(f"{report.count(len(held), 'unusual burst')} not confirmed by the AI, so not sent: " + "; ".join(held[:10]) + ("; and more" if len(held) > 10 else "") + ". They are at the end of the report.")
    lines += x["lines"] + [f"The report: {folder / 'report.html'}"]
    return message("daily", f"daily {now:%Y%m%d}", f"Still watching {site}" + (f", with {report.count(len(x['open']), 'problem')}" if x["open"] else ""), lines, site, now)


def trouble(kind, what, then, site, now):
    return message("trouble", f"trouble {kind}", f"Problem watching {site}: {what}", [what, then], site, now, "high")


def fixed(kind, what, site, now):
    return message("fixed", f"trouble {kind}", f"Working again on {site}", [f"This is over: {what}"], site, now)


def missed(first, last, site, now):
    return message("missed", f"missed {first:%Y%m%d%H%M}", f"Some traffic on {site} was not checked", [
        f"The watcher was off for too long, so traffic from {first:%d %b %H:%M} to {last:%d %b %H:%M} UTC was not checked.", "To check those days now, run: awaf start"], site, now)


def test(now):
    return message("test", f"test {now:%Y%m%d%H%M%S}", "Test message from awaf", ["If you can read this, the alerts from awaf watch arrive here too."], "test", now)
