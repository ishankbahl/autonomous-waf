# Says what each alert message holds: plain text, no links, no visitor addresses (2026-12-26)
import re

from . import model, report, review, run

PARTS = 5
ASKED = 3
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
    return report.kind(flag) + (f", {seen(page)}{' (* stands for a number or a long id)' if '*' in page else ''}" if page else "")


def checked(said):
    if not said:
        return [NO_AI]
    if said["label"] == review.NOT_REVIEWED:
        return [f"The AI could not check this one ({unlinked(said.get('why') or 'no reason given')}), so it may be normal traffic. Look at the report before you act."]
    level = f", severity {said['severity']}" if said["severity"] in model.ALERT else ""
    return [f"The AI reviewers say: {said['label']}{level}."] + ([unlinked(said["words"])] if said["words"] else []) + [f"- {unlinked(r)}" for r in said["reasons"][:3]]


def rule(item, folder, logged=None):
    a = item["alert"]
    if not a.advice:
        return f"The {'limit' if a.older and a.older.limit else 'rule'} from burst {item['older']} counts this too." if item["older"] else " ".join(filter(None, ["No safe rule or limit.", report.no_advice(a), item.get("no_limit")]))
    if a.rule:
        what = f"A rule that would count this traffic: {'; '.join(report.spoken(a.rule, seen))}."
    else:
        on = report.spoken(a.limit.on, seen)
        what = " ".join(filter(None, [f"A limit that would count this traffic: {report.most(a.limit)}{', only where ' + '; '.join(on) if on else ''}.", report.outside(a.limit, seen)]))
    where = f"The rule to paste into AWS WAF is in the log of awaf, in the finding {logged}, and in the file" if logged else "To paste it into AWS WAF:"
    return f"{what} {report.tried(a)} {where} {folder / 'rules' / item['name']}.json"


# A burst that belongs to a longer attack says so first, with the newest parts.
def continues(alert):
    parts = report.stages(alert)
    if not parts or parts[0] is alert.flag:
        return []
    left = len(parts) - PARTS
    return [
        f"This looks like a part of the attack from {report.begins(parts[0]):%A %d %B, %H:%M} UTC. {report.LINK}" + (f" The last {PARTS} of its {len(parts)} parts:" if left > 0 else " Its parts so far:"),
        *(f"- {report.stage_line(f, alert, seen)}" for f in parts[-PARTS:]),
    ]


def burst(item, site, folder, now, logged=None):
    f, said, words = item["alert"].flag, item["review"], item["summary"]["visitor_text"]
    sure = bool(said) and said["label"] == "likely attack"
    start, end, span = report.begins(f), report.ends(f), report.length(review.lasted(f))
    title = f"Attack confirmed on {site}: {f.n:,} requests in {span}" if sure else f"Unusual traffic on {site}, not confirmed: {f.n:,} requests in {span}"
    lines = [
        f"{start:%A %d %B, %H:%M} to {end:%H:%M}{f' on {end:%A}' if f.since and end.date() != start.date() else ''} UTC, {report.count(f.facts['clients'], 'visitor')}. What stood out: {about(f)}.",
        *continues(item["alert"]), *report.reasons(f), *(f"Check first: {n}" for n in item["alert"].notes), *checked(said), *report.no_codes(item),
        f"Pages asked for most: {most(words['pages'][:3])}", f"Browser name used most: {most(words['browser_names'][:1])}",
        rule(item, folder, logged), f"Nothing was blocked. The full report: {folder / 'report.html'} (burst {item['n']})",
    ]
    return message("burst", item["name"], title, lines, site, now, said["severity"] if sure else "medium", sure)


def more(items, since, site, folder, now):
    n, sure = len(items), sum(bool(i["review"]) and i["review"]["label"] == "likely attack" for i in items)
    worst = next((s for s in ("critical", "high") if any(i["review"] and i["review"]["severity"] == s for i in items)), "medium")
    title = f"{report.count(n, 'more burst')} on {site} since {since:%H:%M} UTC"
    lines = [f"{'It is' if n == 1 else 'They are'} not sent one by one, because there were many. The AI confirmed {sure} of them.", f"See burst{'' if n == 1 else 's'} {', '.join(str(i['n']) for i in items[:30])} in the report: {folder / 'report.html'}"]
    return message("more", f"more {now:%Y%m%d%H}", title, lines, site, now, worst, sure > 0)


def brief(item):
    f, said = item["alert"].flag, item["review"]
    return f"burst {item['n']} at {report.begins(f):%d %b %H:%M} UTC, {f.n:,} requests, {about(f)}" + (f" ({said['label']})" if said else "")


def ask(items):
    lines = [f"Is this yours? {report.copied(i, f', starting at {report.begins(i['alert'].flag):%d %b %H:%M} UTC')} (burst {i['n']})." for i in items[:ASKED]]
    if more := [str(i["n"]) for i in items[ASKED:]]:
        lines.append(f"{report.count(len(more), 'more burst')} {'looks' if len(more) == 1 else 'look'} like this: {', '.join(more)}.")
    one = "this isn't" if len(items) == 1 else "one of these isn't"
    return [*lines, f"If {one} a tool that you or a partner runs, somebody may be copying your site. In the report, open \"What was asked for\" under the burst: it shows the pages and the browser name, and says which file has the address."]


def started(site, folder, now, at, ai):
    lines = [
        f"It checks for new logs every 5 minutes and sends a message here when it finds {'an attack' if ai else 'an unusual burst'}. It never blocks anything.",
        "The AI checks each burst, and only confirmed attacks are sent. The others are in the daily message and the report." if ai else "No AI is on, so every unusual burst is sent, marked as not confirmed.",
        f"A burst of fewer than {run.SMALL} requests with no safe rule or limit is not sent. It is in the daily message and the report.",
        f"A daily message comes at about {at:%H:%M} UTC. If it does not come, the watcher is not running.", f"The report: {folder / 'report.html'}",
    ]
    return message("start", "start", f"Now watching {site}", lines, site, now)


def daily(x, site, folder, now):
    sent, held, small = x["sent"], x["held"], x.get("small", [])
    lines = [f"Read {x['requests']:,} new requests since the last daily message. {report.count(sent, 'burst')} sent." if sent else f"Read {x['requests']:,} new requests since the last daily message. {'No attacks to report.' if held else 'Nothing was sent.' if small else 'No new unusual bursts.'}"]
    if x.get("yours"):
        lines += ask(x["yours"])
    if held:
        lines.append(f"{report.count(len(held), 'unusual burst')} not confirmed by the AI, so not sent: " + "; ".join(held[:10]) + ("; and more" if len(held) > 10 else "") + ". See the end of the report.")
    if small:
        lines.append(f"{report.count(len(small), 'small burst')} with no safe rule or limit, so not sent: " + "; ".join(small[:10]) + ("; and more" if len(small) > 10 else "") + ". See the end of the report.")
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
