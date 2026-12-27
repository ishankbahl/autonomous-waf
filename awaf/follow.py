# Follows our rules after a person adds them: what each one counted in the logs, and what to do next (2026-12-27)
import math
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from awaf import detect, review, rules
from awaf.report import count

DAY = detect.DAY
WEEK = detect.BASE_DAYS * DAY
# What `awaf start --days` copies at most.
MOST_DAYS = 90
STATE = {"BLOCK": "blocks", "CHALLENGE": "challenges", "CAPTCHA": "shows a puzzle", "ALLOW": "lets through"}
STOPPED = {"BLOCK": "blocked", "CHALLENGE": "stopped by the challenge", "CAPTCHA": "stopped by the puzzle"}
APART = rules.NOT_APART.replace("d_apart", "set_aside")
WHO_CHANGES = "awaf only read the logs. It never changes a rule: every next step here is yours to make in AWS."
UNSEEN = ["A rule that never matched leaves nothing in the logs. If one you added is not here, it matched nothing, it is not in this web ACL, or it was given another name.",
          "For a limit, the logs only show the requests that came after a visitor went over it."]


@dataclass
class Followed:
    name: str
    # The first and the last time it matched, and what it did the last time. A limit can be in place and never match.
    first: datetime
    last: datetime | None
    how: str
    end: datetime
    limit: bool
    days: dict = field(default_factory=dict)
    week: int = 0
    # What it stopped, by action, and the requests of visitors who had passed its challenge.
    stopped: dict = field(default_factory=dict)
    passed: int = 0
    # From here on: counted requests that went through, on the full days that can be judged.
    judged_from: datetime = datetime.min
    replay: rules.Replay = field(default_factory=lambda: rules.Replay(0, 0, 0, 0, 1.0))
    attack: int = 0
    light: int = 0
    # Requests it counted and another rule then stopped.
    others: int = 0
    attack_last: datetime | None = None
    visitors: int = 0
    pages: list = field(default_factory=list)
    browsers: list = field(default_factory=list)

    @property
    def total(self):
        return sum(self.days.values())

    @property
    def quiet_for(self):
        return (self.end - (self.last or self.first)) // DAY


def set_aside(con, first_day, end, bursts):
    """Every visitor in a burst or probing for weak spots, for as many weeks as there are to judge."""
    con.execute("CREATE OR REPLACE TEMP TABLE set_aside (day TIMESTAMP, w TIMESTAMP, client VARCHAR, heavy BOOLEAN)")
    while end > first_day:
        detect.build_baseline(con, end, bursts=bursts)
        con.execute("INSERT INTO set_aside SELECT day, w, client, heavy FROM d_apart WHERE day >= ?", [first_day])
        end -= WEEK


def judge(con, first_day, end):
    window = "x.client = {0}.client AND x.w = time_bucket(INTERVAL 10 MINUTE, {0}.ts)"
    # Without access logs nobody knows if a page was there, so any page counts as read. That protects more visitors, not fewer.
    con.execute(f"""CREATE OR REPLACE TEMP TABLE readers AS SELECT client FROM events e WHERE ts >= ? AND ts < ? AND ({rules.GOOD} OR {detect.ANSWER} IS NULL) AND client IN (SELECT client FROM set_aside)
        AND NOT EXISTS (FROM set_aside x WHERE {window.format('e')}) GROUP BY client HAVING count(DISTINCT tmpl) >= {rules.READER}""", [first_day, end])
    con.execute(f"""CREATE OR REPLACE TEMP TABLE judged AS SELECT *, CASE WHEN good_bot THEN 'bot' WHEN EXISTS (FROM set_aside x WHERE x.heavy AND {window.format('m')}) THEN 'attack'
        WHEN client IN (SELECT client FROM set_aside) AND client NOT IN (SELECT client FROM readers) THEN 'light' ELSE 'normal' END AS who
        FROM matched m WHERE through AND ts >= ? AND ts < ?""", [first_day, end])


def by_page(con, name, limit, starts, end):
    """The page check of the replay, over what normal visitors asked for since each of `starts`: the worst share, and the answers left out of it."""
    mine = "EXISTS (FROM judged j WHERE j.rule = ? AND j.who {} AND j.ts = e.ts AND j.client = e.client AND j.tmpl = e.tmpl AND j.ua = e.ua)"
    con.execute(f"CREATE OR REPLACE TEMP TABLE suspects AS SELECT ua, ja4 FROM events e WHERE {mine.format("IN ('attack', 'light')")}", [name])
    attack = con.execute("SELECT count(*) FROM suspects").fetchone()[0]
    found = []
    for start in starts:
        con.execute(f"""CREATE OR REPLACE TEMP TABLE asked AS SELECT tmpl, method, fam, ja4, FALSE AS good_bot, count(*) AS n, count(*) FILTER (status >= 400) AS bad, {mine.format("= 'normal'")} AS hit
            FROM events e LEFT JOIN names USING (ua) WHERE ts >= ? AND ts < ? AND NOT good_bot AND {APART} AND (client NOT IN (SELECT client FROM set_aside) OR client IN (SELECT client FROM readers)) GROUP BY ALL""", [name, start, end])
        con.execute("CREATE OR REPLACE TEMP VIEW hist AS FROM asked")
        own: tuple[str, list] | None = None if limit else rules.own_look(con, attack) if attack else ("FALSE", [])
        found.append(rules.worst_page(con, {}, "SELECT *, n - bad AS good FROM asked WHERE hit", [], own))
    return max(share for share, _ in found), max(left for _, left in found)


def most(con, column, name):
    return con.execute(f"SELECT {column}, count(*) AS n FROM judged WHERE rule = ? AND who = 'normal' GROUP BY ALL ORDER BY n DESC, 1 LIMIT 3", [name]).fetchall()


def look(con, name, first_day, end):
    first, last, week = con.execute("SELECT min(ts), max(ts), count(*) FILTER (ts >= ?) FROM matched WHERE rule = ?", [end - WEEK, name]).fetchone()
    placed = con.execute("SELECT min(day)::TIMESTAMP FROM limits_seen WHERE rule = ?", [name]).fetchone()[0]
    how = con.execute("SELECT max_by(how, ts) FROM matched WHERE rule = ?", [name]).fetchone()[0] or "COUNT"
    f = Followed(name, min(t for t in (first, placed) if t), last, how, end, placed is not None, week=week)
    f.days = dict(con.execute("SELECT ts::DATE AS day, count(*) FROM matched WHERE rule = ? GROUP BY day ORDER BY day", [name]).fetchall())
    f.stopped = dict(con.execute("SELECT how, count(*) FROM matched WHERE rule = ? AND ended GROUP BY how ORDER BY how", [name]).fetchall())
    f.passed, f.others = con.execute("SELECT count(*) FILTER (through AND how IN ('CHALLENGE', 'CAPTCHA')), count(*) FILTER (NOT through AND NOT ended) FROM matched WHERE rule = ?", [name]).fetchone()
    f.judged_from = min(max(f.first, first_day), end)
    who = dict(con.execute("SELECT who, count(*) FROM judged WHERE rule = ? GROUP BY who", [name]).fetchall())
    every = con.execute(f"SELECT count(*) FROM events e WHERE ts >= ? AND ts < ? AND NOT good_bot AND {APART}", [f.judged_from, end]).fetchone()[0]
    f.replay = rules.Replay((end - f.judged_from) / DAY, every, who.get("normal", 0), who.get("bot", 0), 1.0)
    if f.replay.normal_hits:
        f.replay.worst_page_share, f.replay.own_hits = by_page(con, name, f.limit, {f.judged_from, max(f.judged_from, end - WEEK)}, end)
    f.attack, f.light = who.get("attack", 0) + who.get("light", 0), who.get("light", 0)
    f.attack_last = con.execute("SELECT max(ts) FROM (SELECT ts FROM judged WHERE rule = $1 AND who IN ('attack', 'light') UNION ALL SELECT ts FROM matched WHERE rule = $1 AND NOT through)", [name]).fetchone()[0]
    f.visitors = con.execute("SELECT count(DISTINCT client) FROM judged WHERE rule = ? AND who = 'normal'", [name]).fetchone()[0]
    f.pages, f.browsers = most(con, "tmpl", name), most(con, "ua", name)
    return f


def follow(con, first_day, end, bursts):
    """What each of our rules did, from the tables `aws_logs.keep_matched` made. `first_day` to `end` are the full days that were checked for bursts."""
    # Its own connection, so the working tables of the caller stay as they are.
    with con.cursor() as own:
        names = [n for (n,) in own.execute("SELECT rule FROM matched UNION SELECT rule FROM limits_seen ORDER BY 1").fetchall()]
        if names:
            set_aside(own, first_day, end, bursts)
            judge(own, first_day, end)
        return [look(own, n, first_day, end) for n in names]


def midnight(t):
    return datetime(t.year, t.month, t.day)


def up(t):
    return midnight(t + DAY - timedelta(microseconds=1))


# How long a rule has to count: a whole week, and long enough to see one normal request in 10,000.
def days_to_judge(f):
    r = f.replay
    # Less than a day says nothing about how busy a site is.
    if r.days < 1:
        return detect.BASE_DAYS
    if not r.normal_requests:
        return math.inf
    return max(detect.BASE_DAYS, rules.QUIET * r.days / r.normal_requests)


def until(f):
    return up(f.first + days_to_judge(f) * DAY)


def date(t):
    return f"{t:%d %B %Y}"


def step(f):
    """What to do next, as (kind, short text, longer text)."""
    r, on = f.replay, f.how != "COUNT"
    if f.quiet_for >= detect.BASE_DAYS:
        return "remove", f"It has {'stopped' if on else 'counted'} nothing for {count(f.quiet_for, 'day')}. You can remove it.", "If it is still in your web ACL, take it out, and add it again if the attack comes back."
    if f.how == "ALLOW":
        return "allow", "Set it back to Count.", "Allow lets these requests past every rule after it, which is the opposite of what it was made for."
    if on:
        return "on", "Leave it as it is while it stops the attack.", "The logs do not say if the visitors it stopped were real people, so awaf suggests nothing stricter. If real visitors complain, set it back to Count."
    enough = r.days >= detect.BASE_DAYS and r.normal_requests >= rules.QUIET
    # The day the rule was added is never a full one, and awaf learns what is normal from the 7 days before.
    needed = days_to_judge(f) + 1 + detect.BASE_DAYS
    never = not enough and needed > MOST_DAYS
    # A few hits prove nothing until there is enough normal traffic to hold them against.
    harm = r.good_bot_hits or r.worst_page_share > rules.MAX_PAGE_SHARE or r.normal_hits > rules.MAX_HIT_SHARE * max(r.normal_requests, rules.QUIET)
    if harm or never and r.normal_hits and not r.passed:
        return "harm", "Narrow it or remove it, because it hits visitors who look normal.", "Do not let it challenge or block. Add something to the rule that only the attack has, or take it out."
    if never:
        return "small", "Leave it on Count. This site has too little traffic for the logs to show that it is safe.", f"Even {MOST_DAYS} days of logs would not be enough. Look at the requests it counted in the AWS WAF console yourself before you go further."
    if not enough and until(f) > f.end:
        return "wait", f"Keep counting until {date(until(f))}.", f"By then there is enough normal traffic to tell if the rule is safe. Then run `awaf start --days {math.ceil(needed)}` to copy newer logs, and `awaf rules` again."
    if not enough:
        return "logs", f"To see if it is safe, run `awaf start --days {math.ceil(needed)}` and then `awaf rules`.", "The rule has counted for long enough, but these logs do not go back far enough. If you copy the logs yourself, add older ones."
    if not f.attack_last or f.end - f.attack_last >= WEEK:
        return "remove", "It has not counted the attack for a week. You can remove it.", "Take it out, and add it again if the attack comes back."
    return "safe", "It looks safe to try as a challenge.", "In AWS, change its action from Count to Challenge. Only a browser that opens a page can answer a challenge, so first check that the rule matches no app or API of yours."


def parts(found, clean=review.safe):
    return ", ".join(f"{clean(str(what))} ({n:,})" for what, n in found)


def on_days(days):
    if len(days) <= detect.BASE_DAYS:
        return ", ".join(f"{day:%d %B} ({n:,})" for day, n in days.items())
    top = max(days, key=lambda d: days[d])
    return f"{count(len(days), 'day')} from {min(days):%d %B} to {max(days):%d %B}, most on {top:%d %B} ({days[top]:,})"


def lines(f):
    """What a person reads about one rule. No address of a visitor is in it, and page paths and browser names are cleaned."""
    r, on = f.replay, f.how != "COUNT"
    out = [f"{review.clean(f.name)} ({STATE.get(f.how, 'only counts')}{', a limit' if f.limit else ''})"]
    if not f.total:
        out.append(f"It was in place on {date(f.first)}, and no visitor went over it since.")
    else:
        out.append(f"It matched {count(f.total, 'request')}: {on_days(f.days)}.")
    if f.stopped:
        out.append("Of those, " + ", ".join(f"{n:,} {'was' if n == 1 else 'were'} {STOPPED.get(how, 'let through at once')}" for how, n in f.stopped.items()) + ".")
    if f.passed:
        out.append(f"{count(f.passed, 'request')} came from visitors who had passed its challenge.")
    if f.others:
        out.append(f"Another rule stopped {count(f.others, 'request')} that this one counted.")
    if f.total and not on and r.normal_requests:
        out.append(f"Part of a burst or of probing: {f.attack:,}" + (f" ({f.light:,} from visitors who sent only a few requests and read no other pages)." if f.light else "."))
        hits = f"{count(r.normal_hits, 'request')} from {count(f.visitors, 'visitor')}" if r.normal_hits else "none"
        out.append(f"Look like normal visitors: {hits}, out of {count(r.normal_requests, 'normal request')} in {count(round(r.days, 1), 'day').replace('.0 ', ' ')}. Up to 1 in {round(1 / rules.MAX_HIT_SHARE):,} is fine.")
        if r.normal_hits:
            out.append(f"  They asked for: {parts(f.pages)}. Their browsers: {parts(f.browsers)}.")
        if r.worst_page_share:
            out.append(f"On one page, or on small pages together, that is {r.worst_page_share:.0%} of the answered requests of normal visitors. Up to {rules.MAX_PAGE_SHARE:.0%} is fine.")
        if r.own_hits:
            whose = "on pages with little use, more than one in ten of what these pages got" if f.limit else "came from visitors with the same name or fingerprint as the attack, on pages that hardly anyone else used"
            out.append(f"Not in that share: {r.own_hits} answered requests {whose}. That can be the attacker trying things out first, or a small partner of yours. Find out who it is before you go further.")
        if r.good_bot_hits:
            out.append(f"From known good bots, such as search engines: {r.good_bot_hits:,}. A rule must never hit those.")
    if f.attack_last and not on:
        still = f.end - f.attack_last < WEEK
        out.append(f"{'It still counts the attack' if still else 'It no longer counts the attack'}, last on {date(f.attack_last)}.")
    _, short, longer = step(f)
    return out + [f"Next: {short} {longer}"]


def page(found, site):
    """Everything `awaf rules` prints."""
    if not found:
        return "\n".join([f"No rule from awaf matched anything in the logs of {site}.", *UNSEEN, WHO_CHANGES])
    return "\n\n".join([f"{count(len(found), 'rule')} from awaf in the logs of {site}.", *("\n  ".join(lines(f)) for f in found), "\n".join([*UNSEEN, WHO_CHANGES])])


def line(f):
    """One sentence about a rule for the daily message."""
    kind, short, _ = step(f)
    name, r = review.clean(f.name), f.replay
    if kind == "remove":
        return f"Your rule {name}: {short[0].lower()}{short[1:]}"
    if kind in ("on", "allow"):
        return f"Your rule {name} matched {count(f.week, 'request')} in the last 7 days. {short}"
    normal = f"{r.normal_hits:,} from normal visitors" if r.normal_hits else "none from normal visitors"
    bots = f" and {r.good_bot_hits:,} from known good bots" if r.good_bot_hits else ""
    return f"Your rule {name} counted {count(f.week, 'request')} in the last 7 days, {normal}{bots}. {short}"


def daily_lines(con, day, bursts=()):
    """For the watcher's daily message. `day` is the midnight before now, and the tables of `aws_logs.keep_matched` must be there."""
    # A rule that was taken out stays in the older logs, so after a second quiet week nothing more is said about it.
    return [line(f) for f in follow(con, day - WEEK, day, bursts) if f.quiet_for < 2 * detect.BASE_DAYS]
