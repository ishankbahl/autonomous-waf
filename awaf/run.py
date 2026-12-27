# Runs detection, rule drafting and replay day by day over stored logs (2026-12-25)
from dataclasses import dataclass, field
from datetime import timedelta
from itertools import groupby

from awaf import detect, model, rules

REPEAT_QUIET = timedelta(hours=24)
# In live use, a burst this many times bigger than what people were told is news again.
BIGGER = 5
# A burst under this many requests with no safe advice is listed, and nobody is woken for it.
SMALL = 50


@dataclass
class Alert:
    at: object
    flag: detect.Flag
    rule: rules.Rule | None
    replay: rules.Replay | None
    history_days: float
    # Suggested when no rule is safe.
    limit: rules.Limit | None = None
    again: list = field(default_factory=list)
    older: object = None
    # The AI did not confirm it, so nobody was told.
    held: bool = False
    # Other stages of the same attack, each a detect.Flag.
    stages: list = field(default_factory=list)
    # The share of answer codes that had come when the wait for them was over. None when that is no news.
    codes: float | None = None

    @property
    def advice(self):
        return self.rule or self.limit

    @property
    def small(self):
        return self.advice is None and self.older is None and self.flag.n < SMALL


def run(con, first_day, days, params=None, events="events", on_alert=None, fits=None, on_day=lambda done, total: None):
    alerts: list[Alert] = []
    for i in range(days):
        on_day(i, days)
        day = first_day + timedelta(days=i)
        bursts = [f for a in alerts if not a.held for f in (a.flag, *a.again)]
        base = detect.build_baseline(con, day, events, again_from=day - timedelta(days=1) if i else None, bursts=bursts)
        flags = detect.score_range(con, day, day + timedelta(days=1), base, params, events)
        for _, found in groupby(detect.merge(con, flags), key=lambda f: f.window):
            for a in judge_all(con, found, alerts, base, fits, events=events):
                if on_alert:
                    on_alert(con, a)
    on_day(days, days)
    return alerts


# The new alerts of one ten-minute block, the most suspicious first, so the AI looks at those first.
def judge_all(con, flags, alerts, base, fits=None, bigger=None, events="events"):
    new = [a for f in flags if (a := judge(con, f, alerts, base, fits, bigger, events))]
    return sorted(new, key=lambda a: -model.first(a.flag))


# A burst nobody was told about may hide a later one only for a day, and only while that one is not much bigger.
def covers(alert, flag, bigger=None):
    if alert.held:
        return flag.window - alert.flag.window <= REPEAT_QUIET and flag.n <= 2 * alert.flag.n
    return not bigger or flag.n <= bigger * alert.flag.n


# Adds one burst to the alerts: a new alert, or another sighting of one that already covers it (then None is returned).
def judge(con, f, alerts, base, fits=None, bigger=None, events="events"):
    alerts_that_count = [a for a in alerts if not a.held or covers(a, f)]
    drafted = [a for a in alerts_that_count if a.advice and f.window - a.flag.window <= timedelta(days=detect.BASE_DAYS)]
    earlier = covering(con, f, drafted) or repeated(f, alerts_that_count)
    if earlier and any(covers(a, f, bigger) for a in alerts if a is earlier or a.older is earlier):
        earlier.again.append(f)
        return None
    if earlier and earlier.advice:
        a = Alert(f.window + timedelta(minutes=10), f, None, None, base["days"], older=earlier)
        alerts.append(a)
        return a
    advice, rep = rules.suggest(con, f, base, [a.rule for a in drafted if a.rule], fits, events)
    limit = advice if isinstance(advice, rules.Limit) else None
    a = Alert(f.window + timedelta(minutes=10), f, None if limit else advice, rep, base["days"], limit=limit)
    if a.rule is None:
        a.older = covering(con, f, [x for x in alerts_that_count if x.advice])
    alerts.append(a)
    return a


# The earlier alert whose rule or limit handles most of this burst, when the ones so far already handle nearly all of it.
def covering(con, flag, drafted):
    if not drafted:
        return None
    rules.suspects(con, flag)
    parts = [rules.handled(a.advice) for a in drafted]
    vals = [v for _, vs in parts for v in vs]
    hit = " OR ".join(s for s, _ in parts)
    each = ", ".join(f"avg(coalesce({s}, false)::INT)" for s, _ in parts)
    share, *shares = con.execute(f"SELECT avg(coalesce({hit}, false)::INT), {each} FROM suspects", vals * 2).fetchone()
    return drafted[shares.index(max(shares))] if share >= rules.MIN_COVER else None


# An alert without advice for the same visitor or name, from the past day, or the past week for a small one. A small one never stands in for a burst worth a message.
def repeated(flag, alerts):
    asked = [(a, flag.window - a.flag.window) for a in alerts if a.advice is None and a.flag.keys == flag.keys]
    if flag.n < SMALL:
        week = timedelta(days=detect.BASE_DAYS)
        same = [a for a, ago in asked if ago <= REPEAT_QUIET or (ago <= week and flag.n <= BIGGER * a.flag.n)]
    else:
        same = [a for a, ago in asked if ago <= REPEAT_QUIET and not a.small]
    return max(same, key=lambda a: a.flag.n, default=None)
