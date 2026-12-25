# Runs detection, rule drafting and replay day by day over stored logs (2026-12-25)
from dataclasses import dataclass, field
from datetime import timedelta

from awaf import detect, rules

REPEAT_QUIET = timedelta(hours=24)


@dataclass
class Alert:
    at: object
    flag: detect.Flag
    rule: rules.Rule | None
    replay: rules.Replay | None
    history_days: float
    again: list = field(default_factory=list)
    older: object = None


def run(con, first_day, days, params=None, events="events", on_alert=None, fits=None, on_day=lambda done, total: None):
    alerts = []
    for i in range(days):
        on_day(i, days)
        day = first_day + timedelta(days=i)
        base = detect.build_baseline(con, day, events)
        flags = detect.score_range(con, day, day + timedelta(days=1), base, params, events)
        for f in detect.merge(con, flags):
            drafted = [a for a in alerts if a.rule and f.window - a.flag.window <= timedelta(days=detect.BASE_DAYS)]
            earlier = covering(con, f, drafted) or repeated(f, alerts)
            if earlier:
                earlier.again.append(f)
                continue
            rule, rep = rules.draft(con, f, base["days"], [a.rule for a in drafted], fits)
            a = Alert(f.window + timedelta(minutes=10), f, rule, rep, base["days"])
            if rule is None:
                a.older = covering(con, f, [x for x in alerts if x.rule])
            alerts.append(a)
            if on_alert:
                on_alert(con, a)
    on_day(days, days)
    return alerts


# The earlier alert whose rule counts most of this burst, when the rules so far already count nearly all of it.
def covering(con, flag, drafted):
    if not drafted:
        return None
    cond, vals = detect.where(flag.keys)
    parts = [a.rule.sql() for a in drafted]
    vals_of_rules = [v for _, vs in parts for v in vs]
    hit = " OR ".join(s for s, _ in parts)
    each = ", ".join(f"avg(({s})::INT)" for s, _ in parts)
    share, *shares = con.execute(f"SELECT avg(({hit})::INT), {each} FROM cur WHERE w = ? AND {cond}", vals_of_rules * 2 + [flag.window] + vals).fetchone()
    return drafted[shares.index(max(shares))] if share >= rules.MIN_COVER else None


def repeated(flag, alerts):
    return next((a for a in alerts if a.rule is None and a.flag.keys == flag.keys and flag.window - a.flag.window <= REPEAT_QUIET), None)
