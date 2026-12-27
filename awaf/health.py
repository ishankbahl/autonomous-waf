"""Says how the watching is going, from small files that `awaf watch` writes. No network and no AWS (2026-12-27)."""
import os
import pathlib
from datetime import UTC, datetime, timedelta

from . import files, lock
from .messages import PROJECT

NAME, LAYOUT, STATE = "health.json", 1, "watch.duckdb"
FINE, LATE, NEVER, DAMAGED, STOPPED = 0, 3, 4, 5, 6
MINUTES, MUCH, BEHIND = 30, timedelta(hours=3), timedelta(days=1)
BUSY = ("setting up", "mending")
HELP = f" If this does not go away, start `awaf watch` again. If that does not help, open a new issue at {PROJECT}/issues and add the details."


def utc_now():
    return datetime.now(UTC).replace(tzinfo=None)


def write(folder, note):
    files.replace_whole(pathlib.Path(folder) / NAME, files.as_text({"layout": LAYOUT} | note))


def read(folder):
    """What the last run wrote. An empty one when there is nothing, or nothing that can be used."""
    try:
        found = files.read_object(pathlib.Path(folder) / NAME)
    except (OSError, ValueError):
        return {}
    return found if found and found.get("layout") == LAYOUT else {}


def when(text):
    try:
        return datetime.fromisoformat(text) if text else None
    except (TypeError, ValueError):
        return None


def ago(since, now):
    minutes = max(int((now - since).total_seconds()) // 60, 0)
    n, word = (minutes, "minute") if minutes < 120 else (minutes // 60, "hour") if minutes < 2880 else (minutes // 1440, "day")
    return f"{n} {word}{'' if n == 1 else 's'} ago"


def problems(note):
    return list(dict.fromkeys(str(p) for p in [*(note.get("problems") or []), *(note.get("refused") or [])]))


def refused_since(note):
    """When the first message was refused, of those that still wait. None when all arrived."""
    waits = [note.get("unsent"), *(added for _, _, added in note.get("waiting") or [])]
    return min((t for t in map(when, waits) if t), default=None)


def unwatched(note):
    """The problems with which an attack can go by without a message, from the second check in a row, as with the message about them."""
    return {kind: x for kind, x in (note.get("unwatched") or {}).items() if x["times"] >= 2}


def look(folder, now, late=MINUTES, name=None):
    """The exit code and one plain line for one firewall."""
    note = read(folder)
    name, good = name or note.get("label") or pathlib.Path(folder).name, when(note.get("good"))
    last = f"Its logs were last read {ago(good, now)}." if good else "Its logs were never read."
    blind, refused = unwatched(note), refused_since(note)
    wrong = [p for p in problems(note) if p not in [x["what"] for x in blind.values()]]
    trouble = f" Problem: {' '.join(wrong)}" if wrong else ""
    if not note:
        there = (pathlib.Path(folder) / STATE).is_file()
        return NEVER, f"{name}: never checked by this version of awaf. Start `awaf watch`." if there else f"{name}: never checked. Start `awaf watch`."
    if not note.get("once") and not lock.taken(folder):
        return STOPPED, f"{name}: not running. {last} Start `awaf watch` again."
    if note.get("state") == "damaged":
        return DAMAGED, f"{name}: the kept logs are damaged. {last}{trouble}"
    if not good:
        return NEVER, f"{name}: not checked yet. " + ("awaf is copying and reading the past week of logs." if note.get("state") in BUSY else "awaf is running, but it could not read the logs so far.") + trouble
    if blind:
        what = " ".join(f"{x['what']} {x['then']}{HELP if kind == 'unexpected' else ''} awaf first saw this {ago(when(x['since']), now)}." for kind, x in blind.items())
        return LATE, f"{name}: attacks can go by without a message. {what} awaf could last look for new logs {ago(good, now)}.{trouble}"
    if now - good > timedelta(minutes=late):
        return LATE, f"{name}: late. {last}{trouble}"
    if refused and now - refused > timedelta(minutes=late):
        return LATE, f"{name}: messages do not arrive. The first one was refused {ago(refused, now)}. {last}{trouble}"
    newest = when(note.get("newest"))
    return FINE, f"{name}: fine. {last}" + (f" The newest log line is from {newest:%d %b %H:%M} UTC." if newest else "") + trouble


def behind(note, now):
    """Whether the next check has days of logs to read. On a busy site that can take hours."""
    good = when(note.get("good"))
    return not good or now - good > BEHIND


def works(folder, now):
    """Whether the program itself still goes round. A sign-in that ended does not count, because a restart cannot mend that."""
    note = read(folder)
    alive = when(note.get("alive"))
    limit = MUCH if note.get("starting") or note.get("state") in BUSY else timedelta(minutes=MINUTES)
    return bool(alive) and lock.taken(folder) and now - alive <= limit


def folders(args):
    """The folders to look in, each with the name the person gave it."""
    if args.settings:
        from . import settings
        s = settings.load(args.settings)
        data = s.data if isinstance(args.data, settings.Default) else args.data
        return [(pathlib.Path(data) / f.folder, f.label) for f in settings.pick(s.firewalls, args.firewall)]
    found = sorted({p.parent for name in (NAME, STATE) for p in pathlib.Path(args.data).glob(f"*/{name}")})
    return [(p, None) for p in found if args.firewall in (None, p.name)]


def run(args, say, now=None):
    """`awaf health`. The highest code counts, so one firewall that is not checked is never hidden by the others."""
    now, found = now or utc_now(), folders(args)
    if not found:
        say("Nothing was ever watched from this folder. Start `awaf watch`, or name the folder with --data or --settings.")
        return NEVER
    if args.running:
        fine = any(works(folder, now) for folder, _ in found)
        say("awaf watch is running." if fine else f"awaf watch does not go round any more, or is not running. It should have finished a round in the last {MINUTES} minutes.")
        return FINE if fine else STOPPED
    codes = []
    for folder, name in found:
        code, text = look(folder, now, args.late, name)
        codes.append(code)
        say(text)
    return max(codes)


def named(args):
    args.settings = args.settings or os.environ.get("AWAF_SETTINGS")
    return args
