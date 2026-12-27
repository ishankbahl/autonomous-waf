"""What `awaf watch` says: plain lines for people, or one JSON object on each line for machines (2026-12-27)."""
import contextlib
import io
import json
import os
import sys
from datetime import UTC, datetime
from typing import Any

from .review import ADDRESS

LOST = "Some lines before this one could not be written. Is the disk with this log full? The messages were sent as always."


def stamp():
    return f"{datetime.now(UTC):%Y-%m-%dT%H:%M:%S.%f}"[:-3] + "Z"


# Escaping everything outside plain ASCII keeps a hidden character from starting a new line in somebody's log tool.
def line(**facts):
    return json.dumps(facts, ensure_ascii=True, default=str) + "\n"


class Steady(io.TextIOBase):
    """A stream that goes on when its disk is full or nobody reads it any more."""

    def __init__(self, to):
        # A program without a window has no streams at all.
        self.to, self.lost = to or open(os.devnull, "w", encoding="utf-8"), False

    def writable(self):
        return True

    def isatty(self):
        try:
            return self.to.isatty()
        except ValueError:
            return False

    def write(self, text):
        self.trying(self.to.write, text)
        return len(text)

    def flush(self):
        self.trying(self.to.flush)

    def trying(self, do, *args):
        try:
            do(*args)
        except (OSError, ValueError):
            self.lost = True


class Lines(io.TextIOBase):
    """Stands in for stdout or stderr. Whatever is printed becomes the text of one JSON line."""

    def __init__(self, to, level="info"):
        self.to, self.level, self.waiting, self.about = to, level, "", {}

    def writable(self):
        return True

    def isatty(self):
        return False

    def write(self, text):
        self.waiting += text
        return len(text)

    def flush(self):
        text, self.waiting = self.waiting.strip(), ""
        if text:
            self.put("note", self.level, text)

    def put(self, event, level, text, **facts):
        if self.waiting:
            self.flush()
        text = ADDRESS.sub("[address]", text.strip())
        self.to.write(line(**{"time": stamp(), "level": level, "event": event} | self.about | {"text": text} | facts))
        self.to.flush()


class Log:
    """Everything the watching says goes through here. Without JSON it is printed as a person would read it."""

    def __init__(self, say, lines=None, before=""):
        self.say, self.lines, self.before = say, lines, before

    def __call__(self, event, text, level="info", **facts):
        to: Any = self.lines.to if self.lines else sys.stdout
        if getattr(to, "lost", False):
            to.lost = False
            self("problem", LOST, "warning")
        if self.lines:
            self.lines.put(event, level, text, **facts)
        else:
            self.say(text if event == "message" else f"{self.before}{text}" if not text.startswith("\n") else f"\n{self.before}{text[1:]}")

    def finding(self, found):
        if self.lines:
            self.lines.to.write(line(**found, level="info"))
            self.lines.to.flush()

    # The lines a library prints in between belong to the firewall that is being checked.
    def now_about(self, about):
        if not self.lines:
            return {}
        before, self.lines.about = self.lines.about, about
        return before


@contextlib.contextmanager
def steady(as_json):
    """Watching goes on when stdout or stderr fails. With as_json both become JSON lines, and it gives the stdout one."""
    before = sys.stdout, sys.stderr
    out: Any = Steady(sys.stdout)
    wrong: Any = Steady(sys.stderr)
    if as_json:
        out, wrong = Lines(out), Lines(wrong, "error")
    sys.stdout, sys.stderr = out, wrong
    try:
        yield out if as_json else None
    finally:
        out.flush()
        wrong.flush()
        sys.stdout, sys.stderr = before
