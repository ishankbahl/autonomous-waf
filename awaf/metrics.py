"""Writes how the watching goes in the text form that Prometheus reads from a file (2026-12-27)."""
from datetime import UTC

from . import __version__, files, health
from .health import when

NUMBERS = (
    ("last_check_timestamp_seconds", "gauge", "When awaf last finished a check."),
    ("last_log_read_timestamp_seconds", "gauge", "When AWS last let awaf look for new log files, also when there were none."),
    ("newest_log_line_timestamp_seconds", "gauge", "The time of the newest firewall log line awaf has seen."),
    ("log_lag_seconds", "gauge", "How old the newest firewall log line was at the last check."),
    ("open_problems", "gauge", "Problems the last check ran into, such as no new firewall logs or an error inside awaf."),
    ("state_bytes", "gauge", "Size of the saved state on disk."),
    ("requests_read_total", "counter", "Requests read from the logs."),
    ("bursts_total", "counter", "Bursts found."),
    ("messages_sent_total", "counter", "Messages sent, by place."),
    ("messages_failed_total", "counter", "Tries to send a message that failed, by place."),
    ("unread_log_lines_total", "counter", "Log lines awaf could not read."),
    ("unread_log_files_total", "counter", "Log files awaf could not read."),
    ("errors_total", "counter", "Errors inside awaf."),
)
COUNTED = {"requests_read_total": "read", "bursts_total": "bursts", "unread_log_lines_total": "lines", "unread_log_files_total": "files", "errors_total": "errors"}


def escaped(value):
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def labels(**given):
    return "{" + ",".join(f'{k}="{escaped(v)}"' for k, v in given.items()) + "}"


def seconds(text):
    at = when(text)
    return at.replace(tzinfo=UTC).timestamp() if at else None


def values(note, name):
    """(more labels, number) for one line each. Nothing is written for what is not known yet."""
    counts = note.get("counts") or {}
    if name in COUNTED:
        return [({}, counts.get(COUNTED[name], 0))]
    if name.startswith("messages_"):
        kind = "sent:" if name == "messages_sent_total" else "failed:"
        return [({"place": key.removeprefix(kind)}, n) for key, n in sorted(counts.items()) if key.startswith(kind)]
    checked, newest = seconds(note.get("checked")), seconds(note.get("newest"))
    found = {"last_check_timestamp_seconds": checked, "last_log_read_timestamp_seconds": seconds(note.get("good")), "newest_log_line_timestamp_seconds": newest,
             "log_lag_seconds": max(checked - newest, 0) if checked and newest else None, "open_problems": len(health.problems(note)), "state_bytes": note.get("size")}[name]
    return [] if found is None else [({}, found)]


def text(notes):
    out = ["# HELP awaf_build_info The version of awaf that wrote this file.", "# TYPE awaf_build_info gauge", f"awaf_build_info{labels(version=__version__)} 1"]
    for name, kind, about in NUMBERS:
        lines = [f"awaf_{name}{labels(firewall=note.get('name') or '', account=note.get('account') or '', **more)} {n:.15g}" for note in notes for more, n in values(note, name)]
        if lines:
            out += [f"# HELP awaf_{name} {about}", f"# TYPE awaf_{name} {kind}", *lines]
    return "\n".join(out) + "\n"


def write(path, notes):
    files.replace_whole(path, text(notes))
