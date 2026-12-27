"""Health check inside the container: is awaf still checking the logs? (2026-12-27)"""
import os
import pathlib
import sys
import time

# awaf rewrites its report at every check, which is every five minutes.
REPORT, LATE = "/data/awaf-live/report.html", 30 * 60
# The first start copies a week of logs before the first check.
FIRST_START = 3 * 60 * 60


def running_for():
    """Seconds since process 1, which is awaf, started."""
    ticks = pathlib.Path("/proc/1/stat").read_text(encoding="utf-8").rpartition(")")[2].split()[19]
    return float(pathlib.Path("/proc/uptime").read_text(encoding="utf-8").split()[0]) - int(ticks) / os.sysconf("SC_CLK_TCK")


def problem(report, running):
    """What is wrong, or nothing. Both numbers are ages in seconds; no report has no age."""
    if report is not None and report < LATE or running < FIRST_START:
        return None
    return "no check has finished yet" if report is None else f"the last check was {report / 60:.0f} minutes ago"


if __name__ == "__main__":
    try:
        age = time.time() - pathlib.Path(REPORT).stat().st_mtime
    except FileNotFoundError:
        age = None
    if wrong := problem(age, running_for()):
        sys.exit(wrong)
