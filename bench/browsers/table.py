# Turns the recorded visits into one table of client, connection fingerprint and system (2026-12-27)
import collections
import datetime
import json
import pathlib
import sys


def table(recordings):
    seen = collections.Counter()
    days = {}
    for system, path in recordings:
        for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
            visit = json.loads(line)
            key = (system, visit["ua"] or "", visit["ja4"])
            seen[key] += 1
            days[key] = f"{datetime.datetime.fromtimestamp(visit['at'], datetime.UTC):%Y-%m-%d}"
    return [{"system": s, "ua": ua, "ja4": ja4, "requests": n, "recorded": days[(s, ua, ja4)]} for (s, ua, ja4), n in sorted(seen.items())]


if __name__ == "__main__":
    out, *recordings = sys.argv[1:]
    rows = table(r.split("=", 1) for r in recordings)
    pathlib.Path(out).write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(len(rows), "rows")
