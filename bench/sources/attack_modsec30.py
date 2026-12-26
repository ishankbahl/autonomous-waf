# Turns 30 days of ModSecurity audit records from shared web hosting into campaigns (2026-12-27)
import io
import pathlib
import re
import sys
import zipfile
from collections import Counter

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import attack_common as c

HEAD = re.compile(r"^\[([^\]]+)\] \S+ (\S+) \d+ \S+ \d+")
# These two tag kinds also fire on ordinary visitors, so they do not count as signs of an attack.
SIGN = re.compile(r'\[tag "attack-(?!protocol|generic)([a-z-]+)"\]')


def rows(raw):
    z = zipfile.ZipFile(raw)
    for name in sorted(n for n in z.namelist() if n.endswith(".log")):
        part, r = None, None
        for line in io.TextIOWrapper(z.open(name), "utf8", errors="replace"):
            line = line.rstrip("\r\n")
            m = re.match(r"^--[0-9a-f]+-([A-Z])--$", line)
            if m:
                part = m.group(1)
                if part == "A":
                    r = {"ua": "-", "status": None, "signs": 0}
                elif part == "Z" and r and r.get("ts") and r.get("method"):
                    yield r
                    r = None
                first = True
                continue
            if r is None or not line:
                continue
            if part == "A" and (h := HEAD.match(line)):
                r["ts"], r["client"] = c.when(h[1]), h[2]
            elif part == "B" and first:
                r["method"], r["path"] = c.split_request(line)
                first = False
            elif part == "B" and line.lower().startswith("user-agent:"):
                r["ua"] = line[11:].strip() or "-"
            elif part == "F" and first:
                s = re.match(r"^HTTP/\S+ (\d{3})", line)
                r["status"], first = int(s[1]) if s else None, False
            elif part == "H" and SIGN.search(line):
                r["signs"] = 1


why = "our rule: requests that set off a ModSecurity rule, same User-Agent, gaps under 1 hour; kept when over half post to a login page (password guessing) or carry an attack tag (scan)"
kept, left = [], Counter()
for run in c.honeypot(rows(next(pathlib.Path(sys.argv[1]).glob("*.bin"))), why):
    login = c.mostly_login(run)
    if run[0]["tool"].startswith(("crawler name", "WordPress")) or not (login or sum(r["signs"] for r in run) * 2 > len(run)):
        left[run[0]["tool"]] += 1
    else:
        kept.append(run)
print("runs left out:", sum(left.values()), left.most_common(40))
c.write("modsec30", kept, sys.argv[2])
