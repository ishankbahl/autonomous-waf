# Turns the personal server attack log into campaigns (2026-12-27)
import csv
import gzip
import pathlib
import sys
from datetime import datetime

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import attack_common as c


def rows(raw):
    for f in sorted(pathlib.Path(raw).glob("web_attacks_*.csv.gz")):
        for r in csv.DictReader(gzip.open(f, "rt", encoding="utf8", errors="replace", newline="")):
            t = datetime.fromisoformat(r["timestamp_utc"].replace("Z", "+00:00")).replace(tzinfo=None)
            status = int(r["status"]) if r["status"].isdigit() else None
            yield {"ts": t, "client": r["src_ip"], "ua": r["user_agent"] or "-", "method": r["method"] or "-", "path": c.clean(r["path"]), "status": status}


why = "our rule: rows the owner picked by suspicious path, same User-Agent, gaps under 1 hour; password guessing when over half of the requests post to a login page"
c.write("vps", c.honeypot(rows(sys.argv[1]), why), sys.argv[2])
