# Turns the Flypaper web honeypot days into campaigns (2026-12-27)
import gzip
import json
import pathlib
import sys
from datetime import UTC, datetime

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import attack_common as c


def rows(raw):
    for f in sorted(pathlib.Path(raw).glob("web-*.jsonl.gz")):
        for line in gzip.open(f, "rt", encoding="utf8", errors="replace"):
            r = json.loads(line)
            ts = r["ts"]
            t = datetime.fromtimestamp(ts / 1e6, UTC).replace(tzinfo=None) if isinstance(ts, (int, float)) else datetime.fromisoformat(str(ts).replace("Z", "+00:00")).astimezone(UTC).replace(tzinfo=None)
            yield {"ts": t, "client": r.get("src_ip") or "-", "ua": r.get("user_agent") or "-", "method": r.get("method") or "-", "path": c.clean(r.get("path")), "status": None, "login": r.get("username") or r.get("password")}


why = "our rule: honeypot, same User-Agent, gaps under 1 hour; password guessing when over half of the requests carry a login"
c.write("flypaper", c.honeypot(rows(sys.argv[1]), why), sys.argv[2])
