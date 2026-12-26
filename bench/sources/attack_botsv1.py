# Turns the web traffic of the BOTS v1 exercise into staged campaigns (2026-12-27)
import gzip
import json
import pathlib
import sys
from datetime import UTC, datetime

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import attack_common as c

SCAN, GUESS, INNER = "40.80.148.42", "23.22.63.114", "192.168.2.50"
SITE = "192.168.250.70"


def one(r, k):
    v = r.get(k)
    return (v[0] if isinstance(v, list) else v) or ""


def found(raw):
    outside, inside = [], []
    for line in gzip.open(pathlib.Path(raw) / "botsv1.stream-http.json.gz", "rt", encoding="utf8", errors="replace"):
        x = json.loads(line).get("result")
        if not x or not one(x, "http_method"):
            continue
        ip, status = one(x, "src_ip"), str(one(x, "status"))
        t = datetime.fromisoformat(one(x, "timestamp").replace("Z", "+00:00"))
        r = {"ts": t.astimezone(UTC).replace(tzinfo=None) if t.tzinfo else t, "client": ip, "ua": one(x, "http_user_agent") or "-",
             "method": one(x, "http_method"), "path": c.clean(one(x, "uri_path")), "status": int(status) if status.isdigit() else None}
        name = c.tool(r["ua"])
        if ip == INNER:
            inside.append(r | {"tool": "Nessus", "kind": "scan", "step": "scan", "label_from": "our rule: every request from an address that names Nessus in the same minutes"})
        elif ip == SCAN and one(x, "dest_ip") == SITE:
            by_hand = name == "browser name: Internet Explorer"
            r |= {"tool": name, "kind": "exploit", "step": "admin login and file manager"} if by_hand else {"tool": "acunetix", "kind": "scan", "step": "scan"}
            outside.append(r | {"label_from": "our rule: address, User-Agent and path; the scanner names itself in a header of most of its requests"})
        elif ip == GUESS and one(x, "dest_ip") == SITE:
            shell = r["path"] == "/joomla/agent.php"
            r |= {"tool": "web shell client with changing browser names", "kind": "web shell", "step": "web shell"} if shell else {"tool": name, "kind": "password guessing", "step": "password guessing"}
            outside.append(r | {"label_from": "our rule: address, User-Agent and path"})
    return [c.staged(outside), c.staged(inside)]


c.write("botsv1", found(sys.argv[1]), sys.argv[2])
