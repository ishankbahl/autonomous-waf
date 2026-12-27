# Writes requests as the log files AWS would have saved for them (2026-12-25)
import gzip
import hashlib
import json
import pathlib
from collections import defaultdict
from urllib.parse import quote

ACCOUNT, ACL = "123456789012", "shop-acl"
# Private text that must never reach the events table.
SECRET = "hunter2-do-not-keep"
FIELDS = """date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status cs(Referer) cs(User-Agent) cs-uri-query cs(Cookie) x-edge-result-type x-edge-request-id x-host-header cs-protocol
cs-bytes time-taken x-forwarded-for ssl-protocol ssl-cipher x-edge-response-result-type cs-protocol-version fle-status fle-encrypted-fields c-port time-to-first-byte x-edge-detailed-result-type
sc-content-type sc-content-len sc-range-start sc-range-end""".split()


def request_id(i):
    return hashlib.sha256(str(i).encode()).hexdigest()[:55] + "=="


def trace_id(i):
    h = hashlib.sha256(str(i).encode()).hexdigest()
    return f"Root=1-{h[:8]}-{h[8:32]}"


# What the rules did with a request: `counted` and `passed` hold rule names, `ended` a rule name and its action, `group` the rule group they are in, `limits` the limits AWS looked at, and `fields` anything else to write as it is.
def ruled(out, r):
    ended = {"ruleId": r["ended"][0], "action": r["ended"][1], "ruleMatchDetails": None} if r.get("ended") else None
    also = [{"ruleId": n, "action": a, "ruleMatchDetails": []} for a, names in (("COUNT", r.get("counted", ())), ("CHALLENGE", r.get("passed", ()))) for n in names]
    out["rateBasedRuleList"] = [{"rateBasedRuleId": f"id_{n}", "rateBasedRuleName": n, "limitKey": "IP", "limitValue": r["ip"], "maxRateAllowed": 100, "evaluationWindowSec": 300} for n in r.get("limits", ())]
    if ended:
        out |= {"action": ended["action"], "terminatingRuleId": r.get("group") or ended["ruleId"], "terminatingRuleType": "GROUP" if r.get("group") else "REGULAR"}
    if r.get("group"):
        out["ruleGroupList"] = [{"ruleGroupId": f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/rulegroup/{r['group']}/2222", "terminatingRule": ended, "nonTerminatingMatchingRules": also, "excludedRules": None, "customerConfig": None}]
    else:
        out["nonTerminatingMatchingRules"] = also
    out |= r.get("fields", {})


def waf(r, source="CF", site="123456789012:EDFDVBD6EXAMPLE", headers=(), action="ALLOW", labels=(), agent="User-Agent"):
    heads = [{"name": "Host", "value": "shop.example.com"}, {"name": "Cookie", "value": f"session={SECRET}"}, *({"name": k, "value": v} for k, v in headers)]
    if r["ua"] not in (None, "", "-"):
        heads.insert(1, {"name": agent, "value": r["ua"]})
    out = {"timestamp": round(r["ts"].timestamp() * 1000), "formatVersion": 1, "webaclId": f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/webacl/{ACL}/1111", "terminatingRuleId": "Default_Action",
           "terminatingRuleType": "REGULAR", "action": action, "terminatingRuleMatchDetails": [], "httpSourceName": source, "httpSourceId": site, "ruleGroupList": [], "rateBasedRuleList": [],
           "nonTerminatingMatchingRules": [], "requestHeadersInserted": None, "responseCodeSent": None,
           "httpRequest": {"clientIp": r["ip"], "country": "US", "headers": heads, "uri": r["path"], "args": f"token={SECRET}", "httpVersion": "HTTP/1.1", "httpMethod": r["method"],
                           "requestId": trace_id(r["i"]) if source == "ALB" else request_id(r["i"])}, "labels": [{"name": n} for n in labels]}
    if r.get("ja4"):
        out["ja4Fingerprint"] = r["ja4"]
    ruled(out, r)
    return json.dumps(out, separators=(",", ":"))


def cloudfront(r):
    v = dict.fromkeys(FIELDS, "-") | {"date": f"{r['ts']:%Y-%m-%d}", "time": f"{r['ts']:%H:%M:%S}", "c-ip": r["ip"], "cs-method": r["method"], "cs(Host)": "d111.cloudfront.net", "cs-uri-stem": r["path"],
                                      "sc-status": str(r["status"]), "cs(User-Agent)": quote(r["ua"] or "-", safe="/;(),:+*!'"), "cs-uri-query": f"token={SECRET}", "cs(Cookie)": f"session={SECRET}", "x-edge-request-id": request_id(r["i"])}
    return v


def cloudfront_tsv(r):
    return "\t".join(cloudfront(r).values())


def cloudfront_json(r):
    return json.dumps(cloudfront(r))


def alb(r):
    agent, path = (t.replace("\\", "\\x5C").replace('"', "\\x22") for t in (r["ua"] or "-", r["path"]))
    host = f"[{r['ip']}]" if ":" in r["ip"] else r["ip"]
    return (f'https {r["ts"].isoformat(timespec="microseconds")}Z app/shop/50dc6c495c0c9188 {host}:2817 10.0.0.1:80 0.000 0.001 0.000 {r["status"]} {r["status"]} 34 366 '
            f'"{r["method"]} https://shop.example.com:443{path}?token={SECRET} HTTP/1.1" "{agent}" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 '
            f'arn:aws:elasticloadbalancing:us-east-2:{ACCOUNT}:targetgroup/web/73e2d6bc24d8a067 "{trace_id(r["i"])}" "shop.example.com" "-" 0 {r["ts"].isoformat()}Z "forward" "-" "-" "10.0.0.1:80" "{r["status"]}" "-" "-" TID_1234 "-" "-" "-"')


def save(path, lines, head=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8", newline="\n", compresslevel=1) as f:
        f.write(head + "\n".join(lines) + "\n")


def write_waf(folder, rows, minutes=5, name=ACL, **kw):
    groups = defaultdict(list)
    for r in rows:
        groups[r["ts"].replace(minute=r["ts"].minute // minutes * minutes, second=0, microsecond=0)].append(waf(r, **kw))
    for t, lines in groups.items():
        save(pathlib.Path(folder) / f"AWSLogs/{ACCOUNT}/WAFLogs/cloudfront/{name}/{t:%Y/%m/%d/%H/%M}/{ACCOUNT}_waflogs_cloudfront_{name}_{t:%Y%m%dT%H%MZ}_ab12.log.gz", lines)


def write_access(folder, rows, shape):
    groups = defaultdict(list)
    line = {"tsv": cloudfront_tsv, "json": cloudfront_json, "alb": alb}[shape]
    for r in rows:
        groups[r["ts"].replace(minute=0, second=0, microsecond=0)].append(line(r))
    for t, lines in groups.items():
        if shape == "alb":
            save(pathlib.Path(folder) / f"AWSLogs/{ACCOUNT}/elasticloadbalancing/us-east-2/{t:%Y/%m/%d}/{ACCOUNT}_elasticloadbalancing_us-east-2_app.shop.50dc6c495c0c9188_{t:%Y%m%dT%H%MZ}_10.0.0.1_x1.log.gz", lines)
        else:
            save(pathlib.Path(folder) / f"cdn/EDFDVBD6EXAMPLE.{t:%Y-%m-%d-%H}.a1b2c3d4.gz", lines, f"#Version: 1.0\n#Fields: {' '.join(FIELDS)}\n" if shape == "tsv" else "")
