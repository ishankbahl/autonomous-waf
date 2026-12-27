# Writes a drafted rule or limit as an AWS WAF rule that only counts (2026-12-27)
import hashlib
import json
import re

from awaf import proxies
from awaf.rules import Limit, Rule

# The API takes patterns of up to 512 characters, but the AWS WAF quotas page allows only 200.
MAX_TEXT, MAX_REGEX = 200, 200
# Capacity units one web ACL can hold.
MAX_UNITS = 5000
# The time spans and the lowest limit AWS offers for counting one visitor's requests.
SPANS, LEAST = (60, 120, 300, 600), 10
HEX = "[0-9a-fA-F]{16,}"
DIGIT = "[^/.]*[0-9]"
# Same meaning as * in store.template_sql: a number, a long hex text, or any text with four digits and no dot.
ANY = rf"(?:[0-9]+|{HEX}|{DIGIT * 4}[^/.]*|\*)"
# The names `as_aws` gives, with or without the mark at the end that older versions did not write.
OURS = re.compile(r"awaf-\d{8}-\d+(-[0-9a-f]{8})?", re.A)
PLAIN = [{"Priority": 0, "Type": "NONE"}]
LOWER = [{"Priority": 0, "Type": "LOWERCASE"}]
PATH: dict = {"UriPath": {}}
AGENT = {"SingleHeader": {"Name": "user-agent"}}
NUMBERS = "the replay writes numbers in page names as *, so it can't check this text"


class DoesNotFit(ValueError):
    pass


def plain(value):
    if not value.isascii() or not value.isprintable():
        raise DoesNotFit("it holds characters that AWS may compare differently")


def text(field, value, where="EXACTLY"):
    plain(value)
    if len(value) > MAX_TEXT:
        raise DoesNotFit(f"AWS compares at most {MAX_TEXT} characters and this has {len(value)}")
    return {"ByteMatchStatement": {"SearchString": value, "FieldToMatch": field, "TextTransformations": PLAIN, "PositionalConstraint": where}}


def regex(pattern, change=PLAIN):
    if len(pattern) > MAX_REGEX:
        raise DoesNotFit(f"AWS takes patterns of at most {MAX_REGEX} characters and this has {len(pattern)}")
    return {"RegexMatchStatement": {"RegexString": pattern, "FieldToMatch": PATH, "TextTransformations": change}}


def segment(s):
    if s == "*":
        return ANY
    number = "[0-9]+" if "." in s else "[0-9]{1,3}"
    return rf"(?:{number}|{HEX}|\*)".join(re.escape(x) for x in s.split("*"))


def page(path, prefix=False):
    if re.search(f"[0-9]|{HEX}", path):
        raise DoesNotFit(NUMBERS)
    if "*" not in path:
        return text(PATH, path, "STARTS_WITH" if prefix else "EXACTLY")
    plain(path)
    return regex("^" + "/".join(segment(s) for s in path.split("/")) + ("" if prefix else "$"))


# The replay writes a part of a path that holds many numbers and no dot as *, so a piece that cuts into a part has to show its dot.
def cut_safely(part, edge):
    return edge == "/" or ("." in part and not re.match("[0-9a-fA-F]", edge))


def piece(how, value):
    if how == "is":
        return page(value)
    parts = value.split("/")
    left = how == "starts" or cut_safely(parts[0], value[0])
    right = how == "ends" or cut_safely(parts[-1], value[-1])
    if not (left and right) or re.search(f"[0-9*]|{HEX}", value):
        raise DoesNotFit(NUMBERS)
    return text(PATH, value, {"starts": "STARTS_WITH", "ends": "ENDS_WITH", "has": "CONTAINS"}[how])


# AWS takes short patterns only, so a long list becomes several patterns, and any one of them is enough.
def any_of(words, head="", tail="", change=PLAIN):
    packs: list[list[str]] = [[]]
    for w in words:
        plain(w)
        if packs[-1] and len(head + "|".join([*packs[-1], w]) + tail) > MAX_REGEX:
            packs.append([])
        packs[-1].append(w)
    return either([regex(head + "|".join(p) + tail, change) for p in packs])


def agent(ua):
    if ua != "-":
        return text(AGENT, ua)
    some = {"SizeConstraintStatement": {"FieldToMatch": AGENT, "ComparisonOperator": "GE", "Size": 1, "TextTransformations": PLAIN}}
    return either([{"NotStatement": {"Statement": some}}, text(AGENT, "-")])


def either(parts, word="OrStatement"):
    return parts[0] if len(parts) == 1 else {word: {"Statements": parts}}


def statement(rule):
    parts = []
    if rule.ja4 is not None:
        parts.append(text({"JA4Fingerprint": {"FallbackBehavior": "NO_MATCH"}}, rule.ja4))
    if rule.ua is not None:
        parts.append(agent(rule.ua))
    if rule.method is not None:
        parts.append(text({"Method": {}}, rule.method))
    if rule.paths:
        parts.append(either([page(p) for p in rule.paths]))
    if rule.prefix is not None:
        parts.append(page(rule.prefix, prefix=True))
    if rule.parts:
        parts.append(either([piece(how, value) for how, value in rule.parts]))
    if rule.listed:
        parts.append(any_of([re.escape(w) for w in rule.listed], change=LOWER))
    if rule.asn is not None:
        parts.append({"AsnMatchStatement": {"AsnList": [rule.asn]}})
    return either(parts, "AndStatement")


def limit_statement(limit):
    if limit.minutes * 60 not in SPANS or limit.most < LEAST:
        raise DoesNotFit(f"AWS counts over {', '.join(str(s // 60) for s in SPANS)} minutes and takes limits from {LEAST}")
    scope = [statement(limit.on)] if limit.on != Rule() else []
    if limit.outside:
        scope.append({"NotStatement": {"Statement": any_of(["$", *(re.escape(s[1:]) for s in limit.outside)], "^/(?:", ")")}})
    what = {"Limit": limit.most, "EvaluationWindowSec": limit.minutes * 60, "AggregateKeyType": "IP"}
    if limit.header:
        what |= {"AggregateKeyType": "FORWARDED_IP", "ForwardedIPConfig": {"HeaderName": limit.header, "FallbackBehavior": "NO_MATCH"}}
    return {"RateBasedStatement": what | ({"ScopeDownStatement": either(scope, "AndStatement")} if scope else {})}


def of(advice):
    return limit_statement(advice) if isinstance(advice, Limit) else statement(advice)


def units(s):
    """At most how many of a web ACL's capacity units a statement takes, by the costs in the AWS WAF guide."""
    (kind, body), = s.items()
    if kind in ("AndStatement", "OrStatement"):
        return sum(units(x) for x in body["Statements"])
    if kind == "NotStatement":
        return units(body["Statement"])
    if kind == "RateBasedStatement":
        return 2 + (units(body["ScopeDownStatement"]) if "ScopeDownStatement" in body else 0)
    base = {"RegexMatchStatement": 3, "SizeConstraintStatement": 1, "AsnMatchStatement": 1, "ByteMatchStatement": 10 if body.get("PositionalConstraint") == "CONTAINS" else 2}[kind]
    return base + 10 * sum(t["Type"] != "NONE" for t in body.get("TextTransformations", []))


def fits(advice):
    try:
        return units(of(advice)) <= MAX_UNITS
    except DoesNotFit:
        return False


# A limit fits only when AWS can count by the address that the replay counted.
def fits_for(facts):
    return fits if proxies.key(facts) else lambda advice: not isinstance(advice, Limit) and fits(advice)


def count_only(name, what, priority=0):
    return {"Name": name, "Priority": priority, "Statement": what, "Action": {"Count": {}}, "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name}}


# Another run may use the same date and number for another rule, so the name in AWS also says what the rule matches.
def as_aws(advice, name, priority=0):
    what = of(advice)
    return count_only(f"{name}-{hashlib.sha256(json.dumps(what, sort_keys=True).encode()).hexdigest()[:8]}", what, priority)


# AWS only logs the visitor's network once a rule looks at it. Network 0 means "unknown", so this counts almost nothing.
LOG_NETWORKS = count_only("awaf-log-networks", {"AsnMatchStatement": {"AsnList": [0]}})
