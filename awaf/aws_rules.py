# Writes a drafted rule as an AWS WAF rule that only counts (2026-12-25)
import re

MAX_TEXT, MAX_REGEX = 200, 512
HEX = "[0-9a-fA-F]{16,}"
DIGIT = "[^/.]*[0-9]"
# Same meaning as * in store.template_sql: a number, a long hex text, or any text with four digits and no dot.
ANY = rf"(?:[0-9]+|{HEX}|{DIGIT * 4}[^/.]*|\*)"
PLAIN = [{"Priority": 0, "Type": "NONE"}]
AGENT = {"SingleHeader": {"Name": "user-agent"}}


class DoesNotFit(ValueError):
    pass


def text(field, value, where="EXACTLY"):
    if not value.isascii() or not value.isprintable():
        raise DoesNotFit("it holds characters that AWS may compare differently")
    if len(value) > MAX_TEXT:
        raise DoesNotFit(f"AWS compares at most {MAX_TEXT} characters and this has {len(value)}")
    return {"ByteMatchStatement": {"SearchString": value, "FieldToMatch": field, "TextTransformations": PLAIN, "PositionalConstraint": where}}


def segment(s):
    if s == "*":
        return ANY
    number = "[0-9]+" if "." in s else "[0-9]{1,3}"
    return rf"(?:{number}|{HEX}|\*)".join(re.escape(x) for x in s.split("*"))


def page(path, prefix=False):
    if "*" not in path:
        return text({"UriPath": {}}, path, "STARTS_WITH" if prefix else "EXACTLY")
    if not path.isascii() or not path.isprintable():
        raise DoesNotFit("it holds characters that AWS may compare differently")
    regex = "^" + "/".join(segment(s) for s in path.split("/")) + ("" if prefix else "$")
    if len(regex) > MAX_REGEX:
        raise DoesNotFit(f"AWS takes patterns of at most {MAX_REGEX} characters and this has {len(regex)}")
    return {"RegexMatchStatement": {"RegexString": regex, "FieldToMatch": {"UriPath": {}}, "TextTransformations": PLAIN}}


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
    if rule.asn is not None:
        parts.append({"AsnMatchStatement": {"AsnList": [rule.asn]}})
    return either(parts, "AndStatement")


def fits(rule):
    try:
        statement(rule)
        return True
    except DoesNotFit:
        return False


def count_only(name, what, priority=0):
    return {"Name": name, "Priority": priority, "Statement": what, "Action": {"Count": {}}, "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name}}


def as_aws(rule, name, priority=0):
    return count_only(name, statement(rule), priority)


# AWS only logs the visitor's network once a rule looks at it. Network 0 means "unknown", so this counts almost nothing.
LOG_NETWORKS = count_only("awaf-log-networks", {"AsnMatchStatement": {"AsnList": [0]}})
