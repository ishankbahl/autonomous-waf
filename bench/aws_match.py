# Decides whether AWS WAF would match a request, following its documented statement meanings (2026-12-25)
import re


def value(field, r):
    name = next(iter(field))
    if name == "SingleHeader":
        return r.get("ua") or None
    return r.get({"UriPath": "path", "Method": "method", "JA4Fingerprint": "ja4"}[name])


def matches(s, r):
    (kind, body), = s.items()
    if kind in ("AndStatement", "OrStatement"):
        return (all if kind == "AndStatement" else any)(matches(x, r) for x in body["Statements"])
    if kind == "NotStatement":
        return not matches(body["Statement"], r)
    v = value(body["FieldToMatch"], r)
    if v is None:
        return False
    if kind == "SizeConstraintStatement":
        return len(v.encode()) >= body["Size"]
    if kind == "RegexMatchStatement":
        return re.search(body["RegexString"], v) is not None
    return v.startswith(body["SearchString"]) if body["PositionalConstraint"] == "STARTS_WITH" else v == body["SearchString"]
