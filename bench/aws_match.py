# Decides whether AWS WAF would match a request, following its documented statement meanings (2026-12-25)
import re


def value(field, r):
    name = next(iter(field))
    if name == "SingleHeader":
        return r.get("ua") or None
    return r.get({"UriPath": "path", "Method": "method", "JA4Fingerprint": "ja4"}[name])


# AWS turns only the plain letters A to Z into lower case.
def changed(v, transformations):
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in v) if transformations[0]["Type"] == "LOWERCASE" else v


def matches(s, r):
    (kind, body), = s.items()
    if kind in ("AndStatement", "OrStatement"):
        return (all if kind == "AndStatement" else any)(matches(x, r) for x in body["Statements"])
    if kind == "NotStatement":
        return not matches(body["Statement"], r)
    if kind == "RateBasedStatement":
        # Whether the request is counted. AWS acts once one address has more of them than the limit.
        return "ScopeDownStatement" not in body or matches(body["ScopeDownStatement"], r)
    if kind == "AsnMatchStatement":
        return r.get("asn") in body["AsnList"]
    v = value(body["FieldToMatch"], r)
    if v is None:
        return False
    v = changed(v, body["TextTransformations"])
    if kind == "SizeConstraintStatement":
        return len(v.encode()) >= body["Size"]
    if kind == "RegexMatchStatement":
        return re.search(body["RegexString"], v) is not None
    want = body["SearchString"]
    return {"STARTS_WITH": v.startswith(want), "ENDS_WITH": v.endswith(want), "CONTAINS": want in v, "EXACTLY": v == want}[body["PositionalConstraint"]]
