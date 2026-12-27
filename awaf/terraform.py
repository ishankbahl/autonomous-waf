# Writes a finished AWS WAF rule as Terraform code (2026-12-27)
import json
import re

from awaf import aws_rules
from awaf.aws_rules import DoesNotFit

NAME = r"[A-Za-z_][0-9A-Za-z_-]{0,121}"
LOGIC = {"AndStatement": "and_statement", "OrStatement": "or_statement", "NotStatement": "not_statement"}
OTHER = {"AndStatement": "OrStatement", "OrStatement": "AndStatement"}
# How many of those the AWS provider takes inside each other. A limit takes one less.
LEVELS = 3
FIELDS = {"UriPath": ("uri_path", {}), "Method": ("method", {}), "SingleHeader": ("single_header", {"Name": "name"}), "JA4Fingerprint": ("ja4_fingerprint", {"FallbackBehavior": "fallback_behavior"})}
LEAVES = {
    "ByteMatchStatement": ("byte_match_statement", {"PositionalConstraint": "positional_constraint", "SearchString": "search_string"}),
    "RegexMatchStatement": ("regex_match_statement", {"RegexString": "regex_string"}),
    "SizeConstraintStatement": ("size_constraint_statement", {"ComparisonOperator": "comparison_operator", "Size": "size"}),
}
HEAD = """# This rule only counts requests. It stops nobody.
# It needs version 5.100.0 or later of Terraform's AWS provider.
# To use it in a web ACL you already have, copy the whole rule block into it and give it a free priority number.
# Or keep this file as it is and point your web ACL at the rule group.
# For CloudFront, change the scope to CLOUDFRONT and use the us-east-1 region.
"""


def quote(value):
    aws_rules.plain(value)
    value = value.replace("\\", "\\\\").replace('"', '\\"')
    # ${ and %{ start code in Terraform. Spelled like this they can't, whatever stands before them.
    return '"' + value.replace("${", "\\u0024{").replace("%{", "\\u0025{") + '"'


# A block is a list of (name, value). A list as a value is a block inside it.
def lines(body, indent=""):
    wide = max((len(k) for k, v in body if not isinstance(v, list)), default=0)
    for k, v in body:
        if not isinstance(v, list):
            yield f"{indent}{k:<{wide}} = {quote(v) if isinstance(v, str) else json.dumps(v)}"
        elif v:
            yield f"{indent}{k} {{"
            yield from lines(v, indent + "  ")
            yield f"{indent}}}"
        else:
            yield f"{indent}{k} {{}}"


# A key this file doesn't know must stop it, because leaving it out would make a different rule.
def only(body, *names, maybe=()):
    if odd := (set(body) - {*maybe}) ^ set(names):
        raise DoesNotFit(f"awaf does not know how to write {', '.join(sorted(odd))} as Terraform")
    return [body[n] for n in names]


def one(s):
    (kind, body), = s.items()
    return kind, body


def simple(s):
    """The same meaning with as few levels as possible."""
    kind, body = one(s)
    if kind == "RateBasedStatement" and "ScopeDownStatement" in body:
        return {kind: body | {"ScopeDownStatement": simple(body["ScopeDownStatement"])}}
    if kind == "NotStatement":
        return {kind: {"Statement": simple(body["Statement"])}}
    if kind not in OTHER:
        return s
    parts = []
    for part in map(simple, body["Statements"]):
        k, inner = one(part)
        if k == kind:
            parts += inner["Statements"]
        elif k == "NotStatement" and one(inner["Statement"])[0] == OTHER[kind]:
            parts += [{k: {"Statement": x}} for x in inner["Statement"][OTHER[kind]]["Statements"]]
        else:
            parts.append(part)
    return {kind: {"Statements": parts}}


def named(known, body):
    return [(name, value) for name, value in zip(known.values(), only(body, *known))]


def statement(s, left=LEVELS):
    kind, body = one(s)
    if kind in LOGIC:
        if not left:
            raise DoesNotFit("it has more levels of \"and\", \"or\" and \"not\" inside each other than Terraform's AWS provider takes")
        inside = only(body, "Statement") if kind == "NotStatement" else only(body, "Statements")[0]
        return [(LOGIC[kind], [("statement", statement(x, left - 1)) for x in inside])]
    if kind == "RateBasedStatement" and left == LEVELS:
        most, span, by = only(body, "Limit", "EvaluationWindowSec", "AggregateKeyType", maybe=("ScopeDownStatement", "ForwardedIPConfig"))
        header = [("forwarded_ip_config", named({"HeaderName": "header_name", "FallbackBehavior": "fallback_behavior"}, body["ForwardedIPConfig"]))] if "ForwardedIPConfig" in body else []
        scope = [("scope_down_statement", statement(body["ScopeDownStatement"], left - 1))] if "ScopeDownStatement" in body else []
        return [("rate_based_statement", [("limit", most), ("evaluation_window_sec", span), ("aggregate_key_type", by), *header, *scope])]
    if kind == "AsnMatchStatement":
        return [("asn_match_statement", [("asn_list", tuple(only(body, "AsnList")[0]))])]
    if kind not in LEAVES:
        raise DoesNotFit(f"awaf does not know how to write {kind} as Terraform")
    word, known = LEAVES[kind]
    *_, field, changes = only(body, *known, "FieldToMatch", "TextTransformations")
    where, what = one(field)
    if where not in FIELDS:
        raise DoesNotFit(f"awaf does not know how to write {where} as Terraform")
    return [(word, [*((name, body[key]) for key, name in known.items()), ("field_to_match", [(FIELDS[where][0], named(FIELDS[where][1], what))]),
                    *(("text_transformation", named({"Priority": "priority", "Type": "type"}, c)) for c in changes)])]


def seen(name):
    return ("visibility_config", [("cloudwatch_metrics_enabled", True), ("metric_name", name), ("sampled_requests_enabled", True)])


def blocks(rule):
    name, priority, what, action, view = only(rule, "Name", "Priority", "Statement", "Action", "VisibilityConfig")
    if not re.fullmatch(NAME, name):
        raise DoesNotFit("its name holds characters that Terraform does not take")
    if action != {"Count": {}} or view != {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name}:
        raise DoesNotFit("awaf only writes rules that count as Terraform")
    return [("name", name), ("priority", priority), ("action", [("count", [])]), ("statement", statement(simple(what))), seen(name)]


def rule_block(rule):
    """The `rule` block that goes into an `aws_wafv2_web_acl`."""
    return "\n".join(lines([("rule", blocks(rule))])) + "\n"


def rule_group(rule):
    """A whole `aws_wafv2_rule_group` with this one rule in it."""
    inside = blocks(rule)
    name = rule["Name"]
    group = [("name", name), ("scope", "REGIONAL"), ("capacity", aws_rules.units(rule["Statement"])), ("rule", inside), seen(f"{name}-group")]
    return f'resource "aws_wafv2_rule_group" {quote(name)} {{\n' + "\n".join(lines(group, "  ")) + "\n}\n"


def file_text(rule):
    """What the .tf file next to the JSON holds. When Terraform can't hold the rule, the file says so."""
    try:
        return HEAD + rule_group(rule)
    except DoesNotFit as why:
        return f"# There is no Terraform code for this rule: {why}.\n# Use the JSON file with the same name, in this folder. It goes into the JSON editor of the AWS console.\n"
