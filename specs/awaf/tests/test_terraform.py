# Traces: AWAF-TERRAFORM
import json
import re
import subprocess
import sys

import botocore.session
import pytest
from botocore.validate import ParamValidator
from conftest import TOOL_TLS, tls_scan
from test_aws_rules import FILES, NAMES, RULES
from test_report import build

from awaf import aws_rules, terraform
from awaf.rules import Limit, Rule
from bench.aws_match import matches
from tools import terraform_samples

TOO_DEEP = Limit(10, 1, Rule(ua="-", paths=("/login",)))
DRAFTS = [*RULES, *(d for d in terraform_samples.DRAFTS if d != TOO_DEEP)]
HOSTILE = [
    '"', "\\", '\\"', '\\\\"', "${", "%{", "$${", "%%{", "$$${", "\\${", '"}', '" }\n', "${file(\"/etc/passwd\")}", "%{ for x in y }", "$", "%", "$$", "x$", "$\\{", "\\u0024{", "\\n", "#", "//", "/*", "*/", "<<EOT", "'", "`", "{", "}",
    '"\n}\nresource "null_resource" "x" {}', "${jndi:ldap://x/a}", "~}", "${~ 1 }", "a" * 200,
]
TOKEN = re.compile(r'\s*(?:(?:#[^\n]*\n)|(?P<word>[a-z][a-z0-9_]*)|(?P<number>[0-9]+)|(?P<mark>[{}\[\]=,])|"(?P<text>(?:[^"\\\n]|\\.)*)")')


# Reads the text between two quote marks as Terraform does. Code inside it is an error here.
def unquote(text):
    out, i = "", 0
    while i < len(text):
        two = text[i:i + 2]
        assert two not in ("${", "%{"), f"this starts Terraform code: {text[i:]}"
        if text[i:i + 3] in ("$${", "%%{"):
            out, i = out + text[i + 1:i + 3], i + 3
        elif two[0] == "\\":
            size = {"u": 6, "U": 10}.get(two[1], 2)
            out += chr(int(text[i + 2:i + size], 16)) if size > 2 else {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}[two[1]]
            i += size
        else:
            out, i = out + two[0], i + 1
    return out


def tokens(text):
    at = 0
    while text[at:].strip():
        m = TOKEN.match(text, at)
        assert m, f"this is not Terraform: {text[at:at + 40]!r}"
        at = m.end()
        if m.lastgroup:
            yield m.lastgroup, unquote(m["text"]) if m.lastgroup == "text" else m[m.lastgroup]


# Blocks become (name, labels, body) and settings become (name, None, value).
def read(stream, inside=False):
    out = []
    for kind, name in stream:
        if inside and name == "}" and kind == "mark":
            return out
        assert kind == "word"
        labels, (kind, value) = [], next(stream)
        while kind == "text":
            labels.append(value)
            kind, value = next(stream)
        if value == "{":
            out.append((name, labels, read(stream, True)))
            continue
        assert (kind, value) == ("mark", "=") and not labels
        kind, value = next(stream)
        if (kind, value) == ("mark", "["):
            value = []
            while (item := next(stream)) != ("mark", "]"):
                value += [int(item[1])] if item[0] == "number" else []
        out.append((name, None, int(value) if kind == "number" else {"true": True, "false": False}[value] if kind == "word" else value))
    assert not inside, "a block is not closed"
    return out


def parse(text):
    return read(tokens(text))


SPELLED = {"ja4_fingerprint": "JA4Fingerprint", "forwarded_ip_config": "ForwardedIPConfig", "cloudwatch_metrics_enabled": "CloudWatchMetricsEnabled", "text_transformation": "TextTransformations"}


# Back to AWS's own names, by the naming rule alone, so a wrong name in the Terraform code shows.
def as_json(body, inside=""):
    out = {}
    for name, labels, value in body:
        key = SPELLED.get(name) or "".join(w.capitalize() for w in name.split("_"))
        value = value if labels is None else as_json(value, name)
        if name == "text_transformation" or (name == "statement" and inside in ("and_statement", "or_statement")):
            out.setdefault("Statements" if name == "statement" else key, []).append(value)
        else:
            assert key not in out, f"{name} is there twice"
            out[key] = value
    return out


def depth(s):
    (kind, body), = s.items()
    inner = body.get("Statements") or [body[k] for k in ("Statement", "ScopeDownStatement") if k in body]
    return (kind in terraform.LOGIC) + max(map(depth, inner), default=0)


def requests():
    paths = ["/", *(f"/{a}/{b}" for a in ["wp-content", "shop", "about", *NAMES[:6]] for b in FILES), "/login", "/item/7", "/item/12345", "/about", "/shop/7", "/a+b(c)/[d]", "/admin/x"]
    return [{"ua": ua, "method": method, "path": path, "ja4": ja4, "asn": asn} for path in paths for ua in ("x", "sqlmap/1.7", "-", None) for method, ja4, asn in (("GET", None, None), ("POST", RULES[5].ja4, 64500))]


@pytest.mark.parametrize("draft", DRAFTS)
def test_read_back_it_is_the_same_rule(draft):
    made = json.loads(json.dumps(aws_rules.as_aws(draft, "awaf-20260108-3", 3)))
    (name, labels, _, block), = [(*r, r[2]) for r in parse(terraform.rule_block(made))]
    back = as_json(block)
    assert (name, labels) == ("rule", [])
    assert back | {"Statement": None} == made | {"Statement": None}
    shape = botocore.session.get_session().get_service_model("wafv2").shape_for("Rule")
    assert not ParamValidator().validate(back, shape).has_errors()
    wrong = [r for r in requests() if matches(back["Statement"], r) != matches(made["Statement"], r)]
    assert not wrong


@pytest.mark.parametrize("draft", DRAFTS)
def test_the_rule_group_is_whole_and_only_counts(draft):
    made = aws_rules.as_aws(draft, "awaf-20260108-3", 3)
    (kind, labels, body), = parse(terraform.file_text(made))
    group = {name: value for name, _, value in body}
    assert (kind, labels) == ("resource", ["aws_wafv2_rule_group", made["Name"]])
    assert group["name"] == made["Name"] and group["scope"] == "REGIONAL" and group["capacity"] == aws_rules.units(made["Statement"]) >= 1
    assert as_json(group["rule"]) == as_json(parse(terraform.rule_block(made))[0][2])
    assert as_json(group["rule"])["Action"] == {"Count": {}}


@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_text_stays_text(text):
    draft = Rule(ua=text, paths=(f"/{text}",))
    if not text.isprintable():
        assert not aws_rules.fits(draft)
        made = aws_rules.count_only("awaf-20260108-1", {"ByteMatchStatement": aws_rules.text(aws_rules.PATH, "x")["ByteMatchStatement"] | {"SearchString": text}})
        said = terraform.file_text(made)
        assert not parse(said) and text not in said
        return
    if not aws_rules.fits(draft):
        draft = Rule(ua=text)
    made = aws_rules.as_aws(draft, "awaf-20260108-1")
    written = parse(terraform.file_text(made))
    assert len(written) == 1
    back = as_json(parse(terraform.rule_block(made))[0][2])
    assert back["Statement"] == made["Statement"]


def test_levels_are_taken_away_when_the_meaning_stays_the_same():
    paths = [f"/{'x' * 90}{c}/" for c in "abcdef"]
    made = aws_rules.as_aws(Limit(10, 1, Rule(ua="x", method="GET"), tuple(paths)), "awaf-20260108-1")
    assert depth(made["Statement"]) == 3
    back = as_json(parse(terraform.rule_block(made))[0][2])
    assert depth(back["Statement"]) == 2
    asked = [{"ua": ua, "method": m, "path": p + tail} for ua in ("x", "y") for m in ("GET", "POST") for p in [*paths, "/login", "/"] for tail in ("", "7")]
    assert [matches(back["Statement"], r) for r in asked] == [matches(made["Statement"], r) for r in asked]
    assert any(matches(made["Statement"], r) for r in asked)


def test_a_rule_with_too_many_levels_gets_a_plain_answer():
    made = aws_rules.as_aws(TOO_DEEP, "awaf-20260108-1")
    with pytest.raises(aws_rules.DoesNotFit):
        terraform.rule_block(made)
    said = terraform.file_text(made)
    assert not parse(said)
    assert "no Terraform code for this rule" in said and "JSON file with the same name" in said


@pytest.mark.parametrize("change", [
    {"Statement": {"GeoMatchStatement": {"CountryCodes": ["US"]}}},
    {"Statement": {"ByteMatchStatement": aws_rules.text({"Body": {}}, "x")["ByteMatchStatement"]}},
    {"Statement": {"AsnMatchStatement": {"AsnList": [1], "ForwardedIPConfig": {"HeaderName": "x", "FallbackBehavior": "MATCH"}}}},
    {"Statement": {"NotStatement": {"Statement": {"RateBasedStatement": {"Limit": 10, "EvaluationWindowSec": 60, "AggregateKeyType": "IP"}}}}},
    {"Action": {"Block": {}}}, {"RuleLabels": [{"Name": "x"}]}, {"Name": 'x" {}'}, {"Name": "x" * 129},
])
def test_what_it_does_not_know_is_never_left_out_silently(change):
    made = aws_rules.as_aws(Rule(ua="x"), "awaf-20260108-1") | change
    with pytest.raises(aws_rules.DoesNotFit):
        terraform.rule_group(made)
    assert not parse(terraform.file_text(made))


def test_the_report_saves_both_files_and_removes_both(tmp_path):
    page, _ = build(tmp_path, tls_scan("evil/1", TOOL_TLS))
    made = {p.name for p in (tmp_path / "rules").iterdir()}
    names = {i["name"] for i in page.items if i["aws"]}
    assert names and made == {f"{n}.{end}" for n in names for end in ("json", "tf")}
    for name in names:
        saved = json.loads((tmp_path / f"rules/{name}.json").read_text(encoding="utf-8"))
        assert (tmp_path / f"rules/{name}.tf").read_text(encoding="utf-8") == terraform.file_text(saved)
    page.drop(list(page.items))
    assert not list((tmp_path / "rules").iterdir())


def test_the_samples_cover_every_statement(tmp_path):
    done = subprocess.run([sys.executable, terraform_samples.__file__, str(tmp_path / "samples")], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    files = {p.name: p.read_text(encoding="utf-8") for p in (tmp_path / "samples").iterdir()}
    groups = [text for name, text in files.items() if name.startswith("awaf-")]
    assert len(groups) == len(terraform_samples.DRAFTS) + 1 and sum(not parse(t) for t in groups) == 1
    said = "".join(groups)
    words = {*terraform.LOGIC.values(), *(w for w, _ in terraform.LEAVES.values()), *(w for w, _ in terraform.FIELDS.values()), "rate_based_statement", "scope_down_statement", "forwarded_ip_config", "asn_match_statement"}
    words |= {"EXACTLY", "STARTS_WITH", "ENDS_WITH", "CONTAINS", "LOWERCASE", "NONE"}
    assert not {w for w in words if not re.search(rf"\b{w}\b", said)}
    assert "\nrule {" not in files["web_acl.tf"]
    assert files["web_acl.tf"].count("rule_group_reference_statement") == 1 and files["web_acl.tf"].count("count {}") == len(terraform_samples.DRAFTS)
