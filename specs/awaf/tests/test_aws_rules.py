# Traces: AWAF-AWS-JSON
import json
import random
from datetime import timedelta

import botocore.session
import pytest
from botocore.validate import ParamValidator
from conftest import DAY, TOOL_TLS, tls_scan, tls_site

from awaf import aws_rules, run, store
from awaf.rules import Rule
from bench.aws_match import matches

LONG = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
RULES = [
    Rule(ua="sqlmap/1.7"),
    Rule(ua="-", paths=("/login",)),
    Rule(ua="sqlmap/1.7", method="POST", paths=("/login", "/item/*", "/files/*.js")),
    Rule(prefix="/admin/", method="GET", ua="x"),
    Rule(prefix="/*/", ua="x"),
    Rule(ja4=TOOL_TLS),
    Rule(asn=64500, ja4=TOOL_TLS),
    Rule(ja4=TOOL_TLS, paths=("/a+b(c)/[d]",)),
]


@pytest.mark.parametrize("rule", RULES)
def test_amazons_own_definition_accepts_the_rule(rule):
    shape = botocore.session.get_session().get_service_model("wafv2").shape_for("Rule")
    made = json.loads(json.dumps(aws_rules.as_aws(rule, "awaf-20260108-1")))
    report = ParamValidator().validate(made, shape)
    assert not report.has_errors(), report.generate_report()


@pytest.mark.parametrize("rule", RULES)
def test_a_rule_only_counts(rule):
    assert aws_rules.as_aws(rule, "n")["Action"] == {"Count": {}}


# The replay counts hits in the stored logs, so the AWS version has to hit the same requests or the count means nothing.
def test_aws_version_hits_the_same_requests_as_the_replay():
    pick = random.Random(7)
    pieces = ["", "item", "7", "12345", "a1b2c3d", "a1-2-3-4", "a1.2.3.4", LONG, f"{LONG}.js", f"{LONG}x.js", "x.js", "abcdefabcdefabcd", "*", "*.js", "login", "files", "admin", "a+b(c)", "[d]", "ITEM", "7\u00e9"]
    paths = sorted({"/" + "/".join(pick.choices(pieces, k=pick.randint(1, 3))) for _ in range(1500)} | {"/login", "/item/7", f"/files/{LONG}.js"})
    con = store.connect()
    con.execute(f"CREATE TABLE p AS SELECT path, {store.template_sql('path')} AS tmpl FROM (SELECT unnest(?) AS path)", [paths])
    tmpl = dict(con.execute("SELECT path, tmpl FROM p").fetchall())
    checked = 0
    for t in sorted(set(tmpl.values())):
        if not t.isascii():
            continue
        exact, start = aws_rules.page(t), aws_rules.page(t, prefix=True) if t.endswith("/") else None
        for p in {q for q in paths if tmpl[q] == t} | set(pick.sample(paths, 60)):
            assert matches(exact, {"path": p}) == (tmpl[p] == t), (t, p)
            assert start is None or matches(start, {"path": p}) == tmpl[p].startswith(t), (t, p)
            checked += tmpl[p] == t
    assert checked > 500


def test_missing_browser_name_is_matched_only_when_missing():
    s = aws_rules.statement(Rule(ua="-"))
    assert [matches(s, {"ua": u}) for u in (None, "", "-", "curl/8")] == [True, True, True, False]


@pytest.mark.parametrize("rule", [Rule(ua="x" * 201), Rule(ua="caf\u00e9"), Rule(ua="a\nb"), Rule(ua="x", paths=("/" + "p" * 200,)), Rule(ua="x", paths=("/" + "/".join(["*"] * 9),))])
def test_what_aws_cannot_hold_is_refused(rule):
    assert not aws_rules.fits(rule)
    with pytest.raises(aws_rules.DoesNotFit):
        aws_rules.as_aws(rule, "n")


def test_a_too_long_browser_name_leads_to_a_rule_that_fits():
    con = tls_site(tls_scan("x" * 300, TOOL_TLS))
    first = [a for a in run.run(con, DAY, 1) if a.rule]
    assert any(a.rule.ua for a in first)
    fitting = [a for a in run.run(con, DAY, 1, fits=aws_rules.fits) if a.rule]
    assert fitting and all(a.rule.ua is None and a.replay.passed for a in fitting)
