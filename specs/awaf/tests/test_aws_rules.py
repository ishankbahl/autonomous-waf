# Traces: AWAF-AWS-JSON
import json
import random

import botocore.session
import pytest
from botocore.validate import ParamValidator
from conftest import DAY, TOOL_TLS, tls_scan, tls_site

from awaf import aws_rules, rules, run, store
from awaf.rules import Limit, Rule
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
    Rule(parts=(("starts", "/wp-content/"),)),
    Rule(ua="x", method="POST", parts=(("ends", ".php"), ("has", "/."), ("is", "/item/*"), ("starts", "/wp-content/"))),
    Rule(listed=rules.known_names()),
    Limit(100),
    Limit(10, 1, Rule(ua="x")),
    Limit(1000, 10, Rule(parts=(("ends", ".php"),)), ("/shop/", "/about")),
    Limit(20, outside=("/shop/",)),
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


def test_a_name_belongs_to_one_rule_only():
    # Traces: AWAF-FOLLOW
    names = [aws_rules.as_aws(r, "awaf-20260108-1")["Name"] for r in RULES]
    assert names == [aws_rules.as_aws(r, "awaf-20260108-1")["Name"] for r in RULES] and len(set(names)) == len(RULES)
    assert all(aws_rules.OURS.fullmatch(n) for n in names)
    assert [bool(aws_rules.OURS.fullmatch(n)) for n in ("awaf-20260108-1", aws_rules.LOG_NETWORKS["Name"], "my-awaf-20260108-1", "awaf-20260108-1\n")] == [True, False, False, False]


NAMES = ["", "item", "7", "12345", "a1b2c3d", "a1-2-3-4", "a1.2.3.4", LONG, f"{LONG}.js", f"{LONG}x.js", "x.js", "abcdefabcdefabcd", "*", "*.js", "login", "files", "admin", "a+b(c)", "[d]", "ITEM", "7\u00e9"]
FILES = ["wp-content", "WP-Content", "wp-content2", "wp%2Dcontent", "x.php", "x.PHP", "x.php7", "2024x.php", "xphp", "page12.php", "shop", "shop2024", "Shop", "%2egit", ".git", ".GIT", ".Git2", ".git1234", ".g\u0456t", "backup-2024.sql", "backup-7.sql", ".env", ".env.", ".env.2", "x.env", ".abcdefabcdefabcdef", ".."]


# The replay counts hits in the stored logs, so the AWS version has to hit the same requests or the count means nothing.
def test_aws_version_hits_the_same_requests_as_the_replay():
    pick = random.Random(7)
    names = rules.known_names()
    asked = [w if w.startswith("/") else "/" + w for w in names]
    paths = {"/" + "/".join(pick.choices(some, k=pick.randint(1, 3))) for some in (NAMES, NAMES + FILES) for _ in range(1500)} | {"/login", "/item/7", f"/files/{LONG}.js"}
    paths |= {change(w) for w in asked for change in (str, str.upper, lambda w: "/shop" + w, lambda w: w + "7", lambda w: w.replace(".", "%2e"), lambda w: w.replace(".", "x"), lambda w: w[:-1])}
    con = store.connect()
    con.execute(f"CREATE TABLE p AS SELECT path, {store.template_sql('path')} AS tmpl FROM (SELECT unnest(?) AS path)", [sorted(paths)])
    con.execute("CREATE TABLE pages AS SELECT tmpl, count(*) AS n FROM p GROUP BY tmpl")
    drafted = con.execute(f"SELECT DISTINCT p.how, p.text FROM ({rules.PIECES}) WHERE p.text <> '' AND (p.how = 'is' OR NOT contains(p.text, '*')) ORDER BY ALL").fetchall()
    ascii_only = [d for d in drafted if d[1].isascii()]
    sample = [d for d in ascii_only if d[0] != "is"] + pick.sample([d for d in ascii_only if d[0] == "is"], 300)
    known = ("/shop/", "/login", "/a+b(c)/", *(f"/part-{'x' * i}/" for i in range(97)))
    advice = [Rule(parts=(d,)) for d in sample]
    advice += [Rule(prefix=text) for how, text in sample if how == "starts"] + [Rule(prefix="/*/"), Rule(prefix="/item/*/")]
    advice += [Rule(parts=(("starts", "/wp-content/"), ("ends", ".php"), ("has", "/."), ("is", "/item/*"))), Rule(paths=("/item/*", "/files/*.js")), Rule(listed=names)]
    advice += [Limit(10), Limit(10, outside=known), Limit(10, on=Rule(parts=(("ends", ".php"),)), outside=known), Limit(10, on=Rule(listed=names))]
    hit, refused = {}, []
    for a in advice:
        try:
            made = aws_rules.of(a)
        except aws_rules.DoesNotFit as e:
            refused.append(str(e))
            continue
        cond, vals = a.sql()
        few = isinstance(a, Rule) and len(a.parts) == 1
        for path, ours in con.execute(f"SELECT path, {cond} FROM p WHERE {cond if few else 'TRUE'} UNION ALL SELECT path, {cond} FROM (SELECT * FROM p USING SAMPLE reservoir(400 ROWS) REPEATABLE (3))", vals * (3 if few else 2)).fetchall():
            assert matches(made, {"path": path}) == ours, (a, path)
            hit[a] = hit.get(a, 0) + ours
    assert len(refused) < 0.2 * len(advice) and all("at most 200 characters" in e for e in refused)
    assert hit[Rule(listed=names)] > 1500 and hit[Limit(10)] > hit[Limit(10, outside=known)] > 1000
    assert {how for how, _ in sample} == {"starts", "ends", "has", "is"} and sum(n > 0 for n in hit.values()) > 200


def test_missing_browser_name_is_matched_only_when_missing():
    s = aws_rules.statement(Rule(ua="-"))
    assert [matches(s, {"ua": u}) for u in (None, "", "-", "curl/8")] == [True, True, True, False]


@pytest.mark.parametrize("rule", [Rule(ua="x" * 201), Rule(ua="caf\u00e9"), Rule(ua="a\nb"), Rule(ua="x", paths=("/" + "p" * 200,)), Rule(ua="x", paths=("/" + "/".join(["*"] * 9),)),
    Rule(ua="x", paths=("/v2",)), Rule(parts=(("starts", "/v2/"),)), Rule(parts=(("has", "abc"),)), Rule(parts=(("has", "/wp"),)), Rule(parts=(("ends", "php"),)), Rule(parts=(("starts", "/.abc"),)),
    Rule(listed=("caf\u00e9",)), Rule(listed=("x" * 201,)), Limit(9), Limit(100, 3), Limit(100, on=Rule(ua="caf\u00e9")), Limit(100, outside=("/caf\u00e9/",))])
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


# Costs and lengths as listed in the AWS WAF developer guide on 2026-12-27.
def test_a_rule_that_is_too_big_for_aws_is_refused():
    made = aws_rules.of(Rule(listed=rules.known_names()))
    patterns = [x["RegexMatchStatement"] for x in made["OrStatement"]["Statements"]]
    assert max(len(p["RegexString"]) for p in patterns) <= 200 and {p["TextTransformations"][0]["Type"] for p in patterns} == {"LOWERCASE"}
    assert aws_rules.units(made) == 13 * len(patterns) < 1000
    assert aws_rules.units(aws_rules.of(Limit(100, on=Rule(ua="x", parts=(("has", "/."), ("ends", ".php"))), outside=("/shop/",)))) == 2 + 2 + 10 + 2 + 3
    assert aws_rules.fits(Rule(listed=tuple(f"{i:0150}" for i in range(384)))) and not aws_rules.fits(Rule(listed=tuple(f"{i:0150}" for i in range(385))))


def test_a_limit_counts_the_requests_of_each_visitor():
    made = aws_rules.as_aws(Limit(300, 5, Rule(method="GET")), "n")
    assert made["Action"] == {"Count": {}}
    body = made["Statement"]["RateBasedStatement"]
    assert (body["Limit"], body["EvaluationWindowSec"], body["AggregateKeyType"]) == (300, 300, "IP")
    assert body["ScopeDownStatement"]["ByteMatchStatement"]["SearchString"] == "GET"
    assert "ScopeDownStatement" not in aws_rules.as_aws(Limit(300), "n")["Statement"]["RateBasedStatement"]
