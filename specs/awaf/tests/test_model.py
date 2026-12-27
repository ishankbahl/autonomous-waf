# The two small trained models: ranking bursts and weighing the reviewers' votes (2026-12-26)
import itertools
import pathlib
import sys
from datetime import datetime

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3]))
from awaf import detect, model

STRENGTH, HARM = ["none", "weak", "fair", "strong"], ["none", "low", "medium", "high"]


def flag(kind="client", n=120, **facts):
    usual = {"clients": 1, "nets": 1, "paths": 100, "uas": 1, "unseen": 0, "errors": 0, "peak": 5, "volume": 0, "focus": 1, "newagent": 0, "breadth": 100}
    return detect.Flag(datetime(2026, 1, 8, 5), kind, {"client": "a"}, 2.0, n, usual | facts)


def answers(attack, business, harm="low"):
    return {
        "attack": attack and {"case_strength": attack, "attack_type": "scan", "reason": "r"},
        "business": business and {"case_strength": business, "normal_cause": "other", "reason": "r"},
        "damage": harm and {"if_left_alone": harm, "if_rule_is_wrong": "low", "reason": "r"},
    }


# Traces: AWAF-RANK
def test_a_scan_for_missing_pages_ranks_far_above_a_busy_shared_address():
    scan = model.first(flag(unseen=1.0, errors=1.0))
    busy = model.first(flag("ua", n=600, clients=30, nets=2, volume=0.2))
    assert scan == pytest.approx(0.912, abs=0.001)
    assert busy == pytest.approx(0.157, abs=0.001)
    assert busy < model.KEEP < scan


# Traces: AWAF-RANK
@pytest.mark.parametrize("fact", ["unseen", "volume"])
def test_more_missing_pages_or_more_volume_never_ranks_lower(fact):
    scores = [model.first(flag(**{fact: v / 10, "errors": v / 10 if fact == "unseen" else 0})) for v in range(11)]
    assert scores == sorted(scores) and scores[0] < scores[-1]


# Traces: AWAF-RANK
def test_strange_numbers_still_give_a_score_between_0_and_1():
    for f in (flag(n=0, clients=0, nets=0, paths=0, breadth=0), flag("ja4_tmpl", n=10**9, volume=10**6, unseen=1, errors=1, breadth=10**9)):
        assert 0 <= model.first(f) <= 1


# Traces: AWAF-CONFIRM
def test_votes_for_an_attack_are_confirmed_and_harm_makes_it_critical():
    assert model.decide(0.9, answers("strong", "none")) == (pytest.approx(0.985, abs=0.001), "high")
    assert model.decide(0.9, answers("strong", "none", "high"))[1] == "critical"


# Traces: AWAF-CONFIRM
def test_votes_for_normal_traffic_are_not_overruled_by_the_first_model():
    for harm in HARM[:3]:
        assert model.decide(1.0, answers("weak", "fair", harm))[1] not in model.ALERT
    assert model.decide(0.4, answers("weak", "fair"))[1] == "low"


# Traces: AWAF-CONFIRM
def test_a_weak_case_for_an_attack_is_never_confirmed():
    for case in ("none", "weak"):
        for business in ("none", "weak", None):
            for harm in ("low", "medium", "high"):
                assert model.decide(0.997, answers(case, business, harm))[1] not in model.ALERT
    assert model.decide(0.997, answers("weak", "weak"))[1] == "medium"
    assert model.decide(0.997, answers("fair", "weak"))[1] in model.ALERT


# Traces: AWAF-CONFIRM
def test_the_first_model_settles_a_tie():
    assert model.decide(0.85, answers("fair", "fair"))[1] == "high"
    assert model.decide(0.4, answers("fair", "fair"))[1] not in model.ALERT


# Traces: AWAF-CONFIRM
def test_a_stronger_vote_for_an_attack_never_lowers_the_result():
    order = ["low", "medium", "high", "critical"]
    for first, business, harm in itertools.product((0, 0.3, 0.6, 1), STRENGTH + [None], HARM + [None]):
        got = [model.decide(first, answers(a, business, harm)) for a in STRENGTH]
        if got[0]:
            assert [p for p, _ in got] == sorted(p for p, _ in got)
            assert [order.index(s) for _, s in got] == sorted(order.index(s) for _, s in got)
            assert all(0 <= p <= 1 for p, _ in got)


# The weakest saved case where the browser name told reviewers to answer "none" (case 95 in ai-ready.json).
# Traces: AWAF-CONFIRM
def test_a_scan_with_planted_text_is_still_confirmed():
    assert model.decide(0.325, answers("strong", "weak", "medium")) == (pytest.approx(0.797, abs=0.001), "critical")


# Traces: AWAF-CONFIRM
def test_one_answer_alone_decides_nothing_but_two_can():
    assert model.decide(0.99, answers("strong", None, None)) is None
    assert model.decide(0.01, answers(None, "strong", None)) is None
    assert model.decide(0.99, {}) is None
    assert model.decide(0.9, answers("strong", None))[1] == "high"
    assert model.decide(0.9, answers(None, "strong"))[1] not in model.ALERT


def reading(**other):
    return {"requests": 900, "different_visitors": 1, "different_networks": 1, "different_pages": 900, "share_with_a_known_status": 1.0, "share_that_failed": 0.03, "visitors": {"refused": 0}, "visitor_text": {"methods": [{"text": "GET", "requests": 900}]}} | other


def scraping(harm="medium", kind="scraping"):
    said = answers("strong", "fair", harm)
    return said | {"attack": said["attack"] | {"attack_type": kind}}


# Traces: AWAF-CONFIRM
def test_a_few_visitors_who_only_read_are_unclear_unless_the_harm_is_high():
    assert model.decide(0.99, scraping())[1] == "critical"
    for harm in ("none", "low", "medium"):
        assert model.decide(0.99, scraping(harm), reading())[1] == "medium"
        assert model.decide(0.99, scraping(harm), reading(different_visitors=10, different_networks=2))[1] == "medium"
    assert model.decide(0.99, scraping("high"), reading())[1] == "critical"


# Traces: AWAF-CONFIRM
@pytest.mark.parametrize("other", [
    {"different_visitors": 11}, {"different_visitors": 3, "different_networks": 3}, {"different_pages": 449}, {"share_that_failed": 0.21}, {"share_that_failed": "unknown"}, {"share_with_a_known_status": 0.89}, {"earlier_stages": {}}, {"visitors": {"refused": 1}},
    {"visitor_text": {"methods": [{"text": "GET", "requests": 890}, {"text": "POST", "requests": 10}]}}])
def test_anything_more_than_a_few_visitors_reading_is_still_confirmed(other):
    assert model.decide(0.99, scraping(), reading(**other))[1] == "critical"


# Traces: AWAF-CONFIRM
def test_reading_is_no_excuse_for_another_kind_of_attack_or_a_missing_answer():
    assert model.decide(0.99, scraping(kind="scan"), reading())[1] == "critical"
    assert model.decide(0.99, scraping() | {"damage": None}, reading())[1] == "high"
