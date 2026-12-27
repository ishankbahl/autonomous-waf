# Traces: AWAF-PROOF
import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "tools"))
import evidence
import numbers_match


@pytest.fixture
def draft(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "ROOT", tmp_path)
    (tmp_path / "evidence").mkdir()
    (tmp_path / "evidence" / "size.json").write_text(json.dumps({"result": {"share": 0.6512, "rows": [{"seconds": 41}, {"seconds": 90}]}}), encoding="utf-8")
    (tmp_path / "METHOD.md").write_text("A mark of 60% was set first.", encoding="utf-8")

    def write(text, ours=("caught {size|share|.0%} of them", "{size|rows} sizes", "{size|rows.1.seconds} seconds"), others=()):
        (tmp_path / "facts.json").write_text(json.dumps({"ours": ours, "others": others}), encoding="utf-8")
        (tmp_path / "post.md").write_text(text, encoding="utf-8")
        return numbers_match.check([tmp_path / "post.md"])

    return write


def test_a_number_that_matches_its_evidence_passes(draft):
    assert draft("It caught 65% of them, at 2 sizes, in 90 seconds.") == ([], 3)


def test_a_number_that_differs_from_its_evidence_is_named(draft):
    assert draft("It caught 66% of them.") == (["post.md: It caught 66% of them."], 0)


def test_dates_links_code_and_list_numbers_are_not_claims(draft):
    assert draft("1. On 2026-12-27 see [it](https://example.com/7) and `head -5`.\n") == ([], 0)


def test_a_number_from_somewhere_else_needs_its_source(draft):
    says = "They report 96% on their own data"
    assert draft(says, others=[{"says": says, "source": "https://example.com/post"}]) == ([], 1)
    with pytest.raises(ValueError, match="no source"):
        draft(says, others=[{"says": says, "source": "I read it"}])


def test_a_source_in_the_repo_must_say_it(draft):
    assert draft("A mark of 60%", others=[{"says": "A mark of 60%", "source": "file:METHOD.md"}]) == ([], 1)
    with pytest.raises(ValueError, match="doesn't say"):
        draft("A mark of 70%", others=[{"says": "A mark of 70%", "source": "file:METHOD.md"}])
