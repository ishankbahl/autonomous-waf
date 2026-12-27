# Two tiny trained models: the first ranks bursts, the second weighs the reviewers' votes (2026-12-26)
import json
import math
import pathlib

WEIGHTS = json.loads((pathlib.Path(__file__).parent / "models.json").read_text(encoding="utf-8"))
KEEP, THRESHOLD = WEIGHTS["first"]["keep"], WEIGHTS["first"]["threshold"]
ALERT = ("critical", "high")
RANK = {"none": 0, "low": 1, "weak": 1, "medium": 2, "fair": 2, "high": 3, "strong": 3}


def chance(weights, bias, values):
    total = bias + sum(weights[k] * v for k, v in values.items() if k in weights)
    return 1 / (1 + math.exp(-max(-30, min(30, total))))


# Shares and ratios only, so a site of any size gives numbers in the same range.
def features(flag):
    x = flag.facts
    spread = min(1, math.log1p(x["breadth"]) / math.log(11))
    return {
        "volume": x["volume"] * x["focus"],
        "missing_pages": x["unseen"] * spread,
        "errors_on_known_pages": max(0, x["errors"] - x["unseen"]) * spread,
        "networks_per_visitor": x["nets"] / max(x["clients"], 1),
        "visitors_per_request": x["clients"] / max(flag.n, 1),
    }


def first(flag):
    return chance(WEIGHTS["first"]["weights"], WEIGHTS["first"]["bias"], features(flag))


# A missing answer counts as neutral, halfway between the two sides.
def votes(first, answers):
    def side(role, field):
        return RANK[answers[role][field]] - 1.5 if answers.get(role) else 0

    p = min(max(first, 0.001), 0.999)
    return {
        "attack": side("attack", "case_strength"),
        "normal": -side("business", "case_strength"),
        "damage": side("damage", "if_left_alone"),
        # Kept in the range of one vote, so it can settle a tie but not overrule the reviewers.
        "first": max(-1.5, min(1.5, math.log(p / (1 - p)))),
    }


# One reviewer alone may neither confirm nor dismiss a burst.
def decide(first, answers):
    if sum(bool(a) for a in answers.values()) < 2:
        return None
    second = WEIGHTS["second"]
    p = chance(second["weights"], second["bias"], votes(first, answers))
    weak = answers.get("attack") and RANK[answers["attack"]["case_strength"]] <= 1
    # The first model never outvotes a reviewer who looked for an attack and found little.
    if p >= second["confirm"] and not weak:
        harm = answers.get("damage") and RANK[answers["damage"]["if_left_alone"]] >= 2
        return p, "critical" if harm else "high"
    return p, "medium" if p >= second["confirm"] / 2 else "low"
