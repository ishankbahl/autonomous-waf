# Checks that the README says what the tool really does (2026-12-25).
import json
import pathlib
import re

from awaf import aws_setup, cli

README = (pathlib.Path(__file__).parents[3] / "README.md").read_text(encoding="utf-8")


# Traces: AWAF-READONLY
def test_the_policy_in_the_readme_is_the_one_we_need():
    assert json.loads(re.search(r"```json\n(.*?)```", README, re.S)[1]) == aws_setup.policy()


# Traces: AWAF-EASY-START
def test_every_command_in_the_readme_exists():
    said = set(re.findall(r"\bawaf ((?:demo|start|permissions|watch|alerts|rules)[^`\n]*)", README))
    assert {"demo", "start", "permissions", "start FOLDER", "start --ai", "start --claude-code", "watch", "watch --once", "watch --forget", "alerts", "alerts --test", "rules"} <= said
    for line in said:
        assert cli.parser().parse_args(line.split()).run

