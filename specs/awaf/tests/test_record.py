# Traces: AWAF-PROOF
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import record


def test_the_recording_in_the_readme_shows_what_the_demo_prints_today():
    shown = record.lines(record.OUT.read_text(encoding="utf-8"))
    assert shown == record.lines(record.draw(record.demo()))
    assert "docs/demo.svg" in (ROOT / "README.md").read_text(encoding="utf-8")


def test_the_command_in_the_picture_is_the_last_install_step_of_the_readme():
    steps = (ROOT / "README.md").read_text(encoding="utf-8").split("```")[1].split("\n")
    assert record.lines(record.OUT.read_text(encoding="utf-8"))[0] == f"$ {record.COMMAND}" == f"$ {steps[-2]}"
