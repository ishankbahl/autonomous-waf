# Traces: AWAF-PROOF, AWAF-SIGNED-BUILD
import importlib.util
import pathlib
import re
import sys
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "tools"))
import release

LOG = "# Change log\n\n## Not released yet\n\n{waiting}## 1.2.0, 2027-01-05\n\n- New thing.\n- Other thing.\n\n## 1.1.0, 2026-12-01\n\n- Old thing.\n"


def project(folder, version="1.2.0", waiting=""):
    (folder / "awaf").mkdir()
    (folder / "awaf" / "__init__.py").write_text(f'__version__ = "{version}"\n', encoding="utf-8")
    (folder / "CHANGELOG.md").write_text(LOG.format(waiting=waiting), encoding="utf-8")
    return folder


def test_the_release_notes_are_the_lines_of_that_version_only(tmp_path):
    assert release.notes("v1.2.0", project(tmp_path)) == "- New thing.\n- Other thing."


@pytest.mark.parametrize("tag, version, waiting, why", [
    ("v1.2.1", "1.2.0", "", "The tag must be v1.2.0"),
    ("1.2.0", "1.2.0", "", "The tag must be v1.2.0"),
    ("v1.3.0", "1.3.0", "", 'needs a heading "## 1.3.0'),
    ("v1.2.0", "1.2.0", "- Forgotten line.\n\n", "Not released yet"),
])
def test_a_release_that_does_not_fit_together_stops(tmp_path, tag, version, waiting, why):
    with pytest.raises(SystemExit) as stop:
        release.notes(tag, project(tmp_path, version, waiting))
    assert why in str(stop.value)


@pytest.mark.parametrize("page, says", [("README.md", "It isn't there yet."), ("SECURITY.md", "There are no releases yet.")])
def test_a_release_stops_while_a_page_says_there_is_none(tmp_path, page, says):
    folder = project(tmp_path)
    (folder / page).write_text(f"One line.\n{says}\n", encoding="utf-8")
    with pytest.raises(SystemExit, match=f"{page} line 2 still says"):
        release.notes("v1.2.0", folder)


def test_the_package_page_has_only_full_links(monkeypatch):
    root = pathlib.Path(__file__).resolve().parents[3]
    for name in ("hatchling", "hatchling.metadata", "hatchling.metadata.plugin", "hatchling.metadata.plugin.interface"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    monkeypatch.setattr(sys.modules["hatchling.metadata.plugin.interface"], "MetadataHookInterface", object, raising=False)
    spec = importlib.util.spec_from_file_location("hatch_build", root / "hatch_build.py")
    hook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hook)
    page = hook.full_links((root / "README.md").read_text(encoding="utf-8"), "1.2.0")
    links = re.findall(r"\]\(([^)]+)\)", page)
    assert len(links) > 10 and not [link for link in links if not link.startswith(("https://", "#"))]
    assert "(https://raw.githubusercontent.com/ishankbahl/autonomous-waf/v1.2.0/docs/demo.svg)" in page
    assert "(https://github.com/ishankbahl/autonomous-waf/blob/v1.2.0/bench/RESULT.md)" in page
