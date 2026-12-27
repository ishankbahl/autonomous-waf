# Traces: AWAF-PROOF
import pathlib
import sys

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
