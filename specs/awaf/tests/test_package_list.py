# Traces: AWAF-PACKAGE-LIST
import copy
import hashlib
import json
import pathlib
import sys
import tomllib
import zipfile

import pytest

sys.path.insert(1, str(pathlib.Path(__file__).resolve().parents[3] / "tools"))
import package_list

NOTES = ("LICENSE", "awaf/SENSITIVE-NAMES-SOURCE.txt", "awaf/sample/SOURCE.txt")
NEEDS = ["boto3[crt]>=1.41", "Python_DateUtil>=2 ; python_version >= '3.12'", "pytest ; extra == 'dev'"]


def package(name, version):
    return {"type": "library", "name": name, "version": version, "purl": f"pkg:pypi/{name}@{version}",
            "externalReferences": [{"type": "distribution", "url": f"https://example.com/{name}.whl", "hashes": [{"alg": "SHA-256", "content": "a" * 64}]}]}


RAW = {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": "urn:uuid:11111111-1111-1111-1111-111111111111",
       "metadata": {"timestamp": "2026-12-27T00:00:00Z", "component": {"type": "library", "bom-ref": "x", "name": "autonomous-waf"}},
       "components": [package("boto3", "1.45.8"), package("python-dateutil", "4.0.0")]}


@pytest.fixture
def make(tmp_path):
    def run(raw=RAW, needs=NEEDS, notes=NOTES, files=tuple(package_list.NOTES)):
        wheel, listed, out = tmp_path / "autonomous_waf-9.8.7-py3-none-any.whl", tmp_path / "raw.json", tmp_path / "out.json"
        with zipfile.ZipFile(wheel, "w") as z:
            z.writestr(zipfile.ZipInfo("autonomous_waf-9.8.7.dist-info/METADATA"),
                       "Metadata-Version: 2.4\nName: autonomous-waf\nVersion: 9.8.7\n" + "".join(f"Requires-Dist: {x}\n" for x in needs) + "".join(f"License-File: {x}\n" for x in notes) + "\nRequires-Dist: not-a-need\n")
            for name in (*files, *(f"autonomous_waf-9.8.7.dist-info/licenses/{x}" for x in notes)):
                z.writestr(zipfile.ZipInfo(name), "text")
        listed.write_text(json.dumps(raw), encoding="utf-8")
        package_list.main([str(listed), str(wheel), str(out)])
        return wheel, out
    return run


def test_the_list_names_awaf_with_its_version_and_hash(make, capsys):
    wheel, out = make()
    made = json.loads(out.read_text(encoding="utf-8"))
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    root = made["metadata"]["component"]
    assert (root["version"], root["purl"], root["hashes"]) == ("9.8.7", "pkg:pypi/autonomous-waf@9.8.7", [{"alg": "SHA-256", "content": digest}])
    assert made["components"] == RAW["components"]
    note = capsys.readouterr().out
    assert note.startswith("::notice title=Package list::awaf 9.8.7 and 2 other packages: boto3 1.45.8, python-dateutil 4.0.0.") and digest in note


def test_the_same_build_gives_the_same_list(make):
    first = make()[1].read_bytes()
    again = {**copy.deepcopy(RAW), "serialNumber": "urn:uuid:22222222-2222-2222-2222-222222222222"}
    again["metadata"]["timestamp"] = "2027-01-01T00:00:00Z"
    assert make(again)[1].read_bytes() == first


@pytest.mark.parametrize(("damage", "said"), [
    (lambda raw: raw["components"].pop(1), "awaf asks for python-dateutil"),
    (lambda raw: raw["components"][0].pop("version"), "boto3 has no version"),
    (lambda raw: raw["components"][0]["externalReferences"][0].pop("hashes"), "boto3 has no version or no file hash"),
    (lambda raw: raw["components"].append({"name": "surprise"}), "surprise has no version"),
    (lambda raw: raw["metadata"]["component"].update(name="other"), "The list is for other"),
])
def test_a_list_with_a_gap_is_refused(make, tmp_path, damage, said):
    raw = copy.deepcopy(RAW)
    damage(raw)
    with pytest.raises(SystemExit, match=said):
        make(raw)
    assert not (tmp_path / "out.json").exists()


@pytest.mark.parametrize("note", NOTES)
def test_a_build_without_a_licence_note_is_refused(make, tmp_path, note):
    with pytest.raises(SystemExit, match=f"does not hold {note}"):
        make(notes=[x for x in NOTES if x != note])
    assert not (tmp_path / "out.json").exists()


def test_the_package_settings_name_every_licence_note_and_each_note_is_there():
    root = pathlib.Path(__file__).resolve().parents[3]
    assert sorted(tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]["license-files"]) == sorted(NOTES)
    for file, note in package_list.NOTES.items():
        assert (root / file).is_file() and pathlib.Path(file).name in (root / note).read_text(encoding="utf-8")
