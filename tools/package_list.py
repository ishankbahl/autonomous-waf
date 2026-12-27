# Finishes uv's list of packages for a build: adds awaf's own version and file hash, and refuses a list with a gap or a build without its licence notes (2026-12-27)
import argparse
import email.parser
import hashlib
import json
import pathlib
import re
import sys
import uuid
import zipfile

from count_tests import say

# The files awaf took from others, and the note that says where each came from.
NOTES = {"awaf/sensitive_names.txt": "awaf/SENSITIVE-NAMES-SOURCE.txt", "awaf/sample/sample.parquet": "awaf/sample/SOURCE.txt"}


def plain(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def about(wheel):
    with zipfile.ZipFile(wheel) as z:
        inside = next(n for n in z.namelist() if n.endswith(".dist-info/METADATA"))
        return email.parser.Parser().parsestr(z.read(inside).decode())


def check_notes(wheel, built):
    with zipfile.ZipFile(wheel) as z:
        inside = set(z.namelist())
    for name in ("LICENSE", *(note for file, note in NOTES.items() if file in inside)):
        if name not in built.get_all("License-File", []) or not any(n.endswith(f".dist-info/licenses/{name}") for n in inside):
            sys.exit(f"The built file does not hold {name}.")


def finish(raw, wheel):
    built, digest = about(wheel), hashlib.sha256(wheel.read_bytes()).hexdigest()
    check_notes(wheel, built)
    root = raw["metadata"]["component"]
    if plain(root["name"]) != plain(built["Name"]):
        sys.exit(f"The list is for {root['name']}, but the built file is {built['Name']}.")
    for part in raw["components"]:
        hashes = [h for link in part.get("externalReferences", []) for h in link.get("hashes", []) if h["alg"] == "SHA-256"]
        if not part.get("version") or not hashes:
            sys.exit(f"{part['name']} has no version or no file hash in the list.")
    needs = {plain(re.split(r"[^\w.-]", need)[0]) for need in built.get_all("Requires-Dist", []) if "extra ==" not in need}
    if missing := sorted(needs - {plain(part["name"]) for part in raw["components"]}):
        sys.exit(f"awaf asks for {', '.join(missing)}, which the list does not have.")
    root |= {"version": built["Version"], "purl": f"pkg:pypi/{plain(built['Name'])}@{built['Version']}", "hashes": [{"alg": "SHA-256", "content": digest}]}
    # The time and a random number would make every list of the same build different.
    raw["metadata"].pop("timestamp", None)
    raw["serialNumber"] = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'sha256:' + digest)}"
    return raw


def main(argv=None):
    ask = argparse.ArgumentParser(description="Finish the list of packages for a build")
    ask.add_argument("raw", type=pathlib.Path, help="made by uv export --format cyclonedx1.5")
    ask.add_argument("wheel", type=pathlib.Path)
    ask.add_argument("out", type=pathlib.Path)
    args = ask.parse_args(argv)
    made = finish(json.loads(args.raw.read_text(encoding="utf-8")), args.wheel)
    args.out.write_text(json.dumps(made, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    root, others = made["metadata"]["component"], made["components"]
    names = ", ".join(f"{part['name']} {part['version']}" for part in others)
    say("notice", "Package list", f"awaf {root['version']} and {len(others)} other packages: {names}. Built file sha256 {root['hashes'][0]['content']}.")


if __name__ == "__main__":
    main()
