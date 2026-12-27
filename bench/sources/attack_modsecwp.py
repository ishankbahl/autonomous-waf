# Turns the labelled ModSecurity records of a WordPress test site into campaigns (2026-12-27)
import pathlib
import sys
import xml.etree.ElementTree as ET
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import attack_common as c

N = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


def cells(raw):
    z = zipfile.ZipFile(next(pathlib.Path(raw).glob("*.xlsx")))
    sheet = "xl/worksheets/sheet1.xml"
    if b"<!DOCTYPE" in z.open(sheet).read(4096):
        raise SystemExit("modsecwp: the sheet declares its own XML types, which can hide an attack on the reader")
    for _, e in ET.iterparse(z.open(sheet)):  # noqa: S314 - the known XML attacks need a DOCTYPE, refused above
        if e.tag == N + "row":
            r = {}
            for x in e:
                v = x.find(N + "v")
                r["".join(ch for ch in x.get("r") if ch.isalpha())] = (v.text if v is not None else "".join(t.text or "" for t in x.iter(N + "t"))) or ""
            e.clear()
            yield r


def rows(raw):
    all_rows = [r for r in cells(raw) if c.METHOD.match(r.get("G", ""))]
    labels = {}
    for r in all_rows:
        labels.setdefault(r["A"], set()).add(r.get("Z"))
    seen = set()
    for r in all_rows:
        # The file holds exact copies of many requests; a few carry two different labels and are left out.
        if r["A"] in seen or len(labels[r["A"]]) > 1 or r.get("Z") in (None, "", "normal"):
            continue
        seen.add(r["A"])
        # Sixty rows are dated two years after the rest and come from another address.
        if "/2024:" not in r["B"]:
            continue
        t = c.when(r["B"])
        yield {"ts": t, "client": r.get("C"), "ua": r.get("E") or "-", "method": r["G"], "path": c.clean(r.get("H")), "status": int(r["K"]) if r.get("K", "").isdigit() else None,
               "kind": "password guessing" if r["Z"] == "bruteforce" else "exploit", "label_from": f"dataset: label {r['Z']}", "label": r["Z"]}


c.write("modsecwp", c.runs(rows(sys.argv[1]), key=lambda r: (r["label"], c.steady(r["ua"]))), sys.argv[2])
