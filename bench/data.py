# Lists every file the benchmark needs, where it comes from and how it is built, and stops a run that lacks one (2026-12-27)
# python -m bench.data [--page]
import re
import sys

from bench import parts

GROUP = "uv run --group bench python"
LOADER = GROUP + " -I -X utf8 bench/sources/attack_{0}.py data/attacks/{0}/raw data/attacks/{0}"
CRS = "https://github.com/coreruleset/coreruleset/tree/v4.22.0/rules"
CC, NC = "CC BY 4.0", "CC BY-NC-SA 4.0, not for commercial use"

# file under data/: (page, what to download, bytes, licence, how it is made)
NORMAL = {
    "library/full.parquet": ("https://zenodo.org/records/3477932", "public_v2.json", 3_218_672_736, CC, GROUP + " bench/load_library.py data/library/public_v2.json data/library/full.parquet"),
    "normal/eclog/normal.parquet": ("https://zenodo.org/records/7895435", "final-log2.zip", 597_837_816, "CC0, says the authors' page", GROUP + " bench/sources/normal_eclog.py final-log2.zip data/normal/eclog/normal.parquet"),
    "normal/secrepo/normal.parquet": ("http://www.secrepo.com/self.logs/", "access.log.2026-01-01.gz to access.log.2026-12-24.gz, 354 files", 11_698_175, CC,
                                      GROUP + " bench/sources/normal_secrepo.py <folder with the .gz files> data/normal/secrepo/normal.parquet"),
    "normal/sis/normal.parquet": ("https://zenodo.org/records/3241445", "sis-log.zpaq", 2_995_604_801, CC,
                                  "zpaq x sis-log.zpaq sis-log-201808-anonymous.txt, then " + GROUP + " bench/sources/normal_sis.py sis-log-201808-anonymous.txt data/normal/sis/normal.parquet 2018-08-15"),
    "normal/registry/normal.parquet": ("https://dssl.cs.vt.edu/drtp/", "DockerRegistryTraces.tar.gz", 1_662_385_619, "none stated; the paper says \"for public use\"",
                                       GROUP + " bench/sources/normal_registry.py DockerRegistryTraces.tar.gz dal09 data/normal/registry/normal.parquet"),
}
ATTACKS = {f"attacks/{source}/campaigns.parquet": (page, files, size, licence, LOADER.format(source)) for source, page, files, size, licence in (
    ("aitlds2", "https://zenodo.org/records/19483937", "the 8 files named *_no-pcaps.zip; only gather/ and labels/ of the intranet server's apache2 logs are used, unpacked into one folder per zip", 6_444_190_699, NC),
    ("botsv1", "https://github.com/splunk/botsv1", "botsv1.stream-http.json.gz", 42_902_718, "CC0"),
    ("camlds", "https://zenodo.org/records/18861762", "scenario_1_cron_sshkey.zip and scenario_1_pwnkit_localaccount.zip, unpacked", 347_583_624, CC),
    ("flypaper", "https://github.com/zer0contextlost/flypaper", "web/MONTH/web-DAY.jsonl.gz, the 60 days from 2026-10-19 to 2026-12-17", 2_831_766, CC),
    ("freellms", "https://huggingface.co/datasets/browtastic1/freellms-honeypot", "the 4 files listed in sources/ATTACKS.md", 10_195_205, CC),
    ("mawa", "https://zenodo.org/records/23308212", "the 8 files sim-1.zip to sim-4.zip", 8_448_175, CC),
    ("modsec30", "https://zenodo.org/records/17178461", "owasp.zip, saved as modsec30.bin", 29_524_147, CC),
    ("modsecwp", "https://zenodo.org/records/21872151", "combined_final_dataset_augmented.xlsx", 27_822_255, CC),
    ("ocatak", "https://github.com/ocatak/apache-http-logs", "acunetix.txt, netsparker.txt, w3af.txt", 4_085_789, CC),
    ("vps", "https://github.com/masafykun/vps-attack-dataset", "data/web_attacks_2026-06-26_2026-10-19.csv.gz", 3_355_703, CC),
    ("webbot", "https://m4d.iti.gr/web-bot-detection-dataset/", "web_bot_detection_dataset.zip", 32_219_868, "CC BY-NC-SA, not for commercial use"),
)}
AS_IT_IS = "put it there as it is"
FINCH = {"finch/events.jsonl.zst": ("https://github.com/0x4D31/honeypot-data", "datasets/finch_20250731-20251101/events.jsonl.zst", 524_107, CC, AS_IT_IS)}
LISTS = {f"crs/{name}": (CRS, name, size, "Apache 2.0", AS_IT_IS) for name, size in
         (("scanners-user-agents.data", 1_950), ("restricted-files.data", 7_514), ("lfi-os-files.data", 14_837), ("REQUEST-901-INITIALIZATION.conf", 15_245))}
PRINTS = {"ja4/ua_ja4.parquet": ("the honeypot file above, and the three pages named in sources/ATTACKS.md", "agents.json, fingerprints.json and ja4plus-mapping.csv, into data/ja4/agentfp/raw, northweb/raw and foxio/raw", 330_569,
                                 "MIT, MIT and BSD 3-Clause", GROUP + " bench/sources/ja4_table.py data/ja4 data/finch/events.jsonl.zst data/ja4/ua_ja4.parquet")}
# Only for bench.busy and bench.old_bursts: the library log and the attacks of the first benchmark, mixed.
OLD = {
    "artex/artex.zip": ("https://zenodo.org/records/25038534", "artex-agentic-web-attack-dataset-v1.zip, saved as artex.zip", 169_636_562, CC, AS_IT_IS),
    "mixed/mixed.parquet": ("the library log, the honeypot file and artex.zip", "", 0, "those of the three files",
                            GROUP + " bench/attacks.py data/library/full.parquet data/finch/events.jsonl.zst data/artex/artex.zip data/mixed"),
}
# The two pages of sources give the sha256 of every other download.
SUMS = {
    "artex-agentic-web-attack-dataset-v1.zip": "md5 8d8b2ac26fed059e3a34d7ba6deb9fdf, as listed by Zenodo",
    "public_v2.json": "md5 2f126f1f33a8cb7851c2863094998788, as listed by Zenodo",
    "events.jsonl.zst": "sha256 438202e520b432e7c6a9e0415c02d69242e08c64b7eab52883ebbcb8b54eee91",
    "scanners-user-agents.data": "sha256 d92d09898d00f77c62c72b09973d99199de29cd0c4a9b2607f5ac1cd2745950e",
    "restricted-files.data": "sha256 763307e52d628544bd44a20957fd803de494d19201149cf7539dbb15f196e9cc",
    "lfi-os-files.data": "sha256 fb7bc594b1c0255dc0dd4f4400e79cf10a80fc19f33e34cf17017fc794ced0d3",
    "REQUEST-901-INITIALIZATION.conf": "sha256 11dbdd5320873017a1e19c1dbd02f641ac10369dd1181bd910959d7e405ef746",
}
EVERY = NORMAL | LISTS | FINCH | ATTACKS | PRINTS | OLD


def missing(files):
    return [f for f in files if not (parts.DATA / f).exists()]


def line(file):
    page, what, size, licence, how = EVERY[file]
    source = f"{page}: {what} ({size:,} bytes, licence {licence})" if size else page
    return f"- data/{file}\n    from {source}\n    {how}"


def for_building(part, stages=False):
    """The downloaded files that one part is made of."""
    logs = [parts.SITES[s][0] for s in parts.SITES if part in parts.SITES[s][1]]
    return [*logs, "crs/restricted-files.data", *FINCH, *ATTACKS, *(PRINTS if stages else ())]


def stop(what, files):
    """Ends the run with one readable list when any of these files isn't there."""
    gone = missing(files)
    if gone:
        raise SystemExit(f"{what} needs {len(gone)} files that aren't there. Nothing in this repository downloads them. Look in {parts.DATA}, or set AWAF_BENCH_DATA to another folder.\n" + "\n".join(line(f) for f in gone) +
                         "\nbench/DATA.md has the same list as a table.")


def first_mix(folder):
    """The mixed log of the first benchmark, which the checks of the AI reviewers read."""
    if not (folder / "mixed.parquet").exists():
        gone = [f for f in ("library/full.parquet", *FINCH, "artex/artex.zip") if f in missing(OLD | FINCH | NORMAL)]
        raise SystemExit(f"This needs the mixed log of the first benchmark, and {folder} has none.\n" + "\n".join(line(f) for f in (*gone, "mixed/mixed.parquet")))


def ready_to_build(part, stages=False):
    stop(f"Building the part {part}", for_building(part, stages))


def ready_to_score(name):
    """The mixed logs of one part, and the lists the simple methods read."""
    part = name.removeprefix("stages-")
    if not (parts.DATA / "parts" / name / "campaigns.json").exists():
        script = "stages" if name != part else "parts"
        tell = f"The part {name} isn't built yet. Build it first: {GROUP} -m bench.{script} {part}\n"
        stop(tell + "Building it", for_building(part, name != part))
        raise SystemExit(tell + "Everything it needs is there.")
    stop("Scoring", LISTS)


def page():
    out = ["# The files the benchmark needs", "", "Made by `uv run --group bench python -m bench.data --page > bench/DATA.md`. Don't edit it by hand.", "",
           "None of this is in the repository: some licences don't allow it, and it is large. Put each file under `data/`, or set `AWAF_BENCH_DATA` to another folder and read `data/` below as that folder. "
           "`uv run --group bench python -m bench.data` says which ones you still lack. Sizes are of the download. The checksums are below the table, in [sources/NORMAL.md](sources/NORMAL.md) and in [sources/ATTACKS.md](sources/ATTACKS.md).", "",
           "`sis` and `registry` are only used by the locked parts, so the tuning part doesn't need them. The addresses and names inside are other people's text. Never run or open anything found in them.", ""]
    out += ["| File | Download | Bytes | Licence | How it is made |", "|---|---|---|---|---|"]
    for file, (source, what, size, licence, how) in EVERY.items():
        made = "; ".join(f"`{x}`" for x in how.split(", then ")) if how != AS_IT_IS else how
        words = (re.sub(r"(https?://\S+)", r"<\1>", source) + (f": {what}" if what else "")).replace("*", r"\*")
        out.append(f"| `data/{file}` | {words} | {f'{size:,}' if size else ''} | {licence} | {made} |")
    out += ["", "| Download | Checksum |", "|---|---|"] + [f"| {name} | {value} |" for name, value in SUMS.items()]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    if "--page" in sys.argv:
        sys.stdout.buffer.write(page().encode())
    else:
        gone = missing(EVERY)
        print(f"{len(EVERY) - len(gone)} of {len(EVERY)} files are in {parts.DATA}.")
        for file in gone:
            print(line(file))
