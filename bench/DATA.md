# The files the benchmark needs

Made by `uv run --group bench python -m bench.data --page > bench/DATA.md`. Don't edit it by hand.

None of this is in the repository: some licences don't allow it, and it is large. Put each file under `data/`, or set `AWAF_BENCH_DATA` to another folder and read `data/` below as that folder. `uv run --group bench python -m bench.data` says which ones you still lack. Sizes are of the download. The checksums are below the table, in [sources/NORMAL.md](sources/NORMAL.md) and in [sources/ATTACKS.md](sources/ATTACKS.md).

`sis` and `registry` are only used by the locked parts, so the tuning part doesn't need them. The addresses and names inside are other people's text. Never run or open anything found in them.

| File | Download | Bytes | Licence | How it is made |
|---|---|---|---|---|
| `data/library/full.parquet` | <https://zenodo.org/records/3477932>: public_v2.json | 3,218,672,736 | CC BY 4.0 | `uv run --group bench python bench/load_library.py data/library/public_v2.json data/library/full.parquet` |
| `data/normal/eclog/normal.parquet` | <https://zenodo.org/records/7895435>: final-log2.zip | 597,837,816 | CC0, says the authors' page | `uv run --group bench python bench/sources/normal_eclog.py final-log2.zip data/normal/eclog/normal.parquet` |
| `data/normal/secrepo/normal.parquet` | <http://www.secrepo.com/self.logs/>: access.log.2026-01-01.gz to access.log.2026-12-24.gz, 354 files | 11,698,175 | CC BY 4.0 | `uv run --group bench python bench/sources/normal_secrepo.py <folder with the .gz files> data/normal/secrepo/normal.parquet` |
| `data/normal/sis/normal.parquet` | <https://zenodo.org/records/3241445>: sis-log.zpaq | 2,995,604,801 | CC BY 4.0 | `zpaq x sis-log.zpaq sis-log-201808-anonymous.txt`; `uv run --group bench python bench/sources/normal_sis.py sis-log-201808-anonymous.txt data/normal/sis/normal.parquet 2018-08-15` |
| `data/normal/registry/normal.parquet` | <https://dssl.cs.vt.edu/drtp/>: DockerRegistryTraces.tar.gz | 1,662,385,619 | none stated; the paper says "for public use" | `uv run --group bench python bench/sources/normal_registry.py DockerRegistryTraces.tar.gz dal09 data/normal/registry/normal.parquet` |
| `data/crs/scanners-user-agents.data` | <https://github.com/coreruleset/coreruleset/tree/v4.22.0/rules>: scanners-user-agents.data | 1,950 | Apache 2.0 | put it there as it is |
| `data/crs/restricted-files.data` | <https://github.com/coreruleset/coreruleset/tree/v4.22.0/rules>: restricted-files.data | 7,514 | Apache 2.0 | put it there as it is |
| `data/crs/lfi-os-files.data` | <https://github.com/coreruleset/coreruleset/tree/v4.22.0/rules>: lfi-os-files.data | 14,837 | Apache 2.0 | put it there as it is |
| `data/crs/REQUEST-901-INITIALIZATION.conf` | <https://github.com/coreruleset/coreruleset/tree/v4.22.0/rules>: REQUEST-901-INITIALIZATION.conf | 15,245 | Apache 2.0 | put it there as it is |
| `data/finch/events.jsonl.zst` | <https://github.com/0x4D31/honeypot-data>: datasets/finch_20250731-20251101/events.jsonl.zst | 524,107 | CC BY 4.0 | put it there as it is |
| `data/attacks/aitlds2/campaigns.parquet` | <https://zenodo.org/records/19483937>: the 8 files named \*_no-pcaps.zip; only gather/ and labels/ of the intranet server's apache2 logs are used, unpacked into one folder per zip | 6,444,190,699 | CC BY-NC-SA 4.0, not for commercial use | `uv run --group bench python -I -X utf8 bench/sources/attack_aitlds2.py data/attacks/aitlds2/raw data/attacks/aitlds2` |
| `data/attacks/botsv1/campaigns.parquet` | <https://github.com/splunk/botsv1>: botsv1.stream-http.json.gz | 42,902,718 | CC0 | `uv run --group bench python -I -X utf8 bench/sources/attack_botsv1.py data/attacks/botsv1/raw data/attacks/botsv1` |
| `data/attacks/camlds/campaigns.parquet` | <https://zenodo.org/records/18861762>: scenario_1_cron_sshkey.zip and scenario_1_pwnkit_localaccount.zip, unpacked | 347,583,624 | CC BY 4.0 | `uv run --group bench python -I -X utf8 bench/sources/attack_camlds.py data/attacks/camlds/raw data/attacks/camlds` |
| `data/attacks/flypaper/campaigns.parquet` | <https://github.com/zer0contextlost/flypaper>: web/MONTH/web-DAY.jsonl.gz, the 60 days from 2026-10-19 to 2026-12-17 | 2,831,766 | CC BY 4.0 | `uv run --group bench python -I -X utf8 bench/sources/attack_flypaper.py data/attacks/flypaper/raw data/attacks/flypaper` |
| `data/attacks/freellms/campaigns.parquet` | <https://huggingface.co/datasets/browtastic1/freellms-honeypot>: the 4 files listed in sources/ATTACKS.md | 10,195,205 | CC BY 4.0 | `uv run --group bench python -I -X utf8 bench/sources/attack_freellms.py data/attacks/freellms/raw data/attacks/freellms` |
| `data/attacks/mawa/campaigns.parquet` | <https://zenodo.org/records/23308212>: the 8 files sim-1.zip to sim-4.zip | 8,448,175 | CC BY 4.0 | `uv run --group bench python -I -X utf8 bench/sources/attack_mawa.py data/attacks/mawa/raw data/attacks/mawa` |
| `data/attacks/modsec30/campaigns.parquet` | <https://zenodo.org/records/17178461>: owasp.zip, saved as modsec30.bin | 29,524,147 | CC BY 4.0 | `uv run --group bench python -I -X utf8 bench/sources/attack_modsec30.py data/attacks/modsec30/raw data/attacks/modsec30` |
| `data/attacks/modsecwp/campaigns.parquet` | <https://zenodo.org/records/21872151>: combined_final_dataset_augmented.xlsx | 27,822,255 | CC BY 4.0 | `uv run --group bench python -I -X utf8 bench/sources/attack_modsecwp.py data/attacks/modsecwp/raw data/attacks/modsecwp` |
| `data/attacks/ocatak/campaigns.parquet` | <https://github.com/ocatak/apache-http-logs>: acunetix.txt, netsparker.txt, w3af.txt | 4,085,789 | CC BY 4.0 | `uv run --group bench python -I -X utf8 bench/sources/attack_ocatak.py data/attacks/ocatak/raw data/attacks/ocatak` |
| `data/attacks/vps/campaigns.parquet` | <https://github.com/masafykun/vps-attack-dataset>: data/web_attacks_2026-06-26_2026-10-19.csv.gz | 3,355,703 | CC BY 4.0 | `uv run --group bench python -I -X utf8 bench/sources/attack_vps.py data/attacks/vps/raw data/attacks/vps` |
| `data/attacks/webbot/campaigns.parquet` | <https://m4d.iti.gr/web-bot-detection-dataset/>: web_bot_detection_dataset.zip | 32,219,868 | CC BY-NC-SA, not for commercial use | `uv run --group bench python -I -X utf8 bench/sources/attack_webbot.py data/attacks/webbot/raw data/attacks/webbot` |
| `data/ja4/ua_ja4.parquet` | the honeypot file above, and the three pages named in sources/ATTACKS.md: agents.json, fingerprints.json and ja4plus-mapping.csv, into data/ja4/agentfp/raw, northweb/raw and foxio/raw | 330,569 | MIT, MIT and BSD 3-Clause | `uv run --group bench python bench/sources/ja4_table.py data/ja4 data/finch/events.jsonl.zst data/ja4/ua_ja4.parquet` |
| `data/artex/artex.zip` | <https://zenodo.org/records/25038534>: artex-agentic-web-attack-dataset-v1.zip, saved as artex.zip | 169,636,562 | CC BY 4.0 | put it there as it is |
| `data/mixed/mixed.parquet` | the library log, the honeypot file and artex.zip |  | those of the three files | `uv run --group bench python bench/attacks.py data/library/full.parquet data/finch/events.jsonl.zst data/artex/artex.zip data/mixed` |

| Download | Checksum |
|---|---|
| artex-agentic-web-attack-dataset-v1.zip | md5 8d8b2ac26fed059e3a34d7ba6deb9fdf, as listed by Zenodo |
| public_v2.json | md5 2f126f1f33a8cb7851c2863094998788, as listed by Zenodo |
| events.jsonl.zst | sha256 438202e520b432e7c6a9e0415c02d69242e08c64b7eab52883ebbcb8b54eee91 |
| scanners-user-agents.data | sha256 d92d09898d00f77c62c72b09973d99199de29cd0c4a9b2607f5ac1cd2745950e |
| restricted-files.data | sha256 763307e52d628544bd44a20957fd803de494d19201149cf7539dbb15f196e9cc |
| lfi-os-files.data | sha256 fb7bc594b1c0255dc0dd4f4400e79cf10a80fc19f33e34cf17017fc794ced0d3 |
| REQUEST-901-INITIALIZATION.conf | sha256 11dbdd5320873017a1e19c1dbd02f641ac10369dd1181bd910959d7e405ef746 |
