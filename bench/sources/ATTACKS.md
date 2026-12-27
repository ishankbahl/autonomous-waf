# Recorded attacks and browser fingerprints

Written 2026-12-27. Everything here was recorded and published by other people. We only read their logs. No tool named here was run, built or downloaded.

## In short
- 11 sources, 3,471 campaigns, 2,893,023 requests, from 2016 to December 2026.
- 45 clearly named tools or clients. 34 of them have two or more campaigns.
- 27 campaigns have labelled steps in order. Only 2 of those change address between steps, and both come from exercises, not real attackers.
- **None of the 11 sources has a JA4 or JA3.** The Finch honeypot file, which the repo already used, is the only attack recording we found with a real JA4 next to the User-Agent.

## Files
The data folder is not in git. Each loader writes `data/attacks/<source>/campaigns.parquet`, one row per request:

`source, campaign, tool, kind, ts, client, ua, method, path, status, ja4, label_from, stage`

- `ts` is UTC when the log gives a time zone. `path` has no query string.
- `status` is kept where the log has one. On a honeypot it only shows the honeypot's own answer.
- `ja4` is NULL everywhere.
- `label_from` starts with "dataset" or "our rule" and says how the label was made.
- `stage` is a number and a step name, such as `02 brute_force_login`. The number is the order in which the step first appeared. It is NULL where steps are not known.

To run one loader: `uv run --group bench python -I -X utf8 bench/sources/attack_<source>.py data/attacks/<source>/raw data/attacks/<source>`

## How campaigns and names are made
- **Campaign (unlabelled logs):** same rule as `bench/attacks.py`. Requests with the same User-Agent and JA4, no gap over an hour, 20 requests or more. Addresses are not used, so one campaign can hold many senders.
- **Campaign (labelled steps: mawa, aitlds2, camlds, botsv1):** one attacker's whole attack. `tool`, `kind` and `stage` are set per row, and small steps are kept. These can hold gaps over an hour.
- **Tool:** the name the client writes in its User-Agent, or the dataset's own label. There is no list of known scanners in the code. Anyone can write any name there.
- **"browser name: X"** means the User-Agent looks like browser X. It does not mean a browser sent it.
- **"crawler name: X"** means the name has bot, crawler or spider in it. Nobody checked whether it is the real crawler. Some may be real ones doing nothing wrong.
- **Password guessing (our rule):** over half of the requests carry a login or post to a login page.
- One name can be spelled two ways across sources: "Fuzz Faster U Fool" is what ffuf calls itself.

## Kept sources
| Source | Page | Licence, in its own words | Where it says so |
|---|---|---|---|
| flypaper | https://github.com/zer0contextlost/flypaper | "Data: CC-BY-4.0" | README and LICENSE |
| vps | https://github.com/masafykun/vps-attack-dataset | "The data in this repository is licensed under CC BY 4.0." | LICENSE |
| ocatak | https://github.com/ocatak/apache-http-logs | "This dataset is licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0)" | README and LICENSE |
| modsec30 | https://zenodo.org/records/17178461 | "cc-by-4.0" | Zenodo record |
| mawa | https://zenodo.org/records/23308212 | "cc-by-4.0" | Zenodo record |
| aitlds2 | https://zenodo.org/records/19483937 | "cc-by-nc-sa-4.0" (**non-commercial, share alike**) | Zenodo record |
| camlds | https://zenodo.org/records/18861762 | "cc-by-4.0" | Zenodo record |
| botsv1 | https://github.com/splunk/botsv1 | "CC0 1.0 Universal" | LICENSE |
| webbot | https://m4d.iti.gr/web-bot-detection-dataset/ | "The dataset is licensed under CC BY-NC-SA" (**non-commercial, share alike**, no version given) | Dataset page |
| modsecwp | https://zenodo.org/records/21872151 | "cc-by-4.0" | Zenodo record |
| freellms | https://huggingface.co/datasets/browtastic1/freellms-honeypot | "license: cc-by-4.0" | Dataset README |

| Source | Campaigns | Tools (all names) | Requests | Campaigns by kind | First and last day used |
|---|---|---|---|---|---|
| flypaper | 1,109 | 34 | 167,285 | 1,028 scan, 81 password guessing | 2026-10-19 to 2026-12-17 |
| vps | 1,875 | 45 | 321,070 | 1,873 scan, 2 password guessing | 2026-06-27 to 2026-10-18 |
| ocatak | 3 | 3 | 17,849 | 3 scan | 2016-12-22 |
| modsec30 | 406 | 13 | 50,213 | 391 scan, 15 password guessing | 2025-07-26 to 2025-08-25 |
| mawa | 15 | 4 | 288,760 | 15 scan, 14 exploit, 14 web shell, 11 password guessing | 2026-07-23 to 2026-08-22 |
| aitlds2 | 8 | 5 | 1,711,907 | 8 scan, 8 exploit, 8 web shell | 2022-01-17 to 2022-02-08 |
| camlds | 2 | 4 | 49,632 | 2 scan, 2 exploit | 2025-09-22 to 2025-09-24 |
| botsv1 | 2 | 5 | 23,221 | 2 scan, 1 password guessing, 1 exploit, 1 web shell | 2016-08-10 to 2016-08-24 |
| webbot | 6 | 2 | 50,714 | 6 scraping | 2019-10-30 to 2020-11-25 |
| modsecwp | 18 | 6 | 18,422 | 16 exploit, 2 password guessing | 2024-06-20 to 2024-10-13 |
| freellms | 27 | 15 | 193,950 | 25 scan, 2 password guessing | 2026-10-27 to 2026-11-07 |

A labelled campaign counts once under each kind it contains.

### Notes per source
- **flypaper:** web honeypot, one file per day, 205,023 rows. Kind is our rule.
- **vps:** one server's web log, 370,248 rows. The owner picked rows by suspicious path, so it is not everything a visitor did. Status 444 means the server dropped the request. The owner masked email addresses inside User-Agents.
- **ocatak:** three scans of a test site, one file per scanner. The scanner's name comes from the file name.
- **modsec30:** a real host's ModSecurity log with hosts and addresses masked. It holds only requests that set off a rule, and many are false alarms. We kept a run when over half of it posts to a login page or carries an attack tag that isn't only about protocol. 167 runs were left out, mostly search crawlers.
- **mawa:** 8 lab scenarios with one or two attackers each. The dataset labels each request with a step and an attacker. The dataset adds its own decoded copy after the User-Agent, and the loader cuts it off. "dirb" is named from the label.
- **aitlds2:** 8 simulated company networks. Each log line has a label. Only the web server logs and their labels were taken out of the zips.
- **camlds:** two runs of the same attack plan. The dataset's attack script log gives steps and times. Matching log lines to a step by User-Agent and time is our rule. Scenarios 5 and 6 were left out because they hold only 52 and 69 web rows.
- **botsv1:** a security contest's network capture. All its labels are our own reading of address, User-Agent and path. The contest's answers were not used.
- **webbot:** a site visited by test bots. All bots use one Opera User-Agent. `client` is the session id. Names are the dataset's own: "moderate" and "advanced".
- **modsecwp:** ModSecurity rows with one label each. Exact copies, rows with two labels, and 60 rows dated 2026 were left out.
- **freellms:** a honeypot that looks like a free AI service. Two bursts of API key guessing (95,021 and 95,382 requests) come from a gateway log that keeps no address and no User-Agent, so both are NULL there. The dataset's notes describe the key guessing. Ten smaller runs in that log were left out because the sender is unknown. Two later batches were not downloaded because of their size.

## Attacks with several steps
| Source | Campaigns | Steps, in order | Address changes |
|---|---|---|---|
| mawa sim-1 | 1 | dirb_scan, brute_force_login, upload_rce_shell, check_uname, then from a second address: check_meminfo, network_config, date, uptime, pwd, df, list_dir, check_web_config, database_query, reverse_shell | **Yes, once** |
| mawa, other 7 scenarios | 14 | Same kinds of steps. Two attackers in each scenario, one address each, at the same time or one after the other | No |
| aitlds2 | 8 | service_scan (7 of 8), wpscan and dirb (order differs), webshell_upload, webshell_cmd | No |
| camlds | 2 | scan with Nikto, scan with Fuzz Faster U Fool, web exploit (3 requests per run) | No |
| botsv1, first | 1 | scan, password guessing, admin login and file manager, web shell | **Yes, back and forth between two** |
| botsv1, second | 1 | scan | No |

The mawa sim-1 attack takes about 4 minutes. The first botsv1 attack takes about 46 minutes. Neither shows a slow attack spread over days.

## Tools
### Clearly named (45)
A campaign with several tools counts once for each.

| Name | Campaigns | Where |
|---|---|---|
| l9scan | 164 | flypaper 116, vps 47, freellms 1 |
| Go-http-client | 152 | vps 76, flypaper 47, modsec30 28, freellms 1 |
| python-requests | 83 | modsec30 42, flypaper 17, mawa 14, aitlds2 8, vps 2 |
| crusader-worker | 46 | vps 46 |
| libredtail-http | 43 | flypaper 43 |
| l9explore | 26 | flypaper 17, vps 5, modsec30 4 |
| dirb | 23 | mawa 15, aitlds2 8 |
| curl | 19 | flypaper 15, modsecwp 2, vps 2 |
| python-httpx | 12 | modsec30 8, freellms 3, vps 1 |
| ChatGPT-User | 11 | vps 11 |
| WPScan | 11 | aitlds2 8, mawa 3 |
| WP-Safe-Scanner | 9 | vps 9 |
| Nmap Scripting Engine | 8 | aitlds2 7, modsec30 1 |
| UltimateSmtpSmsScanner | 8 | flypaper 8 |
| Claude-User | 6 | vps 4, flypaper 1, freellms 1 |
| Photon | 6 | vps 6 |
| Python-urllib | 5 | vps 3, botsv1 1, modsec30 1 |
| Infrawatch | 4 | flypaper 4 |
| research-scan | 4 | flypaper 4 |
| Fuzz Faster U Fool | 3 | camlds 2, modsecwp 1 |
| Go Web Pentest Tool | 3 | flypaper 2, freellms 1 |
| Google-Extended | 3 | vps 3 |
| SecurityResearch | 3 | vps 3 |
| Software Security Research | 3 | flypaper 3 |
| advanced web bot (dataset name) | 3 | webbot 3 |
| aiohttp | 3 | vps 2, flypaper 1 |
| moderate web bot (dataset name) | 3 | webbot 3 |
| nemesiis-go | 3 | flypaper 3 |
| pathscan | 3 | vps 3 |
| Nikto | 2 | camlds 2 |
| TLM-Audit-Scanner | 2 | flypaper 2 |
| WebSiphon | 2 | flypaper 1, vps 1 |
| acunetix | 2 | botsv1 1, ocatak 1 |
| fasthttp | 2 | freellms 2 |
| CensysInspect | 1 | freellms 1 |
| Nessus | 1 | botsv1 1 |
| axios | 1 | flypaper 1 |
| intex-v2-check | 1 | flypaper 1 |
| lxd | 1 | flypaper 1 |
| netsparker | 1 | ocatak 1 |
| opendirme-credhunt | 1 | vps 1 |
| sqlmap | 1 | modsecwp 1 |
| symfony-scanner | 1 | flypaper 1 |
| w3af | 1 | ocatak 1 |
| zgrab | 1 | flypaper 1 |

ChatGPT-User, Claude-User and Google-Extended are names of AI services. They are only names here, not checked. Go-http-client, python-requests, curl, python-httpx, Python-urllib, aiohttp, axios and fasthttp are general code libraries that many different senders use.

### Everything else
| Name | Campaigns | Where |
|---|---|---|
| browser name: Chrome | 1960 | vps 1104, flypaper 573, modsec30 271, freellms 7, modsecwp 5 |
| no User-Agent | 329 | vps 283, modsec30 29, flypaper 9, aitlds2 7, freellms 1 |
| browser name: Firefox | 203 | flypaper 104, vps 78, modsec30 11, modsecwp 8, camlds 1, freellms 1 |
| Mozilla only, no browser name | 81 | flypaper 36, vps 28, mawa 11, modsec30 6 |
| browser name: Safari | 65 | flypaper 42, vps 18, freellms 3, camlds 1, modsecwp 1 |
| Mozlila | 52 | vps 51, freellms 1 |
| browser name: Edge | 35 | flypaper 25, vps 8, modsec30 2 |
| browser name: Opera | 18 | vps 18 |
| browser name: Internet Explorer | 12 | vps 8, flypaper 2, botsv1 1, modsec30 1 |
| browser name: Samsung Internet | 10 | flypaper 7, vps 3 |
| crawler name: Googlebot | 10 | vps 6, flypaper 3, freellms 1 |
| attack text as User-Agent | 8 | flypaper 8 |
| crawler name: Amazonbot | 7 | vps 7 |
| crawler name: Amzn-SearchBot | 7 | vps 7 |
| crawler name: GenomeCrawlerd | 7 | flypaper 6, vps 1 |
| browser name: UC Browser | 6 | flypaper 4, modsec30 2 |
| crawler name: GPTBot | 6 | vps 6 |
| crawler name: ClaudeBot | 5 | vps 5 |
| crawler name: Claude-SearchBot | 4 | vps 4 |
| crawler name: PerplexityBot | 4 | vps 4 |
| crawler name: OAI-SearchBot | 3 | vps 3 |
| API key guesser, name not recorded | 2 | freellms 2 |
| web address as User-Agent | 2 | flypaper 1, freellms 1 |
| crawler name: Baiduspider | 1 | vps 1 |
| crawler name: CCBot | 1 | vps 1 |
| crawler name: DeepSeekBot | 1 | vps 1 |
| crawler name: Google-CloudVertexBot | 1 | vps 1 |
| crawler name: WebCrawler | 1 | vps 1 |
| crawler name: YandexBot | 1 | vps 1 |
| crawler name: bingbot | 1 | vps 1 |
| crawler name: xAI-SearchBot | 1 | vps 1 |
| web shell client with changing browser names | 1 | botsv1 1 |

For comparison, the Finch file grouped the same way gives 90 campaigns under 11 names. Two clear names there are not in the list above: Custom-AsyncHttpClient (13 campaigns) and l9tcpid (2).

## Things to watch
- **Mixed senders:** without a JA4, everyone who uses the same common browser name within an hour lands in one campaign. 399 of 1,109 flypaper campaigns, 873 of 1,875 vps campaigns and 241 of 406 modsec30 campaigns have more than one address. Seven campaigns last over a day; the longest is 13 days (flypaper).
- **Big sources:** aitlds2 holds 59% of all requests, and flypaper and vps hold 86% of all campaigns. Count per tool, not per request or per campaign.
- **Repeats:** the 8 aitlds2 networks and the two camlds runs follow the same plan each. Keep all of one source's repeats on the same side of a split.
- **Password guessing and scraping are thin:** few named tools, and only one scraping source, from 2019 and 2020.

## Dropped or not used
| Candidate | Licence | Why |
|---|---|---|
| maccdc2012 (secrepo.com, http.log.gz) | "All data generated and hosted by Security Repo is done so under the following license (exceptions noted where applicable)": CC BY 4.0, on the site | Downloaded, not loaded. A safety check on our machine stopped the loader, and we left it there |
| 0x4D31/honeypot-data | CC-BY-4.0 | Its events file is the Finch file we already have. The rest is small case files |
| aicryptovault honeypot (Hugging Face) | "other", and its README calls that a placeholder | No usable licence |
| OllamaDrama (Zenodo 25042114) | cc-by-4.0 | No User-Agent |
| arXiv 2602.09606 | not looked up | Uses JA4DB fingerprints; no request recordings |
| AIT v2.0 (Zenodo 5789064) | not noted | Replaced by v2.1, which we use |
| AIT v1.1 (Zenodo 4264796), Kyoushi (Zenodo 5779411) | cc-by-nc-sa-4.0 | Possible extras, same kind of attack as aitlds2; not loaded |
| Risk-based login set (Zenodo 6782156) | cc-by-4.0 | Made up by a program; no method or path |
| Polish shop logs (Zenodo 18895701) | cc-by-4.0 | User-Agents replaced by codes |
| Honey for the Agent (20818246), Rouxii (21986588) | cc-by-4.0 | SSH and factory systems, not web |
| Azure T-Pot (Zenodo 15716735) | mit-license | No web requests |
| Anonymized HTTP Traffic (Zenodo 23108590) | cc-by-4.0 | Not attacks |
| Firewall simulation (Zenodo 16731205) | cc-by-4.0 | Floods and packets, no requests |
| EXP-02 (Zenodo 24545589) | cc-by-4.0 | Not request logs |
| Honeypot-Anomaly (15830438), AIT Alert (8263181) | cc-by-4.0 | Alerts, not requests |
| CyberLab (Zenodo 3687527) | cc-by-4.0 | SSH and Telnet |
| Web Server Access Log (Zenodo 12635177) | none stated | Restricted |
| AInception (Zenodo 17659656) | cc-by-4.0 | 133 GB |
| HTTPS brute-force flows (Zenodo 4275775) | cc-by-4.0 | Flows, judged from the title only |
| Indonesian organisations (Zenodo 20001206) | mit-license | No label per request seen |
| SR-BH 2020 (Harvard Dataverse) | not seen | The site refused the request (403) |
| CSIC 2010 | not seen | The site did not answer, tried twice |
| SANS / DShield web honeypot | not seen | Only daily summaries found, from one web search |
| log-sharing.dreamhosters.com | "public; use for whatever you want" | System logs from 2006 to 2010, skimmed |
| secrepo.com self.logs | CC BY 4.0 (site) | No labels; not downloaded |
| UWF-ZeekData | CC BY 4.0 | Only the licence line was read |
| http-attack-requests (Hugging Face, SecureAI-SE) | cc-by-4.0 | No times |
| honeypot-telemetry-dataset, web-access-log-anomalies, ai-waf-dataset (Hugging Face) | mit | Made up by a program |
| p9_honeypot (Hugging Face) | apache-2.0 | Made up by a program |
| web-attack-detection (mit), asrt-attacks-web (apache-2.0) (Hugging Face) | as shown | Attack texts only, no requests over time |
| LLM-Honeypot-Logs, canarydash-honeypot (Hugging Face) | restricted; "unknown" | SSH and Telnet |
| SOC-Log-Analysis-Datasets (GitHub) | MIT | "100% synthetic" |
| WAAD-Dataset (GitHub) | none stated | No licence |

Not checked: Stratosphere/CTU and CIC beyond their index pages, 2017-SUEE, WEB-IDS23, honeytrail. The Mendeley search failed with a server error. A search on Figshare gave almost nothing useful.

## User-Agent and JA4 table
`bench/sources/ja4_table.py` writes `data/ja4/ua_ja4.parquet`, 1,659 rows: `source, ua, ja4, count, first_seen, last_seen, ua_from`. `ua_from` says where the name comes from.

| Source | Rows | JA4 values | Dates | What it is | Licence |
|---|---|---|---|---|---|
| finch | 1,584 | 102 | 2025-07-31 to 2025-11-01 | Honeypot traffic, 21,816 requests. The only one with counts | CC-BY-4.0, https://github.com/0x4D31/honeypot-data |
| agentfp | 31 | 20 | 2026-11-16 to 2026-12-07 | Controlled captures of libraries, AI clients, test browsers and some crawlers. https://github.com/thedtripp/agent-fingerprints | MIT |
| foxio | 35 | 32 | none | Program names, not User-Agents. https://github.com/FoxIO-LLC/ja4 (`ja4plus-mapping.csv`, `ja4` column only) | BSD 3-Clause for JA4 |
| northweb | 9 | 9 | 2026-07-03 and 2026-10-25 | 5 rows are a library imitating browsers, 3 are scripted test browsers, 1 is curl. https://github.com/North-web-dev/fingerprint-db | MIT |

- **Browsers are poorly covered.** The Finch rows with browser names are nearly all other programs using those names. The other sources agree on one cipher part for Chrome (`8daaf6152771`), Firefox (`5b57614c22b0`) and Safari (`a09f3c656075`) in most of their rows. In Finch, 9 of 6,587 requests named Chrome have it, and none of 1,129 named Firefox or 459 named Safari. Do not use the Finch rows as a list of real browser fingerprints. Browser values we can use come from foxio (Chromium 8, Firefox 2, Safari 2, with no version or date) and from the test browsers in agentfp and northweb. There is nothing we trust for Edge (234 Finch requests), Samsung Internet (4) or phones (1 imitation).
- **Libraries covered:** python-requests, aiohttp, httpx, Python-urllib, urllib3, Go, curl, Node, Java's own client, zgrab. For Go, several programs share one value: `t13i190800_9dc949149365_97f8aa674fd9` is sent by l9explore, l9tcpid, CensysInspect and others.
- **Not found anywhere:** okhttp, PHP, Ruby, Rust reqwest, nuclei, masscan.
- A JA4 that starts `t13i` was sent without a site name, usually to a bare address. The same program gives `t13d` when it uses a site name. Compare them with care.
- JA4DB (ja4db.com, now ja4db.foxio.io) was dropped. It needs an account, and full downloads are "available exclusively to Enterprise users".

## JA4 licence
Read on 2026-12-27 from the main branch of https://github.com/FoxIO-LLC/ja4.
- **JA4 itself (the TLS client one) is free to use, also commercially.** `LICENSE-JA4`: "THIS LICENSE IS FOR JA4 ONLY (TLS CLIENT FINGERPRINTING) AND NOT FOR THE REST OF JA4+ (JA4PLUS)." The text is BSD 3-Clause. README: "JA4: TLS Client Fingerprinting is open-source, BSD 3-Clause, same as JA3. FoxIO does not have patent claims and is not planning to pursue patent coverage for JA4 TLS Client Fingerprinting."
- **All other JA4+ kinds are not.** README: JA4S, JA4L, JA4H, JA4X, JA4SSH, JA4T and the rest "are patent-pending and licensed under the FoxIO License 1.1. This license is permissive for most use cases, including for academic and internal business purposes, but is not permissive for monetization." `LICENSE`: "only for non-commercial purposes."

## Downloaded files
flypaper: 60 daily files `web/<month>/web-<day>.jsonl.gz` from 2026-10-19 to 2026-12-17, plus README and LICENSE, 2,831,766 bytes in all, fetched 2026-12-26. Address, size and sha256 of each are in `data/attacks/flypaper/downloads.tsv`.

aitlds2 and camlds: single files were read out of the zips on 2026-12-26, so the zips themselves were not kept or checked. The sha256 of each file taken out is in `sha256.txt` in the source's data folder; for aitlds2 it covers the 65 files the loader needs. The md5 values below are the ones Zenodo lists for the zips.

| Source | Zip | md5 listed by Zenodo |
|---|---|---|
| aitlds2 | fox | `27b09dd2876ec08ee99a9b53e8718c92` |
| aitlds2 | harrison | `4e837053ce4c5496227e0a3b65048c1c` |
| aitlds2 | russellmitchell | `abb43a46c70939ad9f98669e3510d2b7` |
| aitlds2 | santos | `cb484a2c55ea03c63c556f0531fe8367` |
| aitlds2 | shaw | `f890a1f52bc9f893b44254ad86118e39` |
| aitlds2 | wardbeck | `14eeacd83571a83615c2cce1f6a6eacf` |
| aitlds2 | wheeler | `774a146275a22707ee78bcb4574aca23` |
| aitlds2 | wilson | `98285593473dc05d0a6899f7cdefcd2d` |
| camlds | scenario_1_cron_sshkey | `d9da77c3e5fb2e50d068dde0069b7026` |
| camlds | scenario_1_pwnkit_localaccount | `eaa091433ff9002b6b85bf2fa0080ba7` |

| Source | File | Address | Fetched (UTC) | Bytes | sha256 |
|---|---|---|---|---|---|
| botsv1 | botsv1.stream-http.json.gz | https://s3.amazonaws.com/botsdataset/botsv1/json-by-sourcetype/botsv1.stream-http.json.gz | 2026-12-26T22:07:51Z | 42,902,718 | `f6bfd137d7d1239db2315e4a7363b7817bc208f64141faa596f9eb0a55b3a7db` |
| freellms | freellms-access.jsonl.gz | https://huggingface.co/datasets/browtastic1/freellms-honeypot/resolve/main/cloudwatch-2026-10-23_29/web/freellms-access.jsonl.gz | 2026-12-26T22:13:09Z | 20,245 | `f60cd487f246824e70586c1793006ec8962ea1f9a898801bb98ddeeeda4fd623` |
| freellms | nginx-access.jsonl.gz | https://huggingface.co/datasets/browtastic1/freellms-honeypot/resolve/main/cloudwatch-2026-10-23_29/web/nginx-access.jsonl.gz | 2026-12-26T22:13:15Z | 40,910 | `6bad6b47bc33d38958f80c5b9958eef4db8b3272ac7f92fb97b93ce9198b2c28` |
| freellms | nginx-admin-access.jsonl.gz | https://huggingface.co/datasets/browtastic1/freellms-honeypot/resolve/main/cloudwatch-2026-10-23_29/web/nginx-admin-access.jsonl.gz | 2026-12-26T22:13:18Z | 28,531 | `f14e6cb0477da542875ed1435868a304ffb40a4763629b1413f008450fc96a73` |
| freellms | gateway-nov8.gz | https://huggingface.co/datasets/browtastic1/freellms-honeypot/resolve/main/raw-logs/2026-10-29_11-10/000000_-_2026-11-10T181754.394.gz | 2026-12-26T22:40:57Z | 10,105,519 | `34b1e0199578413ebd38ccef6a1803b7ea6a9d4297cfa6c60d6ae8db17ed3a93` |
| mawa | sim-1.zip | https://zenodo.org/api/records/23308212/files/sim-1.zip/content | 2026-12-26T22:10:11Z | 602,279 | `9bdac7cdb04ea55c11e650991aa02f7f33b57472bc68aee410760af42fc0c079` |
| mawa | sim-2-1.zip | https://zenodo.org/api/records/23308212/files/sim-2-1.zip/content | 2026-12-26T22:10:23Z | 1,192,224 | `10a7c6c7e83a103d032f0ad27354bf2238eeb626dbb9e065c6f45336efbb750b` |
| mawa | sim-2-2.zip | https://zenodo.org/api/records/23308212/files/sim-2-2.zip/content | 2026-12-26T22:10:28Z | 1,196,329 | `6b334dbfd7cd399dea13db5acae2e02ec03726a68e4eadcbc0799ab3a9f0df4c` |
| mawa | sim-2-3.zip | https://zenodo.org/api/records/23308212/files/sim-2-3.zip/content | 2026-12-26T22:10:38Z | 1,198,342 | `e094505dde5f53ca555d9ef5674f53d65d7b563dc814a5727d1cad9fa8e83c69` |
| mawa | sim-3-1.zip | https://zenodo.org/api/records/23308212/files/sim-3-1.zip/content | 2026-12-26T22:10:45Z | 1,218,850 | `5aafab16433e9d57d0221930de5c70722ee99c3ed5f444634ed15f48b65fe035` |
| mawa | sim-3-2.zip | https://zenodo.org/api/records/23308212/files/sim-3-2.zip/content | 2026-12-26T22:10:54Z | 1,204,712 | `2698a55e75945b27119e847bfc3164b769d1484484d88c22caa9da85d2a1c511` |
| mawa | sim-3-3.zip | https://zenodo.org/api/records/23308212/files/sim-3-3.zip/content | 2026-12-26T22:11:01Z | 1,203,984 | `74a9b4094e3f8c503c794b00d67b51b6d8e65dd99278deabd216620aa334f9b6` |
| mawa | sim-4.zip | https://zenodo.org/api/records/23308212/files/sim-4.zip/content | 2026-12-26T22:11:09Z | 631,455 | `a54d5556ae1585c1c04eb752bc0491a15552234f66714be3ef5e9389d718192f` |
| modsec30 | modsec30.bin | https://zenodo.org/api/records/17178461/files/owasp.zip/content | 2026-12-26T22:08:26Z | 29,524,147 | `3c4c976f58cd2da61a543a237ede770529ceee59cdb09295a5998d420a8b30b8` |
| modsecwp | combined_final_dataset_augmented.xlsx | https://zenodo.org/api/records/21872151/files/combined_final_dataset_augmented.xlsx/content | 2026-12-26T22:29:37Z | 27,822,255 | `f959c79e185502b03206f6fdeb29306a65571394c2f009dda503d43ba306d16d` |
| ocatak | acunetix.txt | https://raw.githubusercontent.com/ocatak/apache-http-logs/HEAD/acunetix.txt | 2026-12-26T22:06:24Z | 1,616,069 | `c11125de242e68c524c7ca3b9e844dd64cbaa897c85d71df5d4946127f440136` |
| ocatak | netsparker.txt | https://raw.githubusercontent.com/ocatak/apache-http-logs/HEAD/netsparker.txt | 2026-12-26T22:06:28Z | 1,911,332 | `2ce9f8319f694fdff6723bc5e9ed520c0976491d559e922da53097ec150e4b10` |
| ocatak | w3af.txt | https://raw.githubusercontent.com/ocatak/apache-http-logs/HEAD/w3af.txt | 2026-12-26T22:06:33Z | 558,388 | `f0657b2f81b4a01178ed6b64f4cf976282a1d93b38fd5084d9e01f0bec38c543` |
| vps | web_attacks_2026-06-26_2026-10-19.csv.gz | https://raw.githubusercontent.com/masafykun/vps-attack-dataset/HEAD/data/web_attacks_2026-06-26_2026-10-19.csv.gz | 2026-12-26T22:07:01Z | 3,355,703 | `7db601f6b0767efcc4422281695007f72b4aa3174a5a3d4bbfb471075b3da92f` |
| webbot | web_bot_detection_dataset.zip | https://m4d.iti.gr/wp-content/uploads/2024/04/web_bot_detection_dataset.zip | 2026-12-26T22:27:34Z | 32,219,868 | `6df794c274120d2503d496ca88dc4fce17d75b3d8d3be55b2c91011a347b239e` |

| Fingerprint file | Address | Fetched (UTC) | Bytes | sha256 |
|---|---|---|---|---|
| agentfp agents.json | https://raw.githubusercontent.com/thedtripp/agent-fingerprints/HEAD/data/agents.json | 2026-12-26T22:26:39Z | 317,345 | `d7b9eb8f18be31068b26fba710410fe044e14b615acba7aff040a238f6e97b31` |
| northweb fingerprints.json | https://raw.githubusercontent.com/North-web-dev/fingerprint-db/HEAD/fingerprints.json | 2026-12-26T22:26:35Z | 8,484 | `25135eeddc2027e2b2d969e32c101a787b4dc727870a536d61ed683684e65744` |
| foxio ja4plus-mapping.csv | https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/ja4plus-mapping.csv | 2026-12-26T22:26:42Z | 4,740 | `e21b11ea9f7c630ae798377b346a055af4e6797fb60712356b46ecc5e1606551` |
