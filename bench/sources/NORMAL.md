# Sources of normal website traffic

Four real sites, on top of the library site already used (Zenodo 3477932). The data is not in this repo: only the loaders, these facts and the numbers we measure. All files were downloaded on 2026-12-27. All times below are UTC. "Full day" means a day with requests in all 24 hours.

## Kept

| | eclog | sis | secrepo | registry |
|---|---|---|---|---|
| Kind of site | Online shop, Poland | University student information system, Czechia | Small content site about security data | API of a container registry (IBM Cloud, Dallas) |
| Source page | https://zenodo.org/records/7895435 (a copy) and https://doi.org/10.7910/DVN/Z834IK (the authors) | https://zenodo.org/records/3241445 | http://www.secrepo.com/self.logs/ | https://dssl.cs.vt.edu/drtp/ |
| File address | https://zenodo.org/api/records/7895435/files/final-log2.zip/content | https://zenodo.org/api/records/3241445/files/sis-log.zpaq/content | http://www.secrepo.com/self.logs/access.log.2026-MM-DD.gz | https://drive.google.com/file/d/1FjgyCJ8YayOKeMlxtbznhsiXGPYC9yP8 |
| Size (bytes) | 597,837,816 | 2,995,604,801 | 11,698,175 in 354 files | 1,662,385,619 |
| sha256 | 5eca76585b5d96a6907ad80c37ece9302c6aec6a014bf40a1601db71066e0364 | c20332ec19b8679873ee88e26264ae15bd5dfad0a71e8e1557be95bc45752f4a | 2f0375c2dce3d022b7ea7306fd45e77500e16ce58422d069566a97895ec32f9a (of the sorted `sha256sum` list) | 48c8b54468fc04fe7807bb1251b54fb8b64dd937af76f9c4401642372e692a19 |
| First and last request | 2019-11-30 23:00 to 2020-05-31 21:59 | 2018-07-31 01:20 to 2018-08-14 23:59, part of the August file | 2026-01-01 08:23 to 2026-12-24 08:52 | 2017-06-20 00:00 to 2017-09-02 23:59 |
| Full days | 182 | 14 of 15 | 348 of 358 | 62 of 73 |
| Requests | 35,157,691 | 18,226,129 | 776,401 | 20,856,543 |
| Requests per day (least, middle, most) | 8,496 / 186,227 / 358,889 | 644,343 / 1,246,578 / 1,854,292 | 127 / 1,421 / 14,787 | 5,937 / 308,227 / 534,321 |
| Visitors | 300,354 | 92,605 | 112,942 | 11,255 |
| Failed (status 400 or more) | 0.35% | 0.71% | 30.75% | 0.00%, see below |
| Crawlers, by name only | 11.12% | 3.70% | 31.81% | 0.00% |
| Empty browser name | 0.03% | 0.03% | 12.59% | 0.00% |
| Scanner-like bursts per day | 0.34 (62 in all) | 0.33 (5 in all) | 2.95 (1,055 in all) | 0 |

A scanner-like burst is one visitor, ended by 30 quiet minutes, with 10 or more requests for well-known probe paths, or 20 or more different failed paths with at least half of its requests failing. It is a rough count, not a label. `check_normal.py` prints it, together with the busiest days, browser names, paths and visitors.

The crawler share goes by the name a visitor gives. Checking the owner's network too is only possible for secrepo (7.19% pass), because the other three hide the address.

### Licences, in their own words

- **eclog.** The authors' page says: "This dataset is made available under a Creative Commons CC0 license with the following additional/modified terms and conditions", which are to cite: Chodak G., Suchacka G., Chawla Y., HTTP-level e-commerce data based on server access logs for an online store, Computer Networks, Elsevier, 2020, 107589. Stated under Terms of Use on the Harvard Dataverse page. That site turns scripts away, so the text was read from the Internet Archive's copy of 2024-07-07. The Zenodo record we downloaded from is someone else's copy and has no licence stated. Its file has the same MD5 (fd6ab82d63d252c39650a913c3d7b511) as the authors' `eclog.zip`.
- **sis.** Creative Commons Attribution 4.0 International (`cc-by-4.0`), in the licence field of the Zenodo record.
- **secrepo.** "Security Repo by Mike Sconzo is licensed under a Creative Commons Attribution 4.0 International License", at the foot of http://www.secrepo.com/, for "all data generated and hosted by Security Repo".
- **registry.** No licence stated on the page we downloaded from. The paper (Anwar and others, USENIX FAST 2018) says the traces are released "for public use". SNIA hosts another copy under its Trace Data Files Download License 2.0, which allows use, copying and publishing, but a person has to accept it there. We did not.

### What is odd about each

- **eclog.** Addresses are replaced by a number and a country code, so nothing can be grouped by network. Some page addresses are masked. The first day holds one hour, because the log starts at midnight in Poland. The spring covers the first Covid lockdown. The shop's own page asks for `/inne/informacja_online.php` over and over, 13% of all requests.
- **sis.** The archive holds seven months, May to November 2018, 207 GB unpacked. Unpacking is slow (about 2 MB a second), so we stopped our unpacking of August on the 15th and loaded the whole days before it. August is a holiday month, so term time will look different. Addresses, IPv6 included, are changed by the publisher, and 22% of the IPv4 ones have a part over 255, so grouping by network may mean nothing. One visitor with an Internet Explorer 7 name made 1,445,204 requests (7.9%), every day of the log, weekends included. It is probably a program, but that is a guess. `/studium/stev/rest.php` gets the most requests, 523,092. Most failed requests are status 499, where the visitor left before the answer. Session ids sit after the `?` in page addresses, and the loader drops that part.
- **secrepo.** Mostly machines. Only about 6 visitors a day load the style sheet without calling themselves a bot, and they make 13% of the requests. Addresses are real and not masked, as the site's owner publishes them, so we never print them. The site limits fast visitors (83,646 requests got status 429). The files named 2026-10-28 and 2026-11-20 are missing, which leaves two gaps of 23.5 hours.
- **registry.** Every request in it succeeded, in all seven data centres of the archive, so failed requests were left out before release. It can show false alarms on volume, not on failures. The visitors are Docker clients, not browsers. Page addresses are 8-letter codes, so many page shapes are one of a kind. 2017-08-30 and 31 are missing, and 2017-07-06, 07-26, 08-21 and 08-22 have only a few hours. Longest unbroken runs of full days: 15 (2017-07-11 to 07-25) and 14 (2017-07-28 to 08-10).

### Load them

```
uv run --group bench python bench/sources/normal_eclog.py <final-log2.zip> <out>/normal.parquet
uv run --group bench python bench/sources/normal_sis.py <sis-log-201808-anonymous.txt> <out>/normal.parquet 2018-08-15
uv run --group bench python bench/sources/normal_secrepo.py <folder with the .gz files> <out>/normal.parquet
uv run --group bench python bench/sources/normal_registry.py <DockerRegistryTraces.tar.gz> dal09 <out>/normal.parquet
uv run --group bench python bench/sources/check_normal.py <out>/normal.parquet
```

The sis archive needs `zpaq x sis-log.zpaq sis-log-201808-anonymous.txt` first.

## Looked at and dropped

"Not opened" means we judged it from its page only.

| Candidate | Why not |
|---|---|
| Harvard Dataverse 10.7910/DVN/3QBYB5, Iranian online shop, January 2019, CC0 1.0 | The log file is marked restricted: "Please contact author to obtain access". Five days. The copy on Kaggle needs an account. |
| Zenodo 7895435 `final-log.zip`, a small course-selling shop, 2021 to 2023, 2,499,091 requests | Has every field and 631 days, but no licence stated, and visitor addresses are not masked. Usable if the owner agrees. |
| Zenodo 20001206, two Indonesian public-sector bodies, 2025, MIT | Opened. Almost all requests come from one or two proxy addresses, so visitors can't be told apart. One body was broken into during the log, and its traffic is mostly scanners. |
| AIT log data sets V2.0 and V2.1 (Zenodo 5789064, 19483937) | Simulated users in a test network plus labelled attacks, 4 to 6 days each, 130 GB or more, CC BY-NC-SA 4.0. Not real visitors. |
| Zenodo 7635138, Masaryk University, CC BY 4.0 | Network flow records with browser names, no path or status. Not opened. |
| Zenodo 23673360, 924 WordPress sites, 2026 | Only a paper, no log. |
| Zenodo 18895701, Polish shop, December 2025 | Browser names replaced by codes, about one day. |
| Zenodo 24361659, 26 domains, 2025 | Browser names removed, request log restricted. |
| Zenodo 21233950 | One company's crawler only. |
| Zenodo 25126752 and 12635177 | Restricted. |
| Zenodo 22661482, 23308212 and 25038534 | Lab or attack data, not normal visitors. |
| Zenodo 5145855, 1998 World Cup | No browser names. |
| Zenodo 16220283 | Not web logs. |
| Mendeley 8tkxfrdcc9 and 5bvkm76sdc, a bank's site, CC BY 4.0 | Already processed for data mining. Not opened. |
| DANS 10.17026/dans-28m-mwht, Radboud University | No browser names, closed. |
| GESIS SUSS | Search sessions, no browser names. |
| SEC EDGAR log files | Newer set has no browser name, only a flag for an empty one. Not opened. |
| GitHub ocatak/apache-http-logs, FRTX045, Rootly logs-dataset | Lab scans, scripted traffic, or a few thousand lines. |
| IEEE DataPort Apache logs | Need an account. |
| Hugging Face, Figshare, OpenML, data.europa.eu | Searched, nothing that fits. |
| data.gov | Its search gave a script no usable answer, so it was not really searched. |
