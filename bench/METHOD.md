# How detection is scored

Written 2026-12-27, before our detector was changed for this benchmark. The marks are in `bench/marks.json` and `tools/prove.py`. The first benchmark, from 2026-12-25, is kept at the end of this page.

The question it answers: **what does this catch that a careful team's current rules don't?**

## Traffic
All of it is public or made by us. Sources, sizes, licences, dates and file hashes are in `bench/sources/NORMAL.md` and `bench/sources/ATTACKS.md`. We ship the loaders, never the data.

| Site | What it is | Used for |
|---|---|---|
| library | University library, March 2018 | Tuning only. The first benchmark had already used all of it. |
| shop | Polish online shop, December 2019 to May 2020 | Tuning and locked parts, on different months |
| homepage | Small content site, January to December 2026 | Tuning and locked parts, on different months |
| students | Czech student information system, August 2018 | Locked part 1 only, 8 days scored |
| registry | Container registry API, summer 2017 | Locked parts only |

- The registry's log has no failed requests in it. Nothing is planted there. It only measures false alarms and normal requests hit. Its authors state no licence.
- Attacks come from 11 recorded sources: honeypots, lab networks, exercise logs and one web application's own firewall log. Most of what they hold is scanning. Password guessing and scraping are thin.
- None of the logs has query strings or request bodies. A firewall that sees those can catch things that neither we nor the simple methods can catch here.
- We made no recordings of attack tools of our own.

## Parts
- Every site's part starts with 7 days of history. Those days are never scored.
- **Attack tools are split, not campaigns.** A tool in the tuning part is never in a locked part. Tools seen in the first benchmark are on the tuning side. The rest are split at random with a fixed seed: about a third for tuning, the others half and half over two locked parts.
- A tool that hides behind a browser name is counted once for each source that recorded it. Such campaigns in `modsec30` are left out, because that source holds only requests that set off a rule, and many are false alarms.
- Campaigns that ask for nearly the same list of pages count as one kit. A kit found on two sides stays with the later locked part. A few tools have no attack left after that and drop out: 97 tools were split, and 31 are left in the tuning part and 29 in the first locked part.
- Each tool gives at most 4 campaigns, different kits first. A campaign has 20 to 20,000 requests. Longer ones are cut at 20,000.
- The parts are built by `python -m bench.parts <part>`. A locked part is built once, and its hash is committed in `bench/final/` before our detector is tuned.

## Planting an attack in a site's log
- The order and spacing of the requests stay as recorded. The start time is random.
- Addresses are made up in the site's own style, from ranges no real visitor has. Which addresses share a network is kept.
- A page the site doesn't have answers 404. A page it has answers as it usually does.
- Where the source recorded a real application, a page that worked there becomes a page that works here. The most posted page of a password guessing campaign becomes the site's login page.

## Attacks already in the normal logs
Real logs hold real scanners. The same labels are used for every method:
- **Scanner:** a visit (ended by 30 quiet minutes) with 10 or more requests for well-known attack pages over 5 or more such pages, or with failed requests for 20 or more different pages when at least half of the visit failed. Pictures, styles and scripts don't count. Known search engines are never scanners.
- **Probe:** any other request for a well-known attack page that never worked on that site.

These requests aren't counted as normal, and an alert about them isn't counted as a false alarm. They have their own line. An alert about anything else is a false alarm.

## Compared with
Eleven simple methods, all allowed to look at the same 7 days of history:
- **Request limit** and **failed-request limit** per visitor, over 5 minutes, 1 hour and 24 hours, each set for the site: the smallest round number that would have blocked at most 0.01% of normal requests in its own history. Labelled scanners are taken out of that history first, which helps these methods.
- The same two limits with **one setting for every site**, chosen on the tuning part (`bench/simple.json`).
- **A list of script names** (`curl`, `python-requests` and so on).
- **OWASP lists:** the scanner names, protected files, file endings and methods of the OWASP Core Rule Set 4.22.0. Its list of system files is left out of this one: the real rule looks for them in query strings, which these logs don't have. Matched against paths, it would block 54% of the homepage's normal requests.
- **OWASP lists, only those quiet in the site's own week:** all five lists, each used only where it hits at most 0.01% of the site's history.

The rival is whichever of these has the best share of tools caught **on the locked part itself**. That is strict on us: nobody could know beforehand which one it would be. It stays the rival even if it hits more normal requests than we allow ourselves. Its normal hit is printed beside it.

## What "caught" means
- **The same for everyone:** what the method proposes covers at least half of the attack's requests. A limit is credited with every request of each visitor that trips it, also those before it tripped.
- **Ours needs more:** an alert that points at the attack, and a suggested rule or rate limit that passed the replay on the site's history. A rule from an earlier alert counts too.
- The share of an attack's requests that a method stops from the moment it reacts is printed as well. A limit then blocks its visitor for 4 hours.
- **Normal requests hit:** requests that aren't labelled as an attack, a scanner, a probe or a known search engine, and that would have been blocked. For us, that is every suggested rule from its alert to the end of the part.
- All of this is measured with the AI reviewers off. They can only hold alerts back.

## Marks
1. Each tool counts once. Our share of tools caught, minus the rival's: the 95% range of the difference is above zero. The range comes from drawing the tools again 10,000 times.
2. At most 0.01% of normal requests hit, on each site.
3. At most 1 false alarm a day, on each site. Changed on 2026-12-27, before any locked part was scored: the tool now only lists a burst of under 50 requests when it has no advice for it, and sends no message. Those count as false alarms too, so the mark is as strict as before. The table shows both numbers. An attack that was only listed still needs a rule or limit to count as caught.
4. The six lines of the next section.

The main table has no TLS fingerprint for anyone, because almost none of the recorded attacks has one.

## Attacks in several stages
An attacker looks around, comes back to guess passwords, then uses what was found, from other addresses each time. This part measures whether the bursts are joined into one attack, and whether unrelated ones are left apart.

- **Generated chains, 24 a part.** Three stages: a recorded scan's page list, password guesses on the login page, then a few requests to admin pages or an uploaded file. The gaps are 2 to 40 hours. Each stage comes from 1, 3, 12 or 60 addresses in 1, 2 or 4 networks.
- **What the attacker keeps between stages** is the only thing the stages share: a rare fingerprint and name, only the fingerprint, only the name, only the networks, only a few unusual pages, or nothing. When nothing is kept, no tool can join them, and we say so.
- **Recorded chains:** from two exercises in each part, once as recorded and once with the stages moved hours apart.
- **Unrelated attacks, 16 a part:** by different parties that use the same stock tools. Joining two of these is a mistake.
- **Attacks from many addresses** and **slow attacks** have one stage, and are on lines of their own.
- Fingerprints here were recorded by us from ordinary browsers and script libraries on our own test site. Results are printed with and without them.

| Line | How it's counted | Mark |
|---|---|---|
| spread-out attacks caught | attacks from 40 or 400 addresses, caught as above | at least 60% |
| stages found | stages of all chains that are in an alert, or that an alert points back to | at least 70% |
| stages joined | links found, of the links there are, in chains that kept at least one trace | at least 70% |
| wrongly joined | links between alerts that don't belong together, of all links made | at most 5% |
| multi-stage attacks with a safe rule | one suggested rule or rate limit covers half of the whole attack and passed the replay | at least 60% |
| one rule for two or more stages | chains that kept a fingerprint or a name | at least 50% |

Slow attacks, and attackers who change everything between stages, are printed without a mark.

The generated chains were written by us. They show that the joining works as designed. They don't show how often real attackers behave this way.

## Tries
Every locked part is scored once, and every try is in `bench/TRIES.md`, bad ones too. After a miss, the next try needs a different idea and a new locked part. The recorded chains are the same two exercises in every locked part, so from the second try on they count as seen.

---

# The first benchmark (stage 1)

Written 2026-12-25, before any attack was scored.

## Traffic
- **Normal traffic:** a university library's public web log from March 2018 (Zenodo 3477932). Visitor addresses are masked and record numbers are hashed by its authors.
- **Attacks, recorded:** scans seen by the Finch honeypot (campaigns of 20 or more requests), and the ARTEX lab sessions (2 AI agents, 3 scanners, 2 people).
- **Attacks, generated:** password guessing and scraping, because no labelled recording was found. These are reported on their own line.
- Attacks are mixed into the library log at random times. Order and spacing inside each attack are kept. Pages that exist only on the attacked app are swapped for library pages. Pages the library doesn't have get a 404.

## Split
- Days 1 to 7 are history only.
- **Tuning days:** the next 40% of days. Weights and thresholds may change here.
- **Held-out days:** the rest. Scored once, with settings frozen. The same tool never appears in both parts.

## Compared with
A plain limit on requests per visitor in 5 minutes. Its limit is the one that catches most on the tuning days while hitting at most 0.01% of normal requests. Known good crawlers are exempt for both.

Added later the same day, before the full log was scored: a second limit that counts only failed requests (status 400 and up) per visitor in 5 minutes, then blocks that visitor for 4 hours. It's chosen the same way. Free tools such as fail2ban already do this, so it's the harder comparison. The pass mark still uses the plain limit, and the report must show both.

## Changes made on the tuning days, before the held-out days were scored
- A rule that names a browser is now replayed against every version of that browser. Before this, a rule for a Chrome version released that week passed replay and then hit 2.85% of normal requests.
- Settings frozen at volume 1.5, size 1.0, threshold 1.4: the most recorded attacks caught within the false alarm and normal-hit limits. Limits frozen at 5000 requests and 50 failed requests.
- Two stricter checks added, for the report only. The pass mark doesn't change:
  - **Same yardstick:** an attack counts for any method only if at least half of its requests were stopped.
  - **List of script names:** block blank user agents and common script and scanner names, with no learning at all.

## Measures
1. **Attacks caught.** Ours: an alert pointing at the attack, with a rule that passes replay and matches at least half of its requests. Rate limit: at least one visitor in the attack goes over the limit.
2. **Attack requests stopped.** Ours: matched after the alert, as if approved at once. Rate limit: requests over the limit.
3. **False alarms a day.** Alerts that point at library traffic. Reported raw, then with the ones that look like real attacks counted apart.
4. **Normal requests hit** in the replay week, and in the days after the rule was drafted.

## Pass mark
Go on if, on the held-out days, ours catches at least 20 percentage points more of the *recorded* attacks than the rate limit, hits at most 0.01% of normal requests after drafting, and raises at most one false alarm a day.

Generated attacks don't count towards the pass mark, because I wrote them. The result is also given per tool, so one scanner that came back many times can't carry the score.

## After stage 1
`frozen.txt` lists the code that was scored. The code has changed since: it now reads AWS logs, uses connection fingerprints and puts the bursts of one attack into one alert. `same_as_stage1.py` checks that traffic with no fingerprints still gives exactly the same alerts, scores and rules. Fingerprint rules have not been scored on real attacks yet, because the public logs have no fingerprints.

In 0.2.0 two small models were trained on the tuning days and scored once on the held-out days. The result, and how far to trust it, is in `MODELS.md`.
