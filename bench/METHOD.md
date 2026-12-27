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
- The parts are built by `uv run --group bench python -m bench.parts <part>` and `... -m bench.stages <part>`. [DATA.md](DATA.md) lists the files they need. The hashes of a locked part are committed in `bench/final/` before our detector is tuned.
- Somebody else can build a locked part again from the downloads. The command compares it with the committed hashes and says so when it differs. The hashes are of the files DuckDB writes, so use the package versions in `uv.lock`.
- For the shop we can't promise the same hash. Some pages were moved elsewhere and had answered equally often with status 301 and with 302. Until 2026-12-27 chance decided which of the two a planted request got. We built the tuning parts again to see what that does. The library and the homepage came out the same to the last byte. In the shop's parts, 4 of 5,791,148 requests and 12 of 5,796,276 had 301 where the file we use has 302. No rule, limit or score treats those two differently. Parts built from now on always get the status that was seen first. We haven't checked the locked parts, because that means opening them. If one can't be built again, the committed hash still shows that the file we score is the one we locked.

## Planting an attack in a site's log
- The order and spacing of the requests stay as recorded. The start time is random.
- Addresses are made up in the site's own style, from ranges no real visitor has. Which addresses share a network is kept.
- A page the site doesn't have answers 404. A page it has answers as it usually does.
- Where the source recorded a real application, a page that worked there becomes a page that works here. The most posted page of a password guessing campaign becomes the site's login page.

## Attacks already in the normal logs
Real logs hold real scanners. The same labels are used for every method:
- **Scanner:** a visit (ended by 30 quiet minutes) with 10 or more requests for well-known attack pages over 5 or more such pages, or with failed requests for 20 or more different pages when at least half of the visit failed. Pictures, styles and scripts don't count. Known search engines are never scanners.
- **Probe:** any other request for a well-known attack page that never worked on that site.

The well-known attack pages are the list of protected files of the OWASP Core Rule Set 4.22.0, and a few more in `bench/parts.py`. The same list is part of two rivals below, and awaf ships a changed copy of it. So all three look for what the labels look for, and an alert about such a visit can't count as a false alarm.

These requests aren't counted as normal, and an alert about them isn't counted as a false alarm. They have their own line. An alert about anything else is a false alarm.

## Compared with
Eleven simple methods. Those that learn from a site do it again for every scored day, from the 7 days before it, as awaf does. Until 2026-12-27 they learned once, from the first 7 days. That was changed before any locked part was scored.
- **Request limit** and **failed-request limit** per visitor, over 5 minutes, 1 hour and 24 hours, each set for the site: the smallest round number that would have blocked at most 0.01% of normal requests in those 7 days. Labelled scanners and planted attacks are taken out of them first, which helps these methods. awaf gets no such help. An AWS rate-based rule can count over 1, 2, 5 or 10 minutes and doesn't see whether a request failed, so only the 5 minute request limit is one that AWS WAF can run by itself.
- The same two limits with **one setting for every site**, chosen on the tuning part (`bench/simple.json`).
- **A list of script names** (`curl`, `python-requests` and so on).
- **OWASP lists:** the scanner names, protected files, file endings and methods of the OWASP Core Rule Set 4.22.0. Its list of system files is left out of this one: the real rule looks for them in query strings, which these logs don't have. Matched against paths, it would block 54% of the homepage's normal requests.
- **OWASP lists, only those quiet in the site's own week:** all five lists, each used only where it hits at most 0.01% of the 7 days before.

awaf ships a changed copy of one of these OWASP lists, the protected files (`awaf/SENSITIVE-NAMES-SOURCE.txt` says what we changed). It uses the list only to write a rule for a burst it has found, not to find the burst. So where awaf and the OWASP lists catch the same attack, that is partly the same knowledge.

**awaf without that list** (added 2026-12-27, before any new locked part was scored). awaf runs a second time over the same attacks and may not suggest the rule made from the list. It still finds the same bursts, and suggests another rule or a limit where it has one. The output says how many tools it then catches, the difference to the same rival with its range, the normal requests hit and the false alarms at each site. What is lost between the two runs is what awaf owes to the borrowed list. No mark is held against this line. It is measured only on the attacks by tools, not on the attacks in several stages.

The rival is whichever of these has the best share of tools caught **on the locked part itself**. That is strict on us: nobody could know beforehand which one it would be. It stays the rival even if it hits more normal requests than we allow ourselves. Its normal hit is printed beside it.

**Several simple methods at once** (added 2026-12-27, before any locked part was scored). A careful team would run more than one. Two more lines are printed beside the rival. No mark is held against them:
- **Together, within 0.01%:** of all possible combinations of the eleven, the one that catches most tools on the tuning part while the whole set hits at most 0.01% of the normal requests, all tuning sites taken together. The choice is in `bench/simple.json` and stays as it is for the locked parts. One site alone can go over 0.01%, so the hit is printed for each site.
- **All together, no such limit:** an attack counts when any of the eleven catches it. This shows the most that simple methods could catch, and what that costs in normal requests.

**Not compared: AWS Managed Rules, Amazon's IP reputation list and Bot Control.** Many teams already use these, so it is the comparison they would want most. We can't make it here. AWS runs them only on live requests, not on old logs. It says it leaves out details that would help somebody [get round the rules](https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-baseline.html), so we can't rebuild them either. The addresses in these logs are masked or made up, so a reputation list would find nothing. Nothing here says that awaf is better than they are.

## What "caught" means
- **The same for everyone:** what the method proposes covers at least half of the attack's requests. A limit is credited with every request of each visitor that trips it, also those before it tripped.
- **Ours needs more:** an alert that points at the attack, and a suggested rule or rate limit that passed the replay on the site's history. A rule from an earlier alert counts too.
- The share of an attack's requests that a method stops from the moment it reacts is printed as well.
- **How a limit works, the same for awaf's limits and the simple ones:** it stops a request while its visitor's count is over the limit, and for 30 seconds after. That follows what AWS says about its rate-based rules: they act on requests of a visitor whose count [is currently over the limit](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-rate-based-request-limiting.html), and the delay after the rate has dropped is [usually below 30 seconds](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-rate-based-caveats.html). AWS can also need up to several minutes before it starts. That delay is left out for both. Until 2026-12-27 a simple limit was charged for 4 hours after each trip, and awaf's own limit only for the requests above it. That was unfair to the simple ones, and was changed before any locked part was scored.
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
- **What the attacker keeps between stages** is the only thing the stages share: a rare fingerprint and name, only the fingerprint, only the name, only the networks, only a few unusual pages, or nothing. When nothing is kept, no tool can join them, and we say so. An attacker who keeps only its networks uses one or more of them in each stage. In about 1 of 8 steps none of them comes back, so nothing is shared there either. Those links still count as missed.
- **Recorded chains:** from two exercises in each part, once as recorded and once with the stages moved hours apart.
- **Unrelated attacks, 16 a part:** by different parties that use the same stock tools. Joining two of these is a mistake.
- **Attacks from many addresses** and **slow attacks** have one stage, and are on lines of their own.
- Fingerprints of normal visitors, and of attackers who use a stock tool or a common browser, were recorded by us from ordinary browsers and script libraries on our own test site. The rare ones that an attacker keeps come from a public honeypot log (Finch).
- Every line is printed twice, first without fingerprints and then with them. This page didn't say which of the two the marks below are held against. Since 2026-12-27, before any locked part was scored, it is the harder one: **without fingerprints**.
- The lines in the table below show what awaf does. Whether a simple method does as well is in a table of its own, described after it.

| Line | How it's counted | Mark |
|---|---|---|
| spread-out attacks caught | attacks from 40 or 400 addresses, caught as above | at least 60% |
| stages found | stages of all chains that are in an alert, or that an alert points back to | at least 70% |
| stages joined | links found, of the links there are, in chains that kept at least one trace | at least 70% |
| wrongly joined | links between alerts that don't belong together, of all links made | at most 5% |
| multi-stage attacks with a safe rule | one suggested rule or rate limit covers half of the whole attack and passed the replay | at least 60% |
| one rule for two or more stages | chains that kept a fingerprint or a name | at least 50% |

Slow attacks, and attackers who change everything between stages, are printed without a mark.

**The eleven simple methods on these attacks** (added 2026-12-27, before any new locked part was scored). Until then no simple method was scored here, so nobody could see if one does as well as awaf. No mark is held against these lines. awaf and the simple methods are counted by the same code, on the lines that need no alert:

| Line | How it's counted, for awaf and for a simple method |
|---|---|
| spread-out attacks caught | as in the table above |
| slow attacks caught | the same, for the slow attacks |
| stages caught | stages of all chains that are caught, each stage on its own. For awaf this is not "stages found": that line counts alerts, this one counts what a rule or limit covers |
| multi-stage attacks with a safe rule | one rule covers half of the whole attack, on days when it is safe |
| one rule for two or more stages | one safe rule covers half of each of two stages or more, in chains that kept a fingerprint or a name |

- **Safe** has the same limit for a simple method as in awaf's own check: on the 7 days before, it hit at most 0.01% of the normal requests. That is looked at again for each day, and only what a method covers on its safe days counts. Without a week of normal requests before it, a day is not safe. One method on one site counts as one rule, also when it learns a new limit every day.
- **stages found, stages joined and wrongly joined can't be measured** for a simple method. They are about alerts and the links between them, and a limit or a list makes neither. The output says "not measured", not 0.
- Some of this helps the simple methods. Requests from real scanners in the logs, and the planted attacks themselves, are left out of the week a method is checked against, while awaf sees them in its week. awaf refuses a rule that hit a known search engine even once, and is more careful on a site with under 30,000 requests a week. Neither is asked of a simple method. And the README names the best of the eleven for each line, which nobody could pick beforehand.
- The simple methods use no fingerprints, so they have one result. awaf has two, without and with.

The generated chains were written by us. They show that the joining works as designed. They don't show how often real attackers behave this way.

## Tries
Before `bench.measure` scores a locked part it checks that the data has the committed hashes, that the code is committed, and that no earlier try stands in the way. It then writes `bench/tries/<part>.json` before it scores anything, so a try that was stopped halfway can be seen. A second run has to give the same numbers. If it doesn't, it stops, and the file says so either way.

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
The code has changed since: it now reads AWS logs, uses connection fingerprints and puts the bursts of one attack into one alert, and it no longer gives the same alerts as the code that was scored.

Corrected on 2026-12-27: `frozen.txt` has the first 16 characters of the sha256 of the seven code files that were scored and of the mixed data. That code is from before the first commit here, so the hashes match no commit, and nobody else can check them. Treat the result of this first benchmark as our word. A script that compared the later code with it, `same_as_stage1.py`, was removed, because it needed that unpublished code and the detector gives other alerts now.

Fingerprint rules have not been scored on real attacks yet, because the public logs have no fingerprints.

In 0.2.0 two small models were trained on the tuning days and scored once on the held-out days. The result, and how far to trust it, is in `MODELS.md`.
