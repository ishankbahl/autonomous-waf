# How stage 1 is scored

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
`frozen.txt` lists the code that was scored. The code has changed since: it now reads AWS logs, uses connection fingerprints and joins alerts for one attack. `same_as_stage1.py` checks that traffic with no fingerprints still gives exactly the same alerts, scores and rules. Fingerprint rules have not been scored on real attacks yet, because the public logs have no fingerprints.

In 0.2.0 two small models were trained on the tuning days and scored once on the held-out days. The result, and how far to trust it, is in `MODELS.md`.
