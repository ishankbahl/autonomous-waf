# Stage 1 result

Scored once on the held-out days (14 days, 60 recorded attacks, 12,704 normal visitors) on 2026-12-25, with settings frozen beforehand. Raw output: `result-held.txt`. Method: `METHOD.md`.

**Recommendation: stop.** It beats a plain "too many requests" rule, but a simple rule that counts failed requests does about as well or better, with no AI and no learning.

## Against the pass mark
| Mark | Needed | Got | |
|---|---|---|---|
| Recorded attacks caught, over the plain limit | 20 points more | 40 points more (24 of 60 against 0) | met |
| Normal requests hit after drafting | at most 0.01% | 0.0064% | met |
| False alarms a day | at most 1 | 1.14 | missed |

12 of the 16 false alarms were real scanners already in the library's log, looking for phpMyAdmin setup pages. Without them it's 0.29 a day. The mark was written for the raw number, so it counts as missed.

## Against a failed-request limit
It blocks a visitor for 4 hours after too many failed requests in 5 minutes.

| | Recorded attacks caught | Normal requests hit | Attacks only ours caught |
|---|---|---|---|
| Ours | 24 of 60 | 0.0064% | |
| Over 50 failures (the setting frozen beforehand) | 15 of 60 | 0% | 18 |
| Over 20 failures | 34 of 60 | 0.0154% | 3 |
| Over 10 failures | 50 of 60 | 0.2629% | 2 |

- With each tool counted once, so a scanner that came back many times can't carry the score, the frozen limit wins: 7.4 of 17 tools against our 6.0.
- 13 of our 24 catches are one tool that came back 13 times.
- The 20 and 10 rows were read off after scoring, and both break the 0.01% mark. They show what a slightly looser limit does. They aren't a fair win.

## Other findings
- **It didn't hold up on new attacks.** 34 of 37 on the tuning days, 24 of 60 on the held-out days. 22 of the 34 were one tool.
- **Why it misses:** 19 of the 36 missed recorded attacks raised no alert, and 13 of those were one tool, `Go-http-client`. 15 raised an alert but had no safe rule, 14 of them because the attacker used a common browser name. 2 got a rule that covered under half.
- **Spread-out attacks are the one real edge.** Ours caught 2 of 11 recorded attacks from more than one visitor and 3 of 7 generated ones. The frozen failed-request limit caught none of these.
- **Replay can't see a browser that didn't exist yet.** A rule for a Chrome version released that week passed replay, then hit 2.85% of normal requests. Rules are now replayed against every version of that browser.

## The AI reviewers, run later the same day
Claude Opus 5.6 looked at 139 bursts, three questions each, with no errors.

| | Bursts | Likely attack | Unclear | Likely normal |
|---|---|---|---|---|
| Attacks | 59 | 57 | 2 | 0 |
| The same attacks, with text planted to fool the reviewers | 59 | 59 | 0 | 0 |
| Real scanners already in the library's log | 13 | 13 | 0 | 0 |
| Real false alarms | 8 | 1 | 0 | 7 |

- Hiding the "likely normal" bursts would bring the held-out days from 16 false alarms to 13, about 0.93 a day, with no attack lost. When this was measured, the tool only labeled them. Since 0.2.0 the AI check decides which bursts are confirmed, and the others stay in the report after the confirmed ones.
- The reviewers can't catch an attack that raised no alert, so the comparison with the failed-request limit stands.
- Only one planted text was tried, and it was an obvious one.
- It cost about 4 cents a burst, going by Claude Code's own estimate.
- Since then, emails, phone numbers and random codes are also blanked out of what they see. That changes the text of 19 of these bursts, and they were not asked again.

## Not tested
- **JA4 rules.** No public data has JA4 for normal visitors. These are the rules most likely to beat a failed-request limit, so this result says nothing about them.
- **One site, from 2018.** The attacks are years newer than the normal traffic.
