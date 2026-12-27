# The two small models

Trained on the tuning days and scored once on the held-out days, 2026-12-26. Code: `train.py` and `awaf/model.py`. Weights: `awaf/models.json`.

**Recommendation:** use model 2. Don't let model 1 filter bursts yet. Its score is still useful as an input to model 2.

## Model 1: ranks bursts and drops the harmless ones
A logistic regression on five numbers: volume against the site's normal, missing pages, errors on known pages, networks per visitor, and visitors per request. It goes with a lower formula threshold (1.2, was 1.4), so more bursts reach it, and it drops those under 0.292.

Pass mark, set beforehand: better on attacks caught or on false alarms, and not worse on the other.

| Held-out, 14 days | Before | After | Lower threshold, no model |
|---|---|---|---|
| Recorded attacks caught | 24 of 60 | 37 of 60 | 37 of 60 |
| Each tool counted once | 6.0 of 17 | 7.0 of 17 | 7.0 of 17 |
| Generated attacks caught | 3 of 11 | 3 of 11 | 3 of 11 |
| False alarms | 16 (1.14 a day) | 21 (1.50 a day) | 26 (1.86 a day) |
| Without the 12 real scanners | 4 (0.29 a day) | 9 (0.64 a day) | 14 (1.00 a day) |
| Normal requests hit, all rules | 0.0064% | 0.0066% | 0.0066% |

**It fails the mark:** more attacks caught, but also more false alarms.
- All 13 extra catches are one tool, `Go-http-client`. They come from the lower threshold, not from the model.
- The model's own work was to remove 5 of the 10 false alarms that the lower threshold added, with no attack lost.
- At the old threshold it changes nothing: no burst there scores under 0.292.
- The tuning days didn't warn us. Before and after were the same there: 34 of 37 caught, 5 false alarms.
- The AI reviewers have not seen the 5 extra false alarms. They might clear them, but that is untested.

## Model 2: weighs the reviewers' votes
A logistic regression on the three answers and model 1's score. No weight can be negative, so a stronger vote for an attack never lowers the result. At 0.5 and up it alerts: critical if the damage reviewer said medium or high, otherwise high.

| Held-out: alerts raised | Bursts | Vote rule used before 0.2.0 | Model 2 |
|---|---|---|---|
| Attacks | 41 | 40 | 41 |
| The same attacks with planted text | 41 | 41 | 41 |
| Real scanners in the library's log | 12 | 12 | 12 |
| Real false alarms | 4 | 1 | 1 |

| Held-out: one answer missing | Attacks alerted, of 41 | Real false alarms, of 4 |
|---|---|---|
| Vote rule used before 0.2.0 | 0 ("not reviewed") | 0 |
| Model 2, attack answer missing | 40 | 0 |
| Model 2, business answer missing | 40 | 0 |
| Model 2, damage answer missing | 41 | 1 |

- **It passes, narrowly:** one more attack and no more false alarms. The clearer gain is that one failed AI call no longer stops the review. With two missing it says "not reviewed".
- On the tuning days it got 18 of 18 attacks (the vote rule got 17) and 0 of 4 false alarms. With each burst left out of training in turn, it got 20 of 22 right.
- The false alarm it lets through scores 0.53, just over the line. The vote rule gets that one wrong too.
- Model 1's score can settle a tie, but it can't overrule two reviewers who lean towards normal.

## How far to trust this
- **The held-out days weren't fresh.** Stage 1 had already looked at them, and the reviewers' held-out answers had been read before model 2 was built. Nothing was changed after scoring.
- **Very little data.** One library site from 2018. Model 2 learned from 18 attacks and 4 false alarms. One burst either way would change the verdict.
- **Few tools.** 22 of the 37 recorded tuning attacks are one tool. To soften this, model 1 counts each tool equally and was tuned on tools it had not seen.
- **Only one planted text** was tried, and it made the reviewers more suspicious, not less.
- **No JA4.** Neither model has seen a burst found by connection fingerprint.
- **Password guessing by one visitor** scores close to model 1's cutoff, so it is the first thing a stricter cutoff would lose.

## Practice on harmless busy moments
A busy moment is made-up harmless traffic on a real log, such as an app update, a partner's new tool or a class that opens one page. It counts as held back only when none of its bursts is sent as an attack.

| Practice round | What changed before it | Held back |
|---|---|---|
| 1 | Nothing | 5 of 10 |
| 2 | A burst whose attack case is weak is never confirmed. Same answers as round 1, decided again | 7 of 10 |
| 3 | The reviewers see how the visitors behaved. 14 more moments | 20 of 24 |
| 4 | Six of the nine moments left open in round 3 are now asked. The same answers are decided in two ways: with and without the rule that a few addresses that only read are at most "unclear" | 26 of 30 with the rule, 20 of 30 without |
| 5 | The last three open moments are asked, and the rule ends as soon as a visitor is refused (401 or 403) | 29 of 33 with the rule, 23 of 33 without |

- **These are practice numbers.** The wording and the rules were changed after reading the answers, so they say little about new moments. The final moments are a separate set, locked by its hash in `bench/busy.py` and asked once.
- **The rounds can't be compared.** The detector changed between round 2 and round 3, so the reviewers saw other bursts.
- A sale, a new page and a newsletter each give 16 to 21 bursts. No whole moment of these three kinds was asked in round 3, so the 24 leave them out. All nine are in round 5, and all nine were held back.
- **What the rule in rounds 4 and 5 costs.** Of 7 attacks we made from a few addresses, all 7 were sent at once without it, and 5 with it. The two it holds back each copy over 1,000 public pages from one address. They are only a line in the daily message. We kept the rule because only the owner of the site can say whether such a copy is allowed. The walks through private records are all still sent.
- **The four that are still sent.** Three are a customer's own export: one visitor who reads numbered pages one by one. That is also what stolen data looks like. The fourth is an uptime check that signs in from 12 new addresses, which looks like password guessing.
- **What we looked for and did not find.** We compared these moments with attacks we made: how evenly spaced each visitor's requests are, whether each visitor repeats one fixed order, and whether each page gave its usual answer. The uptime check looks the same as password guessing where nobody gets in, and the exports look the same as a walk through private records. So the reviewers don't get these numbers, and both kinds are still sent. Our made-up moments have random gaps, so they can't show whether evenly spaced requests would help with a real uptime check.
