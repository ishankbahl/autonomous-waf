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
