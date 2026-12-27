# What we saw on the tuning part

These numbers come from the part of the benchmark that we looked at while changing the detector. They show why we made the changes. They don't show how good awaf is: only the locked part does, and its result is in [TRIES.md](TRIES.md). How everything is counted is in [METHOD.md](METHOD.md).

The tuning part has 88 attacks by 31 attack tools, planted in three sites: a university library, a shop and a small homepage. The AI reviewers were off and no fingerprints were used.

## Simple methods

Measured on 2026-12-27 at `379784a`. Each tool counts once. "Normal requests hit" is the share a rule from that method would have touched.

| Method | Tools caught | Library | Shop | Homepage |
|---|---|---|---|---|
| OWASP lists | 0.476 | 0.0010% | 0.0077% | 0.2630% |
| Failed-request limit, 5 minutes, set on the site's own week | 0.465 | 0.0116% | 0.0038% | 0.0739% |
| OWASP lists, only those quiet in the site's own week | 0.454 | 0.0010% | 0.0077% | 0.0135% |
| Failed-request limit, 1 hour, set on the site's own week | 0.360 | 0.0111% | 0.0409% | 0.0931% |
| Failed-request limit, one setting for all | 0.317 | 0% | 0% | 0% |
| Failed-request limit, 24 hours, set on the site's own week | 0.285 | 0.0154% | 0.1131% | 0.2672% |
| List of script names | 0.161 | 0.0097% | 0.0436% | 3.8470% |
| Request limit, 5 minutes, set on the site's own week | 0.137 | 0.0409% | 0.0060% | 21.1644% |
| Request limit, 1 hour, set on the site's own week | 0.129 | 0.0454% | 0.0428% | 21.4409% |
| Request limit, 24 hours, set on the site's own week | 0.062 | 0.3492% | 0.6083% | 21.4451% |
| Request limit, one setting for all | 0.038 | 0% | 0% | 0% |

The OWASP lists were the strongest simple method here. awaf's marks are held against the strongest single one.

Two lines beside it, added on 2026-12-27. No mark is held against them:

| Methods used together | Tools caught | Library | Shop | Homepage |
|---|---|---|---|---|
| Those that together stay within 0.01% on the tuning sites | 0.570 | 0.0010% | 0.0077% | 0.0135% |
| All eleven, without that limit | 0.685 | 0.4630% | 0.8208% | 25.7142% |

The first line is the failed-request limit with one setting for all, and the OWASP lists that are quiet in the site's own week. The 0.01% holds for the three sites taken together, so the small homepage goes over it.

### What changed on 2026-12-27

Before that day, a limit set on the site's own week was learned once, from the first week, and kept blocking for 4 hours. Now it is learned again every day from the past 7 days, like awaf does, and it stops blocking 30 seconds after the count has fallen, like AWS WAF does. The best simple method stayed the same, 0.476. The rows that moved, with the old numbers:

| Method | Tools caught | Library | Shop | Homepage |
|---|---|---|---|---|
| Failed-request limit, 5 minutes, set on the site's own week | 0.457 | 0% | 0.0648% | 0.0476% |
| OWASP lists, only those quiet in the site's own week | 0.446 | 0.0010% | 0.0077% | 0% |
| Failed-request limit, 1 hour, set on the site's own week | 0.376 | 0.0188% | 0% | 0.2125% |
| Failed-request limit, 24 hours, set on the site's own week | 0.358 | 0.0488% | 0% | 0.4925% |
| Request limit, 5 minutes, set on the site's own week | 0.172 | 0% | 0% | 22.4735% |
| Request limit, 1 hour, set on the site's own week | 0.172 | 0% | 0% | 22.6533% |
| Request limit, 24 hours, set on the site's own week | 0.078 | 0% | 0.5515% | 22.6028% |

## awaf

| Version | Tools caught | Ahead of the OWASP lists by (95% range) | Library | Shop | Homepage |
|---|---|---|---|---|---|
| `26cb46f`, the detector of 0.2.0 with small fixes | 0.581 | +0.105 (-0.078 to +0.282) | 0.0291% | 0.0292% | 35.7101% |
| `814afe0`, looks for signs of an attack | 0.720 | +0.245 (+0.126 to +0.376) | 0.0022% | 0.0020% | 0.0071% |

| Version | False alarms a day, library | Shop | Homepage |
|---|---|---|---|
| `26cb46f` | 0.39 | 5.05 | 3.65 |
| `814afe0` | 0.04 | 0.19 | 0.33 |

With bursts that are only listed counted too, `814afe0` had 0.89 false alarms a day on the homepage. The other two sites stay the same.

An alert about a real scanner that was already in the log is not a false alarm, but somebody still has to read it. `814afe0` made 0.13 of those a day on the library, none on the shop and 1.79 on the homepage.

The numbers of `814afe0` were measured again on 2026-12-27 at `379784a`, which has the same detector. awaf's own rate limits now also hold for 30 seconds after the count has fallen. That changed none of its numbers in the two tables above. `26cb46f` was not measured again.

Everything on this page that was measured at `379784a` was measured once more at `0a0e4a9`, after the work on settings and proxies was joined. Every number was the same.

Two other counts look less good for awaf:

- Counted from the moment a method reacts, each tool counted once, `814afe0` stopped 0.436 of the attack requests and the OWASP lists 0.425. That is about the same. The simple methods together stopped more: 0.520 within the 0.01%, and 0.647 without that limit. awaf reacts to a burst after it has started, and assumes that somebody adds its rule at once.
- Of the 88 attacks, 59 were caught by awaf and by at least one of the eleven simple methods, 8 only by awaf, 9 only by a simple method, and 12 by nothing. So all simple methods together caught 68 and awaf 67.

## Attacks in several stages

This is a second tuning part, with attacks in several stages, attacks from many addresses and slow attacks, planted in the library and the shop. Measured on 2026-12-27 at `379784a`. The marks are held against the column without fingerprints, which is the harder one.

| | Without fingerprints | Mark | With fingerprints |
|---|---|---|---|
| Spread-out attacks caught | 3 of 18 | at least 60% | 7 of 18 |
| Stages found | 22 of 92 | at least 70% | 22 of 92 |
| Stages joined | 0 of 50 | at least 70% | 0 of 50 |
| Wrongly joined | 0 of 0 | at most 5% | 0 of 0 |
| Multi-stage attacks with a safe rule | 19 of 34 | at least 60% | 22 of 34 |
| One rule for two or more stages | 2 of 20 | at least 50% | 10 of 20 |
| Slow attacks caught, no mark | 1 of 12 | | 2 of 12 |
| Stages of recorded attacks found, no mark | 6 of 20 | | 5 of 20 |

`814afe0` doesn't join stages at all, so it is far below most of these marks. "Wrongly joined" says nothing here, because nothing was joined.

## Why the detector changed

The old version looked for something new on the site. A small site gets something new every day, so there it flagged ordinary visitors and suggested rules that hit more than a third of the normal requests. The newer version asks for a sign of an attack: many pages that don't exist, many guesses, repeated failures or a flood.

## Ideas we dropped

| Idea | Why |
|---|---|
| A request limit for every visitor on a quiet site | It hit 1,086 normal requests on the homepage, where 14 are allowed |
| A limit for a browser name that others share, also when most of its requests worked | It hit 611 normal requests on the homepage |

## Run it again

`uv run --group bench python -m bench.measure tune` prints the numbers of awaf, of the best simple method and of the methods together, and the lines about stages, for the version you have checked out. `uv run --group bench python -m bench.simple tune` prints the table of simple methods and chooses their settings again. [README.md](README.md) says how to get the data. The versions in between were never committed, so they are not in the tables.
