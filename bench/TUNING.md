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
| `652fd76`, sees many addresses doing one thing, checks each page | 0.715 | +0.239 (+0.116 to +0.379) | 0.0022% | 0.0010% | 0.0071% |
| `e6fec9f`, sees a new name that slowly asks for missing pages | 0.772 | +0.296 (+0.156 to +0.446) | 0.0022% | 0.0010% | 0.0071% |

| Version | False alarms a day, library | Shop | Homepage |
|---|---|---|---|
| `26cb46f` | 0.39 | 5.05 | 3.65 |
| `814afe0` | 0.04 | 0.19 | 0.33 |
| `652fd76` | 0.04 | 0.19 | 0.33 |
| `e6fec9f` | 0.04 | 0.19 | 0.33 |

With bursts that are only listed counted too, `814afe0`, `652fd76` and `e6fec9f` all had 0.89 false alarms a day on the homepage. The other two sites stay the same.

An alert about a real scanner that was already in the log is not a false alarm, but somebody still has to read it. `814afe0` made 0.13 of those a day on the library, none on the shop and 1.79 on the homepage. `652fd76` and `e6fec9f` made 0.13, none and 1.74.

The numbers of `814afe0` were measured again on 2026-12-27 at `379784a`, which has the same detector. awaf's own rate limits now also hold for 30 seconds after the count has fallen. That changed none of its numbers in the two tables above. `26cb46f` was not measured again.

Everything on this page that was measured at `379784a` was measured once more at `0a0e4a9`, after the work on settings and proxies was joined. Every number was the same.

`652fd76` was measured on 2026-12-28. On this part it is slightly worse than `814afe0` at catching tools and better on the shop's normal requests. It was changed for the attacks in several stages further down, and because a review found that a rule could shut visitors out of a small page.

`e6fec9f` was measured on 2026-12-28. It differs from `652fd76` in one thing: it flags a new name on 12 or more visitors that sends 20 or more requests in a day, when at least 8 in 10 of them are for missing pages nobody asked for in the past week. A name that already sent 30 requests within ten minutes is left to the older check. That caught four more attacks by two tools, on all three sites, and lost none. As many normal requests are hit as before, and there are as many false alarms. Three of the four attacks come from one tool, so the step on the table rests on two tools.

Two other counts look less good for awaf:

- Counted from the moment a method reacts, each tool counted once, `814afe0` stopped 0.436 of the attack requests and the OWASP lists 0.425. `652fd76` stopped 0.410, which was behind the lists. It judges the widest group of requests first. Before that, one small slice of an attack on the shop got a second limit for the whole site, which by luck also stopped five other tools. `e6fec9f` stopped 0.451, ahead of the lists again. The first form of that change, `474c1e4`, stopped 0.458. It told of one fast burst twice, and by luck the rule from the second alert also covered an attack by another tool a day later. The simple methods together stopped more: 0.520 within the 0.01%, and 0.647 without that limit. awaf reacts to a burst after it has started, and assumes that somebody adds its rule at once.
- Of the 88 attacks, 59 were caught by awaf and by at least one of the eleven simple methods, 8 only by awaf, 9 only by a simple method, and 12 by nothing. So all simple methods together caught 68 and awaf 67. With `652fd76` the counts are 60, 7, 8 and 13. That is again 68 and 67. With `e6fec9f` they are 60, 11, 8 and 9: awaf caught 71, and all simple methods together 68.

Why `e6fec9f` still misses 17 of the 88:

| Reason | Attacks |
|---|---|
| Between 11 and 677 visitors load the front page and get a normal answer. Normal visitors do the same | 8 |
| One or two visitors send 24 to 48 requests, most of them for missing pages. awaf lists the burst, but finds no rule that is proven safe. Five of the six are on the homepage, where a quiet week proves too little | 6 |
| One or two visitors with a script send 22 to 32 requests, too few to stand out | 3 |

### awaf without the list it borrowed

Added on 2026-12-27 and measured that day at `7a20a8a`, where the numbers of `814afe0` above came out the same again. No mark is held against it. awaf ships a changed copy of an OWASP list of file names and can make a rule from it. Here that rule is switched off and everything else stays the same.

| | With the rule from the list | Without it | OWASP lists |
|---|---|---|---|
| Tools caught | 0.720 | 0.648 | 0.476 |
| Ahead of the OWASP lists by (95% range) | +0.245 (+0.126 to +0.376) | +0.172 (+0.040 to +0.315) | |
| Attack requests stopped, from the moment it reacts | 0.436 | 0.272 | 0.425 |
| Normal requests hit, library | 0.0022% | 0.0022% | 0.0010% |
| Normal requests hit, shop | 0.0020% | 0.0020% | 0.0077% |
| Normal requests hit, homepage | 0.0071% | 0.0071% | 0.2630% |
| False alarms a day, library | 0.04 | 0.04 | |
| False alarms a day, shop | 0.19 | 0.19 | |
| False alarms a day, homepage | 0.33 | 0.33 | |
| False alarms a day, homepage, with bursts that are only listed | 0.89 | 0.89 | |

- Without the list, awaf still catches more tools than the OWASP lists, but the lead is smaller and the low end of its range is close to zero.
- Counted from the moment a method reacts, awaf without the list stops far fewer attack requests than the OWASP lists. So on that count awaf owes its result to the borrowed list.
- Without the list, awaf catches 59 of the 88 attacks. 8 are caught only by awaf and 17 only by a simple method.
- `652fd76` without the list, measured on 2026-12-28, caught 0.642 of the tools. That is +0.167 (+0.032 to +0.315) ahead of the OWASP lists. It stopped 0.256 of the attack requests. It caught 59 of the 88 attacks, 7 of them caught by no simple method, and 16 were caught only by a simple method. Normal requests hit and false alarms were the same as with the list.
- `e6fec9f` without the list, measured on 2026-12-28, caught 0.699 of the tools. That is +0.223 (+0.073 to +0.387) ahead of the OWASP lists. It stopped 0.295 of the attack requests, still fewer than the lists. It caught 63 of the 88 attacks, 11 of them caught by no simple method, and 16 were caught only by a simple method. Normal requests hit and false alarms were the same as with the list.
- The rule from the list costs nothing here: as many normal requests are hit with it as without it, and there are as many false alarms.

## Attacks in several stages

This is a second tuning part, with attacks in several stages, attacks from many addresses and slow attacks, planted in the library and the shop. The marks are held against the columns without fingerprints, which are the harder ones. `814afe0` was measured on 2026-12-27 at `379784a`, and `652fd76` and `e6fec9f` on 2026-12-28.

| | Mark | `814afe0`, without fingerprints | `652fd76`, without | `e6fec9f`, without | `814afe0`, with fingerprints | `652fd76`, with | `e6fec9f`, with |
|---|---|---|---|---|---|---|---|
| Spread-out attacks caught | at least 60% | 3 of 18 | 2 of 18 | 2 of 18 | 7 of 18 | 11 of 18 | 11 of 18 |
| Stages found | at least 70% | 22 of 92 | 31 of 92 | 31 of 92 | 22 of 92 | 30 of 92 | 31 of 92 |
| Stages joined | at least 70% | 0 of 50 | 0 of 50 | 0 of 50 | 0 of 50 | 0 of 50 | 0 of 50 |
| Wrongly joined | at most 5% | 0 of 0 | 0 of 0 | 0 of 0 | 0 of 0 | 0 of 0 | 0 of 0 |
| Multi-stage attacks with a safe rule | at least 60% | 19 of 34 | 26 of 34 | 26 of 34 | 22 of 34 | 26 of 34 | 27 of 34 |
| One rule for two or more stages | at least 50% | 2 of 20 | 5 of 20 | 5 of 20 | 10 of 20 | 10 of 20 | 11 of 20 |
| Slow attacks caught | no mark | 1 of 12 | 1 of 12 | 1 of 12 | 2 of 12 | 2 of 12 | 3 of 12 |
| Stages of recorded attacks found | no mark | 6 of 20 | 3 of 20 | 3 of 20 | 5 of 20 | 5 of 20 | 5 of 20 |

- Without fingerprints, `652fd76` and `e6fec9f` meet one of these marks, the safe rule. No version joins stages, so "wrongly joined" says nothing here.
- From `814afe0` to `652fd76` two lines got worse without fingerprints: one spread-out attack fewer, and three stages of recorded attacks fewer.
- A version between these two had one rule for two or more stages in 11 of 20 attacks with fingerprints. The check that protects small pages brought it back to 10. In that attack the wide rule leans on requests the attacker had sent earlier in the week, so awaf now puts a narrower rule first.
- `e6fec9f` changes no line without fingerprints. One stage more is caught by a rule or limit. With fingerprints four lines are one higher, and 62 stages are caught in place of 56. Part of that is luck: many of the made-up attacks share one fingerprint, so one early rule covers later ones too.
- With fingerprints two things got worse in `e6fec9f`. One fingerprint rule on the shop now hits 3 normal requests, where none was hit before: an older curl has the same fingerprint as the attack. And of one attack on the shop 0.39 of the requests are stopped in place of 0.82. An alert on an earlier scan now gives that fingerprint rule in place of a limit on the name `curl/8.5.0`, and the limit happened to cover this attack too.

### The simple methods on the same attacks

Added on 2026-12-27 and measured that day at `7a20a8a`, which has the detector of `814afe0`. The rows of `652fd76` and `e6fec9f` are from 2026-12-28. No mark is held against it. awaf and the simple methods are counted by the same code. "Stages caught" is not the same as "stages found" above: it counts what a rule or limit covers, not what an alert mentions.

| Method | Spread-out attacks caught | Slow attacks caught | Stages caught | Multi-stage attacks with a safe rule | One rule for two or more stages | Normal requests hit |
|---|---|---|---|---|---|---|
| awaf `e6fec9f` without fingerprints | 2 of 18 | 1 of 12 | 53 of 92 | 26 of 34 | 5 of 20 | library 0.0022%, shop 0.0001% |
| awaf `e6fec9f` with fingerprints | 11 of 18 | 3 of 12 | 62 of 92 | 27 of 34 | 11 of 20 | library 0.0022%, shop 0.0001% |
| awaf `652fd76` without fingerprints | 2 of 18 | 1 of 12 | 52 of 92 | 26 of 34 | 5 of 20 | library 0.0022%, shop 0.0001% |
| awaf `652fd76` with fingerprints | 11 of 18 | 2 of 12 | 56 of 92 | 26 of 34 | 10 of 20 | library 0.0022%, shop 0.0000% |
| awaf `814afe0` without fingerprints | 3 of 18 | 1 of 12 | 34 of 92 | 19 of 34 | 2 of 20 | library 0.0027%, shop 0.0001% |
| awaf `814afe0` with fingerprints | 7 of 18 | 2 of 12 | 48 of 92 | 22 of 34 | 10 of 20 | library 0.0022%, shop 0.0001% |
| Failed-request limit, 5 minutes, set on the site's own week | 0 of 18 | 0 of 12 | 23 of 92 | 17 of 34 | 0 of 20 | library 0.0116%, shop 0.0038% |
| Failed-request limit, one setting for all | 0 of 18 | 0 of 12 | 21 of 92 | 17 of 34 | 0 of 20 | library 0.0000%, shop 0.0000% |
| Failed-request limit, 1 hour, set on the site's own week | 0 of 18 | 0 of 12 | 16 of 92 | 14 of 34 | 0 of 20 | library 0.0111%, shop 0.0409% |
| Failed-request limit, 24 hours, set on the site's own week | 0 of 18 | 0 of 12 | 14 of 92 | 12 of 34 | 0 of 20 | library 0.0154%, shop 0.1131% |
| Request limit, 5 minutes, set on the site's own week | 0 of 18 | 0 of 12 | 11 of 92 | 11 of 34 | 0 of 20 | library 0.0409%, shop 0.0060% |
| Request limit, 1 hour, set on the site's own week | 0 of 18 | 0 of 12 | 11 of 92 | 11 of 34 | 0 of 20 | library 0.0454%, shop 0.0428% |
| OWASP lists | 0 of 18 | 0 of 12 | 13 of 92 | 4 of 34 | 0 of 20 | library 0.0010%, shop 0.0077% |
| OWASP lists, only those quiet in the site's own week | 0 of 18 | 0 of 12 | 13 of 92 | 4 of 34 | 0 of 20 | library 0.0010%, shop 0.0077% |
| Request limit, 24 hours, set on the site's own week | 0 of 18 | 0 of 12 | 3 of 92 | 3 of 34 | 0 of 20 | library 0.3492%, shop 0.6083% |
| List of script names | 6 of 18 | 4 of 12 | 19 of 92 | 0 of 34 | 0 of 20 | library 0.0097%, shop 0.0436% |
| Request limit, one setting for all | 0 of 18 | 0 of 12 | 0 of 92 | 0 of 34 | 0 of 20 | library 0.0000%, shop 0.0000% |

Stages found, stages joined and wrongly joined are not measured for a simple method. They count alerts and the links between them, and a simple method makes none.

- **Spread-out and slow attacks:** the list of script names does better than awaf `e6fec9f` without fingerprints, 6 of 18 against 2, and 4 of 12 against 1. On slow attacks it's also ahead of awaf with fingerprints, 4 against 3. It hits 0.0436% of the shop's normal requests, more than the 0.01% that is allowed. No other simple method catches any of these attacks.
- **Multi-stage attacks with a safe rule:** two failed-request limits reach 17 of 34. One of them has the same setting for every site and hit no normal request at all. `814afe0` was hardly better, with 19. `652fd76` and `e6fec9f` have 26 without fingerprints.
- **Stages caught:** `e6fec9f` catches 53 of 92 without fingerprints, `652fd76` caught 52, `814afe0` caught 34, and the best simple method 23.
- **One rule for two or more stages:** no simple method has one. `e6fec9f` has 5 of 20 without fingerprints and 11 of 20 with them.

## Why the detector changed

The old version looked for something new on the site. A small site gets something new every day, so there it flagged ordinary visitors and suggested rules that hit more than a third of the normal requests. The newer version asks for a sign of an attack: many pages that don't exist, many guesses, repeated failures or a flood.

## Ideas we dropped

| Idea | Why |
|---|---|
| A request limit for every visitor on a quiet site | It hit 1,086 normal requests on the homepage, where 14 are allowed |
| A limit for a browser name that others share, also when most of its requests worked | It hit 611 normal requests on the homepage |
| Up to 28 days of proof on a quiet site, in place of 7 | Normal requests hit on the homepage rose from 10 to 49 and false alarms from 0.33 to 0.40 a day. No more attacks were caught |
| An alert when 12 or more visitors without a browser name keep asking for one page | It caught two more attacks, but hit 74 normal requests on the library in place of 63, and 126 on the shop in place of 35 |
| An alert when one to three visitors send forms to a part of the site nobody used | It found 7 more stages without fingerprints. It also flags one person's long job on a new page, and awaf promises not to do that |
| A limit of 10 to 20 requests in 5 minutes on pages the site doesn't have | Counted, not built. Between 136 and 368 normal requests on the homepage are over it, where 14 are allowed. It would stop most of only one missed attack |
| A rule that always stays on, made of the names of scanners, protected files, file endings and methods | Counted, not built. It could raise the share of attack requests stopped from the 0.410 of `652fd76` to 0.494 at most. Most of these are the OWASP lists awaf is compared with |

## Run it again

`uv run --group bench python -m bench.measure tune` prints the numbers of awaf, of the best simple method and of the methods together, awaf without the rule from the OWASP name list, and the lines about stages for awaf and for the simple methods, for the version you have checked out. `uv run --group bench python -m bench.simple tune` prints the table of simple methods and chooses their settings again. [README.md](README.md) says how to get the data. The versions in between were never committed, so they are not in the tables.
