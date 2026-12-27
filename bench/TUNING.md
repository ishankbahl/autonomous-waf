# What we saw on the tuning part

These numbers come from the part of the benchmark that we looked at while changing the detector. They show why we made the changes. They don't show how good awaf is: only the locked part does, and its result is in [TRIES.md](TRIES.md). How everything is counted is in [METHOD.md](METHOD.md).

The tuning part has 88 attacks by 31 attack tools, planted in three sites: a university library, a shop and a small homepage. The AI reviewers were off and no fingerprints were used.

## Simple methods

Each tool counts once. "Normal requests hit" is the share a rule from that method would have touched.

| Method | Tools caught | Library | Shop | Homepage |
|---|---|---|---|---|
| OWASP lists | 0.476 | 0.0010% | 0.0077% | 0.2630% |
| Failed-request limit, 5 minutes, set on the site's own week | 0.457 | 0% | 0.0648% | 0.0476% |
| OWASP lists, only those quiet in the site's own week | 0.446 | 0.0010% | 0.0077% | 0% |
| Failed-request limit, 1 hour, set on the site's own week | 0.376 | 0.0188% | 0% | 0.2125% |
| Failed-request limit, 24 hours, set on the site's own week | 0.358 | 0.0488% | 0% | 0.4925% |
| Failed-request limit, one setting for all | 0.317 | 0% | 0% | 0% |
| Request limit, 5 minutes, set on the site's own week | 0.172 | 0% | 0% | 22.4735% |
| Request limit, 1 hour, set on the site's own week | 0.172 | 0% | 0% | 22.6533% |
| List of script names | 0.161 | 0.0097% | 0.0436% | 3.8470% |
| Request limit, 24 hours, set on the site's own week | 0.078 | 0% | 0.5515% | 22.6028% |
| Request limit, one setting for all | 0.038 | 0% | 0% | 0% |

The OWASP lists were the strongest simple method here.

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

Two other counts look less good for awaf:

- Counted from the moment a method reacts, `814afe0` stopped 0.436 of the attack requests and the OWASP lists 0.425, each tool counted once. That is about the same. awaf reacts to a burst after it has started, and assumes that somebody adds its rule at once.
- Of the 88 attacks, 60 were caught by awaf and by at least one of the eleven simple methods, 7 only by awaf, 10 only by a simple method, and 11 by nothing.

The old version looked for something new on the site. A small site gets something new every day, so there it flagged ordinary visitors and suggested rules that hit more than a third of the normal requests. The newer version asks for a sign of an attack: many pages that don't exist, many guesses, repeated failures or a flood.

## Ideas we dropped

| Idea | Why |
|---|---|
| A request limit for every visitor on a quiet site | It hit 1,086 normal requests on the homepage, where 14 are allowed |
| A limit for a browser name that others share, also when most of its requests worked | It hit 611 normal requests on the homepage |

## Run it again

`python -m bench.measure tune` prints the tuning part for the version you have checked out. [README.md](README.md) says how to get the data. The versions in between were never committed, so they are not in the tables.
