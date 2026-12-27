# The benchmark

It answers two questions. How many public attack tools does awaf catch, next to the simple methods people already use? And how often does it bother normal visitors?

- `METHOD.md`: how it works, and the marks we set before any tuning.
- `TRIES.md`: every scored try on a locked part, the bad ones too.
- `TUNING.md`: what we saw on the part we tuned on, and why we changed the detector.
- `RESULT.md` and `MODELS.md`: the first, smaller test from December 2026, which awaf didn't pass.
- `DATA.md`: every file you need, with its page, size, licence and the command that prepares it.
- `sources/NORMAL.md` and `sources/ATTACKS.md`: more about where the traffic comes from, with dates and the checksum of each download.

## Run it yourself

You need Python 3.12 and [uv](https://docs.astral.sh/uv/). The commands below start from a fresh copy of this repository. `--group bench` adds the one package that only the benchmark uses.

1. The data isn't in this repository, because some licences don't allow it and it is large. This says which files are missing, and where to get each one:

   ```
   uv run --group bench python -m bench.data
   ```

   Download them by hand into the folders it names, then run the loader named beside each one. The addresses and names in these files are other people's text, so treat them as untrusted: nothing in them should ever be run or opened as a page. To keep the data in another folder than `data/`, put that folder in `AWAF_BENCH_DATA`.
2. Mix the attacks into the normal traffic of the tuning part. Building one part needs up to 30 GB of memory.

   ```
   uv run --group bench python -m bench.parts tune
   uv run --group bench python -m bench.stages tune
   ```

3. Score it. This takes a few minutes on 16 cores.

   ```
   uv run --group bench python -m bench.measure tune
   ```

   `bench/simple.json` holds the settings of the simple methods. `uv run --group bench python -m bench.simple tune` picks them again.

## What to know before you trust it

- **One rival is close to our own list.** awaf ships a changed copy of the OWASP Core Rule Set's list of protected files (`awaf/SENSITIVE-NAMES-SOURCE.txt` says what we changed). The same list is part of the simple method called "OWASP lists", and it helped to decide which requests in the normal logs came from real scanners. So awaf, a rival and the labels aren't independent of each other. awaf is therefore also scored without the rule made from that list.
- **No comparison with what AWS sells.** AWS Managed Rules, Amazon's IP reputation list and Bot Control aren't here. AWS runs them on live requests and doesn't publish the exact rules, so nobody can run them on old public logs. If you already pay for them, this benchmark can't tell you what awaf adds.
- **Several simple methods at once.** The marks are held against the best single simple method. Next to it stands what several of them catch together, because a careful team would use more than one.
- **Attacks in several stages.** The simple methods are scored on these too, but only where a method without alerts can be measured. The other lines say "not measured".

## The locked parts

`final/` holds a fingerprint of each locked part, saved before any tuning. Whoever builds a locked part again gets it compared with that fingerprint, and a part that differs can't be scored. [METHOD.md](METHOD.md#parts) says where that can go wrong. A locked part is scored once:

```
uv run --group bench python -m bench.measure final1 --idea "what is different this time"
```

Before it scores anything, this checks the data against the fingerprint, checks that all code is committed, and looks for an earlier try. Then it writes the try into `tries/`, before the first number is printed. The result goes into the same file, whatever it is, and gets a line in `TRIES.md`. After that, the part can't be used to judge a new idea. Running the same code again must give the same numbers. From the first try on, every rerun is written down as well, also one that was refused.

## The AI check

- `uv run --group bench python -m bench.busy practice` lists harmless busy moments, such as a sale or an app update, and sends nothing. With `--ask` it puts them to the AI reviewers, and awaf should hold them back.
- `uv run --group bench python -m bench.old_bursts` asks today's reviewers about bursts saved from the first test. It builds each one again from its saved time, numbers and texts, and doesn't ask today's detector to find it. The answers saved then are not in this repository, because they came from a private AI subscription. `bench/ai_review.py` makes new ones.

Both read `data/mixed`, the mixed log of the first test. [DATA.md](DATA.md) says how to make it.

Asking the AI costs money or part of a subscription. Both say how many questions they will ask.
