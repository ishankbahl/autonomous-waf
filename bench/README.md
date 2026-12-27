# The benchmark

It answers two questions. How many public attack tools does awaf catch, next to the simple methods people already use? And how often does it bother normal visitors?

- `METHOD.md`: how it works, and the marks we set before any tuning.
- `TRIES.md`: every scored try on a locked part, the bad ones too.
- `TUNING.md`: what we saw on the part we tuned on, and why we changed the detector.
- `RESULT.md` and `MODELS.md`: the first, smaller test from December 2026, which awaf didn't pass.
- `sources/NORMAL.md` and `sources/ATTACKS.md`: where the traffic comes from, with links, dates and licences.

## Run it yourself

The data isn't in this repository, because some licences don't allow it and it is large.

1. Download the sources listed in the two files above into `data/normal/<name>` and `data/attacks/<name>/raw`. Each section names its loader and the command. The addresses and names in them are other people's text, so treat them as untrusted: nothing in them should ever be run or opened as a page.
2. Mix the attacks into the normal traffic of the tuning part. Building one part needs up to 30 GB of memory.

   ```
   uv run python -m bench.parts tune
   uv run python -m bench.stages tune
   ```

3. Score it. This takes a few minutes on 16 cores.

   ```
   uv run python -m bench.measure tune
   ```

## The locked parts

`final/` holds a fingerprint of each locked part, saved before any tuning. Building a locked part again must give the same fingerprint. A locked part is scored once, with `python -m bench.measure final1 --idea "what is different this time"`. The result goes into `tries/` and `TRIES.md` whatever it is. After that, the part can't be used to judge a new idea.

## The AI check

- `python -m bench.busy practice` lists harmless busy moments, such as a sale or an app update, and sends nothing. With `--ask` it puts them to the AI reviewers, and awaf should hold them back.
- `python -m bench.old_bursts` asks today's reviewers about bursts saved from the first test. It builds each one again from its saved time, numbers and texts, and doesn't ask today's detector to find it.

Asking the AI costs money or part of a subscription. Both say how many questions they will ask.
