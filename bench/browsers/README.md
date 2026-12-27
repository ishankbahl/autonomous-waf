# Fingerprints we recorded ourselves

`fingerprints.json` holds the JA4 of ordinary browsers and script libraries, each with the name it sent.

`site.py` is a small made-up shop that only listens on 127.0.0.1. `visit.py` opened three pages in it with each client, and `table.py` made the table. No attack tool was run.

    uv run python bench/browsers/site.py cert.pem key.pem visits.jsonl
    uv run python bench/browsers/visit.py some-empty-folder
    uv run python bench/browsers/table.py bench/browsers/fingerprints.json "Windows 11=visits.jsonl"

- Recorded on 2026-12-26 and 2026-12-27 on one Windows 11 PC and its Ubuntu 24.04 subsystem.
- The WebKit build says it is Safari on a Mac, but it ran on Windows, so its fingerprint is not a real Safari's.
- Browsers ran without a window, so their names say `HeadlessChrome`.
- The same library can have another fingerprint on another system, because the system's own encryption library decides part of it.

JA4 is by FoxIO, under the BSD 3-Clause licence: https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE-JA4. We use plain JA4 only, none of the other JA4+ methods.
