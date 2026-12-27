# Change log

What changed for people who use awaf. Newest first. Versions follow [semantic versioning](https://semver.org).

## Not released yet

- The AI check is told how the visitors behaved, such as how many were refused and then got in, so it holds back more harmless busy moments.
- Up to 10 addresses on one or two networks that only read many different pages, most of which work, are now "unclear" instead of an attack, unless the AI check says the harm is high.

## 0.2.0, 2026-12-26

- `awaf watch` keeps watching and sends a message for each attack.
- `awaf alerts` sets up Slack, PagerDuty, email or any https address.
- With the AI check on, you get a message only when it confirms an attack.
- More private text is hidden from the AI check, and the README says what can still get through.

## 0.1.2, 2026-12-26

- First public version: read AWS WAF logs, find unusual bursts, suggest a rule for each and show them in a report.
