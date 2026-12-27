# How awaf differs from Cloudflare's Autonomous WAF

awaf copies the steps that Cloudflare describes in [its post of 22 December 2026](https://blog.cloudflare.com/autonomous-waf/). We read that page on 27 December 2026. We have not used their product, so the left side says only what the page says. awaf is a personal project and is not connected to Cloudflare.

If your site is already behind Cloudflare and you can join their beta, use theirs. awaf is for sites behind AWS WAF.

| Step | Cloudflare's page says | awaf | Why it differs |
|---|---|---|---|
| Traffic | Looks about every 10 minutes and compares with the site's own past | The same, read from AWS WAF log files | AWS saves logs as files, some minutes later. There is no live feed that a read-only tool can use |
| First checks | A large share from one client or fingerprint, odd error rates, bursts on one page, page lists that scanning tools ask for | The same four kinds, plus limits like "too many failed requests from one visitor" | On our tests a plain failed-request limit was hard to beat, so awaf can suggest one |
| First small model | Ranks the bursts and drops unusual but harmless ones | Ranks them. Drops none | When ours dropped bursts, days it was not trained on got more false alarms, not fewer |
| Waiting for answer codes | Doesn't mention it | With the AI check on, `awaf watch` waits up to 60 minutes for the codes of one kind of burst: a few addresses that seem to only read many different pages. [How long it takes](WATCH.md#how-long-it-takes) | CloudFront writes the answer codes in its access logs. They come later than the firewall logs, usually within an hour. Without the codes the reviewers can't tell a reader from a scanner |
| AI reviewers | Several, each with its own point of view | Three: the attack, the business, the damage. Off until you say yes | The check sends a summary to Anthropic or Amazon Bedrock, and can cost you money |
| Second small model | Joins the votes with the first model's score and decides | The same | |
| Alert | Only when the whole chain says attack | The same with AI on. If the AI fails, or the day's questions are used up, the message still goes out and says "not confirmed" | A broken reviewer must not hide an attack |
| An attack in several stages | Describes one campaign that goes through several stages. Doesn't say that the stages are joined into one incident | Doesn't join them either today. Each stage that it notices is a burst of its own | That part isn't finished. An attacker who changes everything between two stages leaves nothing in the logs that links them |
| Summary | A separate AI writes it in plain words | The same, or fixed text with AI off | |
| Rule | Made from things like JA4, network, browser name, method and page. Never an address | The same, made by ordinary code. The AI never writes or changes it | |
| Trying the rule | Replayed over the past 7 days. It should match almost nothing | The same, with fixed limits: at most 1 in 10,000 normal requests, no known search engine, and at most one in ten good answers of any page, or of small pages together | One site-wide share can hide that a rule shuts everybody out of a small page such as a sign-in form |
| What the rule does | Challenges or blocks, if you choose to add it | Counts. You read the count, then decide on more | On AWS a challenge stops every app and API call that is not a browser, and we have no bot score to show that no real person is hit |
| Who adds the rule | You. Short-lived automatic rules are planned | You. awaf never writes to AWS | A tool that only reads can't break your site |
| Knowledge from other sites | Optional, from their threat research team | None | awaf sees only your own logs |
| Who can use it | Enterprise customers in a closed beta, one site at a time | Anybody with AWS WAF logs. Free, and you can read the code | |

## What is worse here

- **Slower.** The wait for log files comes on top of the 10 minutes.
- **Less to learn from.** Our small models learned from one public log. Cloudflare has the traffic of many sites.
- **Fewer people looking after it.** This is one person's project. See [SECURITY.md](../SECURITY.md) for what you can expect.
- **Not proven at a company yet.** Our numbers come from public and made-up traffic. See [the benchmark](../bench/README.md).

Their numbers and ours can't be compared. They measured other traffic in another way.
