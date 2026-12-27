# Common questions

## Can it break my site?

awaf reads saved logs, so it is not in the path of your traffic. It can't change anything in AWS either, if you give it the read-only role from [the first step](START.md#1-let-awaf-read-your-logs). A rule that you add yourself can break something once it does more than count. [The page about rules](RULES.md) says what to check before that.

## Isn't a simple rate limit enough?

Sometimes it is. Free tools such as fail2ban can block a visitor after too many failed requests. If you have no limit like that, start with one. It has to count the failed requests: a limit on all requests caught none of the 60 attacks in [our first test](../bench/RESULT.md). For each burst, the report says how much of it such a limit would have stopped. [How well it works](../README.md#how-well-it-works) compares the two.

## Can a rule use the visitor's network?

Yes, if your logs have it. AWS only writes down the number of the network (its ASN) once a rule on your firewall uses one. If your logs don't have it, the report comes with a ready-made rule for that, `rules/awaf-log-networks.json`. It only counts, and matches almost nothing.

Without it, everything else works the same. If your site is behind Cloudflare or CloudFront, the network would be the proxy's, so awaf doesn't use it.

## What if my site is behind a proxy?

- **Cloudflare:** awaf counts visitors by the address that Cloudflare passes on, and a limit counts by it too. If some requests reached your site without Cloudflare, awaf gives no limits, because there a visitor can make up that address.
- **CloudFront, with the firewall on something behind it:** awaf finds the visitors, but AWS can't count them there in a way that a visitor can't cheat. So you get rules and no limits. Put a web ACL on the CloudFront distribution itself and give awaf its logs.
- **Another proxy:** awaf can't tell whether to believe it, so it counts the address that connected, and says so. Many visitors may share that address.

## Is my log text safe to open?

Visitors choose what goes in a log, so awaf treats it as hostile. The database that reads your logs can only open files in the log folder, and can't go online. The report is a file on your computer and loads nothing from the internet. [The threat model](THREAT-MODEL.md) says what else could go wrong.

## It crashed. What can I send you?

awaf writes a file called `awaf-error.txt`. It holds the versions, the kind of error, and the places in the code, and nothing from your logs. Read it, then add it to [a new issue](https://github.com/ishankbahl/autonomous-waf/issues). Issues are public, so leave your company's name out.

## How do I remove it?

```
uv tool uninstall autonomous-waf
```

Then delete the folders `awaf-data`, `awaf-report`, `awaf-live`, `awaf-demo` and `awaf-sample-logs`, where you ran awaf. If you set up messages, also delete the `.awaf` folder in your home folder. If you added a rule in AWS, it stays there until you delete it.
