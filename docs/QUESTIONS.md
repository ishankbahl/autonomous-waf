# Common questions

## Can it break my site?

awaf reads saved logs, so it is not in the path of your traffic. It can't change anything in AWS either, if you give it the read-only role from [the first step](START.md#1-let-awaf-read-your-logs). A rule that you add yourself can break something once it does more than count. [The page about rules](RULES.md) says what to check before that.

## Isn't a simple rate limit enough?

Sometimes it is. If nothing on your site blocks a visitor after too many failed requests, start with that. The limit has to count the failed ones: in [our first test](../bench/RESULT.md), a limit on all requests caught none of the 60 attacks. [How well it works](../README.md#how-well-it-works) has the numbers of a limit on failed requests beside those of awaf. For each burst, the report also says how much of it such a limit would have stopped.

If you run your own web server, a free tool such as fail2ban can do this. It reads the server's log and blocks a visitor who fails too often.

If you only have AWS WAF, a rate-based rule can't do it. It counts requests by [things such as the visitor's address, a header or the page](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-rate-based-aggregation-options.html), and the status code of the answer isn't one of them. You can do this instead:

1. Add a rate-based rule for the pages where people guess, such as your sign-in page. AWS has [an example](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rate-based-example-limit-login-page.html). It counts all visitors together. To count each visitor alone, choose **Source IP address**, or **IP address in header** if your site is behind a proxy such as Cloudflare. The rule counts every request to that page, failed or not, so set its action to **Count** first and look at whom it would stop.
2. [Turn on access logs](START.md#turn-on-access-logs-if-you-can), which show the failed requests, and run `awaf start`. For each burst, the report has a rule or a limit that you can add to AWS WAF, if awaf found a safe one.
3. If your firewall is on CloudFront, AWS also sells [account takeover prevention](https://docs.aws.amazon.com/waf/latest/developerguide/waf-atp-components.html). It looks at the answers to sign-ins too, and can stop visitors with too many failed ones. It costs extra.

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
