# From a suggested rule to a rule that stops an attack

Every rule from awaf starts by counting. It stops nobody until you change it in AWS. awaf only reads, so each step here is yours to make.

## 1. Add it, and let it count

Each rule in the report comes in two files that do the same thing:

- `rules/awaf-<day>-<number>.json` is for the AWS console. The report's "How to try a rule" says where to paste it.
- `rules/awaf-<day>-<number>.tf` is for Terraform. It holds a whole rule group with this one rule. You can also copy only the `rule` block into your own `aws_wafv2_web_acl`. You need version 5.100 or later of the AWS provider. If Terraform can't hold a rule, the file says so and names the JSON file to use.

If you use the rule group, point to it from your web ACL with `override_action { none {} }`. The rule inside still only counts.

**Keep the name that is inside the file.** It looks like `awaf-20260108-1-3f9a2c11`, and it is how `awaf rules` finds the rule in your logs. If you change what the rule matches, also change one of the last 8 characters of the name (use 0 to 9 or a to f). Otherwise the old and the new rule are counted as one.

Give it a low `Priority` number. AWS checks low numbers first, and a rule never sees a request that an earlier rule stopped.

## 2. See what it did

After a week, get new logs and look:

```
awaf start --days 15
awaf rules
```

15 days are enough for a rule that is a week old: awaf learns what is normal from the 7 days before the ones it checks. If you copy the logs yourself, run `awaf rules FOLDER`.

For each rule it prints how many requests it counted and when, how many of those look like normal visitors, if it still counts the attack, and one next step:

| Next step | When |
|---|---|
| Keep counting until a date | It has counted for less than 7 days, or for less time than your site needs to get 30,000 normal requests |
| Give awaf more days of logs | The rule is old enough, but the logs don't go back far enough |
| Safe to try as a challenge | 7 days, enough normal traffic, at most 1 in 10,000 normal requests counted, at most 1 in 10 of the good answers on any page people use, and no known good bot |
| Narrow it or remove it | It counts more normal requests than that, on the whole site or on one page, or a known good bot such as a search engine |
| Remove it | It counted nothing for 7 days, or no longer counts the attack |
| Leave it on Count | The site has too little traffic for the logs to show that the rule is safe |

"Normal" means the same as in the report's test on your past week: everyone who was not part of a burst and was not looking for weak spots. There is one difference. The burst the rule was made for is now inside the days that are checked, so visitors who sent only a few requests in a burst, and read no other pages, count as part of it. The output says how many those were.

## 3. Try a challenge

In the console, change the action from Count to Challenge. In Terraform, change `count {}` to `challenge {}` inside the rule's `action`.

A challenge is a silent check that the visitor has a real browser. Only a browser that opens a page over https with a normal `GET` can pass it. These can't, unless the visitor passed one shortly before:

- apps, scripts and other servers that call your site
- forms and other `POST` requests
- requests that a page makes to another domain

So look at the pages the rule counted first. If an app or an API of yours uses them, stay on Count or narrow the rule. AWS charges extra for challenges.

## 4. Block, if you have to

awaf never suggests this step. The logs say how many requests a challenge stopped, but not if a real person sent them.

Run `awaf rules` again after a week. If it says that requests came from visitors who had passed the challenge, real browsers match the rule, and a block would stop them. If it says nothing about that, and nobody has complained, change `challenge {}` to `block {}`, or choose Block in the console. Set it back to Count at once if something breaks.

## What the logs can't show

- A rule that never matched leaves nothing in the logs. awaf can't tell it from a rule you never added. A limit is the exception: the logs show that it was in place.
- For a limit, only the requests after a visitor went over it are marked. The ones that led up to it are not.
- If you set AWS to leave requests out of the logs, awaf can't count them.
- If you give a rule another name, awaf no longer knows it is yours.
