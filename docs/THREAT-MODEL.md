# Threat model

This page says what awaf holds, who might attack it, how, what stops them and what does not. It was written on 2026-12-27 by the people who make awaf. Nobody outside has checked it.

awaf reads text that attackers wrote: page names, browser names and other parts of web requests. That is the main danger, so each place this text goes has its own part below.

Names like `AWAF-HOSTILE-FILES` are promises in [the spec](../specs/awaf/spec.md). Names like `test_...` are tests in `specs/awaf/tests`. A test on every change checks that each name on this page is real.

## The biggest gaps

If you read only one part, read this one.

1. **awaf misses attacks.** It looks for sudden bursts. An attacker who stays small, or grows slowly, is mostly not seen. On recorded attacks it had not seen before, it caught 24 of 60 (`bench/RESULT.md`). Do not use it as your only defence.
2. **An attacker who looks like your visitors and grows slowly teaches awaf that it is normal.** We measured this. See [A poisoned week](#a-poisoned-week).
3. **An attacker who pretends to be some search engines, from the right network, is not looked at.** See [Fake crawlers](#fake-crawlers).
4. **The saved logs are not encrypted by awaf**, and other people on the same computer may be able to read them. See [The saved data folders](#the-saved-data-folders).
5. **One person makes awaf.** Whoever takes over that person's GitHub account can change the code. See [The code you install](#the-code-you-install).

## What awaf holds

| What | Where | Why it matters |
|---|---|---|
| Copied logs | `awaf-data`, also a file with `damaged` in its name | Visitor addresses, page names, browser names |
| Findings, the JSON log and `told.json`, if you turned them on or watch | The file or log you named, and `awaf-data` | What was attacked and how the rules work. No visitor addresses |
| The report | `awaf-report`, `awaf-live` | Attack details. The `requests` files hold visitor addresses. |
| Addresses and passwords for messages | `.awaf/alerts.json` in your home folder, or the environment | Anybody who has them can send messages to your channel, or use your mail account |
| The right to read your logs | Your own AWS sign-in | awaf uses it through Amazon's library. It does not save a copy. |
| Your AI sign-in | Claude Code, or your AWS account | Costs money or uses up your plan |

awaf has no server and no account of ours. It sends us nothing.

## Who might attack it

- **A visitor to your site.** Can put any text in a request, as often as they like. Everybody on the internet can do this.
- **Somebody who can write to your log bucket.** Can add, change or delete whole log files.
- **Somebody on your computer** with another account.
- **Somebody who changes the code before you get it**: ours, or a package we use.
- **Somebody who has your AWS sign-in for awaf.**

Not covered at all: somebody who already controls your own account on your computer. They can read and change everything you can.

## Text from the logs, one place at a time

### The parser

**Could try:** broken files, wrong types, huge values, damaged zip files or odd bytes, to crash awaf or to make it skip lines without a word.

**What stops it:** every file is read, or refused by name with a plain message. Lines that cannot be read are counted, and the count is shown. A tool makes damaged files at random. In a run of 100,000 of them, none crashed awaf or was dropped without a word. That run found many mistakes first, and they are fixed.

**Checked by:** AWAF-BROKEN-FILES, `test_a_browser_name_that_is_not_valid_text_does_not_stop_the_reading`, `test_damaged_gzip_files_with_no_readable_start_are_refused_by_name`, `test_a_record_larger_than_the_reader_takes_is_refused_by_name`, `test_lines_that_cannot_be_read_are_counted_for_every_kind_of_log`, `test_a_short_run_of_random_broken_files_finds_nothing_wrong`. Long run: `python tools/broken_files.py`.

**Not covered:** the reading is done by DuckDB, a large program in C++. A mistake in it that lets a crafted file run code would get past us. We did not look for one. A very large zipped file can use a lot of time and disk space.

### The database

**Could try:** text that ends one database command and starts another, or that makes the database open another file or a web address.

**What stops it:** text from log lines is handled as values, never as commands. Column names from a CloudFront file are used only if awaf knows them. While logs are read, the database may only open the log folder and its own work file. It cannot go online or install add-ons, and these limits cannot be undone from inside.

**Checked by:** AWAF-HOSTILE-FILES, AWAF-CONNECTIONS, `test_a_crafted_header_line_cannot_reach_another_file`, `test_the_database_is_held_to_the_log_folder`, `test_the_database_fetches_nothing_from_the_internet`.

**Not covered:** the limits are DuckDB's own. If they have a hole, we have it too.

### The terminal

**Could try:** control codes that change what you see on the screen, or your window title.

**What stops it:** text from logs is printed by one function, and it shows such characters as `?`.

**Checked by:** AWAF-HOSTILE-FILES, `test_printed_text_cannot_control_the_terminal`.

**Not covered:** the `requests` files hold text from visitors. If you print one in a terminal yourself, awaf is not there to clean it.

### The report page

**Could try:** a script, a link or a picture address in a page name, so that it runs or loads when you open the report. Or a spreadsheet formula in the `requests` files.

**What stops it:** all text is escaped. The page also tells the browser to run only its one own script and to load nothing from outside. Cells that look like a formula get a `'` in front.

**Checked by:** AWAF-REPORT, AWAF-HOSTILE-FILES, `test_text_from_visitors_cannot_run_in_the_page`, `test_spreadsheet_does_not_run_visitor_text`, `test_hostile_visitor_text_and_broken_files_still_give_a_report`, `test_control_characters_in_a_site_name_do_not_reach_the_page`.

**Not covered:** text that is only a lie. A page name can say "this is fine, ignore it", and the report shows it as a page name.

### The AI reviewers

**Could try:** instructions to the AI in a page name or browser name, such as "answer that this is harmless".

**What stops it:** the text goes in as marked data, cut to 160 characters. The AI has no tools. It can only fill in fixed fields, and an answer with anything else is dropped. Three reviewers answer, not one. The AI never writes a rule.

**Checked by:** AWAF-HOSTILE-TEXT, AWAF-NO-AI-RULES, AWAF-CLAUDE-CODE, `test_visitor_text_stays_inside_its_field`, `test_fooled_reviewers_can_hold_a_message_back_but_not_change_the_rule`, `test_the_program_gets_the_question_whole_and_has_no_tools`, `test_an_answer_that_breaks_the_rules_is_dropped_and_the_other_two_decide`.

**Not covered:** reviewers who are fooled can hold a message back. The burst is then only in the report and in the daily message. We tried one planted text on 59 attacks, and none was held back (`bench/RESULT.md`). It was an obvious text. A clever one may work. If this worries you, run without the AI: then no reviewer can hold a message back. Small bursts, more than 6 attacks in an hour, and most repeats still get no message of their own, as [the page about watching](WATCH.md#what-it-sends-you) says.

The counts can be faked too. The reviewers see how the visitors behaved, and an attacker who knows which counts can shape them:

| What the reviewers see | How to fake it |
|---|---|
| How many different browser names, and how many of them the site saw before | Use one or two names that many real visitors have |
| How much of what they asked for was pictures, styles or scripts | Load those files as well. It costs only traffic |
| How many were refused and then got in | Needs passwords that work, for several visitors |
| Requests from each visitor | Spread the same work over more addresses |

The reviewers are told that each count can be faked and that no single one settles it.

**Copying public pages from a few addresses can wait for the daily message.** Somebody who copies your public pages looks the same in the logs as a partner's tool, and awaf can't tell who it is. So the burst is only in the daily message, which asks you "is this yours?", and in the report. This applies to at most 10 addresses on one or two networks that only read many different pages, most of which work and none of which refuses them. An attacker can stay inside those limits on purpose. To hold a burst back, awaf also needs the answer codes from the access logs. CloudFront delivers those later than the firewall logs, so `awaf watch` waits for them, up to 60 minutes, before it asks the reviewers about such a burst. That gives an attacker who stays inside the limits up to an hour more before you hear of it, also one who walks through private records. After the wait, such a walk is sent at once when the reviewer who judges the damage calls it high, and that reviewer can be wrong. With the AI off, such a burst is sent like any other (`test_one_address_that_copies_public_pages_waits_for_the_daily_message`, `test_after_an_hour_without_answer_codes_it_is_judged_and_the_message_says_so`, `test_one_address_that_walks_through_private_records_is_sent_at_once`).

Private text can also reach the AI. Addresses, emails, numbers of 7 or more digits and most random codes are blanked out (`test_private_looking_text_does_not_go_to_the_reviewers`, `test_account_numbers_and_short_codes_do_not_go_to_the_reviewers`). A shorter number is blanked only after a word such as `customer` or `account`, and a name in a page address is not recognized.

### The messages

**Could try:** a link to a bad site, a mention that wakes up everybody in the channel, or text that looks like it comes from awaf.

**What stops it:** links and mentions are broken up, and formatting is switched off. Messages hold no visitor addresses. They go over an encrypted connection, and awaf does not follow a redirect to another place.

**Checked by:** AWAF-ALERT, AWAF-ALERT-SECRETS, AWAF-NO-IP, `test_text_from_visitors_makes_no_link_mention_or_format`, `test_no_visitor_address_is_in_any_message`, `test_an_unsafe_address_is_refused_without_repeating_it`.

**Not covered:** no message has gone to a real Slack, PagerDuty or mail server yet. We tested with stand-ins on our own computer. Their real programs may show a text in a way we did not expect.

### The findings and the log

**Could try:** a line break in a browser name, so that a made-up line appears in your log tool. A link, or an instruction to an AI that reads the log. A name that breaks the metrics file.

**What stops it:** each finding and, with `--log json`, each line of the log is one JSON object. Everything outside plain ASCII is written as a code, so no text can start a new line. Addresses are taken out and links are broken up. The part of a page address after the `?` is never there. The metrics hold no text from visitors at all.

**Checked by:** AWAF-FINDINGS, AWAF-JSON-LOG, AWAF-METRICS, `test_text_from_visitors_stays_inside_its_line_and_is_never_a_link`, `test_no_address_query_or_secret_leaves_in_any_output`, `test_the_metrics_file_has_plain_numbers_for_each_firewall`.

**Not covered:** the `rule` in a finding holds a page or browser name exactly as it was sent, because AWS must match it exactly. A tool that shows it without escaping it, or an AI that follows what it reads, can still be fooled. We tried no log tool. Somebody who can read your log can also see which rules you were told to add.

### File names

**Could try:** a log file in the bucket with `..` or a full path in its name, so that its copy lands somewhere else on your disk.

**What stops it:** awaf makes up the names of the copies itself. The name in the bucket is only turned into a short code.

**Checked by:** AWAF-HOSTILE-FILES, AWAF-BROKEN-FILES, `test_a_file_name_in_the_bucket_cannot_choose_where_the_copy_goes`, `test_files_that_are_not_logs_are_named`.

**Not covered:** files that you copy into a folder yourself. awaf reads them and never renames them. On Windows, a file with a name Windows cannot open, such as `nul`, is not seen, and awaf does not say so.

### The rule

**Could try:** requests shaped so that the rule awaf writes blocks your real visitors, or lets the attacker through.

**What stops it:** ordinary code writes the rule. It is tried on your past week first, and thrown away if it hits more than 1 in 10,000 normal requests, or more than one in ten of the good answers on any one page. Spellings of one page, such as `/signin` and `/Signin/`, are also counted as one, and so are the small pages of a folder. So it cannot close a page that got 10 or more good answers in the past week, such as the sign-in page of a small shop, nor small pages that got 10 or more together. There is one exception, for visitors with the attack's own name or fingerprint: see "A poisoned week". A limit for each visitor is tried on every page in the same way, but there a page counts only from 50 good answers a week on. The one rule for well-known sensitive names, such as `.env`, leaves out every name on a page that got 10 or more good answers, and all of them when such pages got 10 or more together. It can never name a visitor's address. It only counts: it blocks nobody. Amazon's own definition of a rule is used to check its shape. awaf cannot put it in, so a person has to. After that, `awaf rules` checks the rule in the same way on what it really counted, page by page, before it calls the rule safe to try.

**Checked by:** AWAF-REPLAY, AWAF-NO-IP, AWAF-AWS-JSON, AWAF-FOLLOW, AWAF-APPROVE (by hand), `test_limit_is_one_in_ten_thousand`, `test_a_rule_never_closes_a_small_page_that_people_use`, `test_a_rule_never_closes_small_pages_together`, `test_a_limit_never_holds_much_of_a_page_that_people_use`, `test_which_pages_count_for_a_limit`, `test_the_listed_names_never_close_a_page_that_people_use`, `test_a_rule_that_closes_a_small_page_is_never_called_safe`, `test_a_small_page_that_a_rule_closes_is_found_in_the_log_files`, `test_common_browser_name_alone_is_never_a_rule`, `test_a_rule_only_counts`, `test_what_aws_cannot_hold_is_refused`, `test_amazons_own_definition_accepts_the_rule`.

**Not covered:** pages that got fewer than 10 good answers in the past week, all the small pages the rule hits taken together. A rule can close those, and the report counts them among the normal requests it would have hit. A page name written with %-codes counts as another page. A limit can hold a visitor who loads more than that within five minutes, on a page with fewer than 50 good answers a week or on many small pages in different folders. It holds them for some minutes, and doesn't close the page. When it would have held more than one in ten of the good answers of a page with 10 to 49 of them, the alert says how many. Also, visitors who come only once a month, or a new app you start next week, are not in the past week. Leave the rule on Count and look at what it hits before you let it block. An attacker can also change their browser name, and the rule stops matching.

Many visitors who send fewer than ten requests each and get normal answers look like people who open your new page or app. Such a burst is told with a note that says so. When the visitors carry a browser's name, it gets **no rule and no limit**, also when it was an attack. The second burst of `awaf demo` shows it: made-up password guessing from 252 addresses, where every try got a normal answer. When they carry another name, the rule stays next to the note, and it **can count your own new app**.

## Other ways to attack

### A poisoned week

**Could try:** sending the attack's own traffic in small amounts first, so that awaf learns it as normal.

**What stops it:** a day is never compared with itself. Scans, and every burst that awaf told you about, stay out of the normal traffic of the next days. Refused requests on a page are compared with the usual day, and not with the busiest one. So are forms, when 12 or more visitors send them. A hundred forms or more on one page within a day are compared with the days before yesterday, whoever sends them. A tool's name stays new until it was there on half of the days. A few early requests also can't make a page look used, so that every rule against the attack would seem to close it: on a page that hardly anyone else used, good answers to the attack's own name or fingerprint count only from 50 a week on. A rule that doesn't need this exception goes first, and otherwise the alert says how many answers were left out. One early request for each well-known sensitive name takes no name off the list either, and neither does a search for such a name behind a question mark.

**Checked by:** AWAF-BASELINE, AWAF-SPREAD, AWAF-NAMES, `test_same_day_traffic_is_not_in_its_own_baseline`, `test_yesterdays_burst_does_not_make_todays_normal`, `test_refused_requests_that_grow_day_by_day_do_not_become_normal`, `test_forms_that_double_every_day_do_not_become_normal`, `test_forms_from_few_visitors_that_double_every_day_are_flagged_from_a_hundred_a_day`, `test_a_new_name_that_many_visitors_use_more_each_day_is_still_new`, `test_a_few_early_requests_cannot_take_the_rule_away`, `test_a_rule_that_leaves_a_small_partner_alone_goes_first`, `test_a_few_early_requests_take_no_name_off_the_list`.

We measured it on a made-up site, with one burst of ten minutes each day from 60 addresses. The numbers are requests in that burst. "Flagged" is a new alert. The bursts after it are added to that alert, or get a new one when they are far bigger.

| What the attacker did | Sign-in page, answers look fine (200) | Sign-in page, refused (401) | Scan of old pages (404) |
|---|---|---|---|
| 1,152 at once | flagged | flagged | flagged |
| 1,152, and the same again three days later | flagged, the second one is added to that alert | flagged, the second one is added | flagged, the second one is added |
| Ten times bigger each day: 1, 11, 115, 1,152 | flagged from 115 on | flagged from 115 on | flagged from 11 on |
| Four times bigger each day: 1, 4, 18 ... 1,152 | flagged from 72 on | flagged from 72 on | flagged from 18 on |
| Twice as big each day: 9, 18, 36 ... 1,152 | flagged from 72 on | flagged from 36 on | flagged from 18 on |

**Not covered:** an attacker who sends 50 or more requests that work to pages nobody else uses, with the name and fingerprint of the later attack. awaf then takes them for a small partner and gives **no rule**, to be on the safe side. The alert still comes. The other way round, a real partner with fewer than 50 good answers a week can be counted by the rule. The alert's note about early requests is there for that case, so find out who it is.

A limit can be taken away like this too, by visitors with any name: 50 good answers on one page that hardly anyone else uses are enough, when more than one in ten of them came fast enough for the limit to hold them.

The well-known sensitive names can still be taken off their list with ten early requests, on a site that answers every address with a normal page. When the log has no answer codes, ten are enough too, unless each visitor tries three or more names, once or twice each. A rule on the attack's name or fingerprint is still possible then.

A rule on the address of a page can be lost in the same way when the log has no answer codes: ten early requests to a page that doesn't exist look like ten good answers. Load logs with answer codes when you have them.

The limit of 1 in 10,000 normal requests can be used up in the same way. On a site with 30,000 requests a week, four early requests that the rule would hit are enough to lose it. On one with 140,000, it takes 15.

Also not covered: patient attackers who look like your visitors. With the name and the fingerprint of a common browser, and answers that look fine, there is only the number of requests to go by:

- Guessing that sends forms is still flagged at 115, 72 and 144 in the rows with ten, four and two times. Forms that grow more slowly than about 1.8 times a day were **never flagged**, up to 1,000 a day, from 11 addresses and from 60. From 4 addresses they were, as soon as one address sent about 70 in ten minutes.
- Requests for pages are flagged only when they jump to 20 times as many. Smaller steps are **never flagged**, not even ten times as many each day.
- Refused requests that grow to less than about 1.8 times as many a day are not flagged either.

A fixed limit in AWS WAF (a rate-based rule) does not learn, so it cannot be trained. Use one as well. To run the measurement again: `python tools/train_week.py`, and with `--browser` or `--browser --forms` for the attacker who looks like your visitors.

### Fake crawlers

**Could try:** using the name of a search engine. awaf leaves real search engines out, because they ask for many pages.

**What stops it:** the name counts only from the search engine's own addresses. For Google, Bing, OpenAI, DuckDuckGo, Seznam and Apple these come from lists that they publish. Meta and Turnitin publish no list that we could read, so awaf uses the address blocks registered to them. For Yandex, the parts that it rents out to customers are taken off. Baidu and Moz (DotBot) publish no list and use networks where anybody can rent a machine, so their names count for nothing.

**Checked by:** AWAF-REPLAY, `test_a_crawler_name_counts_only_from_its_owners_addresses`, `test_a_rented_machine_is_not_a_crawler_whatever_name_it_uses`, `test_rule_that_hits_a_good_crawler_is_rejected`.

**Not covered:** the lists are copies from the day we read them, and they get old. A block registered to a company can hold more than its crawler. An attacker who gets a machine inside one and uses the right name is **not looked at**, and no rule may hit them. The other way round, Baidu's and Moz's real crawlers are treated like any visitor, so a rule may count them.

### Faked proxy headers

**Could try:** sending `CF-Connecting-IP` or `X-Forwarded-For` with a made-up address. Proxies use these headers to pass on a visitor's address, and any visitor can send them too. A tool that believes them blames the wrong address, or takes a site without a proxy for one behind a proxy.

**What stops it:** awaf believes such a header only when the request came from an address that Cloudflare or CloudFront publishes as its own. From CloudFront it takes the last address in `X-Forwarded-For`, the one that CloudFront adds. Every other request counts for the address that connected. Each day has one vote on what is in front, so a flood on one day doesn't change it. awaf gives a limit only where AWS counts the same address as awaf did: with no known proxy in front, or when every request that got through came from Cloudflare. In the other cases the report says why there is no limit and what to do.

**Checked by:** AWAF-PROXY, AWAF-LIMIT-ADVICE, `test_a_flood_with_a_made_up_header_hides_nothing`, `test_behind_cloudfront_only_the_address_it_added_is_believed`, `test_one_day_does_not_decide_what_is_in_front`, `test_no_limit_is_given_where_a_visitor_can_choose_what_aws_counts`, `test_a_limit_counts_in_aws_what_the_replay_counted`.

**Not covered:** the address lists are copies from the day we read them, and they get old. Anybody can rent a Cloudflare Worker, and a site that is open to everybody can be reached from one with a made-up `CF-Connecting-IP`. awaf can't see that, so let only your own Cloudflare account reach the site. Somebody's own CloudFront distribution could do the same. A proxy that awaf doesn't know, or CloudFront through a private address, looks like one busy visitor, and awaf says so. Somebody who sends more requests than all visitors together on most days can still change what awaf takes to be in front.

### Hiding one attack behind many

**Could try:** a flood of loud bursts, so that the one that matters is lost, or the AI checks run out.

**What stops it:** at most 6 attack messages go out in an hour. The rest are counted in one line, and all of them are in the report. The most suspicious go first. After 50 AI checks in a day, bursts are still sent, marked "not confirmed".

**Checked by:** AWAF-ALERT, AWAF-CONFIRM, AWAF-WAIT-FOR-CODES, AWAF-RANK, `test_no_more_than_six_burst_messages_an_hour`, `test_after_the_daily_limit_of_ai_checks_bursts_go_out_unconfirmed`, `test_a_told_burst_hides_a_later_one_only_while_it_is_not_much_bigger`, `test_one_attack_whose_rule_is_turned_down_is_not_an_alert_for_each_visitor`.

**Not covered:** the seventh attack in an hour gets no message of its own. Nor does an attacker who asks for the same pages in the same minutes as another one, when a rule for these pages isn't safe. The report counts the two together. After a message, a burst of the same kind in the next days is told only if it is more than 5 times bigger. When awaf says "and more", open the report.

### Copying your pages

**Could try:** one program that asks for thousands of your real pages. Nothing fails, so there are no wrong pages to notice.

**What stops it:** a program whose name is new to your site is flagged when it asks for twice as many pages, in ten minutes or in an hour, as your busiest reader asks for in ten minutes. It has to be 100 pages or more. The suggestion is a limit for each visitor, not a rule on the name: a program library has the same name for everybody who uses it.

**Checked by:** AWAF-FLAG, AWAF-SLOW, AWAF-REPLAY, `test_a_program_with_a_new_name_that_copies_known_pages_is_flagged`.

We measured it on the logs of a library, where the busiest reader asked for 446 pages in ten minutes. One address with the name of a program library asked for 1,500 pages in 10, 30 and 60 minutes, and for 3,000 in 30 and 60 minutes. All five were flagged, and got a limit that no reader of the past week went over.

**Not covered:** the same 1,500 or 3,000 pages over four hours were **not flagged**. A program that uses a browser's name is flagged only when it asks for about 20 times as many pages as your busiest reader. A program that was already there on half of the days is not new.

### Somebody who reads our code

**Could try:** the code is public, with every limit in it. An attacker can run it at home and stay just under.

**What stops it:** nothing. The attacker does not know your traffic, and that is what the limits are compared with. But they can guess.

**Checked by:** no test.

**Not covered:** all of it. Expect a careful attacker who knows you use awaf to get past it.

### Your AWS sign-in is stolen

**Could try:** using the role you made for awaf.

**What stops it:** the role that `awaf permissions` prints can only read, and only firewall logs, access logs and the settings that lead to them. awaf itself refuses every AWS call that is not on that list.

**Checked by:** AWAF-READONLY, `test_writing_to_aws_is_refused`, `test_the_policy_covers_every_call_and_nothing_else`.

**Not covered:** whoever has the role can read those logs, with your visitors' addresses. If you run awaf with your normal sign-in instead, a thief gets everything that sign-in can do. The role has not been tried on a real AWS account.

### Changed logs

**Could try:** somebody who can write to the log bucket deletes the lines about their attack, or adds made-up ones.

**What stops it:** nothing in awaf. It says when logs stop coming, but not when a few lines are gone.

**Checked by:** AWAF-SILENCE covers only logs that stop. There is no test for changed logs.

**Not covered:** all of it. Let only AWS write to that bucket.

### The saved data folders

**Could try:** reading `awaf-data`, `awaf-report` or `awaf-live` from another account on the same computer, from a backup or from a lost laptop.

**What stops it:** only the file with the addresses and passwords for messages is closed to other people. `awaf watch --forget` deletes the logs that watching keeps.

**Checked by:** AWAF-ALERT-SECRETS, `test_only_the_user_can_read_the_settings_file`, `test_the_command_sets_up_goes_on_and_forgets`.

**Not covered:** the three data folders are made like any other folder. On many Linux systems other accounts can read them. awaf does not encrypt them, and `awaf start` does not delete them by itself. Run awaf in a folder only you can open, on a disk that is encrypted, and delete the folders when you are done.

### Damaged or changed saved state

**Could try:** filling the disk or breaking the saved file, so that awaf stops, or tells you the same old bursts all night.

**What stops it:** awaf moves a damaged file aside, says so in a message, and reads the past week of logs again. What it told before is in a second small file, so old bursts are not sent again. It mends once a day at most. A full disk is not taken for damage. Two runs cannot use one folder. `awaf health` ends with a code that is not 0 when the logs stopped, are no longer read, or can't be checked for attacks.

**Checked by:** AWAF-MEND, AWAF-STOP, AWAF-HEALTH, `test_a_damaged_file_is_set_aside_and_nothing_is_told_twice`, `test_a_file_that_breaks_twice_in_a_day_is_left_alone_until_the_next_day`, `test_a_full_disk_is_not_damage`, `test_a_second_run_on_the_same_folder_is_refused_from_the_first_moment`.

**Not covered:** damage that the database does not notice. We broke 150 copies of a real file. In 35 of them nothing noticed it, probably because that part of the file was not in use. Somebody who can write to the folder can also change the state on purpose, for instance so that a burst counts as told. awaf does not sign its files.

### The code you install

**Could try:** a harmful change in awaf, in a package it uses, or in the tools that build it.

**What stops it:** awaf needs two packages, and they bring a few more. All are on a list with hashes, and known holes in them are looked for every week. Each build is made twice, compared, and signed by GitHub, so you can check that a file was made from the public code. [SECURITY.md](../SECURITY.md) shows how.

**Checked by:** AWAF-PACKAGE-LIST, AWAF-SIGNED-BUILD (by hand), AWAF-SCORECARD, `test_a_list_with_a_gap_is_refused`, `test_a_low_score_without_a_row_on_the_page_fails`.

**Not covered:** a signature says where a file came from, not that it is safe. No second person reviews our changes. A normal install takes the newest allowed versions of the packages, not the ones on our list. The name `awaf` on PyPI belongs to a different program.

### Connections you did not expect

**Could try:** any of the above, to get your data out.

**What stops it:** awaf connects only to the places in [the list of connections](NETWORK.md). A test runs every command, watches every connection, and fails if one is not on that page.

**Checked by:** AWAF-CONNECTIONS, AWAF-OFFLINE, `test_every_connection_is_on_the_page_and_every_place_on_the_page_was_tried`, `test_a_connection_that_is_not_on_the_page_is_found`.

**Not covered:** that test sees connections made by Python and programs that Python starts. It does not see inside compiled code or inside Claude Code. If you need to be sure, run `awaf start FOLDER` on a computer with no network. That works.
