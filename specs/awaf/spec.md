# AWAF: alert and rule drafting for cloud firewalls

Home repo: autonomous-waf. Applies to: autonomous-waf unless noted.
`awaf start` reads one site's AWS WAF and access logs, on the user's own computer, and writes a report there.
It never changes anything in AWS.

### AWAF-BASELINE: Compare with the same site's past week
**Verification:** test

Each 10-minute window is compared with the 7 days before that day, for the same site only.

**Acceptance criteria:**
- Traffic from the day being scored is not part of its own baseline.
- A user agent sending its usual volume to its usual pages is not flagged.

### AWAF-FLAG: Flag before any AI call
**Verification:** test

A window is flagged by plain arithmetic. If nothing is flagged, no reviewer is called.

**Acceptance criteria:**
- One client requesting many pages the site has never served is flagged.
- One user agent spread over many clients, one request each, is flagged.
- A quiet window gives no flags.
- A new version of a browser the site already sees is compared with that browser, not treated as new.

### AWAF-NO-AI-RULES: AI text never reaches a rule
**Verification:** test

Rules are built by ordinary code. Every value comes from the logs. Reviewers return fixed fields only.

**Acceptance criteria:**
- Reviewer output with extra fields or out-of-range values is rejected, whichever way it was asked. That burst shows as not reviewed.
- The rule is the same whatever the reviewers' free text says.

### AWAF-CLAUDE-CODE: AI review through the person's own Claude Code
**Verification:** test

Only with `--claude-code`. It starts the Claude Code program already on the computer, unchanged, with whatever sign-in its owner set up.

**Acceptance criteria:**
- Without the option, Claude Code is never started.
- It runs with no tools, plugins, hooks or project files. If it reports that a tool is on, its answer is dropped.
- Text from visitors goes in as the message, never on the command line.
- The tool never reads or passes on a password or token, and never prints the account's email. It asks Claude Code which kind of sign-in is in use, and says if the questions may be billed instead of counting towards a Claude plan.
- AWS keys set in the terminal are not passed on, unless Claude Code is set to run through AWS.
- If Claude Code is missing, too old or not signed in, the run stops before anything is copied.
- It stops asking when a plan limit is 90% used. The report shows the other bursts as not reviewed, and the last lines printed say how many and why.

### AWAF-NO-IP: No visitor addresses in rules or prompts
**Verification:** test

**Acceptance criteria:**
- A rule can only use user agent, method, path and connection fingerprint (JA4).
- The text sent to a reviewer has `[address]` in place of addresses.

### AWAF-REPLAY: No rule without a replay
**Verification:** test

**Acceptance criteria:**
- A rule that hits a known good bot in the past 7 days is rejected.
- A rule that hits more than 0.01% of normal requests in the past 7 days is rejected.
- A rule on a user agent is replayed against every version of that browser, so a newly released version of a common browser is rejected.
- With under 7 days of logs, the result says how many days were used.

### AWAF-HOSTILE-TEXT: Log text is data
**Verification:** test

**Acceptance criteria:**
- User agents and paths go to reviewers JSON-quoted, cut to 160 characters, with control characters escaped.
- Addresses, emails, phone numbers (9 or more digits) and random codes (12 or more letters and digits) are blanked out of the text that goes to reviewers, also when they are hidden behind %-codes.
- Ordinary page names, dates and browser versions reach the reviewers unchanged.
- The tool says, before it asks the reviewers, that this does not catch everything.

Whether reviewers can be talked out of an alert is measured in `bench/`, not unit tested.

### AWAF-HOSTILE-FILES: A log file cannot make the tool do anything else
**Verification:** test

**Acceptance criteria:**
- A crafted CloudFront header line cannot add to a database command.
- While logs are read, the database cannot open a file outside the log folder and its own work file, reach a web address, install an add-on or undo these limits.
- Broken or random files, and visitor text with script tags, formulas or terminal codes, still give a report. A half-copied log file is named in the message.
- Printed text cannot send control codes to the terminal.

### AWAF-OFFLINE: No network unless asked
**Verification:** test

**Acceptance criteria:**
- `awaf demo` and `awaf start FOLDER` work with the network cut off.

### AWAF-APPROVE: A person puts the rule in
**Verification:** manual

**Acceptance criteria:**
- The report shows each rule as text to copy. No code path sends a rule to AWS or anywhere else.
- Every rule is written with the Count action, so it stops nobody until a person changes it.

**Verification (manual):** search the code for network calls. Only the log reader (AWAF-READONLY) and the optional AI reviewers may make any.

### AWAF-READONLY: AWS is only read
**Verification:** test

**Acceptance criteria:**
- A call to AWS that is not on the fixed list of read calls is refused before it is sent.
- `awaf permissions` prints a policy with every call the tool makes and no others, and the README shows the same policy.

### AWAF-LOGS: AWS log files become one table
**Verification:** test

**Acceptance criteria:**
- AWS WAF logs, CloudFront logs (old and new style) and load balancer logs are read, alone or together.
- A request in both the firewall and access logs is counted once, matched by its ID, or by time, visitor and page when the IDs differ.
- Query text, cookies and other headers are never stored.
- Only whole days are scored.

### AWAF-JA4: Connection fingerprints
**Verification:** test

**Acceptance criteria:**
- An attack that uses a common browser name but its own fingerprint gets a rule on that fingerprint.
- A fingerprint that normal visitors use is never a rule.
- Fingerprints are ignored until the 7 days of history have them.

### AWAF-ONE-ALERT: One attack, one alert
**Verification:** test

**Acceptance criteria:**
- A scan over many new pages is one alert, not one for each page.
- Joining alerts never replaces a rule with no rule.

### AWAF-AWS-JSON: Rules AWS accepts
**Verification:** test

**Acceptance criteria:**
- Each rule passes Amazon's own definition of a WAF rule.
- The AWS version hits the same requests as the rule that was replayed.
- A rule AWS cannot hold is not offered, and the next best rule is tried.

### AWAF-REPORT: One page that opens anywhere
**Verification:** test

**Acceptance criteria:**
- The page has no visitor addresses, and loads nothing from the internet.
- Text from visitors cannot run in the page, or as a formula in the saved request lists.
- A week with nothing unusual says so.
- Traffic that comes back within 7 days is not listed twice. Its alert says how often it came back.
- If it comes back later and gets no rule of its own, its alert points to the earlier rule that still counts it.
- A list that is cut short says so, and so does a saved request file.
- A run that is cut off leaves no page from an older run next to its files.

### AWAF-SCORES: A file that is safe to share
**Verification:** test

**Acceptance criteria:**
- `scores.json` has counts and the user's answers. It has no address, page, browser name or site name.

### AWAF-LIMIT: Compared with a plain rate limit
**Verification:** test

**Acceptance criteria:**
- The report says how much of each alert a limit of 50 failed requests in 5 minutes, then a 4-hour block, would have stopped.
- With no status codes in the logs, the report makes no such claim.

### AWAF-EASY-START: One command
**Verification:** test

**Acceptance criteria:**
- `awaf demo` makes a full report with no AWS account, and never replaces a real report.
- `awaf start` finds the firewall, site and logs, says what it will copy and how big it is, and asks before copying.
- Before it asks, it says what will be missing from the results and why, such as no access logs.
- A second run copies only what is missing.
- The working database is deleted at the end, also when the run fails.

### AWAF-MESSAGES: Every stop says what to do next
**Verification:** test

**Acceptance criteria:**
- Each missing piece (no sign-in, no permission, logging off, no logs yet, too few days, full disk, a file in place of a folder, a folder name without quotes) gives a plain sentence and a next step, with no error trace.
- An unexpected error saves a note with the error type and code places only, and no log contents.
