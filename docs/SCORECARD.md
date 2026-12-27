# OpenSSF Scorecard

[Scorecard](https://github.com/ossf/scorecard) is a free program that gives open source projects marks from 0 to 10 for safe habits. Some companies look at it before they use a project. We run it on every change and once a week, in the [scorecard workflow](https://github.com/ishankbahl/autonomous-waf/actions/workflows/scorecard.yml). The result is printed there and sent nowhere.

This project is new and one person looks after it, so several marks will be low. This page says which, why, and what would raise them. The workflow fails if a check gets less than 10 and has no row here.

## Full scores

**Not measured yet.** The full run needs the workflow on the `main` branch, and it has not run there. The total and the marks go here only after it has. Nothing below is a score from that run.

## Checks we expect to be low, or not measured

The reasons were looked up on 2026-12-27.

| Check | We expect | Why | What would raise it |
|---|---|---|---|
| Branch-Protection | low | Anybody with write access can push straight to `main`. That is one person today, and no rule on GitHub stops a mistake or a stolen account. | Turn on a rule for `main`: no forced pushes, and all checks green first. The owner can do that in the settings. |
| Code-Review | low | One person writes the code. No second person approves a change. | A second maintainer who reviews every change. A second account of the same person would raise the mark and mean nothing. |
| Contributors | low | It counts people from different companies. There is one person. | More people, with time. |
| Maintained | low | The project was made on 2026-12-25. Scorecard gives no marks here to a project under 90 days old. | Time, and regular work on it. |
| CII-Best-Practices | low | We have not applied for the OpenSSF Best Practices badge. | Fill in the badge's form. It needs an account, so the owner has to do it. |
| Fuzzing | low | Scorecard looks for a few known fuzzing tools and does not know ours. We do feed awaf broken files, on every test run and in a long run of 100,000: see `tools/broken_files.py`. That tool makes damaged files from a fixed set of ideas. It does not learn from the code which input to try next, as the best fuzzing tools do. | Join OSS-Fuzz or add ClusterFuzzLite. |
| Dependency-Update-Tool | low until the file is on `main` | `.github/dependabot.yml` suggests new versions every week, and GitHub only reads it on the main branch. `pip-audit` looks for known holes on every change and every week. | Merge it. |
| CI-Tests | not measured | It looks at merged pull requests, and there are none. The tests do run on every push. | Make changes through pull requests. |
| Signed-Releases | not measured | There are no releases. The builds are signed, but Scorecard only looks at files on a release. | Publish releases with the signature files next to them. |
| Packaging | not measured | We do not publish a package anywhere. | Publish one. That is a choice for later, not a safety gap. |
| License | 9 or 10 | The license is Apache 2.0. Without GitHub's help Scorecard finds the file but does not recognize the text, and takes off one point. | Nothing to do. |

## Checks we expect to be high

Binary-Artifacts, Dangerous-Workflow, Pinned-Dependencies, SAST, Security-Policy, Token-Permissions and Vulnerabilities.

A high mark is not proof of safety. SAST, for example, says that a code scanner runs. It does not say that the code has no mistakes.
