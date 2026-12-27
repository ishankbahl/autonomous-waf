# How to make a release

A release is a pushed tag. The [package workflow](../.github/workflows/package.yml) then builds the files, signs them, checks the signature, runs the demo from them on clean Linux, Windows and Mac machines, and only then publishes those same files. It stops if any test failed on that commit.

## Once, before the first release

1. On GitHub, open Settings, Environments, New environment, and call it `pypi`. Add yourself under "Required reviewers", so that nothing is published until you press a button.
2. On PyPI, open [Publishing](https://pypi.org/manage/account/publishing/) and add a pending publisher for GitHub:

   | Field | Value |
   |---|---|
   | PyPI project name | `autonomous-waf` |
   | Owner | `ishankbahl` |
   | Repository name | `autonomous-waf` |
   | Workflow name | `package.yml` |
   | Environment name | `pypi` |

   There is no password or key to store. PyPI trusts this one workflow in this one repository.
3. On GitHub, make a second environment, `ghcr`, with yourself as the required reviewer. It guards the container. Without a reviewer, GitHub publishes it without asking.

## Every release

1. Change `__version__` in `awaf/__init__.py`. In `CHANGELOG.md`, move the lines under "Not released yet" to a new heading such as `## 0.3.0, 2027-01-10`.
2. Check that they agree. This prints the release notes, or says what is wrong:

   ```
   python tools/release.py v0.3.0
   ```

   Before the first release it also stops at each page that still says there is no release or nothing on PyPI. Correct that sentence and run it again.
3. Commit, push, and wait until the tests on `main` are green.
4. Push the tag:

   ```
   git tag v0.3.0
   git push origin v0.3.0
   ```
5. On GitHub, open the run of the package workflow and approve the `pypi` step. Open the run of the container workflow and approve the `ghcr` step.
6. Only after the first release: on GitHub, open the package `autonomous-waf`, Package settings, and make it public. This can't be undone.

## Check that it worked

```
uvx autonomous-waf==0.3.0 demo
gh release download v0.3.0 --pattern "*.whl"
gh attestation verify autonomous_waf-0.3.0-py3-none-any.whl --repo ishankbahl/autonomous-waf
gh attestation verify oci://ghcr.io/ishankbahl/autonomous-waf:0.3.0 --repo ishankbahl/autonomous-waf --signer-workflow ishankbahl/autonomous-waf/.github/workflows/container.yml
```

## Undo it

A file on PyPI can't be replaced, and a version number can't be used twice.

- **A bad release:** on PyPI, open the release and choose Yank. `pip` and `uv` then skip it unless somebody asks for exactly that version. Fix the problem and release the next number.
- **A tag pushed by mistake, not approved yet:** reject the `pypi` and `ghcr` steps, then `git push origin :refs/tags/v0.3.0` and `git tag -d v0.3.0`.
- **A bad container:** delete that version on the package's page on GitHub, and release the next number. GitHub can restore it for 30 days, and doesn't delete a version with more than 5,000 downloads.
- **The GitHub release page:** `gh release delete v0.3.0`. This doesn't touch PyPI.

## A new name

`python tools/rename.py <name>` changes the name everywhere: the package, the command, the folders and the texts. Do it before the first PyPI release, because afterwards people have to install the new package themselves.
