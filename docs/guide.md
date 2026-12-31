# Guide

- [First use, step by step](#first-use-step-by-step)
- [Reading the result](#reading-the-result)
- [Which profile?](#which-profile)
- [Daily work once main is protected](#daily-work-once-main-is-protected)
- [Each protection](#each-protection)
- [Require your tests to pass](#require-your-tests-to-pass)
- [Require signed commits](#require-signed-commits)
- [NIST references](#nist-references)
- [Undo](#undo)
- [Troubleshooting](#troubleshooting)

`ghprotect` stands for the installed command. From a clone, type `python3 ghprotect.py` instead.

## First use, step by step

1. `ghprotect doctor` checks Python, `gh` and your sign-in, and says how to fix what is wrong.
2. `ghprotect` opens the menu. Choose **2** to see all your repositories. Nothing is changed.
3. Choose **3** and pick a repository that matters little, to get used to it.
4. Pick a profile, read the list of changes, then type `y`. Anything else means no.
5. Choose **1** to check the repository again.

## Reading the result

| Mark | State | Meaning |
|---|---|---|
| `✓` | protected | GitHub confirms it is on |
| `!` | missing | It is off. Choice 3 can turn it on |
| `·` | not available | GitHub does not offer it for this repository. **It is not protected** |
| `i` | not checked | The answer did not come. Do not count on it |

"For you to judge" lists who and what can get in. Every collaborator, deploy key and webhook needs a reason to be there. A deploy key marked `WRITE` can push code.

## Which profile?

| | `code` | `notes` |
|---|---|---|
| For | Apps, tools, sites, anything other people install | Notes, personal documents |
| Change `main` | Through a pull request, which you can merge yourself | Direct push |
| Erase or rewrite `main` | Refused | Refused |
| CodeQL | On, if the language is supported | Not used |

The first time, the default is `code`. Later, ghprotect keeps the choice already in place. It never relaxes a rule: to go from `code` to `notes`, undo the first change, then apply `notes`.

**Before choosing `code`**, look for scripts, agents or workflows that push directly to `main`: they will be refused.

## Daily work once main is protected

With the `code` profile:

```sh
git switch -c my-change
git commit -am "Describe the change"
git push -u origin my-change
gh pr create --fill
gh pr merge --squash --delete-branch
```

If you push to `main` out of habit, GitHub answers with a rule violation and nothing is lost. Move your commits to a branch:

```sh
git switch -c my-change
git push -u origin my-change
```

## Each protection

### Main branch
A [ruleset](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets) named `protect-main` on the default branch, whatever its name.

- **No deletion, no force push**: the history cannot be erased or rewritten.
- **Pull request required**, with **0 approvals**, in the `code` profile. GitHub does not let you approve your own pull request: asking for 1 would lock out someone who works alone. Raise it on GitHub when a second person joins; ghprotect will keep your value.
- **Linear history**: squash or rebase, no merge commit.
- **Conversations resolved** before merging.
- **Nobody is exempt.** An exception for you would also be one for anything that uses your account.

Signed commits are [an option](#require-signed-commits).

### Version tags
A ruleset named `protect-tags` on tags that start with `v`. You can create `v1.2.0`, but no longer move or delete it: people who install that version keep getting the same code. A wrong release is followed by `v1.2.1`.

### Immutable releases
Once published, a release keeps the same files and the same tag, and GitHub adds a signed record that anyone can check with `gh release verify v1.2.0`. See [GitHub's page](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases).

- Only new releases are concerned. Those published while it is on stay locked, **even after an undo**.
- Files cannot be added after publishing. A release script must create a draft, add the files, then publish.

### Secret scanning and push protection
GitHub looks for known formats of keys and tokens, and refuses the push that contains one. It does not recognise every secret. If one was already published, **revoke it first**: turning this on does not make it safe again.

### CodeQL
GitHub's code analysis, with its default setup. If the repository already runs CodeQL in its own workflow, that one is kept. The setup takes a few minutes, so the first check after it may still say it is missing.

### Private vulnerability reports
A "Report a vulnerability" button. Only the repository's administrators and security managers read the reports.

### Security policy
A `SECURITY.md` file at the root, in `.github/` or in `docs/`, or in your account's public `.github` repository. ghprotect looks for the file, not at what it says. A short one is enough: which versions are supported, and where to report privately.

### Dependabot
Alerts for dependencies with known vulnerabilities, and pull requests that fix them.

### Read-only Actions token
Workflows receive a token that cannot write, and cannot approve pull requests. One that needs to write, for example to publish a release, must say so:

```yaml
permissions:
  contents: write
```

### Approval of outsiders' runs
A pull request from someone outside the project does not start your workflows until you click "Approve". Read the change first, above all in `.github/`.

### Actions pinned to a commit
`uses: someone/action@v4` follows a tag that its owner, or whoever steals the account, can move to other code. Name the commit instead, and keep the version as a comment:

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
```

To find the commit of a version:

```sh
gh api repos/actions/checkout/commits/v7.0.1 --jq .sha
```

Dependabot can update these lines for you: add a [`dependabot.yml`](https://docs.github.com/en/code-security/dependabot/working-with-dependabot/keeping-your-actions-up-to-date-with-dependabot) for `github-actions`. ghprotect reads the files in `.github/workflows/`, not the actions that those actions use.

## Require your tests to pass

```sh
ghprotect run protect alex/hello --check "test (3.13)" --dry-run
```

Use the exact name shown at the bottom of a recent pull request. A name that never reports blocks every merge.

After a first successful CodeQL run, `--require-codeql` also blocks high and critical alerts.

## Require signed commits

```sh
ghprotect run protect alex/hello --require-signed --dry-run
```

In the menu, it is profile choice **3**. It proves which key made each commit, so every person, tool and agent needs a signing key registered on GitHub: [set it up first](https://docs.github.com/en/authentication/managing-commit-signature-verification). Unsigned commits in a pull request can block its merge, even a squash.

## NIST references

NIST has no guide for GitHub, but two of its publications apply well. Exports give the closest recommendation next to each check. These links are this project's reading: **they point to a text, they do not prove compliance**.

| Check | Closest recommendation |
|---|---|
| Main branch | SSDF PS.1.1: protect code from unauthorised access |
| Version tags | SSDF PS.3.1: protect each release |
| Immutable releases | SSDF PS.2.1: let users verify a release; PS.3.1 |
| Secret scanning | SP 800-204D COMMIT-REQ-1, DEPLOY-REQ-1: look for secrets in commits and repositories |
| Secret push protection | SP 800-204D COMMIT-REQ-2: enable push protection |
| CodeQL | SSDF PW.7.2: analyse the code; RV.1.2: keep looking for flaws |
| Private vulnerability reports | SSDF RV.1.1: gather reports; RV.1.3 |
| Security policy | SSDF RV.1.3: have a disclosure policy |
| Dependabot alerts | SSDF PW.4.4: check third-party components over time; RV.1.1 |
| Dependabot fixes | SSDF PW.4.1: maintain third-party components |
| Read-only Actions token | SSDF PS.1.1: least privilege, for tools too |
| Approval of outsiders' runs | SP 800-204D PULL-PUSH-REQ-3: approve outside contributors' runs |
| Actions pinned to a commit | SP 800-204D PULL-PUSH-REQ-2: use CI tools whose origin is trusted |
| Signed commits | SSDF PS.1.1; SP 800-204D COMMIT-REQ-2: sign commits |

**A known difference:** SP 800-204D says that a developer cannot approve their own merge. Someone who works alone has nobody else to ask, so ghprotect requires a pull request but no approval. [Requiring your tests](#require-your-tests-to-pass) makes up for part of it.

Sources: [SP 800-218, SSDF 1.1](https://csrc.nist.gov/pubs/sp/800/218/final) and [SP 800-204D](https://csrc.nist.gov/pubs/sp/800/204/d/final).

## Undo

```sh
ghprotect run restore alex/hello --dry-run   # what would come back
ghprotect run restore alex/hello
```

Each run undoes the most recent set of changes. Menu choice **4** lets you pick another one. A ruleset edited on GitHub since then is left as it is, and reported.

## Troubleshooting

| Message or problem | What to do |
|---|---|
| `The GitHub CLI (gh) is not installed` | Install it from [cli.github.com](https://cli.github.com), then `gh auth login` |
| `was not found, or this account cannot see it` | Check the name, and the account with `gh auth status` |
| `You are not an administrator` | Ask the owner. With a fine-grained token, add the "Administration" permission |
| `not checked … HTTP 403` | The token lacks a permission. `gh auth login` in a browser is the simplest fix |
| `timed out` | Try again, or add `--timeout 60` |
| `asks for 1 approval(s): alone, you cannot merge` | An older rule adds up with this one. Read it in Settings → Rules, then set it to 0 or disable it |
| A release script can no longer add files | Make it create a draft, add the files, then publish |
| A workflow can no longer write | Add the `permissions:` it needs, as shown above |
| A pull request waits for a check forever | The name given to `--check` is wrong: correct it in Settings → Rules → `protect-main` |

`--verbose` shows every request sent to GitHub. `ghprotect show log` lists the changes made.

---

An independent project by [johlem.net](https://johlem.net)
