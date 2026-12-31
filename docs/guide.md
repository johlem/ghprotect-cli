# Guide

- [First use, step by step](#first-use-step-by-step)
- [Reading the result](#reading-the-result)
- [Which profile?](#which-profile)
- [Daily work once main is protected](#daily-work-once-main-is-protected)
- [Each protection](#each-protection)
- [Require your tests to pass](#require-your-tests-to-pass)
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

Signed commits are not required, because unsigned commits from tools would be refused. If you turn that rule on yourself, it is kept.

### Version tags
A ruleset named `protect-tags` on tags that start with `v`. You can create `v1.2.0`, but no longer move or delete it: people who install that version keep getting the same code. A wrong release is followed by `v1.2.1`.

### Secret scanning and push protection
GitHub looks for known formats of keys and tokens, and refuses the push that contains one. It does not recognise every secret. If one was already published, **revoke it first**: turning this on does not make it safe again.

### CodeQL
GitHub's code analysis, with its default setup. If the repository already runs CodeQL in its own workflow, that one is kept. The setup takes a few minutes, so the first check after it may still say it is missing.

### Private vulnerability reports
A "Report a vulnerability" button that only you can read. Add a `SECURITY.md` that points to it.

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

## Require your tests to pass

```sh
ghprotect run protect alex/hello --check "test (3.13)" --dry-run
```

Use the exact name shown at the bottom of a recent pull request. A name that never reports blocks every merge.

After a first successful CodeQL run, `--require-codeql` also blocks high and critical alerts.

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
| A workflow can no longer write | Add the `permissions:` it needs, as shown above |
| A pull request waits for a check forever | The name given to `--check` is wrong: correct it in Settings → Rules → `protect-main` |

`--verbose` shows every request sent to GitHub. `ghprotect show log` lists the changes made.

---

An independent project by [johlem.net](https://johlem.net)
