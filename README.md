# ghprotect: check and protect your GitHub repositories

A menu in your terminal that shows which protections your repositories lack, turns them on after asking you, and can undo it. Made for people who maintain their projects alone, with or without AI agents pushing code in their name.

![Demo: the menu opens, all repositories are checked, then one of them goes from 1 to 10 protections after a confirmation](docs/images/demo.gif)

*Version 0.1.0, real program, made-up repositories: GitHub's answers are simulated.*

- **Look before you touch.** Checks only read. Every change is listed in plain words, and nothing happens until you type `y`.
- **There is a way back.** The previous settings are saved before each change. One command restores them.
- **It works for one person.** Changes go through a pull request that you can merge yourself. No approval you could never get.
- **No silent exception.** The rules also apply to you, so also to a script or an agent that uses your account.
- **Honest results.** "Not available" and "not checked" are never shown as protected.

## Quick start

You need Python 3.9 or later and the [GitHub CLI](https://cli.github.com) (`gh`), signed in with `gh auth login`.

```sh
git clone https://github.com/johlem/ghprotect-cli
cd ghprotect-cli
python3 ghprotect.py
```

Expected result: the menu. Start with **1** or **2**: they change nothing.

To have the `ghprotect` command everywhere:

```sh
pipx install git+https://github.com/johlem/ghprotect-cli
```

<details>
<summary>NixOS, without installing anything</summary>

```sh
cd ghprotect-cli
nix shell nixpkgs#gh nixpkgs#python3 -c python3 ghprotect.py
```
</details>

## Screenshots

**Check all your repositories.** One line each, with what is missing.

![Table of four repositories with the number and names of their missing protections](docs/images/check-all.png)

**Protect one.** The full list of changes and their effect on your work, before the question.

![Nine proposed changes to the repository alex/hello, a warning about direct pushes, and the question Apply, with No as the default](docs/images/protect.png)

**Check again.** The answer comes from GitHub, not from what was sent.

![The same repository with ten protections out of ten](docs/images/after.png)

**Change your mind.** The backup brings the previous settings back.

![List of the nine changes about to be undone, and the question Undo, with No as the default](docs/images/undo.png)

## What it protects

| Protection | What it prevents |
|---|---|
| Main branch | Erasing it, rewriting its history, or changing it without a pull request |
| Version tags `v*` | Moving or deleting a version already published |
| Secret scanning and push protection | Publishing a recognised key or token |
| CodeQL | Leaving known vulnerability patterns in the code unnoticed |
| Private vulnerability reports | Security problems reported in public |
| Dependabot alerts and fixes | Using dependencies with known vulnerabilities |
| Read-only Actions token | A workflow changing the repository by default |
| Approval of outsiders' runs | A stranger's pull request running your CI unseen |

It also lists other rulesets, old branch protections, collaborators, deploy keys and webhooks, for you to judge. It never changes those.

**[Read the guide](docs/guide.md)** for each protection, the two profiles, daily work with pull requests, and troubleshooting.

## Commands

Everything in the menu also exists as a command:

```sh
ghprotect run audit alex/hello                     # check one repository
ghprotect run audit --all --output audit.csv       # check them all, save the result
ghprotect run protect alex/hello --dry-run         # show the changes, make none
ghprotect run protect alex/hello                   # show, ask, apply, check again
ghprotect run protect alex/notes --profile notes   # keep direct pushes to main
ghprotect run restore alex/hello                   # undo the last changes
ghprotect export report --output audit.md          # last report: json, csv or md
ghprotect show log                                 # changes made so far
ghprotect doctor                                   # check the installation
```

Exit codes, for scripts: `0` nothing missing, `1` something is missing or failed, `2` wrong usage, `3` something could not be checked.

## Security and privacy

- Requests go to GitHub only, through `gh`. This program never reads or stores your token, and sends nothing anywhere else.
- Backups, the last report and the log stay on your computer, in `~/.local/state/ghprotect/`, readable by you alone.
- Reports name your collaborators and deploy keys. Read them before sharing. For webhooks, only the host is kept: their address often holds a secret.
- No dependency: one Python file you can read before running it.

Found a problem? Please report it privately: see [SECURITY.md](SECURITY.md).

## Limits

- An administrator can always change these settings. Give agents a [fine-grained token](https://github.com/settings/personal-access-tokens) **without the Administration permission**, or they can remove the protection.
- Private repositories: rulesets need GitHub Pro, and secret scanning and CodeQL are paid options. Run the check again right after making a repository public.
- It checks settings, not your code, your workflows' content or your account's sign-in security.
- GitHub.com only, not GitHub Enterprise Server. Tested on Linux; Windows is not tested.
- GitHub Security Lab offers [`gh secure`](https://github.com/GitHubSecurityLab/gh-secure), a GitHub CLI extension with a similar purpose. Try both and keep the one that suits you.

## Contributing

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

[Apache License 2.0](LICENSE) © 2026 Johnny Lemarquis (JOHLEM). See [NOTICE](NOTICE).

---

An independent project by [johlem.net](https://johlem.net)
