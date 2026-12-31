# Contributing to ghprotect

Thanks for your interest! Bug reports, ideas, documentation fixes and code are all welcome.

## Reporting a bug or suggesting an idea

Open an [issue](https://github.com/johlem/ghprotect-cli/issues). For a bug, say what you did, what you expected
and what happened, with the output of `ghprotect doctor`. Replace private names with made-up ones.

For a security problem, follow [SECURITY.md](SECURITY.md) instead.

## Changing the code

You need Python 3.9 or later. The tests use a stand-in for `gh`: they never reach GitHub.

```sh
git clone https://github.com/johlem/ghprotect-cli && cd ghprotect-cli
python3 -m unittest discover -s tests
```

[AGENTS.md](AGENTS.md) explains how the code is organised. For a large change, open an issue first so we can agree on the direction. Then send a pull request that:

- does one thing, and explains why;
- adds or updates a test when the behaviour changes;
- updates the README, the guide and the images when the usage changes.

## Project principles

- **No dependency.** Python's standard library and `gh`, nothing else.
- **Never claim more than GitHub said.** An answer that did not come is "not checked".
- **Ask before changing, and keep the way back.** Every change has its undo request, saved first.
- **Never relax a rule** that someone set.
- **No real data.** No personal data, secrets or client information in code, tests or examples.

## Licence of contributions

ghprotect is under the [Apache License 2.0](LICENSE). Unless you state otherwise, what you submit is
contributed under the same licence (section 5), and you keep the copyright on your work. Only submit work
that you have the right to share.
