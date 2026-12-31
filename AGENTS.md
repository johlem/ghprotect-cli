# Notes for whoever takes over

Design: sable

One file, `ghprotect.py`, standard library only, Python 3.9+. Everything in English.

| Section | Role |
|---|---|
| Terminal | `Screen`: colours, marks, progress on stderr. `clean()` on all text from GitHub |
| GitHub | `GitHub.send`: the only place that runs `gh`. Reads are retried once, writes never |
| Rulesets | Wanted rulesets, and `merge_ruleset`, which only makes existing ones stricter |
| Checks | `Audit`: one method per check, returns `finding(...)`. Reads only |
| Reports | Screen, JSON, CSV, Markdown: all from the same report |
| Actions | `run_audit`, `run_protect`, `run_restore`: used by both the menu and the commands |

Add a protection: write a method in `Audit`, add it to `steps`, give its `fix` both a `do` and an `undo` request, teach `tests/fake_gh.py` the endpoint, test on, off, failure and undo, then describe it in the README and `docs/guide.md`.

Rules that must hold:
- A failed or unexpected answer is `UNKNOWN`, never `OK`.
- No write without confirmation or `--yes`, and the backup is written before the request.
- GitHub leaves `update_allows_fetch_and_merge` out of its answer when it is false (`normal()`).

Test: `python3 -m unittest discover -s tests`. No test may reach GitHub.

Images: made from the real program in `tmux`, with `tests/fake_gh.py` in place of `gh`. Make them again when a screen changes.
