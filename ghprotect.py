#!/usr/bin/env python3
"""ghprotect: check and protect your GitHub repositories, with a way back.

One file, Python 3.9+, no dependency. All network access goes through the
official GitHub CLI (gh): this program never sees or stores a token.
"""
import argparse
import base64
import csv
import difflib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, urlsplit

VERSION = "0.2.1"
TOOL = "ghprotect"
ME = "python3 ghprotect.py" if sys.argv[0].endswith("ghprotect.py") else TOOL  # for the hints: installed or not
OK, GAP, NA, UNKNOWN = "ok", "missing", "not_available", "not_checked"
WORDS = {OK: "protected", GAP: "missing", NA: "not available", UNKNOWN: "not checked"}
REPO_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+")

# The closest NIST recommendation to each check. A pointer for the reader, not proof of compliance.
# SSDF: SP 800-218 version 1.1. The others are requirements of SP 800-204D.
NIST = {
    "protect_main": "SSDF PS.1.1", "protect_tags": "SSDF PS.3.1", "immutable_releases": "SSDF PS.2.1, PS.3.1",
    "secret_scanning": "SP 800-204D COMMIT-REQ-1, DEPLOY-REQ-1", "secret_scanning_push_protection": "SP 800-204D COMMIT-REQ-2",
    "codeql": "SSDF PW.7.2, RV.1.2", "private_reporting": "SSDF RV.1.1, RV.1.3", "security_policy": "SSDF RV.1.3",
    "dependabot_alerts": "SSDF PW.4.4, RV.1.1", "dependabot_fixes": "SSDF PW.4.1",
    "actions_token": "SSDF PS.1.1", "actions_forks": "SP 800-204D PULL-PUSH-REQ-3",
    "pinned_actions": "SP 800-204D PULL-PUSH-REQ-2", "signed_commits": "SSDF PS.1.1; SP 800-204D COMMIT-REQ-2",
    "collaborators": "SSDF PS.1.1", "deploy_keys": "SSDF PS.1.1",
}


class Problem(Exception):
    """An error to show the user, with an optional fix and an exit code."""

    def __init__(self, message, fix=None, code=1):
        super().__init__(message)
        self.fix, self.code = fix, code


# --- Terminal -----------------------------------------------------------------

def clean(value):
    """Drop control and direction characters from text that comes from outside."""
    return "".join(c for c in str(value) if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp"))


class Screen:
    CODES = {"good": ("38;2;163;196;163", "32"), "warn": ("38;2;214;182;126", "33"),
             "bad": ("38;2;224;160;160", "31"), "info": ("38;2;166;189;212", "34"),
             "dim": ("38;2;168;168;165", "90"), "bold": ("1", "1")}
    MARKS = {"good": ("✓", "[ok]"), "warn": ("!", "[!]"), "bad": ("✗", "[x]"),
             "info": ("i", "[i]"), "dim": ("·", "[-]"), "run": ("▶", "[>]")}

    def __init__(self):
        self.mode, self.quiet, self.verbose = "auto", False, False

    def colored(self, stream):
        if self.mode != "auto":
            return self.mode == "always"
        return stream.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"

    def paint(self, kind, text, stream=None):
        if not self.colored(stream or sys.stdout):
            return text
        full = os.environ.get("COLORTERM") in ("truecolor", "24bit")
        return f"\x1b[{self.CODES[kind][0 if full else 1]}m{text}\x1b[0m"

    def mark(self, kind, stream=None):
        stream = stream or sys.stdout
        utf8 = (stream.encoding or "").lower().replace("-", "") == "utf8"
        return self.paint("good" if kind == "run" else kind, self.MARKS[kind][0 if utf8 else 1], stream)

    def out(self, text=""):
        if not self.quiet:
            print(text)

    def note(self, kind, text):
        if not self.quiet or kind == "bad":
            print(f"{self.mark(kind, sys.stderr)} {text}", file=sys.stderr)

    def progress(self, done, total, item):
        if self.quiet or not sys.stderr.isatty():
            return
        utf8 = (sys.stderr.encoding or "").lower().replace("-", "") == "utf8"
        full, empty = ("█", "░") if utf8 else ("#", "-")
        filled = 12 * done // max(total, 1)
        room = max(shutil.get_terminal_size().columns - 36, 10)
        sys.stderr.write(f"\r\x1b[2K{self.mark('run', sys.stderr)} [{full * filled}{empty * (12 - filled)}] "
                         f"{done}/{total}  {100 * done // max(total, 1)}%  {item[:room]}")
        sys.stderr.flush()

    def clear(self):
        """A fresh page for each step of the menu."""
        if os.environ.get("TERM") != "dumb":
            sys.stdout.write("\x1b[H\x1b[2J")
            sys.stdout.flush()

    def end_progress(self):
        if not self.quiet and sys.stderr.isatty():
            sys.stderr.write("\r\x1b[2K")
            sys.stderr.flush()


SCREEN = Screen()
KIND = {OK: "good", GAP: "warn", NA: "dim", UNKNOWN: "info"}


# --- Files --------------------------------------------------------------------

def state_dir():
    path = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state") / TOOL
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def write_file(path, text):
    """Write to a temporary file, then rename: never a half-written file."""
    path = Path(path)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        os.replace(temp, path)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise


def now():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def log(action, repo, detail, result):
    path = state_dir() / "log.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()[-999:] if path.exists() else []
    lines.append(json.dumps({"time": now(), "action": action, "repo": repo, "detail": detail, "result": result}))
    write_file(path, "\n".join(lines) + "\n")


# --- GitHub, through gh -------------------------------------------------------

class Answer:
    def __init__(self, code, data=None, error=""):
        self.code, self.data, self.error = code, data, error
        self.ok = code == 200


class GitHub:
    def __init__(self, timeout=20):
        self.timeout = timeout

    def send(self, method, path, body=None, pages=False):
        command = ["gh", "api", "--hostname", "github.com", "-X", method, path]
        if pages:
            command += ["--paginate", "--slurp"]
        if body is not None:
            command += ["--input", "-"]
        if SCREEN.verbose:
            print(f"  {method} {path}" + (f" {json.dumps(body)}" if body is not None else ""), file=sys.stderr)
        try:
            done = subprocess.run(command, input=None if body is None else json.dumps(body),
                                  stdin=subprocess.DEVNULL if body is None else None,
                                  capture_output=True, text=True, encoding="utf-8", timeout=self.timeout)
        except FileNotFoundError:
            raise Problem("The GitHub CLI (gh) is not installed", "see https://cli.github.com", 2)
        except subprocess.TimeoutExpired:
            return Answer(0, error=f"timed out ({self.timeout} s)")
        if done.returncode == 0:
            try:
                data = json.loads(done.stdout) if done.stdout.strip() else None
            except ValueError:
                return Answer(0, error="unreadable answer")
            return Answer(200, [x for page in data for x in page] if pages and data else data)
        error = clean(done.stderr.strip().replace("\n", " "))[:200]
        code = re.search(r"HTTP (\d{3})", error)
        return Answer(int(code[1]) if code else 0, error=error or "no answer from gh")

    def get(self, path, pages=False):
        answer = self.send("GET", path, pages=pages)
        if answer.code == 0 or answer.code >= 500:  # one retry, reading only
            time.sleep(0.5)
            answer = self.send("GET", path, pages=pages)
        return answer

    def account(self):
        answer = self.get("user")
        if not answer.ok:
            raise Problem(f"Cannot sign in to GitHub: {answer.error}", "gh auth login")
        return clean(answer.data["login"])

    def repositories(self):
        answer = self.get("user/repos?affiliation=owner&per_page=100", pages=True)
        if not answer.ok:
            raise Problem(f"Cannot list your repositories: {answer.error}")
        return sorted(answer.data or [], key=lambda r: (r["visibility"] != "public", r["full_name"].lower()))


# --- Rulesets -----------------------------------------------------------------

RULE_NAMES = {"deletion": "no deletion", "non_fast_forward": "no force push",
              "required_linear_history": "linear history", "pull_request": "pull request required",
              "update": "no change once published", "required_status_checks": "CI checks must pass",
              "code_scanning": "no serious CodeQL alert", "required_signatures": "signed commits"}
SETTINGS = ("name", "target", "enforcement", "bypass_actors", "conditions", "rules")


def ruleset(name, target, include, rules):
    return {"name": name, "target": target, "enforcement": "active", "bypass_actors": [],
            "conditions": {"ref_name": {"include": [include], "exclude": []}}, "rules": rules}


def main_ruleset(profile, checks=(), codeql=False, signed=False):
    rules = [{"type": "deletion"}, {"type": "non_fast_forward"}]
    if signed:
        rules.append({"type": "required_signatures"})
    if profile == "code":
        rules += [{"type": "required_linear_history"},
                  {"type": "pull_request", "parameters": {
                      "allowed_merge_methods": ["squash", "rebase"], "required_approving_review_count": 0,
                      "dismiss_stale_reviews_on_push": True, "require_code_owner_review": False,
                      "require_last_push_approval": False, "required_review_thread_resolution": True}}]
        if checks:
            rules.append({"type": "required_status_checks", "parameters": {
                "strict_required_status_checks_policy": True,
                "required_status_checks": [{"context": c} for c in checks]}})
        if codeql:
            rules.append({"type": "code_scanning", "parameters": {"code_scanning_tools": [
                {"tool": "CodeQL", "alerts_threshold": "errors", "security_alerts_threshold": "high_or_higher"}]}})
    return ruleset("protect-main", "branch", "~DEFAULT_BRANCH", rules)


def tag_ruleset():
    return ruleset("protect-tags", "tag", "refs/tags/v*", [
        {"type": "deletion"}, {"type": "non_fast_forward"},
        {"type": "update", "parameters": {"update_allows_fetch_and_merge": False}}])


def normal(rule):
    """GitHub leaves update_allows_fetch_and_merge out of its answer when it is false."""
    rule = json.loads(json.dumps(rule))
    if rule["type"] == "update":
        rule.setdefault("parameters", {}).setdefault("update_allows_fetch_and_merge", False)
    return rule


def stricter(have, want):
    """The existing rule, made at least as strict as the wanted one."""
    rule = normal(have)
    old, new = rule.setdefault("parameters", {}), want.get("parameters", {})
    if rule["type"] == "pull_request":
        for key, value in new.items():
            if isinstance(value, bool):
                old[key] = bool(old.get(key)) or value
        old["required_approving_review_count"] = max(old.get("required_approving_review_count") or 0,
                                                     new["required_approving_review_count"])
        allowed = new["allowed_merge_methods"]
        old["allowed_merge_methods"] = [m for m in old.get("allowed_merge_methods") or allowed if m in allowed] or allowed
    elif rule["type"] == "required_status_checks":
        known = old.setdefault("required_status_checks", [])
        known += [c for c in new["required_status_checks"] if c["context"] not in [k["context"] for k in known]]
        old["strict_required_status_checks_policy"] = True
    elif rule["type"] == "code_scanning":
        known = old.setdefault("code_scanning_tools", [])
        known += [t for t in new["code_scanning_tools"] if t["tool"] not in [k["tool"] for k in known]]
    elif rule["type"] == "update":
        old["update_allows_fetch_and_merge"] = False
    if not old:
        del rule["parameters"]
    return rule


def merge_ruleset(have, want):
    """What to send, and the changes in plain words. No existing rule is ever dropped or relaxed."""
    changes, rules, wanted = [], [], {r["type"]: r for r in want["rules"]}
    for rule in have["rules"]:
        before = normal(rule)
        after = stricter(rule, wanted.pop(rule["type"])) if rule["type"] in wanted else before
        if {"parameters": {}, **after} != {"parameters": {}, **before}:
            changes.append(f"stricter: {RULE_NAMES.get(rule['type'], clean(rule['type']))}")
        rules.append(after)
    for rule in wanted.values():
        changes.append(f"add: {RULE_NAMES[rule['type']]}")
        rules.append(rule)
    if have.get("enforcement") != "active":
        changes.append("turn it on")
    if have.get("bypass_actors"):
        changes.append(f"remove {len(have['bypass_actors'])} bypass")
    reference = (have.get("conditions") or {}).get("ref_name") or {}
    if reference != want["conditions"]["ref_name"]:
        changes.append(f"target {want['conditions']['ref_name']['include'][0]}")
    if have.get("target") != want["target"]:
        raise Problem(f"The ruleset {want['name']} already exists with another target ({clean(have.get('target'))})",
                      "rename it on GitHub, then try again")
    return {**want, "rules": rules}, changes


# --- Checks -------------------------------------------------------------------

def finding(key, label, state, detail="", fix=None):
    """fix: request that closes the gap, plus the request that undoes it."""
    return {"id": key, "label": label, "state": state, "detail": detail, "nist": NIST.get(key, ""), "fix": fix}


def request(method, path, body=None):
    return {"method": method, "path": path, "body": body}


class Audit:
    """Reads the settings of one repository. Never changes anything."""

    def __init__(self, github, repo, profile="auto", checks=(), codeql=False, signed=False):
        self.gh, self.wanted = github, (checks, codeql, signed)
        answer = github.get(f"repos/{repo}")
        if answer.code == 404:
            raise Problem(f"{repo} was not found, or this account cannot see it", f"{ME} doctor")
        if not answer.ok:
            raise Problem(f"Cannot read {repo}: {answer.error}")
        self.info = answer.data
        self.repo = answer.data["full_name"]
        self.base = f"repos/{self.repo}"
        self.public = self.info["visibility"] == "public"
        if self.info.get("archived"):
            raise Problem(f"{self.repo} is archived: its settings cannot be changed")
        if not (self.info.get("permissions") or {}).get("admin"):
            raise Problem(f"You are not an administrator of {self.repo}")
        self.rulesets = self.read_rulesets()
        existing = self.rulesets.data.get("protect-main") if self.rulesets.ok else None
        if profile == "auto":  # keep the choice made earlier, visible in the ruleset itself
            types = [r["type"] for r in existing["rules"]] if existing else ["pull_request"]
            profile = "code" if "pull_request" in types else "notes"
        self.profile = profile
        if profile == "notes" and (checks or codeql):
            raise Problem("--check and --require-codeql need the code profile", "add --profile code", 2)

    def read_rulesets(self):
        answer = self.gh.get(f"{self.base}/rulesets?includes_parents=false&per_page=100", pages=True)
        if not answer.ok:
            return answer
        found = {}
        for item in answer.data or []:
            detail = self.gh.get(f"{self.base}/rulesets/{int(item['id'])}")
            if not detail.ok:
                return detail
            found.setdefault(detail.data["name"], detail.data)
        return Answer(200, found)

    def run(self):
        steps = [lambda: self.ruleset("protect_main", "Main branch", main_ruleset(self.profile, *self.wanted)),
                 lambda: self.ruleset("protect_tags", "Version tags (v*)", tag_ruleset()),
                 lambda: self.secrets("secret_scanning", "Secret scanning"),
                 lambda: self.secrets("secret_scanning_push_protection", "Secret push protection"),
                 self.code_scanning, self.reporting, self.policy, self.alerts, self.fixes,
                 self.releases, self.token, self.forks, self.pinned]
        reviews = [self.signed, self.other_rulesets, self.legacy, self.collaborators, self.keys, self.hooks]
        with ThreadPoolExecutor(4) as pool:
            results = [pool.submit(step) for step in steps + reviews]
            results = [r.result() for r in results]
        return {"repository": self.repo, "visibility": self.info["visibility"],
                "default_branch": clean(self.info["default_branch"]), "profile": self.profile,
                "findings": results[:len(steps)], "review": results[len(steps):]}

    def ruleset(self, key, label, want):
        name = want["name"]
        if not self.rulesets.ok:
            if self.rulesets.code == 403 and "upgrade" in self.rulesets.error.lower():
                return finding(key, label, NA, "private repository: needs GitHub Pro")
            return finding(key, label, UNKNOWN, self.rulesets.error)
        have = self.rulesets.data.get(name)
        if not have:
            rules = ", ".join(RULE_NAMES[r["type"]] for r in want["rules"])
            return finding(key, label, GAP, rules, {
                "text": f"create ruleset {name}: {rules}", "do": request("POST", f"{self.base}/rulesets", want)})
        new, changes = merge_ruleset(have, want)
        if not changes:
            return finding(key, label, OK, ", ".join(RULE_NAMES.get(r["type"], clean(r["type"])) for r in have["rules"]))
        path = f"{self.base}/rulesets/{int(have['id'])}"
        return finding(key, label, GAP, "; ".join(changes), {
            "text": f"update ruleset {name}: {'; '.join(changes)}", "do": request("PUT", path, new),
            "undo": request("PUT", path, {k: have[k] for k in SETTINGS if k in have})})

    def secrets(self, key, label):
        state = ((self.info.get("security_and_analysis") or {}).get(key) or {}).get("status")
        if state == "enabled":
            return finding(key, label, OK)
        if not self.public:
            return finding(key, label, NA, "private repository: paid GitHub option")
        if state != "disabled":
            return finding(key, label, UNKNOWN, "not returned by GitHub")
        body = lambda status: {"security_and_analysis": {key: {"status": status}}}
        return finding(key, label, GAP, "off", {
            "text": f"turn on {label.lower()}", "do": request("PATCH", self.base, body("enabled")),
            "undo": request("PATCH", self.base, body("disabled"))})

    def code_scanning(self):
        key, label, path = "codeql", "CodeQL code scanning", f"{self.base}/code-scanning/default-setup"
        if self.profile == "notes":
            return finding(key, label, NA, "notes profile: no code to scan")
        answer = self.gh.get(path)
        if not answer.ok:
            if not self.public and answer.code in (403, 404):
                return finding(key, label, NA, "private repository: paid GitHub option")
            return finding(key, label, UNKNOWN, answer.error)
        languages = ", ".join(clean(x) for x in answer.data.get("languages") or [])
        if answer.data.get("state") == "configured":
            return finding(key, label, OK, languages)
        past = self.gh.get(f"{self.base}/code-scanning/analyses?tool_name=CodeQL&per_page=1")
        if past.ok and past.data:
            return finding(key, label, OK, "the repository's own workflow")
        if not languages:
            return finding(key, label, NA, "no supported language found")
        return finding(key, label, GAP, f"off ({languages})", {
            "text": f"turn on CodeQL default setup ({languages})", "do": request("PATCH", path, {"state": "configured"}),
            "undo": request("PATCH", path, {"state": "not-configured"})})

    def switch(self, key, label, name, public_only=False):
        """Settings that are read with GET, turned on with PUT and off with DELETE."""
        path = f"{self.base}/{name}"
        if public_only and not self.public:
            return finding(key, label, NA, "public repositories only")
        answer = self.gh.get(path)
        if answer.ok and (answer.data is None or answer.data.get("enabled")):
            return finding(key, label, OK)
        if answer.ok or (answer.code == 404 and not public_only):
            return finding(key, label, GAP, "off", {
                "text": f"turn on {label if label.startswith('Dependabot') else label[0].lower() + label[1:]}", "do": request("PUT", path), "undo": request("DELETE", path)})
        return finding(key, label, UNKNOWN, answer.error)

    def reporting(self):
        return self.switch("private_reporting", "Private vulnerability reports", "private-vulnerability-reporting", True)

    def alerts(self):
        return self.switch("dependabot_alerts", "Dependabot alerts", "vulnerability-alerts")

    def fixes(self):
        return self.switch("dependabot_fixes", "Dependabot security fixes", "automated-security-fixes")

    def token(self):
        key, label, path = "actions_token", "Read-only Actions token", f"{self.base}/actions/permissions/workflow"
        answer = self.gh.get(path)
        if not answer.ok:
            return finding(key, label, UNKNOWN, answer.error)
        old = {k: answer.data.get(k) for k in ("default_workflow_permissions", "can_approve_pull_request_reviews")}
        want = {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False}
        if old == want:
            return finding(key, label, OK)
        return finding(key, label, GAP, "workflows can write or approve by default", {
            "text": "make the default Actions token read-only, unable to approve", "do": request("PUT", path, want),
            "undo": request("PUT", path, old)})

    def forks(self):
        key, label = "actions_forks", "Approval of outsiders' runs"
        path = f"{self.base}/actions/permissions/fork-pr-contributor-approval"
        if not self.public:
            return finding(key, label, NA, "public repositories only")
        answer = self.gh.get(path)
        if not answer.ok:
            return finding(key, label, UNKNOWN, answer.error)
        old = answer.data.get("approval_policy")
        if old == "all_external_contributors":
            return finding(key, label, OK)
        return finding(key, label, GAP, "some outsiders can run your CI without approval", {
            "text": "ask for approval before any outsider's Actions run",
            "do": request("PUT", path, {"approval_policy": "all_external_contributors"}),
            "undo": request("PUT", path, {"approval_policy": old})})

    def releases(self):
        found = self.switch("immutable_releases", "Immutable releases", "immutable-releases")
        if found["fix"]:
            found["fix"]["text"] = "make new releases immutable: files and tag locked once published"
        return found

    def folder(self, path, base=None):
        """Files of a folder, by lowercase name. A folder that does not exist is empty."""
        answer = self.gh.get(f"{base or self.base}/contents/{path}")
        if answer.code == 404:
            return {}
        if not answer.ok or not isinstance(answer.data, list):
            raise Problem(answer.error or f"cannot list {path or 'the files'}")
        return {x["name"].lower(): x["name"] for x in answer.data if x["type"] == "file"}

    def policy(self):
        key, label = "security_policy", "Security policy"
        if not self.public:
            return finding(key, label, NA, "public repositories only")
        try:
            for place in ("", ".github", "docs"):
                if "security.md" in self.folder(place):
                    return finding(key, label, OK, f"{place}/SECURITY.md".lstrip("/"))
            shared = f"repos/{self.repo.split('/')[0]}/.github"  # default files of the account
            for place in ("", ".github", "docs"):
                if "security.md" in self.folder(place, shared):
                    return finding(key, label, OK, "from the account's .github repository")
        except Problem as problem:
            return finding(key, label, UNKNOWN, str(problem))
        return finding(key, label, GAP, "by hand: add a SECURITY.md that says how to report a flaw")

    def pinned(self):
        """Actions of others must be named by commit: a tag can be moved to other code."""
        key, label, loose, total = "pinned_actions", "Actions pinned to a commit", set(), 0
        try:
            for low, name in self.folder(".github/workflows").items():
                if not low.endswith((".yml", ".yaml")):
                    continue
                answer = self.gh.get(f"{self.base}/contents/.github/workflows/{quote(name, safe='')}")
                if not answer.ok or answer.data.get("encoding") != "base64":
                    raise Problem(answer.error or f"cannot read {clean(name)}")
                for used in actions_used(base64.b64decode(answer.data["content"]).decode("utf-8", "replace")):
                    total += 1
                    if not re.search(r"@([0-9a-f]{40}|sha256:[0-9a-f]{64})$", used):
                        loose.add(clean(used))
        except Problem as problem:
            return finding(key, label, UNKNOWN, str(problem))
        if loose:
            return finding(key, label, GAP, f"by hand: {', '.join(sorted(loose))}")
        return finding(key, label, OK, f"{total} pinned" if total else "no outside action used")

    # Listed for the user to judge; never changed.
    def review(self, key, label, answer, lines, warning=""):
        state = OK if answer.ok else UNKNOWN
        return {"id": key, "label": label, "state": state, "items": lines if answer.ok else [], "nist": NIST.get(key, ""),
                "detail": warning if answer.ok else answer.error}

    def signed(self):
        if self.rulesets.code == 403 and "upgrade" in self.rulesets.error.lower():
            return self.review("signed_commits", "Signed commits", Answer(200), ["not required"])
        needed = any(r["type"] == "required_signatures" for x in (self.rulesets.data or {}).values()
                     if x["enforcement"] == "active" and x["target"] == "branch" for r in x["rules"])
        return self.review("signed_commits", "Signed commits", self.rulesets, ["required" if needed else "not required"])

    def other_rulesets(self):
        if self.rulesets.code == 403 and "upgrade" in self.rulesets.error.lower():
            return self.review("other_rulesets", "Other rulesets", Answer(200), [])
        items, approvals = [], 0
        for name, item in (self.rulesets.data or {}).items():
            if name in ("protect-main", "protect-tags"):
                continue
            items.append(f"{clean(name)} ({clean(item['target'])}, {clean(item['enforcement'])})")
            if item["enforcement"] == "active":
                for rule in item["rules"]:
                    if rule["type"] == "pull_request":
                        approvals = max(approvals, rule["parameters"].get("required_approving_review_count") or 0)
        warning = "they add up, the strictest rule wins" if items else ""
        if approvals:
            warning = f"asks for {approvals} approval(s): alone, you cannot merge your own pull requests"
        return self.review("other_rulesets", "Other rulesets", self.rulesets, items, warning)

    def legacy(self):
        branch = quote(self.info["default_branch"], safe="")
        answer = self.gh.get(f"{self.base}/branches/{branch}/protection")
        if answer.code == 404 or (answer.code == 403 and "upgrade" in answer.error.lower()):
            return self.review("legacy_protection", "Old branch protection", Answer(200), [])
        needed = ((answer.data or {}).get("required_pull_request_reviews") or {}).get("required_approving_review_count")
        warning = f"asks for {needed} approval(s): alone, you cannot merge your own pull requests" if needed else ""
        return self.review("legacy_protection", "Old branch protection", answer, ["on"], warning)

    def collaborators(self):
        answer = self.gh.get(f"{self.base}/collaborators?per_page=100", pages=True)
        return self.review("collaborators", "Collaborators", answer,
                           [f"{clean(x['login'])} ({clean(x['role_name'])})" for x in answer.data or []])

    def keys(self):
        answer = self.gh.get(f"{self.base}/keys?per_page=100", pages=True)
        items = [f"{clean(x['title'])} ({'read' if x['read_only'] else 'WRITE'})" for x in answer.data or []]
        return self.review("deploy_keys", "Deploy keys", answer, items)

    def hooks(self):
        answer = self.gh.get(f"{self.base}/hooks?per_page=100", pages=True)
        # Host only: the path of a webhook often holds a secret.
        items = [clean(urlsplit((x.get("config") or {}).get("url") or "").hostname or "?") for x in answer.data or []]
        return self.review("webhooks", "Webhooks", answer, items)


def actions_used(text):
    """Outside actions, reusable workflows and images named in a workflow file."""
    lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    found = re.findall(r"""(?:^|[\s{,])["']?uses["']?\s*:\s*["']?([^\s"'#,}]+)""", "\n".join(lines))
    return [x for x in found if not x.startswith("./")]


# --- Reports ------------------------------------------------------------------

def count(entry, state):
    return sum(f["state"] == state for f in entry["findings"] + entry["review"])


def make_report(account, entries, errors, complete=True):
    strip = lambda f: {k: v for k, v in f.items() if k != "fix"}
    return {"tool": TOOL, "version": VERSION, "time": now(), "account": account, "complete": complete and not errors,
            "repositories": [{**e, "findings": [strip(f) for f in e["findings"]]} for e in entries], "errors": errors}


def save_report(report):
    write_file(state_dir() / "last-report.json", json.dumps(report, indent=2, ensure_ascii=False) + "\n")


def last_report():
    try:
        return json.loads((state_dir() / "last-report.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise Problem("There is no report yet", f"{ME} run audit OWNER/REPO")
    except ValueError:
        raise Problem("The last report cannot be read", "run a new check")


def show_entry(entry):
    SCREEN.out(SCREEN.paint("bold", entry["repository"]) + SCREEN.paint(
        "dim", f"  {entry['visibility']}, branch {entry['default_branch']}, profile {entry['profile']}"))
    SCREEN.out()
    width = shutil.get_terminal_size().columns if sys.stdout.isatty() else 10 ** 6
    for item in entry["findings"]:
        room = max(width - 50, 20)
        detail = item["detail"] if len(item["detail"]) <= room else item["detail"][:room - 1] + "…"
        SCREEN.out(f"  {SCREEN.mark(KIND[item['state']])} {item['label']:<30} {WORDS[item['state']]:<14} "
                   f"{SCREEN.paint('dim', detail)}".rstrip())
    SCREEN.out("\n" + SCREEN.paint("bold", "  For you to judge"))
    for item in entry["review"]:
        kind = "info" if item["state"] == UNKNOWN else "warn" if item["detail"] else "dim"
        text = "not checked" if item["state"] == UNKNOWN else ", ".join(item["items"]) or "none"
        SCREEN.out(f"  {SCREEN.mark(kind)} {item['label']:<30} {text}")
        if item["detail"]:
            SCREEN.out(f"    {'':<30} {SCREEN.paint(kind, item['detail'])}")
    totals = {s: sum(f["state"] == s for f in entry["findings"]) for s in WORDS}
    parts = [f"{n} {WORDS[s]}" for s, n in totals.items() if n or s == OK]
    SCREEN.out(f"\n{len(entry['findings'])} protections: {', '.join(parts)}")


def show_table(entries, errors):
    width = max([len(e["repository"]) for e in entries] + [len(e["repository"]) for e in errors] + [10])
    for entry in entries:
        missing = [f["label"] for f in entry["findings"] if f["state"] == GAP]
        unchecked = count(entry, UNKNOWN)
        kind = "warn" if missing else "info" if unchecked else "good"
        text = f"{len(missing)} missing: {', '.join(missing)}" if missing else "nothing missing"
        if unchecked:
            text += f"; {unchecked} not checked"
        room = max(shutil.get_terminal_size().columns - width - 16, 24) if sys.stdout.isatty() else len(text)
        text = text if len(text) <= room else text[:room - 1] + "…"
        SCREEN.out(f"  {SCREEN.mark(kind)} {entry['repository']:<{width}}  {entry['visibility']:<8} {text}")
    for item in errors:
        SCREEN.out(f"  {SCREEN.mark('bad')} {item['repository']:<{width}}  {'':<8} {item['error']}")
    todo = sum(count(e, GAP) > 0 for e in entries)
    SCREEN.out(f"\n{len(entries) + len(errors)} repositories: {len(entries) - todo} with nothing missing, "
               f"{todo} to protect, {len(errors)} failed")


def cell(value):
    """Stop a spreadsheet from running text as a formula."""
    value = str(value)
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def rows(report):
    for entry in report["repositories"]:
        for part in ("findings", "review"):
            for item in entry[part]:
                detail = "; ".join(item.get("items", []) + ([item["detail"]] if item["detail"] else []))
                state = "to review" if part == "review" and item["state"] == OK else WORDS[item["state"]]
                yield entry["repository"], entry["visibility"], entry["profile"], item["label"], state, detail, item.get("nist", "")
    for item in report["errors"]:
        yield item["repository"], "", "", "Audit", "failed", item["error"], ""


def render(report, form):
    header = ("Repository", "Visibility", "Profile", "Check", "State", "Detail", "Closest NIST reference")
    if form == "json":
        return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if form == "csv":
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(header)
        writer.writerows([cell(v) for v in row] for row in rows(report))
        return out.getvalue()
    safe = lambda v: re.sub(r"([\\`*_\[\]<>|])", r"\\\1", str(v))
    status = "complete" if report["complete"] else "partial"
    lines = ["# GitHub protection report", "",
             f"{status.capitalize()} report by {TOOL} {report['version']}, {report['time']}, account {safe(report['account'])}.",
             "", "| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(safe(v) for v in row) + " |" for row in rows(report)]
    lines += ["", "SSDF: NIST SP 800-218, version 1.1. References are pointers, not a statement of compliance."]
    return "\n".join(lines) + "\n"


def deliver(report, form, output, force):
    if not form:
        form = Path(output).suffix.lstrip(".").lower() if output and output != "-" else "json"
        if form not in ("json", "csv", "md"):
            raise Problem(f"Unknown file type: {output}", "use a .json, .csv or .md name, or --format", 2)
    text = render(report, form)
    if not output or output == "-":
        sys.stdout.write(text)
        return
    targets = {output: text}
    if form == "csv":
        targets[output + ".meta.json"] = json.dumps(
            {k: report[k] for k in ("tool", "version", "time", "account", "complete")}, indent=2) + "\n"
    if not force:
        for name in targets:
            if os.path.exists(name):
                raise Problem(f"{name} already exists", "choose another name, or add --force", 2)
    try:
        for name, content in targets.items():
            write_file(name, content)
    except OSError as error:
        raise Problem(f"Cannot write {output}: {error.strerror}")
    SCREEN.note("good", f"Saved {output} ({form}, {len(list(rows(report)))} lines). It names your collaborators and keys.")


# --- Actions ------------------------------------------------------------------

def parse_repo(text):
    text = re.sub(r"^(https://)?github\.com/", "", text.strip())
    text = re.sub(r"(\.git)?/?$", "", text)
    if not REPO_RE.fullmatch(text) or text.split("/")[1] in (".", ".."):
        raise Problem(f"Not a repository name: {clean(text)!r}", "write it as OWNER/REPO, for example alex/hello", 2)
    return text


def confirm(question, yes):
    if yes:
        return True
    if not sys.stdin.isatty():
        raise Problem("This changes settings and nobody can answer here", "add --yes to confirm", 2)
    return ask(f"{question} [y/N] ").lower() in ("y", "yes")


def ask(prompt):
    try:
        return input(prompt).strip()
    except EOFError:
        print()
        raise KeyboardInterrupt


def audit_code(entries, errors):
    if errors or any(count(e, GAP) for e in entries):
        return 1
    return 3 if any(count(e, UNKNOWN) for e in entries) else 0


def run_audit(gh, repo=None, profile="auto"):
    """One repository, or all of the account's own when repo is None."""
    account = gh.account()
    if repo:
        SCREEN.progress(0, 1, repo)
        try:
            entries, errors = [Audit(gh, repo, profile).run()], []
        finally:
            SCREEN.end_progress()
    else:
        found = gh.repositories()
        kept = [r["full_name"] for r in found if not r.get("archived") and not r.get("fork")]
        entries, errors = [], []
        SCREEN.note("info", f"{len(kept)} repositories to check, read only; {len(found) - len(kept)} archived or forked left out")
        try:
            for index, name in enumerate(kept):
                SCREEN.progress(index, len(kept), name)
                try:
                    entries.append(Audit(gh, name, profile).run())
                except Problem as problem:
                    errors.append({"repository": name, "error": str(problem)})
        except KeyboardInterrupt:
            save_report(make_report(account, entries, errors, complete=False))
            SCREEN.end_progress()
            SCREEN.note("warn", f"Stopped after {len(entries)} of {len(kept)}. The partial report is kept: {ME} export report")
            raise
        SCREEN.end_progress()
    report = make_report(account, entries, errors)
    save_report(report)
    return report, entries, errors


def run_protect(gh, repo, profile="auto", checks=(), codeql=False, signed=False,
                dry_run=False, yes=False):
    SCREEN.progress(0, 1, repo)
    try:
        audit = Audit(gh, repo, profile, checks, codeql, signed)
        entry = audit.run()
    finally:
        SCREEN.end_progress()
    show_entry(entry)
    fixes = [f for f in entry["findings"] if f["fix"]]
    manual = [f["label"] for f in entry["findings"] if f["state"] == GAP and not f["fix"]]
    if manual:
        SCREEN.out(f"Left for you to do by hand: {', '.join(manual)}")
    if not fixes:
        SCREEN.out("\nNothing to change.")
        return 3 if count(entry, UNKNOWN) else 0
    SCREEN.out("\n" + SCREEN.paint("bold", f"{len(fixes)} change(s) to {audit.repo}"))
    for item in fixes:
        SCREEN.out(f"  + {item['fix']['text']}")
    if audit.profile == "code" and any(f["id"] == "protect_main" for f in fixes):
        SCREEN.out()
        SCREEN.out(f"  {SCREEN.mark('warn')} Direct pushes to {entry['default_branch']} will be refused, for you, your scripts and your agents.")
        SCREEN.out("    You will use a branch and a pull request" + (
            "." if any("cannot merge" in r["detail"] for r in entry["review"]) else ", which you can merge yourself."))
        SCREEN.out("    Prefer direct pushes? Use the notes profile.")
    if any(f["id"] == "immutable_releases" for f in fixes):
        SCREEN.out(f"\n  {SCREEN.mark('warn')} A release script must create a draft, add its files, then publish.")
    if signed and any(f["id"] == "protect_main" for f in fixes):
        SCREEN.out(f"\n  {SCREEN.mark('warn')} Unsigned commits will be refused, from your tools and agents too. Set up signing first.")
    if dry_run:
        SCREEN.out("\nDry run: nothing was changed.")
        return 0
    SCREEN.out()
    if not confirm(f"Apply to {audit.repo}?", yes):
        SCREEN.out("Nothing was changed.")
        return 0

    backup = {"version": 1, "repository": audit.repo, "time": now(), "steps": []}
    path = state_dir() / "backups"
    path.mkdir(exist_ok=True, mode=0o700)
    path = path / f"{datetime.now():%Y%m%d-%H%M%S-%f}-{audit.repo.replace('/', '_')}.json"
    keep = lambda: write_file(path, json.dumps(backup, indent=2) + "\n")
    failed = 0
    for number, item in enumerate(fixes, 1):
        fix = item["fix"]
        step = {"label": item["label"], "text": fix["text"], "undo": fix.get("undo"), "state": "started"}
        backup["steps"].append(step)
        keep()  # before the change, so that a crash still leaves a trace
        SCREEN.progress(number - 1, len(fixes), item["label"])
        answer = gh.send(**fix["do"])
        SCREEN.end_progress()
        if answer.ok:
            if fix["do"]["method"] == "POST":
                step["undo"] = request("DELETE", f"{audit.base}/rulesets/{int(answer.data['id'])}")
            if "/rulesets" in fix["do"]["path"]:  # to notice a later edit before undoing
                stored = gh.get(step["undo"]["path"])
                step["updated_at"] = stored.data.get("updated_at") if stored.ok else None
        failed += not answer.ok
        step["state"] = "done" if answer.ok else "failed"
        keep()
        log("protect", audit.repo, fix["text"], "done" if answer.ok else answer.error)
        SCREEN.out(f"  {SCREEN.mark('good' if answer.ok else 'bad')} {number}/{len(fixes)} {item['label']}"
                   + ("" if answer.ok else f": {answer.error}"))

    SCREEN.out("\nReading the settings again\n")
    after = Audit(gh, audit.repo, audit.profile, checks, codeql, signed).run()
    save_report(make_report(gh.account(), [after], []))
    changed = {f["id"] for f in fixes}
    left = [f for f in after["findings"] if f["id"] in changed and f["state"] != OK]
    SCREEN.out(f"{len(fixes) - failed} applied, {failed} failed; {len(fixes) - len(left)} of {len(fixes)} confirmed by GitHub")
    for item in left:
        SCREEN.out(f"  {SCREEN.mark('warn')} {item['label']}: not confirmed yet"
                   + (", GitHub sets it up in the background: check again in a few minutes" if item["id"] == "codeql" else ""))
    for item in after["review"]:
        if item["state"] == OK and "cannot merge" in item["detail"]:
            SCREEN.out(f"  {SCREEN.mark('warn')} {item['label']}: {item['detail']}")
    SCREEN.out(f"To undo: {ME} run restore {audit.repo}")
    return 1 if failed else 3 if left else 0


def backups(repo=None):
    found = []
    for path in sorted((state_dir() / "backups").glob("*.json"), reverse=True):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data["version"] == 1 and any(s["state"] == "done" for s in data["steps"]):
                if repo is None or data["repository"].lower() == repo.lower():
                    found.append((path, data))
        except (ValueError, KeyError, TypeError, OSError):
            SCREEN.note("warn", f"Unreadable backup skipped: {path}")
    return found


def run_restore(gh, repo, dry_run=False, yes=False, chosen=None):
    chosen = chosen or next(iter(backups(repo)), None)
    if not chosen:
        raise Problem(f"No change made by ghprotect to undo for {repo}")
    path, data = chosen
    base = f"repos/{data['repository']}"
    steps = [s for s in reversed(data["steps"]) if s["state"] == "done"]
    if not REPO_RE.fullmatch(data["repository"]) or any(
            s["undo"]["path"] != base and not s["undo"]["path"].startswith(base + "/") for s in steps):
        raise Problem(f"The backup does not match its repository: {path}")
    SCREEN.out(SCREEN.paint("bold", f"Undo on {data['repository']}") + f", changes of {data['time']}")
    for step in steps:
        SCREEN.out(f"  - {step['text']}")
    SCREEN.out(f"\n  {SCREEN.mark('warn')} This removes protections: the previous settings come back.")
    if dry_run:
        SCREEN.out("\nDry run: nothing was changed.")
        return 0
    SCREEN.out()
    if not confirm(f"Undo {len(steps)} change(s) on {data['repository']}?", yes):
        SCREEN.out("Nothing was changed.")
        return 0
    failed = 0
    for number, step in enumerate(steps, 1):
        undo, result = step["undo"], None
        if "/rulesets/" in undo["path"]:
            current = gh.get(undo["path"])
            if current.code == 404:
                step["state"], result = "undone", "already gone"
            elif not current.ok:
                result = current.error
            elif current.data.get("updated_at") != step.get("updated_at"):
                result = "edited on GitHub since then, left as it is"
        if result is None:
            answer = gh.send(**undo)
            result = "undone" if answer.ok else answer.error
            step["state"] = "undone" if answer.ok else "done"
        good = step["state"] == "undone"
        failed += not good
        write_file(path, json.dumps(data, indent=2) + "\n")
        log("restore", data["repository"], step["text"], result)
        SCREEN.out(f"  {SCREEN.mark('good' if good else 'bad')} {number}/{len(steps)} {step['label']}: {result}")
    SCREEN.out(f"\n{len(steps) - failed} undone, {failed} not undone")
    return 1 if failed else 0


def doctor(gh):
    bad = 0
    good = sys.version_info >= (3, 9)
    SCREEN.out(f"  {SCREEN.mark('good' if good else 'bad')} Python {sys.version.split()[0]}")
    bad += not good
    if not shutil.which("gh"):
        SCREEN.out(f"  {SCREEN.mark('bad')} GitHub CLI not found\n    Fix: install it from https://cli.github.com")
        return 1
    version = subprocess.run(["gh", "--version"], capture_output=True, text=True).stdout.splitlines()
    SCREEN.out(f"  {SCREEN.mark('good')} {clean(version[0]) if version else 'gh'}")
    try:
        SCREEN.out(f"  {SCREEN.mark('good')} Signed in as {gh.account()}")
    except Problem as problem:
        SCREEN.out(f"  {SCREEN.mark('bad')} {problem}\n    Fix: {problem.fix}")
        bad += 1
    SCREEN.out(f"  {SCREEN.mark('info')} Backups, last report and log: {state_dir()}")
    return 1 if bad else 0


def show_log():
    path = state_dir() / "log.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    for line in lines[-50:]:
        item = json.loads(line)
        SCREEN.out(f"{item['time']}  {item['action']:<8} {item['repo']}  {item['detail']}: {item['result']}")
    if not lines:
        SCREEN.out("No change made yet.")
    return 0


# --- Menu ---------------------------------------------------------------------

HELP = """
What it does
  Checks 13 protections of a GitHub repository and turns on the missing ones.
  Two are for you to do by hand: the security policy and the pinned actions.
  Choices 1, 2 and 5 only read. Choices 3 and 4 show the changes and ask first.

Two profiles
  code    main changes only through pull requests. You can merge them alone.
  notes   you push straight to main. Nobody can erase or rewrite its history.

States
  protected       on
  missing         off: choice 3 can turn it on
  not available   GitHub does not offer it for this repository: it is NOT protected
  not checked     the answer did not come: do not count on it
"""


def pick_repo(gh):
    SCREEN.note("info", "Reading your repositories")
    found = [r for r in gh.repositories() if not r.get("archived")]
    if not found:
        SCREEN.out("No repository in this account.")
        return None
    shown = found
    while True:
        SCREEN.out()
        for number, item in enumerate(shown[:20], 1):
            SCREEN.out(f"  {number:>2}  {item['full_name']:<44} {SCREEN.paint('dim', item['visibility'])}")
        if len(shown) > 20:
            SCREEN.out(f"      and {len(shown) - 20} more: type part of a name")
        text = ask("\nNumber, part of a name, or Enter to go back: ")
        if not text:
            return None
        if text.isdigit() and 1 <= int(text) <= min(len(shown), 20):
            return shown[int(text) - 1]["full_name"]
        matches = [r for r in found if text.lower() in r["full_name"].lower()]
        if len(matches) == 1:
            return matches[0]["full_name"]
        if matches:
            shown = matches
        else:
            SCREEN.out(f"No repository matches {clean(text)!r}.")


def pick_profile():
    SCREEN.out("How do you change this repository?\n\n"
               "  1  Pull requests    apps, tools, sites         (profile code)\n"
               "  2  Direct pushes    notes, personal documents  (profile notes)\n"
               "  3  Like 1, and only signed commits: every tool and agent must sign\n"
               "  Enter keeps the current choice, or pull requests if there is none")
    while True:
        text = ask("\nChoice: ")
        if text in ("", "1", "2", "3"):
            return {"": "auto", "1": "code", "2": "notes", "3": "code"}[text], text == "3"


def menu(gh):
    account = gh.account()
    wait = False
    while True:
        if wait:
            ask("\nEnter to go back to the menu ")
        SCREEN.clear()
        wait = True
        SCREEN.out(SCREEN.paint("bold", f"{TOOL} {VERSION}") + SCREEN.paint("dim", f"   account: {account}") + "\n")
        for key, label, note in (("1", "Check one repository", "read only"),
                                 ("2", "Check all my repositories", "read only"),
                                 ("3", "Protect a repository", "shows the changes, asks first"),
                                 ("4", "Undo a protection", "from a saved backup"),
                                 ("5", "Export the last report", "json, csv or md")):
            SCREEN.out(f"  {key}  {label:<28} {SCREEN.paint('dim', note)}")
        SCREEN.out("  ?  Help     q  Quit")
        choice = ask("\nChoice: ").lower()
        SCREEN.clear()
        try:
            if choice in ("q", "quit"):
                return 0
            if choice == "1":
                repo = pick_repo(gh)
                wait = bool(repo)
                if repo:
                    SCREEN.clear()
                    _, entries, _ = run_audit(gh, repo)
                    show_entry(entries[0])
                    if any(f["fix"] for f in entries[0]["findings"]):
                        SCREEN.out("Choice 3 can turn on what is missing.")
            elif choice == "2":
                _, entries, errors = run_audit(gh)
                SCREEN.out()
                show_table(entries, errors)
            elif choice == "3":
                repo = pick_repo(gh)
                wait = bool(repo)
                if repo:
                    SCREEN.clear()
                    profile, signed = pick_profile()
                    SCREEN.clear()
                    run_protect(gh, repo, profile, signed=signed)
            elif choice == "4":
                found = backups()
                if not found:
                    SCREEN.out("No change to undo.")
                    continue
                for number, (_, data) in enumerate(found[:20], 1):
                    done = sum(s["state"] == "done" for s in data["steps"])
                    SCREEN.out(f"  {number:>2}  {data['repository']:<40} {data['time']}  {done} change(s)")
                text = ask("\nNumber, or Enter to go back: ")
                SCREEN.clear()
                wait = bool(text)
                if text.isdigit() and 1 <= int(text) <= min(len(found), 20):
                    chosen = found[int(text) - 1]
                    run_restore(gh, chosen[1]["repository"], chosen=chosen)
                elif text:
                    SCREEN.out(f"No line {clean(text)!r} in the list.")
            elif choice == "5":
                report = last_report()
                name = ask("File name (.json, .csv or .md), or Enter to go back: ")
                wait = bool(name)
                if name:
                    deliver(report, None, name, False)
            elif choice in ("?", "h", "help"):
                SCREEN.out(HELP)
            else:
                SCREEN.out("Type 1 to 5, ? or q.")
        except Problem as problem:
            show_problem(problem)


# --- Command line -------------------------------------------------------------

def show_problem(problem):
    print(f"{SCREEN.mark('bad', sys.stderr)} {problem}", file=sys.stderr)
    if problem.fix:
        print(f"  Fix: {problem.fix}", file=sys.stderr)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        found = re.search(r"invalid choice: '?([^' ]+)'? \(choose from (.*)\)", message)
        if found:
            near = difflib.get_close_matches(found[1], re.findall(r"[\w-]+", found[2]), 1)
            message = f"Unknown command: {clean(found[1])}"
            show_problem(Problem(message, f"did you mean {near[0]}?" if near else f"{self.prog} --help"))
        else:
            show_problem(Problem(message, f"{self.prog} --help"))
        sys.exit(2)


def build_parser():
    raw = argparse.RawDescriptionHelpFormatter
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("-q", "--quiet", action="store_true", help="errors only; read the exit code")
    shared.add_argument("-v", "--verbose", action="store_true", help="show each request sent to GitHub")
    shared.add_argument("--color", choices=("auto", "always", "never"), default="auto", help="default: auto")
    shared.add_argument("--timeout", type=int, default=20, metavar="SECONDS", help="limit of each request (default: 20)")
    profile = argparse.ArgumentParser(add_help=False)
    profile.add_argument("--profile", choices=("auto", "code", "notes"), default="auto",
                         help="code: pull requests; notes: direct pushes; auto: current choice, else code (default)")
    change = argparse.ArgumentParser(add_help=False)
    change.add_argument("-n", "--dry-run", action="store_true", help="show the changes, make none")
    change.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation")
    export = argparse.ArgumentParser(add_help=False)
    export.add_argument("--format", choices=("json", "csv", "md"), help="default: from the file name, else json")
    export.add_argument("-o", "--output", metavar="FILE", help="write to a file instead of the screen")
    export.add_argument("--force", action="store_true", help="replace an existing file")

    parser = Parser(prog=TOOL, formatter_class=raw,
                    description="Check and protect your GitHub repositories, with a way back.\n\n"
                                "  ghprotect                             open the menu\n"
                                "  ghprotect run audit alex/hello        check one repository\n"
                                "  ghprotect run protect alex/hello -n   show what would change",
                    epilog="exit codes: 0 nothing missing, 1 something is missing or failed, 2 wrong usage,\n"
                           "            3 something could not be checked, 130 interrupted")
    parser.add_argument("--version", action="version", version=f"{TOOL} {VERSION}")
    verbs = parser.add_subparsers(dest="verb", metavar="COMMAND", parser_class=Parser)

    def verb(name, text):
        return verbs.add_parser(name, help=text, description=text).add_subparsers(
            dest="object", metavar="OBJECT", required=True, parser_class=Parser)

    def command(group, name, text, example, *parents):
        return group.add_parser(name, help=text, parents=[*parents, shared], formatter_class=raw,
                                description=f"{text}\n\n  {example}")

    group = verb("show", "show the log")
    command(group, "log", "Show the last 50 changes made by ghprotect.", "ghprotect show log")
    group = verb("run", "run an audit, a protection or a restore")
    item = command(group, "audit", "Check one repository or all of yours. Changes nothing.",
                   "ghprotect run audit --all --output audit.csv", profile, export)
    item.add_argument("repo", nargs="?", metavar="OWNER/REPO")
    item.add_argument("--all", action="store_true", help="all your repositories, except archived ones and forks")
    item.add_argument("--json", action="store_true", help="short for --format json")
    item = command(group, "protect", "Turn on what is missing, after showing it and asking.",
                   "ghprotect run protect alex/hello --dry-run", profile, change)
    item.add_argument("repo", metavar="OWNER/REPO")
    item.add_argument("--check", action="append", default=[], metavar="NAME",
                      help="CI check that must pass before merging (repeatable, exact name)")
    item.add_argument("--require-codeql", action="store_true", help="block merges on high or critical CodeQL alerts")
    item.add_argument("--require-signed", action="store_true", help="refuse unsigned commits; set up signing first")
    item = command(group, "restore", "Undo the last changes made by ghprotect.",
                   "ghprotect run restore alex/hello", change)
    item.add_argument("repo", metavar="OWNER/REPO")
    group = verb("export", "export the last report")
    command(group, "report", "Export the last report as JSON, CSV or Markdown.",
            "ghprotect export report --output audit.md", export)
    verbs.add_parser("doctor", help="check the installation", description="Check the installation.", parents=[shared])
    item = verbs.add_parser("completion", help="print shell completion", description="Print shell completion.")
    item.add_argument("shell", choices=("bash", "zsh", "fish"))
    return parser


def completion(shell):
    tree = {"": "show run export doctor completion", "show": "log", "run": "audit protect restore",
            "export": "report", "completion": "bash zsh fish"}
    if shell == "fish":
        lines = ["complete -c ghprotect -f", f"complete -c ghprotect -n __fish_use_subcommand -a '{tree['']}'"]
        lines += [f"complete -c ghprotect -n '__fish_seen_subcommand_from {k}; and test (count (commandline -opc)) -eq 2' -a '{v}'"
                  for k, v in tree.items() if k]
        return "\n".join(lines)
    cases = "\n".join(f"    {k}) COMPREPLY=($(compgen -W '{v}' -- \"${{COMP_WORDS[COMP_CWORD]}}\"));;" for k, v in tree.items() if k)
    start = "autoload -U +X bashcompinit && bashcompinit\n" if shell == "zsh" else ""
    return (f"{start}_ghprotect() {{\n  COMPREPLY=()\n  if [ \"$COMP_CWORD\" -eq 1 ]; then\n"
            f"    COMPREPLY=($(compgen -W '{tree['']}' -- \"${{COMP_WORDS[1]}}\"))\n"
            f"  elif [ \"$COMP_CWORD\" -eq 2 ]; then case \"${{COMP_WORDS[1]}}\" in\n{cases}\n  esac; fi\n}}\n"
            "complete -F _ghprotect ghprotect")


def dispatch(args, parser):
    if args.verb == "completion":
        print(completion(args.shell))
        return 0
    gh = GitHub(getattr(args, "timeout", 20))
    if args.verb is None:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return menu(gh)
        parser.print_help(sys.stderr)
        return 2
    SCREEN.mode, SCREEN.quiet, SCREEN.verbose = args.color, args.quiet, args.verbose
    if args.timeout < 1:
        raise Problem("--timeout must be at least 1", code=2)
    if args.verb == "doctor":
        return doctor(gh)
    if args.verb == "show":
        return show_log()
    if args.verb == "export":
        deliver(last_report(), args.format, args.output, args.force)
        return 0
    if args.object == "audit":
        if bool(args.repo) == args.all:
            raise Problem("Give one repository, or --all", f"{ME} run audit alex/hello", 2)
        form = "json" if args.json else args.format
        report, entries, errors = run_audit(gh, None if args.all else parse_repo(args.repo), args.profile)
        if form or args.output:
            deliver(report, form, args.output, args.force)
        elif args.all:
            show_table(entries, errors)
        else:
            show_entry(entries[0])
        return audit_code(entries, errors)
    repo = parse_repo(args.repo)
    if args.object == "protect":
        return run_protect(gh, repo, args.profile, args.check, args.require_codeql, args.require_signed,
                           args.dry_run, args.yes)
    return run_restore(gh, repo, args.dry_run, args.yes)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        code = dispatch(args, parser)
        sys.stdout.flush()
        return code
    except Problem as problem:
        show_problem(problem)
        return problem.code
    except KeyboardInterrupt:
        SCREEN.end_progress()
        print("\nStopped.", file=sys.stderr)
        return 130
    except BrokenPipeError:  # the reader closed the pipe, as in "| head"
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0


if __name__ == "__main__":
    sys.exit(main())
