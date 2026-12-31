import copy
import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
os.environ.setdefault("FAKE_GH", os.devnull)
import fake_gh  # noqa: E402
import ghprotect as g  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        (self.dir / "bin").mkdir()
        gh = self.dir / "bin" / "gh"
        gh.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{HERE / "fake_gh.py"}" "$@"\n')
        gh.chmod(0o755)
        self.db = self.dir / "db.json"
        self.save(fake_gh.seed())
        self.env = {**os.environ, "PATH": f"{self.dir / 'bin'}{os.pathsep}{os.environ['PATH']}",
                    "FAKE_GH": str(self.db), "XDG_STATE_HOME": str(self.dir / "state"),
                    "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"}

    def save(self, data):
        self.db.write_text(json.dumps(data))

    def load(self):
        return json.loads(self.db.read_text())

    def edit(self, repo="alex/hello", **values):
        data = self.load()
        data["repos"][repo].update(values)
        self.save(data)

    def run_tool(self, *args, code=0, **env):
        done = subprocess.run([sys.executable, str(HERE.parent / "ghprotect.py"), *args], capture_output=True, text=True,
                              encoding="utf-8", env={**self.env, **env}, stdin=subprocess.DEVNULL, cwd=self.dir, timeout=60)
        self.assertNotIn("Traceback", done.stderr)
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        return done

    def report(self, *args, code=1):
        return json.loads(self.run_tool("run", "audit", *args, "--json", code=code).stdout)

    def states(self, repo="alex/hello", code=1, *args):
        return {f["id"]: f["state"] for f in self.report(repo, *args, code=code)["repositories"][0]["findings"]}


class Audit(Base):
    def test_reads_only(self):
        states = self.states()
        self.assertEqual(states["protect_main"], g.GAP)
        self.assertEqual(states["secret_scanning"], g.OK)
        self.assertEqual(self.load()["writes"], [])

    def test_private_free_is_not_available(self):
        states = self.states("alex/private-lab")
        for key in ("protect_main", "protect_tags", "secret_scanning", "codeql", "private_reporting", "actions_forks"):
            self.assertEqual(states[key], g.NA, key)

    def test_failure_is_never_protected(self):
        self.edit(fail={"GET rulesets": 403, "GET vulnerability-alerts": 403, "GET private-vulnerability-reporting": 404,
                        "GET actions/permissions/workflow": 502})
        states = self.states()
        for key in ("protect_main", "protect_tags", "dependabot_alerts", "private_reporting", "actions_token"):
            self.assertEqual(states[key], g.UNKNOWN, key)

    def test_exit_3_when_something_is_not_checked(self):
        self.run_tool("run", "protect", "alex/hello", "--yes")
        self.edit(fail={"GET hooks": 403})
        self.run_tool("run", "audit", "alex/hello", code=3)

    def test_own_codeql_workflow_is_kept(self):
        self.edit(analyses=[{"id": 1}])
        self.assertEqual(self.states()["codeql"], g.OK)

    def test_warns_about_approval_lockout(self):
        for item in self.report("alex/weather")["repositories"][0]["review"]:
            if item["id"] == "other_rulesets":
                self.assertIn("cannot merge", item["detail"])
                return
        self.fail("other rulesets missing")

    def test_all_goes_on_after_a_failure(self):
        self.edit("alex/recipes", fail={"GET ": 500})
        report = self.report("--all")
        self.assertEqual(len(report["repositories"]), 3)
        self.assertEqual(report["errors"][0]["repository"], "alex/recipes")
        self.assertFalse(report["complete"])

    def test_webhook_secret_and_control_characters_are_hidden(self):
        self.edit(hooks=[{"config": {"url": "https://hooks.example.com/SECRET?t=SECRET"}}],
                  keys=[{"title": "a\x1b[31mb\u202e", "read_only": True}])
        text = self.run_tool("run", "audit", "alex/hello", code=1).stdout
        self.assertIn("hooks.example.com", text)
        self.assertNotIn("SECRET", text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\u202e", text)

    def test_not_admin_archived_missing(self):
        data = self.load()
        data["repos"]["alex/hello"]["info"]["permissions"]["admin"] = False
        data["repos"]["alex/recipes"]["info"]["archived"] = True
        self.save(data)
        self.assertIn("not an administrator", self.run_tool("run", "audit", "alex/hello", code=1).stderr)
        self.assertIn("archived", self.run_tool("run", "audit", "alex/recipes", code=1).stderr)
        self.assertIn("not found", self.run_tool("run", "audit", "alex/none", code=1).stderr)


class Protect(Base):
    def test_protect_then_audit_then_restore(self):
        before = self.load()["repos"]["alex/hello"]
        out = self.run_tool("run", "protect", "alex/hello", "--yes").stdout
        self.assertIn("10 applied, 0 failed; 10 of 10 confirmed", out)
        self.assertEqual(set(self.states(code=0).values()), {g.OK})
        self.assertIn("Nothing to change", self.run_tool("run", "protect", "alex/hello", "--yes").stdout)
        self.assertIn("10 undone, 0 not undone", self.run_tool("run", "restore", "alex/hello", "--yes").stdout)
        self.assertEqual(self.load()["repos"]["alex/hello"], before)
        self.assertIn("restore", self.run_tool("show", "log").stdout)

    def test_dry_run_and_no_terminal_change_nothing(self):
        self.run_tool("run", "protect", "alex/hello", "--dry-run")
        self.run_tool("run", "protect", "alex/hello", code=2)
        self.assertEqual(self.load()["writes"], [])

    def test_does_not_promise_a_merge_that_is_blocked(self):
        self.assertIn("merge yourself", self.run_tool("run", "protect", "alex/hello", "-n").stdout)
        self.assertNotIn("merge yourself", self.run_tool("run", "protect", "alex/weather", "-n").stdout)

    def test_partial_failure(self):
        self.edit(fail={"PUT actions/permissions/workflow": 409})
        self.assertIn("9 applied, 1 failed", self.run_tool("run", "protect", "alex/hello", "--yes", code=1).stdout)
        self.assertIn("9 undone", self.run_tool("run", "restore", "alex/hello", "--yes").stdout)

    def test_notes_profile_is_remembered(self):
        self.run_tool("run", "protect", "alex/hello", "--profile", "notes", "--yes")
        rules = [r["type"] for r in self.load()["repos"]["alex/hello"]["rulesets"][0]["rules"]]
        self.assertEqual(rules, ["deletion", "non_fast_forward"])
        self.assertEqual(self.report("alex/hello", code=0)["repositories"][0]["profile"], "notes")

    def test_restore_leaves_a_ruleset_edited_later(self):
        self.run_tool("run", "protect", "alex/hello", "--yes")
        data = self.load()
        data["repos"]["alex/hello"]["rulesets"][0]["updated_at"] = "later"
        self.save(data)
        self.assertIn("edited on GitHub", self.run_tool("run", "restore", "alex/hello", "--yes", code=1).stdout)
        self.assertEqual(len(self.load()["repos"]["alex/hello"]["rulesets"]), 1)

    def test_restore_refuses_a_backup_for_another_path(self):
        self.run_tool("run", "protect", "alex/hello", "--yes")
        path = next((self.dir / "state" / "ghprotect" / "backups").glob("*.json"))
        path.write_text(path.read_text().replace("repos/alex/hello/vuln", "repos/alex/recipes/vuln"))
        self.run_tool("run", "restore", "alex/hello", "--yes", code=1)

    def test_checks_and_codeql_rules(self):
        self.run_tool("run", "protect", "alex/hello", "--check", "test (3.12)", "--require-codeql", "--yes")
        rules = {r["type"]: r for r in self.load()["repos"]["alex/hello"]["rulesets"][0]["rules"]}
        self.assertEqual(rules["required_status_checks"]["parameters"]["required_status_checks"], [{"context": "test (3.12)"}])
        self.assertIn("code_scanning", rules)
        self.run_tool("run", "protect", "alex/hello", "--profile", "notes", "--check", "x", "--yes", code=2)


    def test_signed_commits_are_optional_and_kept(self):
        self.assertIn("not required", self.run_tool("run", "protect", "alex/hello", "--yes").stdout)
        out = self.run_tool("run", "protect", "alex/hello", "--require-signed", "--yes").stdout
        self.assertIn("add: signed commits", out)
        self.assertIn("Unsigned commits will be refused", out)
        review = {r["id"]: r["items"] for r in self.report("alex/hello", code=0)["repositories"][0]["review"]}
        self.assertEqual(review["signed_commits"], ["required"])


class ByHand(Base):
    """Checks that ghprotect reports but cannot fix."""

    def find(self, key, code=1, repo="alex/hello"):
        return next(f for f in self.report(repo, code=code)["repositories"][0]["findings"] if f["id"] == key)

    def test_security_policy_places(self):
        for place in ("SECURITY.md", ".github/security.md", "docs/SECURITY.md"):
            self.edit(files={place: "x"})
            self.assertEqual(self.find("security_policy")["state"], g.OK, place)
        self.edit(files={"README.md": "x", "src/SECURITY.md": "x"})
        self.assertEqual(self.find("security_policy")["state"], g.GAP)
        data = self.load()
        data["repos"]["alex/.github"] = {**data["repos"]["alex/recipes"], "files": {"SECURITY.md": "x"}}
        self.save(data)
        self.assertIn("account", self.find("security_policy")["detail"])

    def test_pinned_actions(self):
        text = """
          # - uses: old/comment@v1
          - uses: ./local
          - uses: "actions/checkout@v7"   # tag
          - {name: x, uses: other/tool@main}
          - uses: good/one@%s # v1
          - uses: docker://alpine:3
          - run: echo reuses: nothing@v1
        """ % ("b" * 40)
        self.assertEqual(g.actions_used(text), ["actions/checkout@v7", "other/tool@main", "good/one@" + "b" * 40, "docker://alpine:3"])
        self.edit(files={".github/workflows/a.yml": text, ".github/workflows/notes.txt": "uses: x/y@v1"})
        found = self.find("pinned_actions")
        self.assertEqual(found["state"], g.GAP)
        self.assertEqual(found["detail"], "by hand: actions/checkout@v7, docker://alpine:3, other/tool@main")
        self.edit(fail={"GET contents/.github/workflows/a.yml": 500})
        self.assertEqual(self.find("pinned_actions")["state"], g.UNKNOWN)

    def test_protect_says_what_is_left(self):
        self.edit(files={})
        out = self.run_tool("run", "protect", "alex/hello", "--yes").stdout
        self.assertIn("Left for you to do by hand: Security policy", out)
        self.assertIn("Nothing to change", self.run_tool("run", "protect", "alex/hello", "--yes").stdout)
        self.run_tool("run", "audit", "alex/hello", code=1)


class Merge(unittest.TestCase):
    def test_existing_rules_are_never_relaxed(self):
        have = copy.deepcopy(g.main_ruleset("code", ["a"]))
        pull = have["rules"][3]["parameters"]
        pull.update(required_approving_review_count=2, require_code_owner_review=True, allowed_merge_methods=["squash"])
        have["rules"].append({"type": "required_signatures"})
        new, changes = g.merge_ruleset(have, g.main_ruleset("code", ["b"]))
        rules = {r["type"]: r for r in new["rules"]}
        self.assertEqual(rules["pull_request"]["parameters"], pull)
        self.assertIn("required_signatures", rules)
        self.assertEqual([c["context"] for c in rules["required_status_checks"]["parameters"]["required_status_checks"]], ["a", "b"])
        self.assertEqual(changes, ["stricter: CI checks must pass"])

    def test_weak_ruleset_is_repaired(self):
        have = {**copy.deepcopy(g.main_ruleset("notes")), "enforcement": "disabled", "bypass_actors": [{"actor_id": 5}],
                "conditions": {"ref_name": {"include": [], "exclude": []}}}
        new, changes = g.merge_ruleset(have, g.main_ruleset("notes"))
        self.assertEqual(new, g.main_ruleset("notes"))
        self.assertEqual(changes, ["turn it on", "remove 1 bypass", "target ~DEFAULT_BRANCH"])


class Exports(Base):
    def test_formats_hold_the_same_lines(self):
        self.edit(keys=[{"title": "=HYPERLINK(1)|x", "read_only": True}])
        self.run_tool("run", "audit", "alex/hello", "-o", "a.csv", code=1)
        table = list(csv.reader(io.StringIO((self.dir / "a.csv").read_text())))
        self.assertEqual(len(table), 20)
        self.assertIn("'=HYPERLINK(1)|x (read)", [row[5] for row in table])
        self.assertTrue(json.loads((self.dir / "a.csv.meta.json").read_text())["complete"])
        self.run_tool("export", "report", "-o", "a.md")
        text = (self.dir / "a.md").read_text()
        self.assertEqual(sum(line.startswith("| alex/hello") for line in text.splitlines()), 19)
        self.assertIn("SP 800-204D PULL-PUSH-REQ-3", text)
        self.assertIn(r"\|x", text)
        self.run_tool("export", "report", "-o", "a.md", code=2)
        self.run_tool("export", "report", "-o", "a.md", "--force")
        self.run_tool("export", "report", "-o", "a.txt", code=2)

    def test_no_report_yet(self):
        self.run_tool("export", "report", code=1)


class Nist(Base):
    def test_every_protection_has_a_reference(self):
        entry = self.report("alex/hello")["repositories"][0]
        self.assertEqual(len(entry["findings"]), 13)
        self.assertTrue(all(f["nist"] for f in entry["findings"]))
        self.assertLessEqual(set(g.NIST), {f["id"] for f in entry["findings"] + entry["review"]})


class Usage(Base):
    def test_hints_name_the_command_really_used(self):
        self.assertIn("python3 ghprotect.py run audit", self.run_tool("export", "report", code=1).stderr)

    def test_wrong_usage(self):
        self.run_tool(code=2)
        self.run_tool("run", "audit", code=2)
        self.run_tool("run", "audit", "alex/hello", "--all", code=2)
        self.run_tool("run", "audit", "alex/../x", code=2)
        self.assertIn("did you mean audit", self.run_tool("run", "audti", code=2).stderr)

    def test_repository_address(self):
        for text in ("alex/hello", "https://github.com/alex/hello", "github.com/alex/hello.git", "https://github.com/alex/hello/"):
            self.assertEqual(g.parse_repo(text), "alex/hello")

    def test_signed_out(self):
        self.save({**self.load(), "login": None})
        self.assertIn("gh auth login", self.run_tool("doctor", code=1).stdout)

    def test_help_and_completion(self):
        for args in (["--help"], ["run", "audit", "--help"], ["doctor"], ["show", "log"], ["completion", "zsh"]):
            self.run_tool(*args)
        script = self.run_tool("completion", "bash").stdout
        self.assertEqual(subprocess.run(["bash", "-n"], input=script, text=True).returncode, 0)


@unittest.skipIf(os.name == "nt", "needs a Unix terminal")
class Menu(Base):
    def play(self, *keys):
        """Run the menu in a real pseudo-terminal, answering each prompt in turn."""
        import pty
        import re
        import select
        import signal
        import time
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(self.dir)
            os.execve(sys.executable, [sys.executable, str(HERE.parent / "ghprotect.py")], {**self.env, "TERM": "xterm"})
        text, keys, seen, end = "", list(keys), 0, time.monotonic() + 60
        while time.monotonic() < end and select.select([fd], [], [], 20)[0]:
            try:
                data = os.read(fd, 4096)
            except OSError:  # how Linux says that the terminal is closed
                break
            if not data:  # how macOS says it
                break
            text += data.decode("utf-8", "replace")
            if re.search(r"(: |\[y/N\] |menu )$", text[seen:]) and keys:
                seen = len(text)
                os.write(fd, keys.pop(0).encode())
        else:
            os.kill(pid, signal.SIGKILL)
        return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), text

    def test_protect_export_and_undo(self):
        before = self.load()["repos"]["alex/hello"]
        code, text = self.play("3\n", "hello\n", "1\n", "y\n", "\n", "5\n", "out.md\n", "\n", "q\n")
        self.assertEqual(code, 0, text)
        self.assertIn("10 of 10 confirmed", text)
        self.assertTrue((self.dir / "out.md").exists())
        code, text = self.play("4\n", "1\n", "y\n", "\n", "q\n")
        self.assertIn("10 undone", text)
        self.assertEqual(self.load()["repos"]["alex/hello"], before)

    def test_no_is_the_default_and_interrupt_is_clean(self):
        code, text = self.play("3\n", "1\n", "\n", "\n", "\n", "\x03")
        self.assertIn("Nothing was changed", text)
        self.assertEqual(code, 130, text)
        self.assertNotIn("Traceback", text)
        self.assertEqual(self.load()["writes"], [])


if __name__ == "__main__":
    unittest.main()
