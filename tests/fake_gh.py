#!/usr/bin/env python3
"""A small stand-in for `gh`, so that tests and demos never reach GitHub.

State lives in the JSON file named by FAKE_GH; every write is listed in its "writes".
"""
import base64
import json
import os
import sys
import time

FILE = os.environ["FAKE_GH"]


def seed():
    """Four made-up repositories: untouched, half protected, private, and notes."""
    def repo(name, visibility="public", secrets="enabled", push="disabled", **more):
        security = {"secret_scanning": {"status": secrets}, "secret_scanning_push_protection": {"status": push}}
        return {"info": {"full_name": f"alex/{name}", "visibility": visibility, "default_branch": "main",
                         "archived": False, "fork": False, "permissions": {"admin": True},
                         "security_and_analysis": security if visibility == "public" else None},
                "rulesets": [], "upgrade": False, "languages": ["python"], "codeql": "not-configured",
                "analyses": [], "on": [], "workflow": {"default_workflow_permissions": "write",
                                                       "can_approve_pull_request_reviews": False},
                "forks": "first_time_contributors", "legacy": None,
                "collaborators": [{"login": "alex", "role_name": "admin"}], "keys": [], "hooks": [], "files": {}, "fail": {}, **more}
    old = {"id": 7, "name": "old-main", "target": "branch", "enforcement": "active", "bypass_actors": [],
           "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}}, "updated_at": "t0",
           "rules": [{"type": "pull_request", "parameters": {"required_approving_review_count": 1}}]}
    return {"login": "alex", "writes": [], "clock": 1, "delay": 0, "repos": {
        "alex/hello": repo("hello", files={"SECURITY.md": "x", ".github/workflows/test.yml": f"      - uses: actions/checkout@{'a' * 40} # v7\n"}),
        "alex/weather": repo("weather", push="enabled", rulesets=[old], keys=[{"title": "server", "read_only": False}],
                             on=["vulnerability-alerts", "automated-security-fixes"]),
        "alex/recipes": repo("recipes", languages=[]),
        "alex/private-lab": repo("private-lab", "private", upgrade=True)}}


def stop(code, text="error"):
    print(f"gh: {text} (HTTP {code})", file=sys.stderr)
    sys.exit(1)


def main():
    args, method, body, path = sys.argv[1:], "GET", None, None
    if args == ["--version"]:
        print("gh version 2.89.0 (test)")
        return
    slurp, items = "--slurp" in args, iter(args[1:])
    for item in items:
        if item == "-X":
            method = next(items)
        elif item == "--hostname":
            next(items)
        elif item == "--input":
            next(items)
            body = json.load(sys.stdin)
        elif not item.startswith("--"):
            path = item.split("?")[0]
    with open(FILE, encoding="utf-8") as handle:
        db = json.load(handle)
    time.sleep(db["delay"])

    def out(value):
        print(json.dumps([value] if slurp else value))

    if path == "user":
        return out({"login": db["login"]}) if db["login"] else stop(401, "Bad credentials")
    if path == "user/repos":
        return out([r["info"] for r in db["repos"].values()])
    name, rest = "/".join(path.split("/")[1:3]), "/".join(path.split("/")[3:])
    repo = db["repos"].get(name) or stop(404, "Not Found")
    if f"{method} {rest}" in repo["fail"]:
        stop(repo["fail"][f"{method} {rest}"], "forced failure")

    if method != "GET":
        db["writes"].append(f"{method} {path}")
        db["clock"] += 1

    if rest == "":
        if method == "GET":
            out(repo["info"])
        else:
            repo["info"]["security_and_analysis"].update(body["security_and_analysis"])
            out(repo["info"])
    elif rest.startswith("rulesets"):
        if repo["upgrade"]:
            stop(403, "Upgrade to GitHub Pro or make this repository public to enable this feature.")
        rules = repo["rulesets"]
        if rest == "rulesets" and method == "GET":
            out([{"id": r["id"], "name": r["name"]} for r in rules])
        else:
            if rest == "rulesets":
                item = {**body, "id": 100 + db["clock"], "updated_at": f"t{db['clock']}"}
                rules.append(item)
            else:
                item = next((r for r in rules if r["id"] == int(rest.split("/")[1])), None) or stop(404, "Not Found")
            if method == "PUT":
                item.update(body, updated_at=f"t{db['clock']}")
            if method == "DELETE":
                rules.remove(item)
            else:
                answer = json.loads(json.dumps(item))
                for rule in answer["rules"]:  # the real API leaves this out when false
                    if rule["type"] == "update" and not rule.get("parameters", {}).get("update_allows_fetch_and_merge"):
                        rule.pop("parameters", None)
                out(answer)
    elif rest == "code-scanning/default-setup":
        if repo["info"]["visibility"] != "public":
            stop(403, "Code Security must be enabled for this repository to use code scanning.")
        if method == "PATCH":
            repo["codeql"] = body["state"]
        out({"state": repo["codeql"], "languages": repo["languages"]})
    elif rest == "code-scanning/analyses":
        out(repo["analyses"]) if repo["analyses"] else stop(404, "no analysis found")
    elif rest in ("vulnerability-alerts", "automated-security-fixes", "private-vulnerability-reporting", "immutable-releases"):
        on = rest in repo["on"]
        if method == "PUT" and not on:
            repo["on"].append(rest)
        elif method == "DELETE" and on:
            repo["on"].remove(rest)
        elif method == "GET" and rest == "vulnerability-alerts":
            on or stop(404, "Vulnerability alerts are disabled.")
        elif method == "GET":
            out({"enabled": on})
    elif rest == "actions/permissions/workflow":
        if method == "PUT":
            repo["workflow"] = body
        else:
            out(repo["workflow"])
    elif rest == "actions/permissions/fork-pr-contributor-approval":
        if method == "PUT":
            repo["forks"] = body["approval_policy"]
        else:
            out({"approval_policy": repo["forks"]})
    elif rest == "contents" or rest.startswith("contents/"):
        where = rest[8:].strip("/")
        if where in repo["files"]:
            out({"encoding": "base64", "content": base64.b64encode(repo["files"][where].encode()).decode()})
        else:
            names = [f[len(where):].strip("/") for f in repo["files"] if not where or f.startswith(where + "/")]
            out([{"name": n, "type": "file"} for n in names if "/" not in n]) if names else stop(404, "Not Found")
    elif rest.startswith("branches/"):
        out(repo["legacy"]) if repo["legacy"] else stop(404, "Branch not protected")
    elif rest in ("collaborators", "keys", "hooks"):
        out(repo[rest])
    else:
        stop(404, f"unknown path {rest}")

    if method != "GET":
        with open(FILE, "w", encoding="utf-8") as handle:
            json.dump(db, handle)


if __name__ == "__main__":
    main()
