#!/usr/bin/env python3
"""Publish Core4 proposals and kickoff issues to the tracking repository only."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_clearance as cc

AUTHOR = {"name": "Heywood Geblomi", "email": "311261570+HeywoodGeblomi@users.noreply.github.com"}
PREFIX = "core4/autoswap-"


def ensure_label(api, repo: str, name: str):
    path = f"/repos/{repo}/labels/{cc._q(name)}"
    if api.get(path, missing_ok=True) is None:
        color = "d93f0b" if name == "needs-human-review" else "0e8a16"
        try:
            api.request(f"/repos/{repo}/labels", method="POST", body={"name": name, "color": color})
        except cc.APIError as e:
            if e.status != 422 or api.get(path, missing_ok=True) is None:
                raise


def check_tracking(api, repo: str, roster: dict):
    cc._repo(repo, "tracking repository")
    info = cc.repository_info(api, repo)
    if info["default_branch"] != "main":
        raise cc.ConfigError("tracking repository default branch must be main")
    if info["archived"]:
        raise cc.ConfigError("tracking repository is archived")
    if info["visibility"] != roster["visibility"]:
        raise cc.ConfigError("tracking repository visibility differs from roster visibility")


def verify_plan(roster: dict, plan: dict):
    if plan.get("schema_version") != 1:
        raise cc.ConfigError("invalid plan schema")
    if plan.get("base_digest") != cc.digest_json(roster):
        raise cc.ConfigError("plan is stale: roster has changed")
    _, expected = cc.build_plan(roster, [cc.ClearanceDecision(**d) for d in plan["decisions"]])
    if expected != plan:
        raise cc.ConfigError("plan contents do not match its decisions")


def pr_body(plan: dict) -> str:
    lines = [
        f"<!-- core4-plan:{plan['plan_id']} -->",
        "Proposed Core4 conveyor-belt update. Review before merging; this workflow never merges.",
        "",
    ]
    if plan["swaps"]:
        lines += ["## Proposed swaps", ""]
        for e in plan["swaps"]:
            lines.append(
                f"- Slot {e['slot']}: {e['outgoing']} ({e['tag']}, {e['commit']}) → {e['incoming']}"
            )
        lines.append("")
    if plan["reviews"]:
        lines += ["## Needs human review", ""]
        for r in plan["reviews"]:
            lines.append(f"### Slot {r['slot']}: {r['repo']}")
            lines.append("")
            lines.append("Reasons: " + ", ".join(r["codes"]))
            lines.append("")
            for detail in r["details"]:
                # Prevent remote content from creating mentions or breaking formatting.
                safe = str(detail).replace("@", "@\u200b").replace("<", "&lt;").replace(">", "&gt;")
                lines.append("- " + safe.replace("\n", " "))
            lines.append("")
    lines += [
        "Kickoff issues, if enabled, are created in this tracking repository only after this PR is merged.",
        "No target repository is modified. README changes and upstream PRs require Heywood's explicit approval.",
    ]
    body = "\n".join(lines) + "\n"
    if len(body) > 60000:
        body = body[:59000] + "\n\nDetails truncated; see the workflow run artifact.\n"
    return body


def publish(api, repo: str, roster: dict, plan: dict, *, dry_run: bool = True,
            expected_base: str | None = None) -> dict:
    verify_plan(roster, plan)
    if dry_run:
        return {"action": "dry-run"}
    if not plan["changed"]:
        return {"action": "no-change"}
    check_tracking(api, repo, roster)
    branch = PREFIX + plan["plan_id"]
    prs = api.pages(f"/repos/{repo}/pulls?state=all&base=main")
    own = [
        p for p in prs
        if p["head"]["ref"].startswith(PREFIX)
        and (p["head"].get("repo") or {}).get("full_name", "").lower() == repo.lower()
    ]
    for p in own:
        if p["state"] == "open":
            return {"action": "existing-open-pr", "url": p["html_url"]}
    for p in own:
        if p["head"]["ref"] == branch:
            return {"action": "previous-pr", "url": p["html_url"]}

    base = api.get(f"/repos/{repo}/git/ref/heads/main")["object"]["sha"]
    if expected_base and base != expected_base:
        raise cc.ConfigError("tracking main changed since the workflow started")

    roster_text = cc.dump_roster(plan["roster"])
    board_text = cc.render_board(plan["roster"])
    existing = api.get(f"/repos/{repo}/git/ref/heads/{branch}", missing_ok=True)
    if existing:
        # Recover if a previous run created the branch but failed before opening the PR.
        tip = existing["object"]["sha"]
        for path, expected in (("roster.toml", roster_text), ("BOARD.md", board_text)):
            data = api.request(
                f"/repos/{repo}/contents/{path}?ref={tip}", accept="application/vnd.github.raw+json"
            )
            if data.decode("utf-8") != expected:
                raise cc.ConfigError(f"existing branch {branch} has unexpected {path}; refusing to overwrite")
        comparison = api.get(f"/repos/{repo}/compare/{base}...{tip}")
        if comparison.get("status") != "ahead" or comparison.get("ahead_by") != 1:
            raise cc.ConfigError(f"existing branch {branch} is not based on current main")
    else:
        base_commit = api.get(f"/repos/{repo}/git/commits/{base}")
        tree = api.request(f"/repos/{repo}/git/trees", method="POST", body={
            "base_tree": base_commit["tree"]["sha"],
            "tree": [
                {"path": "roster.toml", "mode": "100644", "type": "blob", "content": roster_text},
                {"path": "BOARD.md", "mode": "100644", "type": "blob", "content": board_text},
            ],
        })
        commit = api.request(f"/repos/{repo}/git/commits", method="POST", body={
            "message": "Propose Core4 conveyor-belt update",
            "tree": tree["sha"], "parents": [base], "author": AUTHOR, "committer": AUTHOR,
        })
        api.request(f"/repos/{repo}/git/refs", method="POST",
                    body={"ref": "refs/heads/" + branch, "sha": commit["sha"]})

    labels = ["core4-autoswap"]
    if plan["reviews"]:
        labels.append("needs-human-review")
    for label in labels:
        ensure_label(api, repo, label)
    title = "Core4: propose slot swaps" if plan["swaps"] else "Core4: record items needing human review"
    pr = api.request(f"/repos/{repo}/pulls", method="POST", body={
        "title": title, "head": branch, "base": "main", "body": pr_body(plan), "draft": False,
    })
    api.request(f"/repos/{repo}/issues/{pr['number']}/labels", method="POST", body={"labels": labels})
    return {"action": "created-pr", "url": pr["html_url"]}


def reconcile_kickoffs(api, repo: str, roster: dict, *, dry_run: bool = True) -> dict:
    cc.validate_roster(roster)
    if not roster["create_kickoff_issues"]:
        return {"action": "kickoffs-disabled", "created": []}
    events = [h for h in roster.get("history", []) if h.get("event_id")]
    if not events:
        return {"action": "no-kickoffs", "created": []}
    payloads = []
    for h in events:
        event = {
            "event_id": h["event_id"], "slot": h["slot"], "outgoing": h["repo"],
            "incoming": h["promoted_to"], "tag": h["tag"], "commit": h["commit"],
        }
        notes = ""
        for s in roster["slots"]:
            if s["repo"].lower() == h["promoted_to"].lower():
                notes = s["notes"]
        payloads.append(cc.kickoff_payload(event, notes))
    if dry_run:
        return {"action": "dry-run", "candidates": [p["title"] for p in payloads]}
    check_tracking(api, repo, roster)
    issues = api.pages(f"/repos/{repo}/issues?state=all")
    created = []
    for payload in payloads:
        marker = f"<!-- core4-kickoff:{payload['event_id']} -->"
        if any(marker in (i.get("body") or "") for i in issues if "pull_request" not in i):
            continue
        ensure_label(api, repo, "core4-kickoff")
        issue = api.request(f"/repos/{repo}/issues", method="POST", body={
            "title": payload["title"], "body": payload["body"], "labels": payload["labels"],
        })
        issues.append(issue)
        created.append(issue["html_url"])
    return {"action": "kickoffs-reconciled", "created": created}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--roster", default="roster.toml")
    p.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"))
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("publish")
    a.add_argument("--plan", required=True)
    a.add_argument("--execute", action="store_true", help="perform writes; otherwise dry-run")
    k = sub.add_parser("kickoffs")
    k.add_argument("--execute", action="store_true", help="perform writes; otherwise dry-run")
    args = p.parse_args(argv)
    try:
        if not args.repo:
            raise cc.ConfigError("--repo or GITHUB_REPOSITORY is required")
        roster = cc.load_roster(args.roster)
        api = cc.GitHub()
        if args.command == "publish":
            plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
            expected = None
            if args.execute:
                expected = subprocess.run(
                    ["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True
                ).stdout.strip()
            result = publish(api, args.repo, roster, plan, dry_run=not args.execute, expected_base=expected)
        else:
            result = reconcile_kickoffs(api, args.repo, roster, dry_run=not args.execute)
        print(json.dumps(result, indent=2))
        return 0
    except (cc.ConfigError, cc.APIError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
