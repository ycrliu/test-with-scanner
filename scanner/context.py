"""Context the entrypoint assembles for the LLM stage.

Comments, docstrings and the PR description are the author's own words, so the
models are not given them as fact. The bot builds the context itself, in three
parts with different levels of trust:

  verified    computed by the scanner or by trusted tooling from the change itself:
              the dependency change list and the Terraform plan. The author cannot
              write free text here.
  security    the security team's threat model for each package the PR touches.
  background  why the change is being made: PR description and Slack threads.
              Written by people, possibly the author, so it is untrusted and only
              the triage model reads it.

Notion, Slack and Spacelift are mocked (fixtures and scanner/mocks). In
production the bot would hold a read-only token for each.
"""
from __future__ import annotations

import json
import re

from scanner.common import ROOT, package_of
from scanner.mocks import spacelift

FIXTURES = ROOT / "fixtures"
_SAFE_VALUE = re.compile(r"[^\w\s\"'.,:;/\[\]{}()=*$@+<>!&|?%#~^-]")


def threat_models(paths: list[str]) -> tuple[str, list[str]]:
    """Mock Notion: one threat-model page per touched package."""
    names = sorted({package_of(p).split("/")[-1] for p in paths})
    pages = [(n, (FIXTURES / "notion" / "threat-models" / f"{n}.md")) for n in names]
    found = [(n, f.read_text().strip()) for n, f in pages if f.exists()]
    return "\n\n".join(text for _, text in found), [n for n, _ in found]


def slack_threads(branch: str) -> tuple[str, int]:
    """Mock Slack: public-channel messages that mention this PR's branch."""
    threads = json.loads((FIXTURES / "slack" / "threads.json").read_text()).get(branch, [])
    return "\n".join(f"{m['channel']} {m['user']}: {m['text']}" for m in threads), len(threads)


def dependency_changes(entries: list[dict]) -> list[str]:
    """Every dependency added, removed or re-versioned, read from manifests and lockfiles."""
    from scanner.reproducible.task import _package_json_deps, _requirements_deps, _yarn_lock_deps  # scan path only

    lines = []
    for e in entries:
        name = e["path"].rsplit("/", 1)[-1]
        parse = (_package_json_deps if name == "package.json" else _yarn_lock_deps if name == "yarn.lock"
                 else _requirements_deps if name.startswith("requirements") and name.endswith(".txt") else None)
        if not parse:
            continue
        before = {k: v[0] for k, v in parse(e.get("base") or "").items()}
        after = {k: v[0] for k, v in parse(e.get("head") or "").items()}
        for k in sorted(set(before) | set(after)):
            if k not in before:
                lines.append(f"+ {k} {after[k]}  ({e['path']})")
            elif k not in after:
                lines.append(f"- {k} {before[k]}  ({e['path']})")
            elif before[k] != after[k]:
                lines.append(f"~ {k} {before[k]} -> {after[k]}  ({e['path']})")
    return lines


def terraform_plan(entries: list[dict]) -> tuple[list[str], dict]:
    """Plan for the PR's Terraform changes, fetched from the plan service and rendered
    as one line per resource and attribute. Values are cut and filtered: resource
    names and attribute values are still strings the author chose."""
    tf = [e for e in entries if e["path"].endswith(".tf")]
    if not tf:
        return [], {}
    plan = spacelift.get_plan({e["path"]: e.get("base") or "" for e in tf}, {e["path"]: e.get("head") or "" for e in tf})
    lines, counts = [], {"create": 0, "update": 0, "delete": 0}

    def clean(v: str) -> str:
        return _SAFE_VALUE.sub("?", v)[:100]

    for rc in plan["resource_changes"]:
        action = rc["change"]["actions"][0]
        counts[action] += 1
        before, after = rc["change"]["before"] or {}, rc["change"]["after"] or {}
        lines.append(f"{ {'create': '+', 'update': '~', 'delete': '-'}[action] } {rc['address']}  ({rc['file']})")
        for k in sorted(set(before) | set(after)):
            if action == "create":
                lines.append(f"      {k} = {clean(after[k])}")
            elif action == "delete":
                lines.append(f"      {k} = {clean(before[k])}  (removed)")
            elif before.get(k) != after.get(k):
                lines.append(f"      {k}: {clean(before.get(k, '(unset)'))} -> {clean(after.get(k, '(unset)'))}")
    return lines, counts


def assemble(pr: dict, entries: list[dict]) -> tuple[dict, str]:
    """Returns (context for the LLM stage, one-line description of its sources)."""
    live = [e for e in entries if e.get("head") is not None or e.get("base") is not None]
    models, model_names = threat_models([e["path"] for e in entries])
    slack, n_slack = slack_threads(pr["head"]["ref"])
    deps = dependency_changes(live)
    plan, counts = terraform_plan(live)
    verified = []
    if deps:
        verified.append("<dependency_changes>\n" + "\n".join(deps) + "\n</dependency_changes>")
    if plan:
        verified.append('<terraform_plan source="spacelift (mock)">\n' + "\n".join(plan) + "\n</terraform_plan>")
    sources = [f"threat models from Notion (mock): {', '.join(model_names) or 'none'}",
               f"Slack messages (mock): {n_slack}", f"dependency changes: {len(deps)}"]
    if plan:
        sources.append(f"Terraform plan from Spacelift (mock): {counts['create']} to add, {counts['update']} to change, {counts['delete']} to destroy")
    return {"verified": "\n\n".join(verified), "security": models, "slack": slack}, "; ".join(sources)
