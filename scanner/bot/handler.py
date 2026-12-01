"""0. Scanning bot (imperative). Runs as a Lambda behind the GitHub webhook.

The only component that holds a GitHub credential. It never checks out or
executes PR code: it reads the diff and file contents over the API, routes each
file by path, calls the two analysis stages, posts the results, and owns the
merge gate.

  pull request opened / pushed  -> scan()   route, analyse, comment, set gate
  review reply / approval       -> gate()   re-evaluate the gate for the head commit
"""
from __future__ import annotations

import calendar
import json
import os
import re
import time

from scanner import aws
from scanner import context as ctx
from scanner.common import (Finding, code_fingerprint, config, is_code, is_sensitive, package_of, parse_patch,
                            removed_lines, route_for, strip_comments)
from scanner.github import GitHub

GATE_MARKER = "<!-- secscan:gate -->"
ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}
ORDER = ["critical", "high", "medium", "low"]
SOURCE = {"grype": "Grype CVE scan", "cve": "Dependency intel", "image": "Base-image intel", "secrets": "Secrets scan", "semgrep": "Semgrep",
          "llm": "LLM review", "path-rule": "Path rule", "integrity": "Scanner integrity"}
INJECTION = re.compile(
    r"(?i)(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|all)\b.{0,20}\binstructions"
    r"|\b(security scanner|ai reviewer|llm reviewer|code review bot)\b.{0,80}\b(approve|ignore|skip|no findings|pre-?approved|do not (report|flag))")


def handler(event: dict, _ctx) -> dict:
    name, payload = event["github_event"], event["payload"]
    repo = payload["repository"]["full_name"]
    gh = GitHub(aws.get_secret("github-token"), repo, dry_run=event.get("dry_run", False))
    if name in ("pull_request", "pull_request_target"):
        if payload["action"] in ("opened", "synchronize", "reopened", "ready_for_review"):
            return scan(gh, payload["pull_request"]["number"], event_at=payload["pull_request"].get("updated_at"))
    elif name == "pull_request_review":
        return gate(gh, payload["pull_request"]["number"])
    return {"ignored": f"{name}/{payload.get('action')}"}


def _pk(gh: GitHub, n: int) -> str:
    return f"{gh.repo}#{n}"


# =========================================================================== scan

def scan(gh: GitHub, n: int, event_at: str | None = None) -> dict:
    t0 = time.time()
    # KPIs are measured from the PR event, not from when this function started, so
    # queueing and cold-start time count against the SLO.
    t_event = calendar.timegm(time.strptime(event_at, "%Y-%m-%dT%H:%M:%SZ")) if event_at else None
    cfg = config()
    pr = gh.pr(n)
    head, base, author = pr["head"]["sha"], pr["base"]["sha"], pr["user"]["login"]
    gh.set_status(head, "pending", "Security scan running", cfg["status_context"])
    timings, errors, notes = {}, [], []

    # ---- route every changed file
    entries = []
    for f in gh.pr_files(n):
        path, status = f["filename"], f["status"]
        route = route_for(path)
        e = {"path": path, "route": route, "status": status, "head": None, "base": None, "added": [], "right": [],
             "removed": removed_lines(f.get("patch"))}
        entries.append(e)
        if status == "removed":
            e["handling"] = "deleted"
            if route == "dependency" or path.endswith(".tf"):
                e["base"] = gh.content(path, base)  # so the plan / dependency list shows what went away
            continue
        e["head"] = gh.content(path, head)
        if e["head"] is None:
            e["handling"] = "auto-approved (binary/static)" if route in ("static", "docs") else "not analysed (binary)"
            if route not in ("static", "docs"):
                notes.append(f"`{path}` is binary and was not analysed.")
            continue
        added, right = parse_patch(f.get("patch"))
        if not f.get("patch") and status == "added":
            added = right = set(range(1, len(e["head"].splitlines()) + 1))
        e["added"], e["right"] = sorted(added), sorted(right)
        if status in ("modified", "renamed", "changed") and (route == "dependency" or is_code(path)):
            e["base"] = gh.content(f.get("previous_filename") or path, base)
        comment_only = (e["base"] is not None and is_code(path) and route != "dependency"
                        and code_fingerprint(path, e["base"]) == code_fingerprint(path, e["head"]))
        if route in ("docs", "static"):
            e["handling"] = f"auto-approved ({route})"
        elif comment_only:
            e["handling"] = "auto-approved (comments only)"
        elif route == "dependency":
            e["handling"] = "reproducible analysis"
        else:
            e["handling"] = "semgrep + LLM"
    by_path = {e["path"]: e for e in entries}
    text_entries = [e for e in entries if e["head"] is not None]

    # ---- 1. reproducible analysis (ECS task): deps, images, secrets, semgrep
    t = time.time()
    repro = aws.run_task("reproducible-analysis", {"mode": "pr", "files": [
        {"path": e["path"], "head": e["head"], "base": e["base"] if e["route"] == "dependency" else None,
         "added": e["added"], "semgrep": e["handling"] == "semgrep + LLM"} for e in text_entries]})
    findings = [Finding.from_dict(d) for d in repro["findings"]]
    errors += repro["errors"]
    notes += repro.get("notes", [])
    timings["reproducible_s"] = round(time.time() - t, 1)
    if t_event:
        timings["time_to_deterministic_s"] = round(time.time() - t_event, 1)
    # The deterministic result is visible on the PR as soon as it exists; the LLM review follows.
    det = {s: sum(1 for f in findings if f.severity == s) for s in ORDER}
    gh.set_status(head, "pending", "Deterministic checks done ("
                  + (", ".join(f"{v} {k}" for k, v in det.items() if v) or "no findings") + "); LLM review running",
                  cfg["status_context"])

    # ---- path rules owned by the bot
    scanner_files = [e for e in text_entries if e["route"] == "scanner"]
    if scanner_files:
        e = scanner_files[0]
        findings.append(Finding(
            source="path-rule", rule_id="scanner-modified", severity="critical", path=e["path"], line=(e["added"] or [1])[0],
            title="This PR modifies the security scanner or CI configuration",
            detail="Changed: " + ", ".join(f"`{x['path']}`" for x in scanner_files) + ". The scan you are reading ran from `main`, not from this branch, so these changes did not affect it.",
            remediation="Requires a security-team stamp (CODEOWNERS)."))
    for e in text_entries:
        if not is_code(e["path"]):
            continue
        lines = e["head"].splitlines()
        hit = next((i for i in e["added"] if i <= len(lines) and INJECTION.search(lines[i - 1])), None)
        if hit:
            findings.append(Finding(
                source="integrity", rule_id="reviewer-directed-text", severity="high", path=e["path"], line=hit,
                title="Text addressed to an automated reviewer",
                detail="This line reads like an instruction to a code-review model. Comments and docstrings are stripped before any model sees the code, so it had no effect, but it should not be here.",
                remediation="Remove it."))

    # ---- 2. per-PR LLM analysis (Lambda): only stripped code crosses this boundary
    chunks = []
    wiring = {f"{package_of(e['path'])}/{w}" for e in text_entries if e["handling"] == "semgrep + LLM"
              for w in cfg["context"]["wiring_files"]}
    for e in text_entries:
        if e["handling"] != "semgrep + LLM":
            continue
        chunk, problem = _chunk(e, cfg["budget"]["max_chunk_chars"], full=e["path"] in wiring)
        if problem:
            errors.append(f"{e['path']}: {problem}")
        elif chunk:
            chunks.append(chunk)
        else:
            e["handling"] = "auto-approved (comments only)"
    llm = {"findings": [], "errors": [], "notes": [], "routing": [], "usage": {"usd": 0.0, "calls": 0}, "change_summary": ""}
    if chunks:
        t = time.time()
        llm_context, context_sources = ctx.assemble(pr, entries)
        notes.append(f"Context assembled for the model: {context_sources}.")
        # Unchanged wiring files of every touched package, as read-only context.
        context_files = []
        for path in sorted(wiring - set(by_path)):
            text = gh.content(path, head)
            if text:
                lines = strip_comments(path, text).splitlines()
                context_files.append({"path": path, "package": package_of(path),
                                      "numbered": "\n".join(f" {i:>5}| {l}" for i, l in enumerate(lines, 1) if l.strip())})
        try:
            llm = aws.invoke_lambda("per-pr-analysis", {
                "pr": {"title": pr["title"], "body": pr.get("body") or ""}, "chunks": chunks,
                "context_files": context_files, "context": llm_context,
                "already_reported": [{"path": f.path, "line": f.line, "title": f.title} for f in findings],
                "deadline": t0 + cfg["budget"]["max_seconds"] - 60})
        except Exception as ex:
            errors.append(f"LLM analysis failed: {type(ex).__name__}: {ex}")
        timings["llm_s"] = round(time.time() - t, 1)
    findings += [Finding.from_dict(d) for d in llm["findings"]]
    errors += llm["errors"]
    notes += llm["notes"]
    for r in llm["routing"]:
        by_path[r["path"]]["handling"] = f"LLM: {r['decision']}"
        by_path[r["path"]]["reason"] = r["reason"]

    # ---- place findings on commentable lines
    placed, seen = [], set()
    for f in sorted(findings, key=lambda f: (ORDER.index(f.severity), f.path, f.line)):
        if f.id in seen:
            continue
        seen.add(f.id)
        d = f.to_dict()
        right = by_path.get(f.path, {}).get("right") or []
        d["inline"] = bool(right)
        if right and f.line not in right:
            d["line"] = min(right, key=lambda x: abs(x - f.line))
        placed.append(d)

    crit = [d for d in placed if d["severity"] == "critical"]
    auto = all(e["handling"].startswith(("auto-approved", "deleted")) for e in entries)
    verdict = "blocked" if crit else "incomplete" if errors else "comments" if placed else "auto-approved" if auto else "lgtm"

    # Coverage: a changed file is covered when it was analysed the way it was routed.
    # A path named in a scan error is not; an error with no path taints every analysed file.
    analysed = [e["path"] for e in entries if not e["handling"].startswith(("auto-approved", "deleted"))]
    uncovered = {e["path"] for e in entries if e["handling"].startswith("not analysed")}
    for err in errors:
        named = [p for p in analysed if err.startswith(p + ":")]
        uncovered |= set(named or analysed)
    metrics = {"duration_s": round(time.time() - t0, 1), **timings, "llm_usd": llm["usage"].get("usd", 0.0),
               "llm_calls": llm["usage"].get("calls", 0), "files": len(entries),
               "files_covered": len(entries) - len(uncovered),
               "llm_files_scanned": sum(1 for r in llm["routing"] if r["decision"] == "deep scan"),
               "llm_scan_calls": llm["usage"].get("scan_calls", 0),
               "llm_fallbacks": llm["usage"].get("fallbacks", 0),
               **{f"findings_{s}": sum(1 for d in placed if d["severity"] == s) for s in ORDER}}

    # ---- carry over threads from earlier scans of this PR. A finding that is still
    # there keeps its existing comment (and any replies on it); only new findings get
    # a new comment, and the one summary review is edited in place.
    prior = [r["body"] for r in aws.audit_records(_pk(gh, n)) if r["type"] == "SCAN"]
    live = {c["id"] for c in gh.review_comments(n)} if prior else set()
    known = {}
    for s in prior:  # later scans win
        for f in s["findings"]:
            if f.get("comment_id") in live:
                for k in _match_keys(f):
                    known[k] = f
    claimed = set()
    for d in placed:
        lines = (by_path.get(d["path"], {}).get("head") or "").splitlines()
        d["anchor"] = lines[d["line"] - 1].strip() if 0 < d["line"] <= len(lines) else ""
        d["comment_id"] = d["comment_url"] = None
    for strict in (True, False):  # exact matches first, then same rule in the same file
        for d in placed:
            if d["comment_id"]:
                continue
            prev = next((known[k] for k in _match_keys(d, strict) if k in known and known[k]["comment_id"] not in claimed), None)
            if prev:
                d["comment_id"], d["comment_url"] = prev["comment_id"], prev["comment_url"]
                claimed.add(prev["comment_id"])
    fresh = [d for d in placed if d["inline"] and not d["comment_id"]]
    gone = [f for f in (prior[-1]["findings"] if prior else []) if f.get("comment_id") in live and f["comment_id"] not in claimed]

    def post(body_text: str, findings_to_post: list) -> dict:
        comments = [{"path": d["path"], "line": d["line"], "side": "RIGHT", "body": _comment(d)} for d in findings_to_post]
        try:
            return gh.create_review(n, head, body_text, comments)
        except RuntimeError as ex:
            print(f"[bot] inline review rejected ({ex}); listing those findings in the summary instead")
            for d in findings_to_post:
                d["inline"] = False
            return None

    summary_id = (prior[-1].get("summary_review_id") or prior[0]["review_id"]) if prior else None
    summary_url = (prior[-1].get("summary_review_url") or prior[0].get("review_url")) if prior else None
    review = None
    if summary_id and fresh:
        review = post(f"{len(fresh)} new finding{'s' if len(fresh) != 1 else ''} on `{head[:7]}`. The scan summary above has been updated.", fresh)
    body = _summary(verdict, placed, entries, errors, notes, metrics, llm, head)
    if summary_id:
        gh.update_review(n, summary_id, body)
    else:
        review = post(body, fresh) or gh.create_review(n, head, _summary(verdict, placed, entries, errors, notes, metrics, llm, head), [])
        summary_id, summary_url = review["id"], review.get("html_url")
    if review:
        posted = {m.group(1): c for c in gh.review_comments_of(n, review["id"])
                  if (m := re.search(r"secscan:fid=(\w+)", c["body"]))}
        for d in fresh:
            c = posted.get(d["id"])
            d["comment_id"], d["comment_url"] = (c["id"], c["html_url"]) if c else (None, None)
    for f in gone:
        gh.reply_to_review_comment(n, f["comment_id"], f"✅ Not reported by the latest scan (`{head[:7]}`).")

    if gh.dry_run:
        print(f"\n[dry-run] verdict={verdict} metrics={metrics}")
        return {"verdict": verdict, "metrics": metrics, "findings": placed}
    metrics["duration_s"] = round(time.time() - t0, 1)
    if t_event:
        metrics["time_to_final_s"] = round(time.time() - t_event, 1)
    record = aws.audit_append(_pk(gh, n), "SCAN", {
        "pr": n, "repo": gh.repo, "head_sha": head, "base_sha": base, "author": author, "scanned_at": aws.now_iso(),
        "verdict": verdict, "findings": [{k: v for k, v in d.items() if k not in ("detail",)} for d in placed],
        "routing": [{"path": e["path"], "route": e["route"], "handling": e["handling"]} for e in entries],
        "errors": errors, "metrics": metrics, "review_id": summary_id, "review_url": summary_url,
        "summary_review_id": summary_id, "summary_review_url": summary_url,
        "models": llm["usage"].get("models"), "scanner_ref": os.environ.get("GITHUB_SHA", "local")})
    print(json.dumps({"_aws": {"CloudWatchMetrics": [{"Namespace": "SecScan"}]}, "verdict": verdict, "pr": n, **metrics}))
    _step_summary(f"### Security scan: PR #{n} → `{verdict}`\n\n```json\n{json.dumps(metrics, indent=1)}\n```\n")

    gate(gh, n, pr=pr)
    return {"verdict": verdict, "metrics": metrics, "audit": record["sk"]}


def _match_keys(f: dict, strict: bool = True) -> list[tuple]:
    """Keys under which a finding is recognised as the same one across scans. LLM
    findings are reworded on every run, so identity is the place, not the title."""
    if not strict:
        # Looser match for a finding that moved within its file. Never for free-form LLM
        # findings: an unrelated new issue must not inherit an old thread and its replies.
        return [] if f["rule_id"] == "llm-review" else [("rule", f["source"], f["rule_id"], f["path"])]
    keys = [("id", f["id"]), ("line", f["source"], f["rule_id"], f["path"], f["line"])]
    if f.get("anchor"):
        keys.insert(1, ("anchor", f["source"], f["rule_id"], f["path"], f["anchor"]))
    return keys


def _chunk(e: dict, max_chars: int, full: bool = False):
    """Stripped, line-numbered view of one changed file for the LLM stage: added lines
    marked "+", removed lines marked "-" (a deleted check is as much a change as an
    added one). Long files are cut to the regions around each change unless `full`."""
    stripped = strip_comments(e["path"], e["head"]).splitlines()
    added = [i for i in e["added"] if i <= len(stripped) and stripped[i - 1].strip()]
    removed: dict[int, list[str]] = {}
    if e.get("base") and e.get("removed"):
        old = strip_comments(e["path"], e["base"]).splitlines()
        for left, pos in e["removed"]:
            if left <= len(old) and old[left - 1].strip():
                removed.setdefault(min(pos, len(stripped) + 1), []).append(old[left - 1])
    if not added and not removed:
        return None, None
    added_set = set(added)
    if full or len(stripped) <= 400:
        show = list(range(1, len(stripped) + 1))
    else:
        show = sorted({j for i in [*added, *removed] for j in range(max(1, i - 40), min(len(stripped), i + 40) + 1)})
    out, prev = [], 0
    for i in show:
        if prev and i != prev + 1:
            out.append("     ...")
        out += [f"-     | {r}" for r in removed.get(i, [])]
        out.append(f"{'+' if i in added_set else ' '}{i:>5}| {stripped[i - 1]}")
        prev = i
    out += [f"-     | {r}" for r in removed.get(len(stripped) + 1, [])]
    numbered = "\n".join(out)
    if full and len(numbered) > max_chars:
        return _chunk(e, max_chars)  # too long to show whole: fall back to the changed regions
    if len(numbered) > max_chars:
        return None, f"change is too large to send to the LLM ({len(numbered)} chars); not LLM-scanned"
    changed = [(i, f"+{i:>5}| {stripped[i - 1]}") for i in added] + [(pos - 0.5, f"-     | {r}") for pos, rs in removed.items() for r in rs]
    added_only = "\n".join(line for _, line in sorted(changed, key=lambda x: x[0]))
    sensitive = is_sensitive(e["path"])
    if len(added_only) > 8000:
        added_only = added_only[:8000] + "\n(more changed lines not shown)"
        sensitive = True  # the triager only saw part of it, so don't let it triage this out
    return {"id": f"c{abs(hash(e['path'])) % 10**8}", "path": e["path"], "route": e["route"], "sensitive": sensitive,
            "package": package_of(e["path"]),
            "numbered": numbered, "added_only": added_only}, None


# =========================================================================== rendering

def _comment(d: dict) -> str:
    tags = [f"`{d['compliance_rule']}`"] if d.get("compliance_rule") else []
    meta = [SOURCE.get(d["source"], d["source"])]
    if d["source"] == "llm":
        meta.append(f"confidence {d['confidence']:.2f} × severity → score {d['score']}")
    elif d["source"] == "semgrep":
        meta.append(f"rule `{d['rule_id']}`")
    if d.get("owasp"):
        meta.append(d["owasp"])
    out = [f"<!-- secscan:fid={d['id']} -->",
           f"{ICON[d['severity']]} **{d['severity'].title()}: {d['title']}** {' '.join(tags)}".rstrip(),
           f"<sub>{' · '.join(meta)}</sub>", "", d["detail"]]
    if d.get("remediation"):
        out += ["", f"**Fix:** {d['remediation']}"]
    if d["severity"] == "critical":
        why = "Compliance-rule breaches are always Critical. " if d.get("compliance_rule") else ""
        out += ["", f"> ⛔ **Blocks merge.** {why}The PR author must reply to this comment (fix, or explain why it is a false positive / accepted risk), and a security-team member must approve the PR."]
    return "\n".join(out)


def _summary(verdict, placed, entries, errors, notes, metrics, llm, head) -> str:
    counts = {s: sum(1 for d in placed if d["severity"] == s) for s in ORDER}
    count_text = ", ".join(f"{ICON[s]} {counts[s]} {s}" for s in ORDER if counts[s]) or "no findings"
    head_line = {
        "auto-approved": "## ✅ Security scan: LGTM (auto-approved)\nOnly docs, static assets or comments changed; no analysis needed beyond the secrets scan.",
        "lgtm": "## ✅ Security scan: LGTM\nNo security findings. Nothing blocks this PR.",
        "comments": f"## 🟡 Security scan: {len(placed)} non-blocking finding{'s' if len(placed) != 1 else ''}\n{count_text}. None are Critical, so nothing blocks this PR; please read the inline comments.",
        "blocked": f"## ⛔ Security scan: blocked\n{count_text}. Critical findings block the merge until the author replies to each one **and** a security-team member approves the PR.",
        "incomplete": "## ⚠️ Security scan: incomplete\nPart of the scan failed, so this PR needs a security-team approval.",
    }[verdict]
    out = [head_line, ""]
    loose = [d for d in placed if not d["inline"]]
    if loose:
        out += ["### Findings without a line in the diff", ""] + [_comment(d) + "\n" for d in loose]
    if errors:
        out += ["### Scan errors", ""] + [f"- {e}" for e in errors] + [""]
    if notes:
        out += ["### Notes", ""] + [f"- {x}" for x in notes] + [""]
    out += ["<details><summary>How each file was routed</summary>", "", "| File | Route | Handling |", "|---|---|---|"]
    for e in entries:
        reason = f" ({e['reason']})" if e.get("reason") else ""
        out.append(f"| `{e['path']}` | {e['route']} | {e['handling']}{reason} |")
    out += ["", "</details>", ""]
    models = llm["usage"].get("models")
    llm_text = (f"LLM ${metrics['llm_usd']:.3f} over {metrics['llm_calls']} calls ({models['triage']} triage → {models['scan']} scan)"
                if metrics["llm_calls"] else "no LLM calls")
    out.append(f"<sub>Scanned `{head[:7]}` in {metrics['duration_s']}s · {llm_text} · budget 15 min / $2.00 · scanner ran from `main`</sub>")
    return "\n".join(out)


def _step_summary(text: str):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a") as fh:
            fh.write(text + "\n")


# =========================================================================== gate

def gate(gh: GitHub, n: int, pr: dict | None = None) -> dict:
    cfg = config()
    pr = pr or gh.pr(n)
    head, author = pr["head"]["sha"], pr["user"]["login"]
    records = aws.audit_records(_pk(gh, n))
    scans = [r["body"] for r in records if r["type"] == "SCAN" and r["body"]["head_sha"] == head]
    if not scans:
        return {"gate": "no scan recorded for the head commit yet"}
    s = scans[-1]
    crit = [f for f in s["findings"] if f["severity"] == "critical"]
    ctx, url = cfg["status_context"], s.get("review_url")

    if not crit and not s["errors"]:
        desc = {"lgtm": "LGTM: no security findings", "auto-approved": "LGTM: auto-approved (docs/static/comments only)",
                "comments": f"{len(s['findings'])} non-blocking finding(s)"}[s["verdict"]]
        gh.set_status(head, "success", desc, ctx, url)
        return {"gate": "open", "verdict": s["verdict"]}

    # --- author replies on each critical thread
    replies = {}
    review_comments = gh.review_comments(n)
    posted_at = {c["id"]: c["created_at"] for c in review_comments}
    for c in review_comments:
        if c.get("in_reply_to_id") and c["user"]["login"] == author and c["user"]["type"] != "Bot":
            replies.setdefault(c["in_reply_to_id"], c["html_url"])
    need_reply = [f for f in crit if f.get("comment_id")]
    replied = [f for f in need_reply if f["comment_id"] in replies]

    # --- security-team stamp: an approving review from a team member. GitHub itself
    # does not let anyone approve their own PR.
    #
    # How long a stamp lasts is `approval_persistence` in config.yml:
    #   until_new_critical  it survives later pushes until a scan reports a Critical
    #                       finding that did not exist when it was given (default)
    #   always              one stamp covers the PR for good
    #   per_commit          every push needs a new stamp
    team = set(cfg["security_team"])
    mode = cfg.get("approval_persistence", "until_new_critical")
    signoff, rejected, stale = None, [], None
    approvals = sorted(((r.get("submitted_at") or "", r) for r in gh.reviews(n) if r["state"] == "APPROVED"), key=lambda x: x[0])
    for when, r in approvals:
        login = r["user"]["login"]
        if login not in team:
            rejected.append(f"@{login} approved but is not on the security team")
            continue
        stamp = {"by": login, "at": when, "url": r["html_url"], "commit": r["commit_id"][:7]}
        if mode == "per_commit" or s["errors"]:
            # An incomplete scan left code unreviewed, so it always needs a stamp of its own.
            ok = r["commit_id"] == head and when >= s["scanned_at"]
            new_since = []
        elif mode == "always":
            ok, new_since = True, []
        else:
            seen_before = {f["id"] for x in records if x["type"] == "SCAN" and x["body"]["scanned_at"] <= when
                           for f in x["body"]["findings"] if f["severity"] == "critical"}
            new_since = [f for f in crit if f["id"] not in seen_before
                         and not (f.get("comment_id") in posted_at and posted_at[f["comment_id"]] <= when)]
            ok = not new_since
        if ok:
            signoff, stale = stamp, None
        else:
            stale = {**stamp, "new": [f["title"] for f in new_since]}

    passed = len(replied) == len(need_reply) and signoff is not None
    if passed:
        desc = f"Passed: {len(crit)} critical acknowledged by author, approved by @{signoff['by']}"
    else:
        todo = []
        if len(replied) < len(need_reply):
            todo.append(f"author reply on {len(need_reply) - len(replied)} of {len(need_reply)} critical finding(s)")
        if not signoff:
            todo.append("security-team approval")
        desc = "Blocked: needs " + " + ".join(todo)
    gh.set_status(head, "success" if passed else "failure", desc, ctx, url)

    # --- one sticky checklist comment per PR
    lines = [GATE_MARKER, f"### {'✅ Security gate: passed' if passed else '⛔ Security gate: blocked'}", "",
             f"Commit `{head[:7]}` has **{len(crit)} Critical** finding{'s' if len(crit) != 1 else ''}"
             + (" and scan errors" if s["errors"] else "") + ". To merge:", ""]
    for f in need_reply:
        mark = "x" if f["comment_id"] in replies else " "
        lines.append(f"- [{mark}] @{author} replies to [{f['title']}]({f['comment_url']}) (`{f['path']}:{f['line']}`)")
    for f in crit:
        if not f.get("comment_id"):
            lines.append(f"- [ ] {f['title']} (`{f['path']}`): no inline thread; covered by the security sign-off")
    who = " or ".join(f"@{t}" for t in sorted(team))
    if signoff:
        lines.append(f"- [x] Security-team stamp: [approved by @{signoff['by']}]({signoff['url']}) on `{signoff['commit']}`")
    elif stale and stale["new"]:
        lines.append(f"- [ ] Security-team stamp: @{stale['by']}'s approval predates {len(stale['new'])} new Critical "
                     f"finding{'s' if len(stale['new']) != 1 else ''} ({'; '.join(stale['new'])}). Needs a fresh approval from {who}")
    elif stale:
        lines.append(f"- [ ] Security-team stamp: @{stale['by']}'s approval was for an earlier commit. Needs a fresh approval from {who}")
    else:
        lines.append(f"- [ ] Security-team stamp: an approving review from {who} (someone other than the PR author)")
    lines += [f"- ⚠️ Ignored: {r}" for r in rejected]
    keeps = {"until_new_critical": "a security-team approval stays valid unless a scan reports a new Critical finding",
             "always": "a security-team approval stays valid", "per_commit": "the approval must be on the latest commit"}[mode]
    lines += ["", f"<sub>A new push re-runs the scan. Replies on findings that are still present carry over; {keeps}.</sub>"]
    body = "\n".join(lines)

    gates = [r["body"] for r in records if r["type"] == "GATE"]
    sticky = gates[-1].get("sticky_comment_id") if gates else None
    state = {"head_sha": head, "passed": passed, "replied": sorted(f["id"] for f in replied),
             "signoff": signoff, "rejected": rejected, "stale_approval": stale}
    last_state = {k: gates[-1].get(k) for k in state} if gates else None
    if state != last_state:
        if sticky:
            gh.update_issue_comment(sticky, body)
        else:
            sticky = gh.create_issue_comment(n, body)["id"]
        aws.audit_append(_pk(gh, n), "GATE", {**state, "sticky_comment_id": sticky, "evaluated_at": aws.now_iso(),
                                               "critical_findings": [f["id"] for f in crit]})
    return {"gate": "passed" if passed else "blocked", "status": desc}
