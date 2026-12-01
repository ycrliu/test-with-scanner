"""KPIs, SLOs, the dashboard and the pager.

Every scan writes its metrics to the audit table (and emits them as a CloudWatch
EMF log line). Everything here is derived from that table.

  snapshot   the KPI / SLO data behind the live dashboard (scanner/dashboard), a
             local web page that stands in for a CloudWatch / Grafana dashboard.
  monitor    evaluates the paging rule and opens (or closes) a GitHub issue.
             Stands in for a CloudWatch alarm -> PagerDuty.

Needs only the gate requirements (no model SDK, no Semgrep).
"""
from __future__ import annotations

import calendar
import math
import time

from scanner import aws
from scanner.common import config

PAGE_TITLE = "[page] Security scanner slow-down"


def _epoch(iso: str) -> int:
    return calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))


def load_scans() -> list[dict]:
    scans = [r["body"] for pk in aws.audit_all_pks() for r in aws.audit_records(pk) if r["type"] == "SCAN"]
    return sorted(scans, key=lambda s: s["scanned_at"])


def load_gates() -> dict[int, dict]:
    """Latest gate evaluation per PR number."""
    gates = {}
    for pk in aws.audit_all_pks():
        records = [r["body"] for r in aws.audit_records(pk) if r["type"] == "GATE"]
        if records:
            gates[int(pk.rsplit("#", 1)[1])] = records[-1]
    return gates


def error_kind(message: str) -> str:
    """Bucket a scan error by cause, for the failures panel."""
    m = message.lower()
    if "budget" in m or "too large" in m:
        return "left unscanned for budget or size"
    if "declined" in m:
        return "model declined the request"
    if "api error" in m or "rate limited" in m or "connection error" in m or "no parseable output" in m:
        return "model API failure"
    if "grype" in m or "base image" in m:
        return "Grype / image scan"
    if m.startswith("semgrep"):
        return "Semgrep"
    return "other"


def percentile(values: list[float], p: float) -> float | None:
    """Nearest-rank percentile; None when there are no samples."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(p / 100 * len(ordered)) - 1)]


def kpis(scans: list[dict]) -> list[dict]:
    """One row per SLO: name, target, actual, ok, sample count."""
    slo = config()["slo"]
    rows = []

    def add(name, values, p, target, fmt):
        actual = percentile(values, p)
        rows.append({"name": f"{name} (p{p})", "target": f"≤ {fmt(target)}", "actual": "no data" if actual is None else fmt(actual),
                     "ok": None if actual is None else actual <= target, "n": len(values),
                     "trend": values[-30:], "limit": target})

    secs = lambda v: f"{v:.0f}s" if v < 120 else f"{v / 60:.1f} min"
    usd = lambda v: f"${v:.2f}"
    det = [s["metrics"]["time_to_deterministic_s"] for s in scans if "time_to_deterministic_s" in s["metrics"]]
    fin = [s["metrics"]["time_to_final_s"] for s in scans if "time_to_final_s" in s["metrics"]]
    cost = [s["metrics"]["llm_usd"] for s in scans]
    add("Time to deterministic result", det, 99, slo["time_to_deterministic_s"]["p99"], secs)
    add("Time to final result", fin, 95, slo["time_to_final_s"]["p95"], secs)
    add("Time to final result", fin, 99, slo["time_to_final_s"]["p99"], secs)
    covered = [s for s in scans if "files_covered" in s["metrics"]]
    files = sum(s["metrics"]["files"] for s in covered)
    cov = sum(s["metrics"]["files_covered"] for s in covered) / files if files else None
    rows.append({"name": "Coverage of changed files", "target": f"≥ {slo['coverage']:.0%}",
                 "actual": "no data" if cov is None else f"{cov:.1%}", "ok": None if cov is None else cov >= slo["coverage"],
                 "n": len(covered), "limit": slo["coverage"],
                 "trend": [s["metrics"]["files_covered"] / s["metrics"]["files"] for s in covered if s["metrics"]["files"]][-30:]})
    add("LLM cost per PR scan", cost, 95, slo["cost_usd"]["p95"], usd)
    add("LLM cost per PR scan", cost, 99, slo["cost_usd"]["p99"], usd)
    return rows


def paging_state(scans: list[dict], stuck: list[dict] | None = None, now: float | None = None) -> dict:
    """The paging rule: more than `page_fraction` of PR scans in the window were slower
    than `slow_s`. `stuck` are open PRs whose head commit has no scan result at all."""
    slo = config()["slo"]
    now = now or time.time()
    recent = [s for s in scans if now - _epoch(s["scanned_at"]) <= slo["window_hours"] * 3600]
    slow = [s for s in recent if s["metrics"].get("time_to_final_s", s["metrics"]["duration_s"]) > slo["slow_s"]]
    stuck = stuck or []
    total = len(recent) + len(stuck)
    fraction = (len(slow) + len(stuck)) / total if total else 0.0
    return {"total": total, "slow": len(slow), "stuck": stuck, "fraction": fraction, "paging": fraction > slo["page_fraction"]}


# --------------------------------------------------------------------------- dashboard data

def snapshot(scans: list[dict]) -> dict:
    """Everything the live dashboard shows that comes from the scan table."""
    page = paging_state(scans)
    latest = {s["pr"]: s for s in scans}  # findings from the latest scan of each PR, so re-scans are not double counted
    by_source: dict[str, dict[str, int]] = {}
    rules: dict[str, dict] = {}
    for s in latest.values():
        for f in s["findings"]:
            by_source.setdefault(f["source"], {"critical": 0, "high": 0, "medium": 0, "low": 0})[f["severity"]] += 1
            if f["source"] == "semgrep":
                r = rules.setdefault(f["rule_id"], {"rule": f["rule_id"], "hits": 0, "prs": set(), "blocking": False})
                r["hits"] += 1; r["prs"].add(s["pr"]); r["blocking"] |= f["severity"] == "critical"
    verdicts: dict[str, int] = {}
    for s in scans:
        verdicts[s["verdict"]] = verdicts.get(s["verdict"], 0) + 1
    slo = config()["slo"]
    now = time.time()
    window = [s for s in scans if now - _epoch(s["scanned_at"]) <= slo["window_hours"] * 3600]
    failed = [s for s in window if s["errors"]]
    kinds: dict[str, int] = {}
    for s in failed:
        for k in {error_kind(e) for e in s["errors"]}:
            kinds[k] = kinds.get(k, 0) + 1
    clean = [s for s in scans if not s["errors"]]
    return {
        "health": {"scans_window": len(window), "failed_window": len(failed),
                   "error_rate": len(failed) / len(window) if window else 0.0,
                   "last_ok_at": clean[-1]["scanned_at"] if clean else None,
                   "last_scan_at": scans[-1]["scanned_at"] if scans else None,
                   "llm_fallbacks": sum(s["metrics"].get("llm_fallbacks", 0) for s in window)},
        "failures": {"kinds": kinds,
                     "scans": [{"pr": s["pr"], "at": s["scanned_at"], "count": len(s["errors"]), "first": s["errors"][0][:220],
                                "kinds": sorted({error_kind(e) for e in s["errors"]})} for s in reversed(failed[-8:])]},
        "totals": {"scans": len(scans), "prs": len(latest)},
        "kpis": kpis(scans),
        "paging": {"paging": page["paging"], "affected": page["slow"] + len(page["stuck"]), "total": page["total"],
                   "fraction": page["fraction"], "threshold": slo["page_fraction"], "slow_minutes": slo["slow_s"] // 60,
                   "window_hours": slo["window_hours"]},
        "targets": {"final_p95_s": slo["time_to_final_s"]["p95"], "cost_p95_usd": slo["cost_usd"]["p95"]},
        "verdicts": verdicts,
        "by_source": by_source,
        "rules": sorted(({**r, "prs": len(r["prs"])} for r in rules.values()), key=lambda r: -r["hits"]),
        "scans": [{"pr": s["pr"], "head": s["head_sha"], "at": s["scanned_at"], "verdict": s["verdict"],
                   "files": s["metrics"]["files"], "covered": s["metrics"].get("files_covered"),
                   "to_deterministic_s": s["metrics"].get("time_to_deterministic_s"),
                   "to_final_s": s["metrics"].get("time_to_final_s"), "duration_s": s["metrics"]["duration_s"],
                   "cost_usd": s["metrics"]["llm_usd"], "errors": len(s["errors"]),
                   **{k: s["metrics"][f"findings_{k}"] for k in ("critical", "high", "medium", "low")}} for s in scans],
    }


# --------------------------------------------------------------------------- monitor / pager

def monitor_handler(event: dict, _ctx) -> dict:
    """Evaluate the paging rule; open or resolve the page. The page is a GitHub issue."""
    from scanner.github import GitHub

    gh = GitHub(aws.get_secret("pager-token"), event["repo"], dry_run=event.get("dry_run", False))
    slo = config()["slo"]
    scans = load_scans()
    scanned = {s["head_sha"] for s in scans}
    now = time.time()
    # An open PR whose head commit has had no result for longer than the threshold: a
    # lost webhook or a hung scan. It never shows up in the table, so look for it here.
    stuck = [{"pr": p["number"], "head": p["head"]["sha"][:7]} for p in gh.open_prs()
             if p["head"]["sha"] not in scanned and now - _epoch(p["updated_at"]) > slo["slow_s"]]
    state = paging_state(scans, stuck, now)
    open_pages = [i for i in gh.issues() if i["title"].startswith(PAGE_TITLE)]
    summary = (f"{state['slow'] + len(stuck)} of {state['total']} PR scans in the last {slo['window_hours']}h were slower than "
               f"{slo['slow_s'] // 60} minutes or have no result ({state['fraction']:.0%}; threshold {slo['page_fraction']:.0%}).")
    if state["paging"] and not open_pages:
        body = (f"{summary}\n\n- Slow scans: {state['slow']}\n- PRs with no result: "
                + (", ".join(f"#{s['pr']} (`{s['head']}`)" for s in stuck) or "none")
                + "\n\nRunbook: check the `security-scan` workflow runs and the live dashboard (`python -m scanner.runtime serve`). "
                  "Demo stand-in for a PagerDuty page to the security on-call.")
        issue = gh.create_issue(f"{PAGE_TITLE}: {state['fraction']:.0%} of PRs affected", body)
        return {"paging": True, "action": "page opened", "issue": issue.get("html_url"), "summary": summary}
    if not state["paging"] and open_pages:
        for i in open_pages:
            gh.close_issue(i["number"], f"Recovered: {summary}")
        return {"paging": False, "action": "page resolved", "summary": summary}
    return {"paging": state["paging"], "action": "none", "summary": summary}
