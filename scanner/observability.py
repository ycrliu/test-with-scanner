"""KPIs, SLOs, the dashboard and the pager.

Every scan writes its metrics to the audit table (and emits them as a CloudWatch
EMF log line). Everything here is derived from that table.

  dashboard  renders DASHBOARD.md: SLO table, charts and recent scans. GitHub
             renders the Markdown and the Mermaid charts natively, so there is
             nothing to host. Stands in for a CloudWatch / Grafana dashboard.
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
        rows.append({"name": name, "target": f"p{p} ≤ {fmt(target)}", "actual": "no data" if actual is None else fmt(actual),
                     "ok": None if actual is None else actual <= target, "n": len(values)})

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
    rows.append({"name": "Coverage (changed files analysed as routed)", "target": f"≥ {slo['coverage']:.0%}",
                 "actual": "no data" if cov is None else f"{cov:.1%}", "ok": None if cov is None else cov >= slo["coverage"],
                 "n": len(covered)})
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


# --------------------------------------------------------------------------- dashboard

def render_dashboard(scans: list[dict], repo: str | None = None) -> str:
    slo = config()["slo"]
    mark = {True: "✅ met", False: "🔴 breached", None: "⚪ no data"}
    rows = kpis(scans)
    page = paging_state(scans)
    prs = {s["pr"] for s in scans}
    link = (lambda n: f"[#{n}](https://github.com/{repo}/pull/{n})") if repo else (lambda n: f"#{n}")
    out = ["# PR security scanner: dashboard", "",
           f"_Generated {aws.now_iso()} from the `{aws.SCANS_TABLE}` table: {len(scans)} scans across {len(prs)} PRs. "
           "Demo stand-in for the CloudWatch dashboard; regenerated on every scanner run._", "",
           "## SLOs", "", "| KPI | Target | Actual | Status | Scans measured |", "|---|---|---|---|---|"]
    out += [f"| {r['name']} | {r['target']} | {r['actual']} | {mark[r['ok']]} | {r['n']} |" for r in rows]
    out += ["", "Times are measured from the pull-request event to the result appearing on the PR, so runner queueing "
                "and start-up count. Scans recorded before these timers existed are not in the time rows.", "",
            "## Paging rule", "",
            f"The security on-call is paged when more than {slo['page_fraction']:.0%} of PR scans in the last "
            f"{slo['window_hours']}h took over {slo['slow_s'] // 60} minutes or produced no result.", "",
            f"**{'🔴 PAGING' if page['paging'] else '✅ Not paging'}**: {page['slow'] + len(page['stuck'])} of {page['total']} "
            f"scans slow or missing in the window ({page['fraction']:.0%}).", ""]

    timed = [s for s in scans if "time_to_final_s" in s["metrics"]][-30:]
    if len(timed) >= 2:
        ys = [round(s["metrics"]["time_to_final_s"]) for s in timed]
        out += ["## Time to final result, last scans (seconds)", "", "```mermaid", "xychart-beta",
                f'    x-axis "scan" [{", ".join(str(i + 1) for i in range(len(ys)))}]',
                f'    y-axis "seconds" 0 --> {max(max(ys), 60)}', f"    bar [{', '.join(map(str, ys))}]", "```", ""]
    recent = scans[-30:]
    if len(recent) >= 2:
        ys = [round(s["metrics"]["llm_usd"], 3) for s in recent]
        out += ["## LLM cost per scan, last scans (USD)", "", "```mermaid", "xychart-beta",
                f'    x-axis "scan" [{", ".join(str(i + 1) for i in range(len(ys)))}]',
                f'    y-axis "USD" 0 --> {max(max(ys), 0.1)}', f"    bar [{', '.join(map(str, ys))}]", "```", ""]

    verdicts: dict[str, int] = {}
    for s in scans:
        verdicts[s["verdict"]] = verdicts.get(s["verdict"], 0) + 1
    out += ["## Verdicts", "", "```mermaid", "pie showData"] + [f'    "{k}" : {v}' for k, v in sorted(verdicts.items())] + ["```", ""]

    # Findings from the latest scan of each PR (so re-scans are not double counted).
    latest = {s["pr"]: s for s in scans}
    by_source: dict[str, dict[str, int]] = {}
    rules: dict[str, dict] = {}
    for s in latest.values():
        for f in s["findings"]:
            by_source.setdefault(f["source"], {}).setdefault(f["severity"], 0)
            by_source[f["source"]][f["severity"]] += 1
            if f["source"] == "semgrep":
                r = rules.setdefault(f["rule_id"], {"hits": 0, "prs": set(), "critical": False})
                r["hits"] += 1; r["prs"].add(s["pr"]); r["critical"] |= f["severity"] == "critical"
    out += ["## Findings by source (latest scan of each PR)", "", "| Source | Critical | High | Medium | Low |", "|---|---|---|---|---|"]
    out += [f"| {src} | {c.get('critical', 0)} | {c.get('high', 0)} | {c.get('medium', 0)} | {c.get('low', 0)} |" for src, c in sorted(by_source.items())]
    out += ["", "## Semgrep rule activity", "", "A rule that fires on many PRs without leading to fixes is a candidate for tuning or demotion.", "",
            "| Rule | Hits | PRs | Blocking |", "|---|---|---|---|"]
    out += [f"| `{k}` | {v['hits']} | {len(v['prs'])} | {'yes' if v['critical'] else 'no'} |" for k, v in sorted(rules.items(), key=lambda x: -x[1]["hits"])] or ["| (none yet) | | | |"]

    out += ["", "## Recent scans", "", "| When (UTC) | PR | Verdict | Files | Covered | To deterministic | To final | LLM cost | Critical |", "|---|---|---|---|---|---|---|---|---|"]
    for s in reversed(scans[-20:]):
        m = s["metrics"]
        t = lambda k: f"{m[k]:.0f}s" if k in m else "n/a"
        cov = f"{m['files_covered']}/{m['files']}" if "files_covered" in m else "n/a"
        out.append(f"| {s['scanned_at'][5:16].replace('T', ' ')} | {link(s['pr'])} | {s['verdict']} | {m['files']} | {cov} | "
                   f"{t('time_to_deterministic_s')} | {t('time_to_final_s')} | ${m['llm_usd']:.3f} | {m['findings_critical']} |")
    failed = [s for s in scans if s["errors"]][-5:]
    if failed:
        out += ["", "## Latest scan errors", ""]
        out += [f"- {s['scanned_at'][5:16].replace('T', ' ')} {link(s['pr'])}: {len(s['errors'])} error(s), first: `{s['errors'][0][:140]}`" for s in reversed(failed)]
    return "\n".join(out) + "\n"


def write_dashboard(repo: str | None = None) -> str:
    text = render_dashboard(load_scans(), repo)
    (aws.state_dir() / "DASHBOARD.md").write_text(text)
    return text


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
                + "\n\nRunbook: check the `security-scan` workflow runs and the dashboard on the `mock-aws-state` branch. "
                  "Demo stand-in for a PagerDuty page to the security on-call.")
        issue = gh.create_issue(f"{PAGE_TITLE}: {state['fraction']:.0%} of PRs affected", body)
        return {"paging": True, "action": "page opened", "issue": issue.get("html_url"), "summary": summary}
    if not state["paging"] and open_pages:
        for i in open_pages:
            gh.close_issue(i["number"], f"Recovered: {summary}")
        return {"paging": False, "action": "page resolved", "summary": summary}
    return {"paging": state["paging"], "action": "none", "summary": summary}
