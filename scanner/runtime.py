"""Local stand-in for the AWS event plumbing (API Gateway webhook -> Lambda,
EventBridge schedule -> ECS). Used by GitHub Actions and by hand.

  python -m scanner.runtime webhook                 # event from $GITHUB_EVENT_NAME / $GITHUB_EVENT_PATH
  python -m scanner.runtime cron                    # hourly intel refresh
  python -m scanner.runtime scan  --repo o/r --pr 3 [--dry-run]
  python -m scanner.runtime gate  --repo o/r --pr 3
  python -m scanner.runtime kpis                    # KPIs / SLOs from the audit table
  python -m scanner.runtime dashboard               # write DASHBOARD.md into the mock AWS state dir
  python -m scanner.runtime monitor --repo o/r      # evaluate the paging rule (opens / closes the page issue)
  python -m scanner.runtime verify                  # verify every audit hash chain
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
from pathlib import Path

from scanner import aws
from scanner.common import config


def _load_env():
    env = Path(".env")
    if env.exists():
        for line in env.read_text().splitlines():
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip("'\""))
    if not os.environ.get("GITHUB_TOKEN"):
        try:
            os.environ["GITHUB_TOKEN"] = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            pass


def _main_packages() -> list[list[str]]:
    """Dependencies pinned on the checked-out tree (main), for the hourly refresh."""
    from scanner.reproducible.task import _SPEC_VERSION, _package_json_deps

    out = set()
    for p in Path(".").glob("packages/*/package.json"):
        for name, (spec, _) in _package_json_deps(p.read_text()).items():
            if _SPEC_VERSION.match(spec):
                out.add(("npm", name))
    return [list(x) for x in sorted(out)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["webhook", "cron", "scan", "gate", "kpis", "verify", "dashboard", "monitor"])
    ap.add_argument("--repo")
    ap.add_argument("--pr", type=int)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--all-main-deps", action="store_true", help="cron: also refresh every dependency pinned on main")
    args = ap.parse_args()
    _load_env()

    with aws.mock_aws_session():
        if args.command == "webhook":
            payload = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
            result = aws.invoke_lambda("scanning-bot", {"github_event": os.environ["GITHUB_EVENT_NAME"], "payload": payload})
        elif args.command == "cron":
            result = aws.run_task("reproducible-analysis", {"mode": "cron", "packages": _main_packages() if args.all_main_deps else []})
        elif args.command in ("scan", "gate"):
            event = "pull_request_target" if args.command == "scan" else "pull_request_review"
            result = aws.invoke_lambda("scanning-bot", {"github_event": event, "dry_run": args.dry_run, "payload": {
                "action": "synchronize", "repository": {"full_name": args.repo}, "pull_request": {"number": args.pr}}})
            if args.dry_run:
                result = {k: v for k, v in result.items() if k != "findings"}
        elif args.command == "dashboard":
            from scanner import observability

            repo = args.repo or os.environ.get("GITHUB_REPOSITORY")
            text = observability.write_dashboard(repo)
            summary = os.environ.get("GITHUB_STEP_SUMMARY")
            if summary:  # the SLO table also shows on the workflow run page
                with open(summary, "a") as fh:
                    fh.write(text.split("## Time to final result")[0].split("## LLM cost per scan")[0])
            print(text.split("## Paging rule")[0])
            return
        elif args.command == "monitor":
            result = aws.invoke_lambda("slo-monitor", {"repo": args.repo or os.environ["GITHUB_REPOSITORY"], "dry_run": args.dry_run})
        elif args.command == "verify":
            result = {pk: aws.audit_verify(pk) for pk in aws.audit_all_pks()}
            for pk, (ok, count) in result.items():
                print(f"{'OK  ' if ok else 'FAIL'} {pk}: {count} records")
            sys.exit(0 if all(ok for ok, _ in result.values()) else 1)
        else:
            return kpis()
    print(json.dumps(result, indent=1, default=str))


def kpis():
    budget = config()["budget"]
    scans = [r["body"] for pk in aws.audit_all_pks() for r in aws.audit_records(pk) if r["type"] == "SCAN"]
    if not scans:
        print("no scans recorded")
        return
    durations = sorted(s["metrics"]["duration_s"] for s in scans)
    costs = [s["metrics"]["llm_usd"] for s in scans]
    p95 = durations[min(len(durations) - 1, int(len(durations) * 0.95))]
    verdicts = {}
    for s in scans:
        verdicts[s["verdict"]] = verdicts.get(s["verdict"], 0) + 1
    print(f"scans                {len(scans)}")
    print(f"verdicts             {verdicts}")
    print(f"duration p50 / p95   {statistics.median(durations):.0f}s / {p95:.0f}s   (SLO: p95 < {budget['max_seconds']}s -> {'OK' if p95 < budget['max_seconds'] else 'BREACH'})")
    print(f"LLM cost avg / max   ${statistics.mean(costs):.3f} / ${max(costs):.3f}   (SLO: avg <= ${budget['max_usd']:.2f} -> {'OK' if statistics.mean(costs) <= budget['max_usd'] else 'BREACH'})")
    print(f"scan errors          {sum(1 for s in scans if s['errors'])} of {len(scans)} scans")
    print(f"critical findings    {sum(s['metrics']['findings_critical'] for s in scans)}")


if __name__ == "__main__":
    main()
