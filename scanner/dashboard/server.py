"""Live dashboard, served on localhost. Demo stand-in for a CloudWatch / Grafana board.

    python -m scanner.runtime serve --repo owner/name      ->  http://127.0.0.1:8787

A background loop keeps one snapshot fresh, and the page polls it:
  * the scan table: pulled from the `mock-aws-state` branch (where CI persists the
    mocked DynamoDB table) and read through the same boto3 code as everything else
  * GitHub, for what the table cannot know yet: open PRs, each one's gate status,
    and scans that are queued or running right now

Read-only. Binds to 127.0.0.1 only and needs just the gate requirements.
"""
from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import requests

from scanner import aws, observability
from scanner.common import config

PAGE = Path(__file__).parent / "index.html"
REFRESH_SECONDS = 8
_state = {"ready": False}
_lock = threading.Lock()

_QUERY = """query($owner:String!,$name:String!){repository(owner:$owner,name:$name){
  pullRequests(states:OPEN,first:50,orderBy:{field:UPDATED_AT,direction:DESC}){nodes{
    number title url updatedAt headRefOid headRefName baseRefName reviewDecision author{login}
    commits(last:1){nodes{commit{status{contexts{context state description createdAt}}}}}}}}}"""


def _github(repo: str, token: str) -> tuple[list[dict], dict[str, str], list[dict]]:
    """(open PRs with their gate status, {branch: what is running on it}, scanner runs that crashed in the last 24h)."""
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    owner, name = repo.split("/")
    r = requests.post("https://api.github.com/graphql", headers=headers, timeout=20,
                      json={"query": _QUERY, "variables": {"owner": owner, "name": name}})
    r.raise_for_status()
    body = r.json()
    if body.get("errors"):
        raise RuntimeError(body["errors"][0]["message"])
    context = config()["status_context"]
    prs = []
    for n in body["data"]["repository"]["pullRequests"]["nodes"]:
        status = (n["commits"]["nodes"][0]["commit"]["status"] or {}).get("contexts", []) if n["commits"]["nodes"] else []
        gate = next((c for c in status if c["context"] == context), None)
        prs.append({"number": n["number"], "title": n["title"], "url": n["url"], "updated_at": n["updatedAt"],
                    "author": (n["author"] or {}).get("login", "?"), "head": n["headRefOid"], "branch": n["headRefName"],
                    "base": n["baseRefName"], "review": n["reviewDecision"],
                    "gate": {"state": gate["state"].lower(), "description": gate["description"], "since": gate["createdAt"]} if gate else None})
    runs = requests.get(f"https://api.github.com/repos/{repo}/actions/runs", headers=headers, timeout=20,
                        params={"per_page": 100}).json().get("workflow_runs", [])
    running, crashed = {}, []
    day_ago = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 86400))
    for run in runs:
        if run["name"] != "security-scan":
            continue
        kind = "scan" if run["event"] == "pull_request_target" else "gate re-check"
        if run["status"] != "completed":
            running.setdefault(run["head_branch"], f"{kind} {run['status'].replace('_', ' ')}")
        elif run["conclusion"] in ("failure", "timed_out") and run["created_at"] >= day_ago:
            crashed.append({"url": run["html_url"], "branch": run["head_branch"], "at": run["created_at"],
                            "kind": kind, "conclusion": run["conclusion"]})
    return prs, running, crashed


def _refresh(repo: str, token: str) -> dict:
    state_dir = aws.state_dir()
    if (state_dir / ".git").exists():  # the checked-out mock-aws-state branch
        subprocess.run(["git", "-C", str(state_dir), "pull", "-q", "--ff-only", "origin", "mock-aws-state"],
                       capture_output=True, timeout=60)
    with aws.mock_aws_session():
        scans = observability.load_scans()
        gates = observability.load_gates()
    snap = observability.snapshot(scans)
    prs, running, crashed = _github(repo, token)
    by_head = {s["head_sha"]: s for s in scans}  # later scans of the same commit win
    now = time.time()
    queue, stuck = [], []
    for pr in prs:
        s = by_head.get(pr["head"])
        pr["running"] = running.get(pr["branch"])
        age_min = (now - observability._epoch(pr["updated_at"])) / 60
        if not s and not pr["running"] and age_min > 5:
            stuck.append({"number": pr["number"], "title": pr["title"], "url": pr["url"], "minutes": round(age_min)})
        g = gates.get(pr["number"])
        if pr["gate"] and pr["gate"]["state"] in ("failure", "error") and g and g["head_sha"] == pr["head"]:
            # Whose move is it? Security's once the author has answered every Critical.
            need = len(g.get("critical_findings", []))
            replied = len(g.get("replied", []))
            queue.append({"number": pr["number"], "title": pr["title"], "url": pr["url"], "author": pr["author"],
                          "criticals": need, "replied": replied, "since": pr["gate"]["since"],
                          "waiting_on": "security" if replied >= need and not g.get("signoff") else "author",
                          "incomplete": bool(s and s["errors"])})
    queue.sort(key=lambda q: (q["waiting_on"] != "security", q["since"]))
    snap["health"].update({"in_flight": [{"branch": b, "what": w} for b, w in running.items()],
                           "stuck": stuck, "crashed_runs": crashed})
    snap["queue"] = queue
    for pr in prs:
        s = by_head.get(pr["head"])
        pr["scan"] = None if not s else {
            "verdict": s["verdict"], "at": s["scanned_at"], "cost_usd": s["metrics"]["llm_usd"],
            "to_final_s": s["metrics"].get("time_to_final_s"), "duration_s": s["metrics"]["duration_s"],
            "errors": len(s["errors"]),
            **{k: s["metrics"][f"findings_{k}"] for k in ("critical", "high", "medium", "low")}}
    return {"ready": True, "repo": repo, "refreshed_at": aws.now_iso(), "open_prs": prs, **snap}


def _loop(repo: str, token: str):
    global _state
    while True:
        try:
            fresh = _refresh(repo, token)
            fresh["error"] = None
        except Exception as e:  # keep serving the last good snapshot
            fresh = {**_state, "error": f"{type(e).__name__}: {e}"[:300]}
        with _lock:
            _state = fresh
        time.sleep(REFRESH_SECONDS)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.split("?")[0] == "/api/state":
            with _lock:
                body = json.dumps(_state).encode()
            ctype = "application/json"
        elif self.path in ("/", "/index.html"):
            body, ctype = PAGE.read_bytes(), "text/html; charset=utf-8"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def serve(repo: str | None, port: int):
    token = os.environ.get("GITHUB_TOKEN")
    if not repo or not token:
        raise SystemExit("serve needs --repo owner/name and a GitHub token (GITHUB_TOKEN, or `gh auth login`)")
    if not (aws.state_dir() / ".git").exists():
        print(f"note: {aws.state_dir()} is not a checkout of the mock-aws-state branch, so scan data will not update.\n"
              f"      git clone -b mock-aws-state https://github.com/{repo}.git {aws.state_dir()}")
    threading.Thread(target=_loop, args=(repo, token), daemon=True).start()
    server = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    print(f"Live dashboard for {repo}: http://127.0.0.1:{port}  (refreshes every {REFRESH_SECONDS}s, Ctrl-C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
