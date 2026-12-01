# PR security scanner (demo build)

Scans every pull request against this monorepo and gates the merge on the result.
The production design runs on AWS (two Lambdas, one Fargate task, S3, DynamoDB).
This build runs the same code with AWS mocked, driven by GitHub Actions, and makes
real model calls.

## Components

| Design box | Code | Runs as (production) | Runs as (demo) |
|---|---|---|---|
| 0. Scanning bot (imperative) | `bot/handler.py` | Lambda behind the GitHub App webhook | `security-scan` workflow → `runtime.py webhook` |
| 1. Reproducible analysis (imperative) | `reproducible/task.py` | ECS Fargate task; hourly cron + per PR | in-process `run_task` stub; `intel-refresh` workflow hourly |
| 2. Per-PR analysis (LLM) | `llm/handler.py` | Lambda | in-process `invoke_lambda` stub |
| Compliance rules | `rules/compliance.yml`, `rules/semgrep/` | repo files, CODEOWNERS-protected | same |
| Threat-intel bucket | `aws.py` (`intel_get/put`) | S3 | moto S3, persisted to branch `mock-aws-state` under `s3/` |
| Per-PR scan table | `aws.py` (`audit_*`) | DynamoDB | moto DynamoDB, persisted under `dynamodb/` |

### What happens on a PR

1. **Bot** reads the diff over the API (PR code is never checked out or run) and routes each file by path (`config.yml`):
   docs / static / comment-only changes are auto-approved; dependency manifests and Dockerfiles go to reproducible
   analysis; app and infra code goes to Semgrep and the LLM.
2. **Reproducible analysis** runs Grype over the packages the PR adds or re-versions (as a CycloneDX SBOM) and over
   base images on changed `FROM` lines (pulled from allow-listed registries only), then the approved-image
   catalogue check, the secrets scan and Semgrep. No model, no GitHub credential. Grype's findings are posted like
   any other; a Critical blocks. Without Grype installed, package CVEs fall back to stored OSV advisories and an
   unscanned image is a scan error.
3. **LLM analysis**: Prompt 1 (triage, `claude-sonnet-5-5`) picks the files worth a deep look and writes its own summary
   of the change. Prompt 2 (scan, `claude-opus-5-5`) reviews all selected files in **one call**, together with the
   unchanged wiring files of each touched package (`context.wiring_files`) as read-only context, against general
   security principles and the compliance rules. A PR too large for one call (`budget.max_input_tokens_per_call`) is
   split by package. Files on sensitive paths skip triage; spec files and migrations are never sensitive. Anything
   left unscanned because of the token, dollar or time budget is listed as a scan error and fails the gate closed.
   Before the model calls, the bot assembles the **context** (`context.py`): *verified changes* computed from the diff
   (dependency change list, Terraform plan from the plan service), the security team's *threat model* for each touched
   package, and untrusted *background* (PR description, Slack). The first two go to both models; background goes only
   to the triager. Removed lines are shown to the models as well as added ones.
4. **Bot** scores, posts one review with inline comments, writes the audit record, and sets the
   `security-scan/gate` commit status.

### Scoring and the gate

- CVEs take their CVSS severity. A compliance-rule breach is always Critical, from Semgrep or the LLM.
- LLM findings are scored `confidence × severity`; low confidence can demote a finding one level, never more,
  and never drops a Critical.
- Any Critical sets the gate to `failure`. It turns green when **the PR author has replied on every Critical
  comment** and **a security-team member has approved the PR** (an approving review on the current commit).
  A new push re-scans. A finding that is still present keeps its existing comment thread, so replies already
  given still count; only new findings get new comments, and threads whose finding is gone are marked as such.
  An approval stays valid across pushes until a scan reports a Critical finding that did not exist when it was
  given (`approval_persistence` in `config.yml`; an incomplete scan always needs its own approval).
- A scan that could not complete (model unavailable, Semgrep crash) also needs a sign-off: the gate fails closed.

### Hardening of the scanner itself

- The LLM stage has no tools and one secret (the model key). `aws.get_secret` enforces a per-function allow-list,
  standing in for IAM; only the bot can read the GitHub token.
- Comments and docstrings are stripped before any model sees code (`common.strip_comments`), and the scan model
  never sees the PR description, only the triager's summary of the code.
- The workflow uses `pull_request_target` and checks out `scanner/` from `main`, so a PR cannot change the scanner
  that scans it. A PR that touches `scanner/` or `.github/` gets a Critical path-rule finding, and CODEOWNERS
  requires a security stamp.
- Audit records are hash-chained and written with a not-exists condition; there is no update path.
  `python -m scanner.runtime verify` checks every chain.

## Observability

- **Live dashboard:** `./.venv/bin/python -m scanner.runtime serve --repo ycrliu/test-with-scanner`, then open
  http://127.0.0.1:8787. A local page (`scanner/dashboard/`) for the security team that owns the scanner, refreshing
  itself every few seconds. In order: scanner health (paging state, scans in flight, PRs with no result, scan error
  rate, crashed runs, model fallbacks), SLO tiles with trends, the PRs waiting on a security approval, scanner
  failures by cause, Semgrep rule and finding counts, time and cost per scan, and all open PRs for reference. It reads the scan table from a checkout of the
  `mock-aws-state` branch in `.mockaws/` (pulled on every refresh) and open PRs and running scans from the GitHub API.
  Read-only, bound to localhost. Stands in for a CloudWatch / Grafana board.
- **KPIs and targets** (`slo` in `config.yml`): time to deterministic result (p99 5 min), time to final result
  (p95 10 min, p99 15 min), coverage (99% of changed files analysed as routed), LLM cost per scan (p95 $0.10, p99 $1.00).
  Times run from the pull-request event to the result showing on the PR. The deterministic result shows as a
  status update before the LLM review finishes.
- **Paging:** the hourly `intel-refresh` workflow runs the SLO monitor. If more than 10% of PR scans in the last 24h
  took over 30 minutes, or an open PR's head commit has had no result for that long, it opens an issue titled
  `[page] Security scanner slow-down` (stand-in for paging the security on-call) and closes it on recovery.

## Running it

```bash
python3 -m venv .venv && ./.venv/bin/pip install -r scanner/requirements.txt
# .env needs ANTHROPIC_API_KEY; the GitHub token comes from `gh auth token`
./.venv/bin/python -m scanner.runtime scan --repo ycrliu/test-with-scanner --pr 4 --dry-run   # prints what it would post
./.venv/bin/python -m scanner.runtime cron      # refresh threat intel
git clone -b mock-aws-state https://github.com/ycrliu/test-with-scanner.git .mockaws    # once: the scan table
./.venv/bin/python -m scanner.runtime serve --repo ycrliu/test-with-scanner   # live dashboard on http://127.0.0.1:8787
./.venv/bin/python -m scanner.runtime monitor --repo ycrliu/test-with-scanner --dry-run   # evaluate the paging rule
./.venv/bin/python -m scanner.runtime verify    # audit hash chains
```

`kpis` and `verify` also read the `.mockaws/` checkout.

## What is mocked, and what the demo does not cover

- **AWS**: moto in-process; set `SECSCAN_REAL_AWS=1` to use real boto3 credentials with no code change.
- **Context sources**: Notion (threat models) and Slack are fixtures under `fixtures/`. The Terraform plan comes from
  `mocks/spacelift.py`, which returns `terraform show -json`-shaped output by diffing the `.tf` files; it has no state,
  refresh, variable or module resolution. In production the plan is run by Spacelift, never by the scanner.
- **Vendor feeds**: dependency advisories come from the public OSV.dev API in place of Socket/Snyk; the base-image
  catalogue is a fixture (`fixtures/base_images.json`) in place of Wiz/Chainguard.
- **Single account**: the repo has one human user, who is also the whole security team. GitHub does not allow
  approving your own PR, so a blocked PR opened by that user needs a second account on `security_team` to stamp it.
- **Re-evaluation trigger**: reply and review events run the workflow file from the PR's merge ref (a GitHub Actions
  limitation), so a PR could in principle edit that file. The production webhook → Lambda path has no such gap; here
  the path rule and CODEOWNERS cover it.
- **Not built**: the SME intake form → LLM-drafted rule flow, merge queue integration, transitive dependency
  resolution (only `package.json` / `requirements.txt` / changed `yarn.lock` entries are checked), a reconciler that
  re-triggers scans for lost webhooks (the monitor only detects them), Semgrep rule promotion from non-blocking to
  blocking, multi-region failover.
