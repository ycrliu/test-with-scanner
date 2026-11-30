"""1. Reproducible analysis (imperative, no LLM). Runs as an ECS Fargate task.

Two modes:
  cron  hourly: refresh the threat-intel bucket (dependency advisories, base-image
        catalogue) so per-PR lookups are a deterministic read of stored data.
  pr    for one PR: dependency/CVE analysis, base-image check, Semgrep, secrets.

The same input always produces the same findings: results depend only on the PR
content, the rules on main, and the intel snapshot in S3.

Vendor feeds are mocked: advisories come from the public OSV.dev API (standing in
for Socket/Snyk) and the image catalogue from a fixture (standing in for
Wiz/Chainguard). This task holds no GitHub or model credentials.
"""
from __future__ import annotations

import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import requests
from packaging.version import InvalidVersion, Version

from scanner import aws
from scanner.common import ROOT, Finding, config, cvss3_base, severity_from_cvss

OSV = "https://api.osv.dev/v1/query"


def handler(event: dict, _ctx) -> dict:
    if event["mode"] == "cron":
        return refresh_intel(event.get("packages", []))
    findings, errors = [], []
    for name, stage in (("dependencies", scan_dependencies), ("images", scan_images),
                        ("secrets", scan_secrets), ("semgrep", scan_semgrep)):
        try:
            findings += stage(event["files"])
        except Exception as e:  # fail closed: the bot blocks the PR on any stage error
            errors.append(f"{name}: {type(e).__name__}: {e}")
    return {"findings": [f.to_dict() for f in findings], "errors": errors}


# --------------------------------------------------------------------------- intel refresh

def refresh_intel(packages: list[list[str]]) -> dict:
    wanted = {(eco, name) for eco, name in packages}
    for eco, names in config()["intel"]["watchlist"].items():
        wanted |= {(eco, n) for n in names}
    for eco, name in sorted(wanted):
        fetch_advisories(eco, name)
    aws.intel_put("base-images/catalog.json", json.loads((ROOT / "fixtures" / "base_images.json").read_text()))
    print(f"[intel] refreshed {len(wanted)} packages + base image catalogue")
    return {"packages": len(wanted)}


def _intel_key(eco: str, name: str) -> str:
    return f"deps/{eco.lower()}/{name.lower().replace('/', '__')}.json"


def fetch_advisories(eco: str, name: str) -> dict:
    vulns, token = [], None
    while True:
        body = {"package": {"name": name, "ecosystem": eco}}
        if token:
            body["page_token"] = token
        r = requests.post(OSV, json=body, timeout=30)
        r.raise_for_status()
        data = r.json()
        vulns += data.get("vulns", [])
        token = data.get("next_page_token")
        if not token:
            break
    slim = []
    for v in vulns:
        affected = [a for a in v.get("affected", []) if a.get("package", {}).get("name", "").lower() == name.lower()]
        slim.append({
            "id": v["id"],
            "aliases": sorted(v.get("aliases", [])),
            "summary": v.get("summary") or (v.get("details") or "")[:160],
            "label": (v.get("database_specific") or {}).get("severity"),
            "cvss": next((s["score"] for s in v.get("severity", []) if s.get("type") == "CVSS_V3"), None),
            "versions": sorted({x for a in affected for x in a.get("versions", [])}),
            "ranges": [r["events"] for a in affected for r in a.get("ranges", []) if r.get("type") in ("SEMVER", "ECOSYSTEM")],
        })
    doc = {"ecosystem": eco, "package": name, "source": "osv.dev (mock stand-in for Socket/Snyk)",
           "advisories": sorted(slim, key=lambda v: v["id"])}
    aws.intel_put(_intel_key(eco, name), doc)
    return doc


# --------------------------------------------------------------------------- dependencies

def _vkey(v: str):
    try:
        return (0, Version(v))
    except InvalidVersion:
        nums = [int(x) for x in re.findall(r"\d+", v.split("-")[0])[:3]]
        return (0, Version(".".join(map(str, nums or [0])) + ("a0" if "-" in v else "")))


def _affected(adv: dict, version: str) -> bool:
    if version in adv["versions"]:
        return True
    v = _vkey(version)
    for events in adv["ranges"]:
        start = None
        for e in events:
            if "introduced" in e:
                start = e["introduced"]
            elif start is not None and ("fixed" in e or "last_affected" in e):
                lo = _vkey("0" if start == "0" else start)
                if "fixed" in e and lo <= v < _vkey(e["fixed"]):
                    return True
                if "last_affected" in e and lo <= v <= _vkey(e["last_affected"]):
                    return True
                start = None
        if start is not None and v >= _vkey("0" if start == "0" else start):
            return True
    return False


def _fixed_in(adv: dict, version: str) -> str | None:
    v = _vkey(version)
    fixes = [e["fixed"] for events in adv["ranges"] for e in events if "fixed" in e and _vkey(e["fixed"]) > v]
    return min(fixes, key=_vkey) if fixes else None


def _adv_severity(adv: dict) -> tuple[str, float | None]:
    if adv["id"].startswith("MAL-"):
        return "critical", None
    score = cvss3_base(adv["cvss"]) if adv.get("cvss") else None
    label = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}.get(adv.get("label") or "")
    if score is not None:
        return severity_from_cvss(score), score
    # No usable score from the feed: err on the side of caution.
    return label or "high", None


_SPEC_VERSION = re.compile(r"^[\^~>=<v\s]*(\d+\.\d+\.\d+[\w.+-]*)$")


def _package_json_deps(text: str) -> dict[str, tuple[str, int]]:
    """{name: (spec, line)} for every dependency section."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return {}
    out = {}
    lines = text.splitlines()
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "resolutions"):
        for name, spec in (doc.get(section) or {}).items():
            needle = re.compile(rf'^\s*"{re.escape(name)}"\s*:\s*"{re.escape(str(spec))}"')
            line = next((i + 1 for i, l in enumerate(lines) if needle.match(l)), 1)
            out[name] = (str(spec), line)
    return out


def _requirements_deps(text: str) -> dict[str, tuple[str, int]]:
    out = {}
    for i, l in enumerate(text.splitlines(), 1):
        m = re.match(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*==\s*([\w.+!-]+)", l)
        if m:
            out[m.group(1).lower()] = (m.group(2), i)
    return out


def _yarn_lock_deps(text: str) -> dict[str, tuple[str, int]]:
    out = {}
    lines = text.splitlines()
    for i, l in enumerate(lines):
        m = re.match(r'^"?(@?[^@"\s]+)@npm:', l)
        if m and i + 1 < len(lines):
            v = re.match(r"^\s+version:\s*(\S+)", lines[i + 1])
            if v:
                out[f"{m.group(1)}@{v.group(1)}"] = (v.group(1), i + 2)
    return out


def scan_dependencies(files: list[dict]) -> list[Finding]:
    findings = []
    for f in files:
        name = f["path"].rsplit("/", 1)[-1]
        if name == "package.json":
            eco, parse = "npm", _package_json_deps
        elif name.startswith("requirements") and name.endswith(".txt"):
            eco, parse = "PyPI", _requirements_deps
        elif name == "yarn.lock":
            eco, parse = "npm", _yarn_lock_deps
        else:
            continue
        base, head = parse(f.get("base") or ""), parse(f.get("head") or "")
        for key, (spec, line) in head.items():
            if key in base and base[key][0] == spec:
                continue  # only dependencies this PR introduces or changes
            pkg = key.rsplit("@", 1)[0] if name == "yarn.lock" else key
            if spec.startswith("workspace:") or spec in ("*", "latest"):
                continue
            m = _SPEC_VERSION.match(spec)
            if not m:
                findings.append(Finding(
                    source="cve", rule_id="dependency-non-registry-source", severity="critical", path=f["path"], line=line,
                    title=f"`{pkg}` is installed from a non-registry source", compliance_rule="SUPPLY-001",
                    detail=f"`{pkg}: {spec}` does not resolve through the registry, so it has no advisory coverage, no provenance and can change under us.",
                    remediation="Depend on a published registry version (or the internal mirror)."))
                continue
            findings += _check_package(eco, pkg, m.group(1), f["path"], line)
    return findings


def _check_package(eco: str, pkg: str, version: str, path: str, line: int) -> list[Finding]:
    doc = aws.intel_get(_intel_key(eco, pkg))
    first_seen = doc is None
    if first_seen:  # not in the intel snapshot yet: fetch through and store
        doc = fetch_advisories(eco, pkg)
    hits = [a for a in doc["advisories"] if _affected(a, version)]
    out = []
    if hits:
        # GHSA/PYSEC/CVE records for the same bug share aliases: report each bug once.
        groups: dict[str, list[dict]] = {}
        for a in hits:
            key = next((x for x in [a["id"], *a["aliases"]] if x.startswith("CVE-")), a["id"])
            groups.setdefault(key, []).append(a)
        rows, worst, worst_score, fixes = [], "low", None, []
        order = ["low", "medium", "high", "critical"]
        for key, advs in sorted(groups.items()):
            sevs = [_adv_severity(a) for a in advs]
            sev, score = max(sevs, key=lambda s: (order.index(s[0]), s[1] or 0))
            if order.index(sev) > order.index(worst) or (sev == worst and (score or 0) > (worst_score or 0)):
                worst, worst_score = sev, score
            fix = next((x for x in (_fixed_in(a, version) for a in advs) if x), None)
            if fix:
                fixes.append(fix)
            ghsa = next((a["id"] for a in advs if a["id"].startswith("GHSA-")), advs[0]["id"])
            rows.append(f"| [{key}](https://osv.dev/vulnerability/{ghsa}) | {sev.title()} | {score if score is not None else 'n/a'} | {advs[0]['summary']} |")
        malicious = any(a["id"].startswith("MAL-") for a in hits)
        out.append(Finding(
            source="cve", rule_id="known-malicious-package" if malicious else "known-vulnerability", severity=worst,
            path=path, line=line,
            title=(f"`{pkg}@{version}` is a known malicious package" if malicious
                   else f"`{pkg}@{version}` has {len(groups)} known vulnerabilit{'y' if len(groups) == 1 else 'ies'}"),
            detail="| Advisory | Severity | CVSS | Summary |\n|---|---|---|---|\n" + "\n".join(rows),
            remediation=(f"Upgrade to `{max(fixes, key=_vkey)}` or later." if fixes else "No fixed version is published; pick a different package."),
            owasp="A06:2021 Vulnerable and Outdated Components"))
    if first_seen:
        out.append(Finding(
            source="cve", rule_id="first-seen-dependency", severity="low", path=path, line=line,
            title=f"`{pkg}` is new to the monorepo",
            detail=f"First time `{pkg}` appears in the threat-intel store. It has been added to the hourly watch list ({len(doc['advisories'])} historical advisories on record).",
            remediation="Confirm the package is maintained and that an already-approved dependency doesn't cover the same need."))
    return out


# --------------------------------------------------------------------------- base images

def scan_images(files: list[dict]) -> list[Finding]:
    findings = []
    catalog = None
    for f in files:
        if not f["path"].rsplit("/", 1)[-1].startswith("Dockerfile"):
            continue
        for i, l in enumerate((f.get("head") or "").splitlines(), 1):
            m = re.match(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", l, re.I)
            if not m or i not in f["added"] or m.group(1).lower() == "scratch":
                continue
            image = m.group(1)
            catalog = catalog or aws.intel_get("base-images/catalog.json") or json.loads((ROOT / "fixtures" / "base_images.json").read_text())
            vulnerable = next((why for k, why in catalog["known_vulnerable"].items() if image.startswith(k)), None)
            if vulnerable or not any(image.startswith(p) for p in catalog["approved_prefixes"]):
                findings.append(Finding(
                    source="image", rule_id="unapproved-base-image", severity="critical", path=f["path"], line=i,
                    title=f"Base image `{image}` is not in the approved catalogue", compliance_rule="SUPPLY-001",
                    detail=vulnerable or "Only catalogued base images are continuously scanned and patched.",
                    remediation="Use an approved base: " + ", ".join(f"`{p}`" for p in catalog["approved_prefixes"][:2]) + "."))
    return findings


# --------------------------------------------------------------------------- secrets

SECRET_PATTERNS = [
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("standardnotes-service-token", re.compile(r"\bsn_(?:live|prod)_[A-Za-z0-9]{24,}\b")),  # org-specific format, contributed by the auth team
    ("slack-webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}")),
]
_GENERIC = re.compile(r"""(?ix)\b([a-z0-9_.-]*(?:secret|passwd|password|token|api[_-]?key|private[_-]?key)[a-z0-9_.-]*)
                          \s*[:=]\s*["'`]([^"'`\s]{12,})["'`]""")
_PLACEHOLDER = re.compile(r"(?i)example|changeme|placeholder|your[_-]|dummy|xxxx|<.*>|\$\{|test|sample|secret$")


def _entropy(s: str) -> float:
    return -sum((c := s.count(ch) / len(s)) * math.log2(c) for ch in set(s))


def scan_secrets(files: list[dict]) -> list[Finding]:
    findings = []
    for f in files:
        if f["path"].endswith((".lock", ".sample", ".example")) or ".spec." in f["path"] or "/test/" in f["path"]:
            continue
        for i, l in enumerate((f.get("head") or "").splitlines(), 1):
            if i not in f["added"]:
                continue
            hit = next(((rid, m.group(0)) for rid, rx in SECRET_PATTERNS if (m := rx.search(l))), None)
            if not hit:
                m = _GENERIC.search(l)
                if m and not _PLACEHOLDER.search(m.group(2)) and _entropy(m.group(2)) >= 3.5:
                    hit = ("generic-high-entropy-secret", m.group(2))
            if hit:
                rid, value = hit
                findings.append(Finding(
                    source="secrets", rule_id=rid, severity="critical", path=f["path"], line=i, compliance_rule="SEC-001",
                    title=f"Hardcoded credential ({rid})",
                    detail=f"Committed value `{value[:6]}…` ({len(value)} chars) matches `{rid}`. It is now in git history and must be treated as leaked.",
                    remediation="Rotate the credential, load it from the secrets manager / environment, and remove it from the branch history.",
                    owasp="A07:2021 Identification and Authentication Failures"))
    return findings


# --------------------------------------------------------------------------- semgrep

def _semgrep_bin() -> str:
    cand = Path(sys.executable).parent / "semgrep"
    path = str(cand) if cand.exists() else shutil.which("semgrep")
    if not path:
        raise RuntimeError("semgrep is not installed")
    return path


def scan_semgrep(files: list[dict]) -> list[Finding]:
    targets = [f for f in files if f.get("semgrep") and f.get("head")]
    if not targets:
        return []
    by_path = {f["path"]: f for f in targets}
    with tempfile.TemporaryDirectory() as tmp:
        for f in targets:
            p = Path(tmp) / f["path"]
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f["head"])
        proc = subprocess.run(
            [_semgrep_bin(), "scan", "--config", str(ROOT / "rules" / "semgrep"), "--json", "--quiet",
             "--metrics", "off", "--disable-version-check", "--no-git-ignore", "."],
            cwd=tmp, capture_output=True, text=True, timeout=300)
        if proc.returncode not in (0, 1):
            raise RuntimeError(f"semgrep exited {proc.returncode}: {proc.stderr[-400:]}")
        results = json.loads(proc.stdout)["results"]
    findings = []
    for r in results:
        f = by_path.get(r["path"])
        lines = set(range(r["start"]["line"], r["end"]["line"] + 1))
        if not f or not (lines & set(f["added"])):
            continue  # pre-existing code is not this PR's problem
        meta = r["extra"].get("metadata", {})
        rule = r["check_id"].split(".")[-1]
        compliance = meta.get("compliance_rule")
        sev = "critical" if compliance else {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(r["extra"]["severity"], "medium")
        title, _, rest = r["extra"]["message"].partition(". ")
        owner = meta.get("owner", "security")
        findings.append(Finding(
            source="semgrep", rule_id=rule, severity=sev, path=r["path"], line=min(lines & set(f["added"])),
            title=title.rstrip("."), remediation=rest.strip(),
            detail=f"Matched `{f['head'].splitlines()[r['start']['line'] - 1].strip()[:140]}`. Rule contributed and owned by `{owner}`.",
            compliance_rule=compliance, owasp=meta.get("owasp")))
    return findings
