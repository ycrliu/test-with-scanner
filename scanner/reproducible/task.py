"""1. Reproducible analysis (imperative, no LLM). Runs as an ECS Fargate task.

Two modes:
  cron  hourly: refresh the threat-intel bucket (dependency advisories, base-image
        catalogue) so per-PR lookups are a deterministic read of stored data.
  pr    for one PR: dependency/CVE analysis, base-image check, Semgrep, secrets.

The same input always produces the same findings: results depend only on the PR
content, the rules on main, and the intel snapshot in S3.

CVE scanning is done by Grype (Anchore): changed packages are handed to it as a
CycloneDX SBOM, and base images on changed FROM lines are pulled from an
allow-listed registry and scanned. Nothing from the PR is executed.

Vendor feeds are mocked: the approved-image catalogue is a fixture (standing in
for Wiz/Chainguard), and the public OSV.dev API (standing in for Socket/Snyk)
feeds the first-seen notice and is the fallback when Grype is not installed.
This task holds no GitHub or model credentials.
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
    files = event["files"]
    findings, errors, notes = [], [], []

    def stage(name, fn):
        try:
            return fn()
        except Exception as e:  # fail closed: the bot blocks the PR on any stage error
            errors.append(f"{name}: {type(e).__name__}: {e}")
            return None

    pins = stage("dependencies", lambda: changed_pins(files)) or []
    grype = stage("grype", lambda: scan_grype(files, pins))
    grype_did_packages = bool(grype and grype["packages_scanned"])
    if grype:
        findings += grype["findings"]
        errors += grype["errors"]
        notes += grype["notes"]
    findings += stage("dependencies", lambda: scan_dependencies(pins, report_vulns=not grype_did_packages)) or []
    for name, fn in (("images", scan_images), ("secrets", scan_secrets), ("semgrep", scan_semgrep)):
        findings += stage(name, lambda fn=fn: fn(files)) or []
    return {"findings": [f.to_dict() for f in findings], "errors": errors, "notes": notes}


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


def changed_pins(files: list[dict]) -> list[dict]:
    """Every dependency this PR introduces or re-versions: {eco, pkg, spec, version, path, line}.
    `version` is None when the spec does not resolve through the registry."""
    pins = []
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
                continue
            if spec.startswith("workspace:") or spec in ("*", "latest"):
                continue
            pkg = key.rsplit("@", 1)[0] if name == "yarn.lock" else key
            m = _SPEC_VERSION.match(spec)
            pins.append({"eco": eco, "pkg": pkg, "spec": spec, "version": m.group(1) if m else None,
                         "path": f["path"], "line": line})
    return pins


def scan_dependencies(pins: list[dict], report_vulns: bool = True) -> list[Finding]:
    """Registry-source check and first-seen notice for each changed dependency, plus
    OSV-based vulnerability findings when Grype did not cover the packages."""
    findings = []
    for p in pins:
        if p["version"] is None:
            findings.append(Finding(
                source="cve", rule_id="dependency-non-registry-source", severity="critical", path=p["path"], line=p["line"],
                title=f"`{p['pkg']}` is installed from a non-registry source", compliance_rule="SUPPLY-001",
                detail=f"`{p['pkg']}: {p['spec']}` does not resolve through the registry, so it has no advisory coverage, no provenance and can change under us.",
                remediation="Depend on a published registry version (or the internal mirror)."))
            continue
        findings += [f for f in _check_package(p["eco"], p["pkg"], p["version"], p["path"], p["line"])
                     if report_vulns or f.rule_id == "first-seen-dependency"]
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


# --------------------------------------------------------------------------- grype

GRYPE_SEVERITY = {"Critical": "critical", "High": "high", "Medium": "medium", "Low": "low", "Negligible": "low"}
_SEV_ORDER = ["low", "medium", "high", "critical"]
_IMAGE_REF = re.compile(r"^[a-z0-9][a-z0-9._/:@-]{0,200}$")
_FROM = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", re.I)


def _grype_bin() -> str | None:
    cand = Path(sys.executable).parent / "grype"
    return str(cand) if cand.exists() else shutil.which("grype")


def _run_grype(binary: str, target: str) -> dict:
    proc = subprocess.run([binary, target, "-o", "json", "-q"], capture_output=True, text=True, timeout=420)
    if proc.returncode != 0:
        raise RuntimeError(f"grype failed on {target.split(':', 1)[0]} target: {proc.stderr.strip()[-300:]}")
    return json.loads(proc.stdout)


def _purl(eco: str, pkg: str, version: str) -> str:
    kind = {"npm": "npm", "PyPI": "pypi"}[eco]
    name = pkg.lower() if eco == "PyPI" else pkg
    return f"pkg:{kind}/{name.replace('@', '%40')}@{version}"


def _matches(doc: dict) -> list[dict]:
    """Grype matches, flattened and de-duplicated: one row per package and vulnerability."""
    rows, seen = [], set()
    for m in doc.get("matches", []):
        v, a = m["vulnerability"], m["artifact"]
        cve = next((r["id"] for r in m.get("relatedVulnerabilities", []) if r["id"].startswith("CVE-")), None)
        vid = v["id"] if v["id"].startswith("CVE-") else (cve or v["id"])
        key = (a["name"], a["version"], vid)
        if key in seen:
            continue
        seen.add(key)
        fix = (v.get("fix") or {})
        rows.append({"pkg": a["name"], "version": a["version"], "type": a.get("type", ""), "id": vid, "purl": a.get("purl", ""),
                     # An unrated vulnerability is treated as High: err on the side of caution.
                     "severity": GRYPE_SEVERITY.get(v.get("severity", ""), "high"),
                     "fix": ", ".join(fix.get("versions") or []) or ("none yet" if fix.get("state") != "wont-fix" else "won't fix"),
                     "summary": (v.get("description") or "").split("\n")[0][:110],
                     "url": v.get("dataSource") or (v.get("urls") or [""])[0]})
    return sorted(rows, key=lambda r: (-_SEV_ORDER.index(r["severity"]), r["pkg"], r["id"]))


def _counts(rows: list[dict]) -> str:
    return ", ".join(f"{n} {s}" for s in reversed(_SEV_ORDER) if (n := sum(1 for r in rows if r["severity"] == s)))


def scan_grype(files: list[dict], pins: list[dict]) -> dict:
    """Grype over the packages this PR adds or re-versions and the base images on its
    changed FROM lines. Returns findings, errors, notes and whether packages were scanned."""
    out = {"findings": [], "errors": [], "notes": [], "packages_scanned": False}
    cfg = config()["grype"]
    pins = [p for p in pins if p["version"]]
    images = []
    for f in files:
        if f["path"].rsplit("/", 1)[-1].startswith("Dockerfile"):
            for i, l in enumerate((f.get("head") or "").splitlines(), 1):
                m = _FROM.match(l)
                if m and i in f["added"] and m.group(1).lower() != "scratch":
                    images.append((m.group(1), f["path"], i))
    if not pins and not images:
        return out
    binary = _grype_bin()
    if not binary:
        if images:
            out["errors"] += [f"{path}: base image `{ref}` not scanned (Grype is not installed)" for ref, path, _ in images]
        if pins:
            out["notes"].append("Grype is not installed here; package vulnerabilities come from the stored OSV advisories instead.")
        return out

    descriptor = None
    if pins:
        with tempfile.TemporaryDirectory() as tmp:
            bom = Path(tmp) / "changed-packages.cdx.json"
            bom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": [
                {"type": "library", "name": p["pkg"], "version": p["version"], "purl": _purl(p["eco"], p["pkg"], p["version"])}
                for p in pins]}))
            doc = _run_grype(binary, f"sbom:{bom}")
        descriptor = doc.get("descriptor")
        out["packages_scanned"] = True
        rows = _matches(doc)
        for p in pins:
            mine = [r for r in rows if r["pkg"].lower() == p["pkg"].lower() and r["version"] == p["version"]]
            if not mine:
                continue
            table = "\n".join(f"| [{r['id']}]({r['url']}) | {r['severity'].title()} | {r['fix']} | {r['summary']} |" for r in mine[:cfg["max_rows"]])
            more = f"\n\n…and {len(mine) - cfg['max_rows']} more." if len(mine) > cfg["max_rows"] else ""
            fixes = [x for r in mine for x in r["fix"].split(", ") if re.match(r"^\d", x)]
            out["findings"].append(Finding(
                source="grype", rule_id="grype-package", severity=mine[0]["severity"], path=p["path"], line=p["line"],
                title=f"`{p['pkg']}@{p['version']}` has {len(mine)} known vulnerabilit{'y' if len(mine) == 1 else 'ies'} ({_counts(mine)})",
                detail="| Vulnerability | Severity | Fixed in | Summary |\n|---|---|---|---|\n" + table + more,
                remediation=(f"Upgrade to `{max(fixes, key=_vkey)}` or later." if fixes else "No fixed version is published; pick a different package."),
                owasp="A06:2021 Vulnerable and Outdated Components"))

    for ref, path, line in dict.fromkeys(images):
        registry = ref.split("/", 1)[0] if "/" in ref and ("." in ref.split("/", 1)[0] or ":" in ref.split("/", 1)[0]) else "docker.io"
        if "$" in ref:
            out["notes"].append(f"`{path}`: base image `{ref}` is set by a build argument and was not scanned by Grype.")
            continue
        if not _IMAGE_REF.match(ref) or registry not in cfg["image_registries"]:
            # The reference is a string the PR author chose: only pull from registries we trust.
            out["notes"].append(f"`{path}`: base image `{ref}` is not from an allow-listed registry and was not pulled for scanning.")
            continue
        try:
            doc = _run_grype(binary, f"registry:{ref}")
        except Exception as e:
            out["errors"].append(f"{path}: base image `{ref}` not scanned ({type(e).__name__}: {e})")
            continue
        descriptor = descriptor or doc.get("descriptor")
        rows = _matches(doc)
        if not rows:
            continue
        table = "\n".join(f"| `{r['pkg']}` {r['version']} ({r['type']}) | [{r['id']}]({r['url']}) | {r['severity'].title()} | {r['fix']} |" for r in rows[:cfg["max_rows"]])
        more = f"\n\n…and {len(rows) - cfg['max_rows']} more; the table shows the most severe." if len(rows) > cfg["max_rows"] else ""
        out["findings"].append(Finding(
            source="grype", rule_id="grype-image", severity=rows[0]["severity"], path=path, line=line,
            title=f"Base image `{ref}` has {len(rows)} known vulnerabilities ({_counts(rows)})",
            detail="| Package | Vulnerability | Severity | Fixed in |\n|---|---|---|---|\n" + table + more,
            remediation="Move to a current, approved base image tag and rebuild.",
            owasp="A06:2021 Vulnerable and Outdated Components"))
    if descriptor:
        built = ((descriptor.get("db") or {}).get("status") or descriptor.get("db") or {}).get("built", "unknown")
        out["notes"].append(f"CVE scan: Grype {descriptor.get('version', '?')}, vulnerability database built {str(built)[:10]}.")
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
