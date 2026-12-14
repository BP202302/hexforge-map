"""Known-vulnerable dependencies, looked up in the OSV database (https://osv.dev).

Only package names and versions are sent; no source code leaves the machine.
Pass --offline to skip this step entirely.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from ..model import Finding

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
USER_AGENT = "hexforge-map (+https://github.com/BP202302/hexforge-map)"


def _post(url: str, payload: dict, timeout: float) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https URL
        return json.loads(resp.read().decode())


def _get(url: str, timeout: float) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https URL
        return json.loads(resp.read().decode())


def _severity(vuln: dict) -> str:
    sev = str((vuln.get("database_specific") or {}).get("severity", "")).lower()
    if sev in {"critical", "high", "medium", "low"}:
        return sev
    if sev == "moderate":
        return "medium"
    return "medium"


def check_dependencies(packages: list[tuple[str, str, str, str]], timeout: float = 15.0,
                       max_details: int = 60) -> tuple[list[Finding], str]:
    """Return findings and a short status line for the report."""
    unique: dict[tuple[str, str, str], str] = {}
    for ecosystem, name, version, manifest in packages:
        unique.setdefault((ecosystem, name, version), manifest)
    if not unique:
        return [], "no pinned dependency versions found"
    keys = list(unique)[:1000]
    queries = [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in keys]
    try:
        result = _post(OSV_BATCH, {"queries": queries}, timeout)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return [], f"dependency check skipped: OSV not reachable ({exc.__class__.__name__})"

    findings: list[Finding] = []
    details_left = max_details
    for key, res in zip(keys, result.get("results", [])):
        vulns = res.get("vulns") or []
        if not vulns:
            continue
        ecosystem, name, version = key
        ids = [v.get("id", "") for v in vulns]
        worst = "medium"
        summary = ""
        for vid in ids[:3]:
            if details_left <= 0:
                break
            details_left -= 1
            try:
                info = _get(OSV_VULN.format(vid), timeout)
            except (urllib.error.URLError, TimeoutError, OSError, ValueError):
                continue
            sev = _severity(info)
            if ["critical", "high", "medium", "low"].index(sev) < ["critical", "high", "medium", "low"].index(worst):
                worst = sev
            summary = summary or (info.get("summary") or "")[:140]
        title = f"{name}@{version} has {len(ids)} known vulnerabilit{'y' if len(ids) == 1 else 'ies'}"
        snippet = ", ".join(ids[:6]) + (" …" if len(ids) > 6 else "")
        if summary:
            snippet += f" ({summary})"
        findings.append(Finding(
            "vulnerable-dependency", title, worst, ["T", "I"], unique[key], 1, snippet, "CWE-1395",
            f"Upgrade {name} to a fixed version (see https://osv.dev/list?q={name}).", "high", "osv"))
    return findings, f"checked {len(keys)} pinned packages against OSV"
