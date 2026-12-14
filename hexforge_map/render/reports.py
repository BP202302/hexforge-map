"""Markdown and SARIF outputs, for pull requests and GitHub code scanning."""

from __future__ import annotations

from ..model import STRIDE

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def render_markdown(doc: dict) -> str:
    p, s = doc["project"], doc["score"]
    counts = ", ".join(f"{n} {sev}" for sev, n in s["counts"].items() if n)
    open_routes = sum(1 for r in doc["routes"] if r["auth"] == "no")
    out = [
        f"# HexForge Map: {p['name']}",
        "",
        f"**Exposure grade {s['grade']}** · {counts or 'no open findings'} · "
        f"{len(doc['routes'])} routes ({open_routes} with no auth check found) · "
        f"{', '.join(p['frameworks']) or 'unknown stack'}",
        "",
    ]
    if doc["review"].get("summary"):
        out += ["## Review summary", "", doc["review"]["summary"], ""]
    if doc["review"].get("threats"):
        out += ["## Attack paths", ""]
        comps = {c["id"]: c["label"] for c in doc["components"]}
        for t in doc["review"]["threats"]:
            out.append(f"- **{t['title']}** ({t['severity']}): {' → '.join(comps.get(x, x) for x in t['path'])}")
        out.append("")
    out += ["## Findings", "", "| ID | Severity | Finding | Where | STRIDE |", "|---|---|---|---|---|"]
    for f in doc["findings"]:
        if f["status"] != "open":
            continue
        stride = ", ".join(STRIDE.get(x, x) for x in f["stride"])
        title = f["title"].replace("|", "\\|")
        out.append(f"| {f['id']} | {f['severity']} | {title} | `{f['file']}:{f['line']}` | {stride} |")
    dismissed = [f for f in doc["findings"] if f["status"] == "dismissed"]
    if dismissed:
        out += ["", f"{len(dismissed)} finding(s) dismissed by review."]
    out += ["", "---", "", "Limits: " + " ".join(doc["notes"]["limits"]), ""]
    return "\n".join(out)


def render_sarif(doc: dict) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in doc["findings"]:
        if f["status"] != "open":
            continue
        rid = f["rule_id"]
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": rid.replace("-", " ").title().replace(" ", ""),
                "shortDescription": {"text": f["title"] if rid == "agent-review" else _rule_title(f)},
                "help": {"text": f["fix"] or "Review this finding."},
                "properties": {
                    "tags": ["security"] + ([f["cwe"]] if f["cwe"] else []),
                    "security-severity": SARIF_SCORE[f["severity"]],
                },
            }
        results.append({
            "ruleId": rid,
            "level": SARIF_LEVEL[f["severity"]],
            "message": {"text": f"{f['title']}. {f['fix']}".strip()},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"]},
                "region": {"startLine": max(1, int(f["line"]))},
            }}],
            "properties": {"severity": f["severity"], "stride": f["stride"], "confidence": f["confidence"]},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "HexForge Map", "version": doc["tool"]["version"],
                "informationUri": "https://github.com/BP202302/hexforge-map",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }


def _rule_title(f: dict) -> str:
    title = f["title"]
    if f["rule_id"] == "vulnerable-dependency":
        return "Dependency with known vulnerabilities"
    if f["rule_id"] in {"write-route-no-auth", "admin-route-no-auth", "server-action-no-auth"}:
        return {"write-route-no-auth": "State-changing route with no auth check found",
                "admin-route-no-auth": "Sensitive route with no auth check found",
                "server-action-no-auth": "Server action with no auth check found"}[f["rule_id"]]
    return title
