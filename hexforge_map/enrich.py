"""Merge a coding agent's review into a map, keeping only claims backed by real code.

The agent may dismiss or re-rate findings, add new ones and describe attack paths.
Every new finding must quote text that really appears at the file and line it names;
anything that cannot be checked is rejected and listed in the report instead.
"""

from __future__ import annotations

import re
from pathlib import Path

from .graph import score
from .model import SEVERITIES, SEVERITY_RANK, STRIDE

MAX_TEXT = 600


def _clean(text: object, limit: int = MAX_TEXT) -> str:
    return str(text or "").strip()[:limit]


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _evidence_ok(root: Path, rel: str, line: int, evidence: str) -> str:
    """Return "" when the evidence is found near the line, or the reason it was rejected."""
    if not rel or ".." in Path(rel).parts or Path(rel).is_absolute():
        return "file path must be relative to the scanned folder"
    path = (root / rel).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError:
        return "file is outside the scanned folder"
    if not path.is_file():
        return f"{rel} does not exist"
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not 1 <= line <= len(lines):
        return f"line {line} is outside {rel} (1-{len(lines)})"
    needle = _norm(evidence)
    if len(needle) < 6:
        return "evidence must quote at least 6 characters of the code"
    window = _norm(" ".join(lines[max(0, line - 4): line + 3]))
    if needle not in window:
        return f"quoted evidence not found near {rel}:{line}"
    return ""


def apply(doc: dict, review: dict, root: Path) -> dict:
    findings = {f["id"]: f for f in doc["findings"]}
    comps = {c["id"]: c for c in doc["components"]}
    rejected: list[str] = []

    for item in review.get("dismiss", []) or []:
        f = findings.get(str(item.get("id")))
        if not f:
            rejected.append(f"dismiss {item.get('id')}: unknown finding id")
            continue
        reason = _clean(item.get("reason"))
        if not reason:
            rejected.append(f"dismiss {f['id']}: a reason is required")
            continue
        f["status"] = "dismissed"
        f["note"] = reason

    for item in review.get("adjust", []) or []:
        f = findings.get(str(item.get("id")))
        sev = str(item.get("severity", "")).lower()
        if not f or sev not in SEVERITIES:
            rejected.append(f"adjust {item.get('id')}: unknown id or severity")
            continue
        f["note"] = _clean(item.get("reason")) or f["note"]
        f["severity"] = sev

    added = 0
    for item in review.get("add", []) or []:
        rel = _clean(item.get("file"), 300)
        try:
            line = int(item.get("line", 0))
        except (TypeError, ValueError):
            line = 0
        problem = _evidence_ok(root, rel, line, _clean(item.get("evidence"), 400))
        sev = str(item.get("severity", "medium")).lower()
        if sev not in SEVERITIES:
            problem = problem or f"unknown severity {sev}"
        title = _clean(item.get("title"), 160)
        if not title:
            problem = problem or "title is required"
        if problem:
            rejected.append(f"add \"{title or '?'}\": {problem}")
            continue
        added += 1
        comp = str(item.get("component", ""))
        if comp not in comps:
            comp = _component_for_file(doc, rel)
        fid = f"A{added:03d}"
        finding = {
            "rule_id": "agent-review", "title": title, "severity": sev,
            "stride": [s for s in item.get("stride", []) if s in STRIDE] or ["T"],
            "file": rel, "line": line, "snippet": _clean(item.get("evidence"), 220),
            "cwe": _clean(item.get("cwe"), 20), "fix": _clean(item.get("fix")),
            "confidence": "medium", "source": "agent", "component": comp, "status": "open",
            "note": _clean(item.get("why")), "id": fid,
        }
        doc["findings"].append(finding)
        findings[fid] = finding
        comps[comp]["findings"].append(fid)

    for item in review.get("notes", []) or []:
        comp = comps.get(str(item.get("component")))
        text = _clean(item.get("text"))
        if comp and text:
            comp.setdefault("notes", []).append(text)
        else:
            rejected.append(f"note for {item.get('component')}: unknown component or empty text")

    threats = []
    for item in review.get("threats", []) or []:
        path = [str(p) for p in item.get("path", []) if str(p) in comps]
        refs = [str(r) for r in item.get("findings", []) if str(r) in findings]
        title = _clean(item.get("title"), 160)
        if len(path) < 2 or not title:
            rejected.append(f"threat \"{title or '?'}\": needs a title and a path of at least 2 known components")
            continue
        threats.append({
            "title": title, "stride": [s for s in item.get("stride", []) if s in STRIDE],
            "path": path, "findings": refs, "description": _clean(item.get("description"), 1200),
            "severity": str(item.get("severity", "high")).lower() if str(item.get("severity", "high")).lower() in SEVERITIES else "high",
        })

    doc["findings"].sort(key=lambda f: (f["status"] != "open", SEVERITY_RANK.get(f["severity"], 9), f["file"], f["line"]))
    for comp in comps.values():
        comp["findings"].sort(key=lambda fid: (findings[fid]["status"] != "open", SEVERITY_RANK.get(findings[fid]["severity"], 9)))

    doc["review"] = {
        "by": _clean(review.get("by"), 80) or "coding agent",
        "summary": _clean(review.get("summary"), 2000),
        "threats": threats,
        "rejected": rejected,
    }
    doc["score"] = score([_FindingView(f) for f in doc["findings"]])
    return doc


def _component_for_file(doc: dict, rel: str) -> str:
    for comp in doc["components"]:
        if rel in comp.get("files", []):
            return comp["id"]
    services = [c["id"] for c in doc["components"] if c["kind"] == "service"]
    return services[0] if services else doc["components"][0]["id"]


class _FindingView:
    """Lets score() read finding dicts the same way it reads Finding objects."""

    def __init__(self, data: dict):
        self.status = data["status"]
        self.severity = data["severity"]
        self.confidence = data["confidence"]
