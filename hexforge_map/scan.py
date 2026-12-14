"""Run every detector over a source tree and build the map document."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from . import __version__
from .detect.deps import check_dependencies
from .detect.routes import find_routes
from .detect.rules import scan_file
from .detect.stack import detect_stack
from .graph import build, route_findings, score
from .model import SEVERITY_RANK, Finding
from .walker import walk

SCHEMA = "hexforge-map/1"

LIMITS = [
    "Pattern-based static analysis: it reads code, it does not run it.",
    "\"No auth check found\" means none was visible in the route definition or its middleware, not that the route is proven open.",
    "Routes built at run time, and frameworks other than Express, Fastify, Koa, NestJS, Next.js, Flask, FastAPI and Django, may be missing.",
]


def scan(root: Path, offline: bool = False, name: str | None = None, ignore: list[str] | None = None) -> dict:
    root = root.resolve()
    files = list(walk(root, ignore))
    stack = detect_stack(files)
    routes = find_routes(files)

    findings: list[Finding] = []
    for f in files:
        findings.extend(scan_file(f))
    findings.extend(route_findings(routes))

    if offline:
        deps_status = "dependency check skipped (--offline)"
    else:
        dep_findings, deps_status = check_dependencies(stack.packages)
        findings.extend(dep_findings)

    findings = _dedupe(findings)
    findings.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.file, f.line, f.rule_id))
    for i, f in enumerate(findings, 1):
        f.id = f"F{i:03d}"

    components, edges = build(stack, routes, findings, [f.rel for f in files])

    return {
        "schema": SCHEMA,
        "tool": {"name": "hexforge-map", "version": __version__},
        "project": {
            "name": name or root.name,
            "scanned_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
            "files_read": len(files),
            "languages": sorted(stack.languages),
            "frameworks": sorted(stack.frameworks),
            "auth": sorted(set(stack.auth.values())),
        },
        "score": score(findings),
        "components": [c.to_dict() for c in components],
        "edges": [e.to_dict() for e in edges],
        "findings": [f.to_dict() for f in findings],
        "routes": [r.to_dict() for r in routes],
        "notes": {"dependencies": deps_status, "limits": LIMITS},
        "review": {"by": "", "summary": "", "threats": []},
    }


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, int]] = set()
    out = []
    # The more specific secret rule wins over the generic one on the same line.
    findings = sorted(findings, key=lambda f: (f.rule_id == "secret-generic-secret", f.rule_id.startswith("hardcoded-")))
    for f in findings:
        family = "secret" if f.rule_id.startswith(("secret-", "hardcoded-")) else f.rule_id
        key = (family, f.file, f.line)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out
