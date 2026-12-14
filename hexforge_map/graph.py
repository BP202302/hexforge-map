"""Turn routes, stack facts and findings into the components and edges of the map."""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import PurePosixPath

from .model import SEVERITY_RANK, Component, Edge, Finding, Route, Stack

CLIENT_DEPS = {"react", "react-dom", "vue", "@angular/core", "svelte", "next", "nuxt", "solid-js", "preact", "@sveltejs/kit"}
CLIENT_DIRS = re.compile(r"(^|/)(frontend|client|web|public|static|www|ui|src/components|src/pages|components|pages(?!/api))(/|$)")
CLIENT_EXT = {".jsx", ".tsx", ".vue", ".svelte", ".html", ".htm"}

LOGIN_PATHS = re.compile(r"(?i)/(log-?in|sign-?in|sign-?up|register|auth|oauth|callback|token|password|forgot|reset|verify|health|ping|status|webhooks?|logout)\b")
ADMIN_PATHS = re.compile(r"(?i)/(admin|administration|internal|debug|metrics|actuator|console|manage|dashboard/admin|superuser|backup|ftp|logs?)\b")
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE", "ALL", "ANY", "ACTION"}

SEVERITY_POINTS = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5, "info": 0.0}


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "root"


def route_findings(routes: list[Route]) -> list[Finding]:
    out: list[Finding] = []
    for r in routes:
        if r.auth != "no":
            continue
        if ADMIN_PATHS.search(r.path) and not LOGIN_PATHS.search(r.path):
            out.append(Finding(
                "admin-route-no-auth", f"Sensitive-looking route {r.method} {r.path} with no auth check found",
                "high", ["E", "I"], r.file, r.line, f"{r.method} {r.path}", "CWE-306",
                "Put this route behind authentication and an admin role check, or remove it from production.", "low"))
        elif r.method in WRITE_METHODS and not LOGIN_PATHS.search(r.path) and r.method != "ACTION":
            out.append(Finding(
                "write-route-no-auth", f"{r.method} {r.path} changes data with no auth check found",
                "high" if r.method == "DELETE" else "medium", ["S", "E"], r.file, r.line, f"{r.method} {r.path}", "CWE-862",
                "Check who the caller is and that they own the record before changing it.", "low"))
        elif r.method == "ACTION":
            out.append(Finding(
                "server-action-no-auth", f"Server action {r.path} has no auth check found", "medium", ["S", "E"],
                r.file, r.line, r.path, "CWE-862",
                "Server actions are public HTTP endpoints; check the session inside every action.", "low"))
    return out


def build(stack: Stack, routes: list[Route], findings: list[Finding], files: list[str]
          ) -> tuple[list[Component], list[Edge]]:
    comps: dict[str, Component] = {}
    edges: list[Edge] = []

    def add(comp: Component) -> Component:
        return comps.setdefault(comp.id, comp)

    internet = add(Component("actor:internet", "actor", "Internet", "Anyone who can reach the app"))

    has_client = bool(stack.deps & CLIENT_DEPS) or any(
        PurePosixPath(f).suffix in CLIENT_EXT and CLIENT_DIRS.search(f) for f in files)
    client = None
    if has_client:
        client = add(Component("actor:client", "actor", "Browser client",
                               "Front-end code runs on users' machines: treat it as untrusted"))

    # Services: one per manifest root that declares a web framework.
    roots = sorted(stack.services, key=len, reverse=True)
    for root in roots:
        add(Component(f"service:{_slug(root)}", "service", stack.services[root],
                      "Server-side code that handles requests"))

    def service_for(path: str) -> Component | None:
        for root in roots:
            if not root or path == root or path.startswith(root + "/"):
                return comps[f"service:{_slug(root)}"]
        return None

    # Entry points: route groups, folded so the map stays readable on big apps.
    _fold_groups(routes)
    groups: dict[str, list[Route]] = defaultdict(list)
    for r in routes:
        groups[r.group].append(r)
    for group, rs in sorted(groups.items()):
        open_count = sum(1 for r in rs if r.auth == "no")
        detail = f"{len(rs)} route{'s' if len(rs) != 1 else ''}"
        if open_count:
            detail += f" · {open_count} with no auth check found"
        comp = add(Component(f"entry:{_slug(group)}", "entry", group, detail))
        comp.routes = sorted(rs, key=lambda r: (r.path, r.method))
        comp.files = sorted({r.file for r in rs})
        edges.append(Edge(internet.id, comp.id, "HTTP", boundary=True))
        svc = service_for(rs[0].file)
        if svc:
            edges.append(Edge(comp.id, svc.id, ""))

    # Data stores, secrets and third parties.
    for ident, label in sorted(stack.datastores.items()):
        add(Component(f"data:{ident}", "data", label, "Stores or receives application data"))
    env_names = sorted(stack.env_vars)
    secretish = [n for n in env_names if re.search(r"KEY|SECRET|TOKEN|PASS|PWD|PRIVATE|CREDENTIAL|DSN|URL|URI", n)]
    secrets = add(Component("secret:config", "secret", "Secrets & config",
                            f"{len(env_names)} environment variables read, {len(secretish)} look sensitive"))
    secrets.notes = [f"{n}  ←  {', '.join(stack.env_vars[n][:3])}" for n in secretish[:40]]
    for ident, label in sorted(stack.externals.items()):
        add(Component(f"external:{ident}", "external", label, "Third-party service the app calls"))
    if stack.packages or stack.deps:
        add(Component("external:supply-chain", "external", "Open-source dependencies",
                      f"{len(stack.deps)} packages declared, {len(stack.packages)} with pinned versions"))

    services = [c for c in comps.values() if c.kind == "service"]
    for svc in services:
        root = next((r for r in stack.services if f"service:{_slug(r)}" == svc.id), "")
        used = stack.uses.get(root)
        for comp in list(comps.values()):
            if comp.kind not in {"data", "external"}:
                continue
            ident = comp.id.split(":", 1)[1]
            if comp.id == "external:supply-chain" or used is None or ident in used or len(services) == 1:
                edges.append(Edge(svc.id, comp.id, ""))
        edges.append(Edge(svc.id, secrets.id, "reads"))
    if client:
        edges.append(Edge(internet.id, client.id, "loads"))
        if services:
            edges.append(Edge(client.id, services[0].id, "calls API", boundary=True))

    # Attach findings to the component that owns their file.
    file_groups: dict[str, set[str]] = defaultdict(set)
    for r in routes:
        file_groups[r.file].add(f"entry:{_slug(r.group)}")
    for fd in findings:
        if fd.component and fd.component in comps:
            target = comps[fd.component]
        elif fd.rule_id.startswith("secret-") or fd.rule_id in {"env-file-committed", "private-key-file",
                                                                 "hardcoded-session-secret", "hardcoded-jwt-secret"}:
            target = secrets
        elif fd.source == "osv":
            target = comps.get("external:supply-chain") or secrets
        elif fd.rule_id in {"write-route-no-auth", "admin-route-no-auth", "server-action-no-auth"}:
            route = next((r for r in routes if r.file == fd.file and r.line == fd.line), None)
            target = comps[f"entry:{_slug(route.group)}"] if route else internet
        elif len(file_groups.get(fd.file, ())) == 1:
            target = comps[next(iter(file_groups[fd.file]))]
        elif client and PurePosixPath(fd.file).suffix in CLIENT_EXT | {".js", ".ts"} and CLIENT_DIRS.search(fd.file):
            target = client
        elif fd.rule_id == "firebase-open-rules" and "data:firebase" in comps:
            target = comps["data:firebase"]
        else:
            target = service_for(fd.file) or (services[0] if services else secrets)
        fd.component = target.id
        target.findings.append(fd)
        if fd.file not in target.files and target.kind != "entry":
            target.files.append(fd.file)

    for comp in comps.values():
        comp.findings.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.file, f.line))
        comp.files = sorted(set(comp.files))[:200]
    return list(comps.values()), edges


MAX_ENTRY_GROUPS = 12
OTHER_GROUP = "other routes"


def _fold_groups(routes: list[Route], limit: int = MAX_ENTRY_GROUPS) -> None:
    """Merge route groups until at most `limit` remain. Every route keeps its own row in the pane."""
    def counts() -> dict[str, int]:
        c: dict[str, int] = defaultdict(int)
        for r in routes:
            c[r.group] += 1
        return c

    if len(counts()) <= limit:
        return
    # 1. Small sub-groups fold into their parent: /rest/captcha (1 route) -> /rest.
    c = counts()
    for r in routes:
        parts = r.group.strip("/").split("/")
        if len(parts) > 1 and c[r.group] < 3:
            r.group = "/" + parts[0]
    if len(counts()) <= limit:
        return
    # 2. Keep the groups that matter most (unauthenticated first, then size); fold the rest.
    c = counts()
    open_by_group: dict[str, int] = defaultdict(int)
    for r in routes:
        if r.auth == "no":
            open_by_group[r.group] += 1
    keep = set(sorted(c, key=lambda g: (-open_by_group[g], -c[g], g))[: limit - 1])
    for r in routes:
        if r.group not in keep:
            r.group = OTHER_GROUP


def score(findings: list[Finding]) -> dict:
    open_findings = [f for f in findings if f.status == "open"]
    points = sum(SEVERITY_POINTS.get(f.severity, 0) * (0.5 if f.confidence == "low" else 1.0) for f in open_findings)
    counts = {s: sum(1 for f in open_findings if f.severity == s) for s in SEVERITY_POINTS}
    if points == 0:
        grade = "A"
    elif points < 8 and not counts["critical"]:
        grade = "B"
    elif points < 30 and not counts["critical"]:
        grade = "C"
    elif points < 60 and counts["critical"] < 2:
        grade = "D"
    else:
        grade = "F"
    return {"grade": grade, "points": round(points, 1), "counts": counts}
