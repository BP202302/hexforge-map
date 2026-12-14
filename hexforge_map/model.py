"""Data model shared by detectors, the graph builder and the renderers."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

# STRIDE: the six threat classes used to label every finding.
STRIDE = {
    "S": "Spoofing",
    "T": "Tampering",
    "R": "Repudiation",
    "I": "Information disclosure",
    "D": "Denial of service",
    "E": "Elevation of privilege",
}

# Columns of the map, left to right.
KINDS = ("actor", "entry", "service", "data", "secret", "external")


@dataclass
class Route:
    method: str
    path: str
    file: str
    line: int
    framework: str
    auth: str = "unknown"  # "yes" | "no" | "unknown"
    auth_evidence: str = ""
    group: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    stride: list[str]
    file: str
    line: int
    snippet: str = ""
    cwe: str = ""
    fix: str = ""
    confidence: str = "medium"  # "high" | "medium" | "low"
    source: str = "static"  # "static" | "osv" | "agent"
    component: str = ""
    status: str = "open"  # "open" | "dismissed"
    note: str = ""
    id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Component:
    id: str
    kind: str
    label: str
    detail: str = ""
    files: list[str] = field(default_factory=list)
    routes: list[Route] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["routes"] = [r.to_dict() for r in self.routes]
        data["findings"] = [f.id for f in self.findings]
        return data


@dataclass
class Edge:
    source: str
    target: str
    label: str = ""
    boundary: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Stack:
    """What the dependency manifests and source say the project is built with."""

    languages: set[str] = field(default_factory=set)
    frameworks: set[str] = field(default_factory=set)
    datastores: dict[str, str] = field(default_factory=dict)  # id -> label
    externals: dict[str, str] = field(default_factory=dict)  # id -> label
    auth: dict[str, str] = field(default_factory=dict)  # id -> label
    packages: list[tuple[str, str, str, str]] = field(default_factory=list)  # ecosystem, name, version, manifest
    env_vars: dict[str, list[str]] = field(default_factory=dict)  # NAME -> files
    services: dict[str, str] = field(default_factory=dict)  # root dir -> label
    deps: set[str] = field(default_factory=set)  # every dependency name seen
    uses: dict[str, set[str]] = field(default_factory=dict)  # manifest root -> data/external ids
