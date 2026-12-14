"""Walk a source tree and yield the text files worth reading."""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "dist", "build",
    "out", ".next", ".nuxt", ".svelte-kit", ".output", "coverage", ".cache", ".turbo",
    "__pycache__", ".venv", "venv", "env", ".tox", ".mypy_cache", ".pytest_cache",
    "site-packages", ".idea", ".vscode", "target", ".gradle", ".terraform", "frontend/dist",
}

CODE_EXT = {
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".py", ".vue", ".svelte",
    ".html", ".htm", ".json", ".yml", ".yaml", ".toml", ".env", ".ini", ".cfg", ".conf",
    ".rules", ".sh", ".tf", ".properties", ".xml", ".pem", ".key", ".txt",
    ".go", ".java", ".kt", ".kts", ".php", ".rb", ".erb", ".gradle",
}

SPECIAL_NAMES = {"Dockerfile", ".env", "go.mod", "Gemfile", "Gemfile.lock", "composer.lock", "firebase.json", "firestore.rules", "database.rules.json", "storage.rules"}

MAX_BYTES = 1_000_000


@dataclass
class SourceFile:
    path: Path  # absolute
    rel: str  # posix path relative to the scan root
    text: str

    @property
    def ext(self) -> str:
        return self.path.suffix.lower()

    @property
    def lines(self) -> list[str]:
        cached = getattr(self, "_lines", None)
        if cached is None:
            cached = self.text.splitlines()
            object.__setattr__(self, "_lines", cached)
        return cached


def _load_ignore(root: Path) -> list[str]:
    patterns: list[str] = []
    ignore = root / ".hexforgeignore"
    if ignore.is_file():
        for line in ignore.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                patterns.append(line.rstrip("/"))
    return patterns


def _ignored(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p + "/*") or rel.startswith(p + "/") for p in patterns)


def _wanted(name: str) -> bool:
    if name in SPECIAL_NAMES or name.startswith(".env"):
        return True
    lower = name.lower()
    if lower.endswith((".min.js", ".map", ".lock")) or lower in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}:
        return False
    return Path(lower).suffix in CODE_EXT


def walk(root: Path, extra_ignores: list[str] | None = None) -> Iterator[SourceFile]:
    root = root.resolve()
    patterns = _load_ignore(root) + list(extra_ignores or [])
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS
            and not (d.startswith(".") and d not in {".github", ".well-known"})
            and not _ignored(f"{rel_dir}/{d}".lstrip("/"), patterns)
        )
        for name in sorted(filenames):
            if not _wanted(name):
                continue
            path = Path(dirpath) / name
            rel = f"{rel_dir}/{name}".lstrip("/")
            if _ignored(rel, patterns) or path.is_symlink():
                continue
            try:
                if path.stat().st_size > MAX_BYTES:
                    continue
                raw = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw[:4096]:
                continue
            yield SourceFile(path=path, rel=rel, text=raw.decode("utf-8", errors="replace"))
