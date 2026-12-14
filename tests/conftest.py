from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SHOP = ROOT / "examples" / "vulnerable-shop"


@pytest.fixture
def make_repo(tmp_path):
    """Write a dict of {relative path: source} into a temp dir and return it."""
    def _make(files: dict[str, str]) -> Path:
        for rel, text in files.items():
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
        return tmp_path
    return _make


@pytest.fixture(scope="session")
def shop_doc():
    from hexforge_map.scan import scan
    return scan(SHOP, offline=True, name="vulnerable-shop")
