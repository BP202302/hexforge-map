"""Render a map document as one self-contained HTML page (no network, no CDN)."""

from __future__ import annotations

import html
import json
from pathlib import Path

TEMPLATE = (Path(__file__).parent / "template.html").read_text(encoding="utf-8")


def _json_for_script(doc: dict) -> str:
    # Escape every character that could end the <script> element or start a comment.
    text = json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
    return (text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def render_html(doc: dict) -> str:
    title = f"{doc['project']['name']} · HexForge Map"
    head, tail = TEMPLATE.split("__DATA__", 1)
    head = head.replace("__TITLE__", html.escape(title))
    return head + _json_for_script(doc) + tail
