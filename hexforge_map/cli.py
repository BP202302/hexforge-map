"""Command line: `hexforge-map scan PATH` and `hexforge-map render MAP.json`."""

from __future__ import annotations

import argparse
import json
import sys
import webbrowser
from pathlib import Path

from . import __version__
from .enrich import apply
from .render.html import render_html
from .render.reports import render_markdown, render_sarif
from .scan import scan

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}


def _write_outputs(doc: dict, args: argparse.Namespace) -> list[str]:
    written = []
    if args.output != "-":
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(render_html(doc), encoding="utf-8")
        written.append(str(out))
    if args.json:
        Path(args.json).write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
        written.append(args.json)
    if args.markdown:
        Path(args.markdown).write_text(render_markdown(doc), encoding="utf-8")
        written.append(args.markdown)
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(render_sarif(doc), indent=2), encoding="utf-8")
        written.append(args.sarif)
    return written


def _summary(doc: dict, color: bool) -> str:
    def c(sev: str, text: str) -> str:
        return f"{COLORS[sev]}{text}\033[0m" if color else text

    s = doc["score"]
    lines = [
        f"HexForge Map · {doc['project']['name']} · grade {s['grade']}",
        f"  {len(doc['routes'])} routes, {sum(1 for r in doc['routes'] if r['auth'] == 'no')} with no auth check found · "
        + ", ".join(c(k, f"{v} {k}") for k, v in s["counts"].items() if v),
    ]
    for f in [f for f in doc["findings"] if f["status"] == "open"][:8]:
        lines.append(f"  {c(f['severity'], f['severity'].upper().ljust(8))} {f['title']}  ({f['file']}:{f['line']})")
    return "\n".join(lines)


def _fail_on(doc: dict, level: str | None) -> int:
    if not level:
        return 0
    limit = SEV_ORDER.index(level)
    hit = any(f["status"] == "open" and SEV_ORDER.index(f["severity"]) <= limit for f in doc["findings"])
    return 2 if hit else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hexforge-map", description="Turn a code repository into a one-page security map.")
    parser.add_argument("--version", action="version", version=f"hexforge-map {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    def outputs(p: argparse.ArgumentParser, default_html: str) -> None:
        p.add_argument("-o", "--output", default=default_html, help="HTML map to write ('-' to skip)")
        p.add_argument("--json", help="also write the map as JSON (the input for `render`)")
        p.add_argument("--markdown", "--md", dest="markdown", help="also write a Markdown summary")
        p.add_argument("--sarif", help="also write SARIF 2.1.0 for GitHub code scanning")
        p.add_argument("--open", action="store_true", help="open the HTML map in a browser")
        p.add_argument("--fail-on", choices=SEV_ORDER[:-1], help="exit 2 if an open finding is at least this severe")
        p.add_argument("--quiet", action="store_true", help="print nothing but errors")

    ps = sub.add_parser("scan", help="scan a folder and draw its map")
    ps.add_argument("path", nargs="?", default=".")
    ps.add_argument("--offline", action="store_true", help="skip the OSV dependency lookup (no network at all)")
    ps.add_argument("--name", help="project name shown on the map")
    ps.add_argument("--ignore", action="append", default=[], help="glob of paths to skip (repeatable)")
    ps.add_argument("--review", help="merge an agent review JSON (see the skill's REVIEW.md)")
    outputs(ps, "hexforge-map.html")

    pr = sub.add_parser("render", help="redraw a saved map JSON, optionally merging an agent review")
    pr.add_argument("map", help="map JSON written by `scan --json`")
    pr.add_argument("--review", help="agent review JSON to merge")
    pr.add_argument("--root", default=".", help="folder the map was scanned from (to check review evidence)")
    outputs(pr, "hexforge-map.html")

    pg = sub.add_parser("gui", help="open the desktop app")
    pg.add_argument("path", nargs="?", help="folder to fill in")

    args = parser.parse_args(argv)
    if args.cmd == "gui":
        from .gui import main as gui_main
        return gui_main([args.path] if args.path else [])
    if args.cmd == "scan":
        root = Path(args.path)
        if not root.is_dir():
            parser.error(f"{root} is not a folder")
        doc = scan(root, offline=args.offline, name=args.name, ignore=args.ignore)
        review_root = root
    else:
        doc = json.loads(Path(args.map).read_text(encoding="utf-8"))
        review_root = Path(args.root)
    if args.review:
        review = json.loads(Path(args.review).read_text(encoding="utf-8"))
        doc = apply(doc, review, review_root)

    written = _write_outputs(doc, args)
    if not args.quiet:
        print(_summary(doc, sys.stdout.isatty()))
        if doc.get("review", {}).get("rejected"):
            print(f"  {len(doc['review']['rejected'])} review claim(s) rejected: no matching code")
        for w in written:
            print(f"  wrote {w}")
    if args.open and args.output != "-":
        webbrowser.open(Path(args.output).resolve().as_uri())
    return _fail_on(doc, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
