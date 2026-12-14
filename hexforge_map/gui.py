"""HexForge Map desktop app: pick a folder, scan it, browse the results, open the map.

Standard library only (tkinter). Run it with `hexforge-map-gui` or `hexforge-map gui`.
"""

from __future__ import annotations

import json
import locale
import os
import queue
import re
import subprocess
import sys
import threading
import time
import traceback
import webbrowser
from pathlib import Path

from . import __version__

BG = "#05080f"
PANEL = "#0b1626"
PANEL2 = "#0f1e33"
LINE = "#1c3448"
TEXT = "#eef8ff"
MUTED = "#93a8b8"
CYAN = "#61e6ff"
GREEN = "#72ffbe"
SEV_COLOR = {"critical": "#ff4d6d", "high": "#ff8a4c", "medium": "#ffcd57", "low": "#61e6ff", "info": "#7d8fa1"}
GRADE_COLOR = {"A": "#72ffbe", "B": "#a8f0c6", "C": "#ffcd57", "D": "#ff8a4c", "F": "#ff4d6d"}
SEVERITIES = ["critical", "high", "medium", "low", "info"]

STRINGS = {
    "en": {
        "title": "HexForge Map",
        "tagline": "See your app the way an attacker does.",
        "folder": "Project folder",
        "choose": "Choose…",
        "name": "Project name",
        "ignore": "Skip paths (globs, comma separated)",
        "review": "Agent review (optional)",
        "offline": "Offline (skip the dependency lookup)",
        "out": "Save maps to",
        "scan": "Scan",
        "scanning": "Scanning {name}…",
        "done": "Done in {secs:.1f}s · {files} files read",
        "pick_first": "Choose a project folder first.",
        "not_folder": "That folder doesn't exist.",
        "open_map": "Open map",
        "open_folder": "Show files",
        "export": "Export",
        "findings": "Findings",
        "routes": "Routes",
        "stack": "Stack",
        "filter": "Filter",
        "all": "All",
        "open_only": "No auth found",
        "routes_line": "{n} routes · {open} with no auth check found",
        "no_findings": "No findings. Nothing on the map needs attention.",
        "fix": "Fix",
        "evidence": "Code",
        "error": "The scan failed",
        "col_sev": "Severity", "col_title": "Finding", "col_where": "Where",
        "col_method": "Method", "col_path": "Path", "col_auth": "Auth", "col_evidence": "Evidence",
        "saved": "Saved {path}",
        "about": "Static analysis on your machine. Nothing is uploaded except package names and versions for the OSV lookup (turn on Offline to skip it).",
        "sev": {s: s for s in ("critical", "high", "medium", "low", "info")},
    },
    "es": {
        "title": "HexForge Map",
        "tagline": "Mira tu app como la ve un atacante.",
        "folder": "Carpeta del proyecto",
        "choose": "Elegir…",
        "name": "Nombre del proyecto",
        "ignore": "Omitir rutas (globs, separados por coma)",
        "review": "Revisión del agente (opcional)",
        "offline": "Sin conexión (no consultar dependencias)",
        "out": "Guardar mapas en",
        "scan": "Escanear",
        "scanning": "Escaneando {name}…",
        "done": "Listo en {secs:.1f}s · {files} archivos leídos",
        "pick_first": "Elige primero la carpeta del proyecto.",
        "not_folder": "Esa carpeta no existe.",
        "open_map": "Abrir mapa",
        "open_folder": "Ver archivos",
        "export": "Exportar",
        "findings": "Hallazgos",
        "routes": "Rutas",
        "stack": "Stack",
        "filter": "Filtrar",
        "all": "Todas",
        "open_only": "Sin auth",
        "routes_line": "{n} rutas · {open} sin control de acceso visible",
        "no_findings": "Sin hallazgos. Nada en el mapa necesita atención.",
        "fix": "Cómo arreglarlo",
        "evidence": "Código",
        "error": "El escaneo falló",
        "col_sev": "Severidad", "col_title": "Hallazgo", "col_where": "Dónde",
        "col_method": "Método", "col_path": "Ruta", "col_auth": "Auth", "col_evidence": "Evidencia",
        "saved": "Guardado {path}",
        "about": "Análisis estático en tu equipo. No se sube nada salvo nombres y versiones de paquetes para la consulta a OSV (activa Sin conexión para omitirla).",
        "sev": {"critical": "crítico", "high": "alto", "medium": "medio", "low": "bajo", "info": "info"},
    },
}


def _lang() -> str:
    for value in (os.environ.get("HEXFORGE_LANG"), os.environ.get("LANG"), os.environ.get("LC_ALL")):
        if value:
            return "es" if value.lower().startswith("es") else "en"
    try:
        loc = locale.getlocale()[0] or ""
    except ValueError:
        loc = ""
    return "es" if loc.lower().startswith(("es", "spanish")) else "en"


def _safe_name(name: str) -> str:
    return re.sub(r"[^\w.\-]+", "-", name).strip("-") or "project"


def _reveal(path: Path) -> None:
    if sys.platform == "win32":
        os.startfile(path)  # noqa: S606 - opens a folder the user chose
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])  # noqa: S603,S607
    else:
        subprocess.Popen(["xdg-open", str(path)])  # noqa: S603,S607


def run_scan(folder: Path, out_dir: Path, name: str, offline: bool, ignore: list[str],
             review: Path | None) -> tuple[dict, Path]:
    """Scan, merge the review, write the HTML map; returns the map and its path."""
    from .enrich import apply
    from .render.html import render_html
    from .scan import scan

    doc = scan(folder, offline=offline, name=name or None, ignore=ignore)
    if review:
        doc = apply(doc, json.loads(review.read_text(encoding="utf-8")), folder)
    out_dir.mkdir(parents=True, exist_ok=True)
    html = out_dir / f"{_safe_name(doc['project']['name'])}-map.html"
    html.write_text(render_html(doc), encoding="utf-8")
    return doc, html


class App:
    def __init__(self, root, lang: str | None = None):
        import tkinter as tk
        from tkinter import ttk

        self.tk, self.ttk = tk, ttk
        self.root = root
        self.t = STRINGS[lang or _lang()]
        self.doc: dict | None = None
        self.html: Path | None = None
        self.events: queue.Queue = queue.Queue()
        self.busy = False

        root.title(f"{self.t['title']} {__version__}")
        root.geometry("1120x760")
        root.minsize(860, 560)
        root.configure(bg=BG)
        try:
            self._icon = tk.PhotoImage(file=str(Path(__file__).parent / "render" / "icon.png"))
            root.iconphoto(True, self._icon)
        except tk.TclError:
            pass
        self._style()

        self.folder = tk.StringVar()
        self.name = tk.StringVar()
        self.ignore = tk.StringVar()
        self.review = tk.StringVar()
        self.offline = tk.BooleanVar(value=False)
        self.out = tk.StringVar(value=str(Path.home() / "HexForge Map"))
        self.status = tk.StringVar(value=self.t["about"])
        self.sev_filter = tk.StringVar(value=self.t["all"])
        self.search = tk.StringVar()
        self.route_filter = tk.StringVar(value=self.t["all"])

        self._build()
        self.search.trace_add("write", lambda *_: self._fill_findings())
        root.after(100, self._poll)

    # ------------------------------------------------------------------ look
    def _style(self) -> None:
        ttk = self.ttk
        style = ttk.Style(self.root)
        style.theme_use("clam")
        base = ("Segoe UI", 10) if sys.platform == "win32" else ("Helvetica", 11)
        self.font = base
        self.mono = ("Consolas", 10) if sys.platform == "win32" else ("Menlo", 11) if sys.platform == "darwin" else ("DejaVu Sans Mono", 10)
        style.configure(".", background=BG, foreground=TEXT, fieldbackground=PANEL2, bordercolor=LINE,
                        lightcolor=PANEL, darkcolor=PANEL, troughcolor=PANEL, font=base, focuscolor=CYAN)
        style.configure("TFrame", background=BG)
        style.configure("Panel.TFrame", background=PANEL)
        style.configure("TLabel", background=BG, foreground=TEXT)
        style.configure("Panel.TLabel", background=PANEL, foreground=TEXT)
        style.configure("Muted.TLabel", background=BG, foreground=MUTED)
        style.configure("PanelMuted.TLabel", background=PANEL, foreground=MUTED)
        style.configure("Title.TLabel", background=BG, foreground=TEXT, font=(base[0], base[1] + 9, "bold"))
        style.configure("TEntry", fieldbackground=PANEL2, foreground=TEXT, insertcolor=TEXT, padding=6)
        style.configure("TCheckbutton", background=BG, foreground=TEXT)
        style.map("TCheckbutton", background=[("active", BG)], indicatorcolor=[("selected", CYAN), ("!selected", PANEL2)])
        style.configure("TButton", background=PANEL2, foreground=TEXT, padding=(12, 6), borderwidth=1)
        style.map("TButton", background=[("active", "#16304d"), ("disabled", PANEL)], foreground=[("disabled", MUTED)])
        style.configure("Accent.TButton", background=CYAN, foreground="#04121c", font=(base[0], base[1], "bold"), padding=(18, 7))
        style.map("Accent.TButton", background=[("active", "#9af0ff"), ("disabled", "#2a4a5a")])
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=PANEL, foreground=MUTED, padding=(14, 6))
        style.map("TNotebook.Tab", background=[("selected", PANEL2)], foreground=[("selected", TEXT)])
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=TEXT, rowheight=26, borderwidth=0)
        style.map("Treeview", background=[("selected", "#16304d")], foreground=[("selected", TEXT)])
        style.configure("Treeview.Heading", background=PANEL2, foreground=MUTED, relief="flat", padding=4)
        style.configure("TCombobox", fieldbackground=PANEL2, background=PANEL2, foreground=TEXT, arrowcolor=TEXT, padding=4)
        style.map("TCombobox", fieldbackground=[("readonly", PANEL2)], foreground=[("readonly", TEXT)],
                  selectbackground=[("readonly", PANEL2)], selectforeground=[("readonly", TEXT)])
        style.configure("TMenubutton", background=PANEL2, foreground=TEXT, padding=(12, 6), arrowcolor=TEXT)
        style.map("TMenubutton", background=[("active", "#16304d")])
        style.configure("Horizontal.TProgressbar", background=CYAN, troughcolor=PANEL, borderwidth=0)
        self.root.option_add("*TCombobox*Listbox.background", PANEL2)
        self.root.option_add("*TCombobox*Listbox.foreground", TEXT)

    # ------------------------------------------------------------------ layout
    def _build(self) -> None:
        tk, ttk, t = self.tk, self.ttk, self.t
        outer = ttk.Frame(self.root, padding=16)
        outer.pack(fill="both", expand=True)

        head = ttk.Frame(outer)
        head.pack(fill="x")
        ttk.Label(head, text="⬡ " + t["title"], style="Title.TLabel").pack(side="left")
        ttk.Label(head, text="   " + t["tagline"], style="Muted.TLabel").pack(side="left", pady=(8, 0))

        form = ttk.Frame(outer, padding=(0, 14, 0, 6))
        form.pack(fill="x")
        form.columnconfigure(1, weight=1)
        form.columnconfigure(4, weight=1)

        def row(r, c, label, var, browse=None):
            ttk.Label(form, text=label, style="Muted.TLabel").grid(row=r, column=c, sticky="w", padx=(0, 8), pady=4)
            entry = ttk.Entry(form, textvariable=var)
            entry.grid(row=r, column=c + 1, sticky="ew", pady=4)
            if browse:
                ttk.Button(form, text=t["choose"], command=browse).grid(row=r, column=c + 2, padx=(6, 16), pady=4)
            else:
                ttk.Frame(form, width=16).grid(row=r, column=c + 2)
            return entry

        self.folder_entry = row(0, 0, t["folder"], self.folder, self._pick_folder)
        row(0, 3, t["name"], self.name)
        row(1, 0, t["review"], self.review, self._pick_review)
        row(1, 3, t["ignore"], self.ignore)
        row(2, 0, t["out"], self.out, self._pick_out)

        actions = ttk.Frame(form)
        actions.grid(row=2, column=3, columnspan=3, sticky="ew")
        ttk.Checkbutton(actions, text=t["offline"], variable=self.offline).pack(side="left")
        self.scan_btn = ttk.Button(actions, text=t["scan"], style="Accent.TButton", command=self._start)
        self.scan_btn.pack(side="right")
        self.folder_entry.bind("<Return>", lambda _e: self._start())

        self.progress = ttk.Progressbar(outer, mode="determinate", value=0)
        self.progress.pack(fill="x", pady=(6, 0))

        # summary strip
        strip = ttk.Frame(outer, style="Panel.TFrame", padding=14)
        strip.pack(fill="x", pady=(12, 10))
        self.grade = tk.Label(strip, text="–", width=3, font=(self.font[0], 30, "bold"), bg=PANEL, fg=MUTED)
        self.grade.pack(side="left")
        info = ttk.Frame(strip, style="Panel.TFrame", padding=(14, 0))
        info.pack(side="left", fill="x", expand=True)
        self.project_label = ttk.Label(info, text="", style="Panel.TLabel", font=(self.font[0], self.font[1] + 3, "bold"))
        self.project_label.pack(anchor="w")
        self.counts = tk.Frame(info, bg=PANEL)
        self.counts.pack(anchor="w", pady=(4, 0))
        self.routes_label = ttk.Label(info, text="", style="PanelMuted.TLabel")
        self.routes_label.pack(anchor="w", pady=(4, 0))
        buttons = ttk.Frame(strip, style="Panel.TFrame")
        buttons.pack(side="right")
        self.open_btn = ttk.Button(buttons, text=t["open_map"], style="Accent.TButton", command=self._open_map, state="disabled")
        self.open_btn.pack(side="left", padx=4)
        self.export_btn = ttk.Menubutton(buttons, text=t["export"], state="disabled")
        menu = tk.Menu(self.export_btn, tearoff=0, bg=PANEL2, fg=TEXT, activebackground="#16304d")
        menu.add_command(label="JSON (map data)", command=lambda: self._export("json"))
        menu.add_command(label="SARIF 2.1.0 (GitHub code scanning)", command=lambda: self._export("sarif"))
        menu.add_command(label="Markdown (summary)", command=lambda: self._export("md"))
        self.export_btn["menu"] = menu
        self.export_btn.pack(side="left", padx=4)
        self.folder_btn = ttk.Button(buttons, text=t["open_folder"], command=self._open_out, state="disabled")
        self.folder_btn.pack(side="left", padx=4)

        # tabs
        self.tabs = ttk.Notebook(outer)
        self.tabs.pack(fill="both", expand=True)
        self._findings_tab()
        self._routes_tab()
        self._stack_tab()

        ttk.Label(outer, textvariable=self.status, style="Muted.TLabel", wraplength=1000).pack(fill="x", pady=(8, 0))

    def _tree(self, parent, columns: list[tuple[str, str, int]]):
        ttk = self.ttk
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings", selectmode="browse")
        for key, label, width in columns:
            tree.heading(key, text=label)
            tree.column(key, width=width, anchor="w", stretch=key in {"title", "path", "evidence"})
        scroll = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        for sev, color in SEV_COLOR.items():
            tree.tag_configure(sev, foreground=color)
        tree.tag_configure("open", foreground=SEV_COLOR["high"])
        tree.tag_configure("unknown", foreground=SEV_COLOR["medium"])
        tree.tag_configure("dim", foreground=MUTED)
        return tree

    def _findings_tab(self) -> None:
        ttk, tk, t = self.ttk, self.tk, self.t
        tab = ttk.Frame(self.tabs, padding=(0, 10, 0, 0))
        self.tabs.add(tab, text=t["findings"])
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Label(bar, text=t["filter"], style="Muted.TLabel").pack(side="left", padx=(0, 6))
        combo = ttk.Combobox(bar, textvariable=self.sev_filter, state="readonly", width=12,
                             values=[t["all"]] + SEVERITIES)
        combo.pack(side="left")
        combo.bind("<<ComboboxSelected>>", lambda _e: self._fill_findings())
        ttk.Entry(bar, textvariable=self.search, width=34).pack(side="left", padx=8)
        pane = ttk.PanedWindow(tab, orient="vertical")
        pane.pack(fill="both", expand=True)
        top = ttk.Frame(pane)
        self.findings = self._tree(top, [("sev", t["col_sev"], 90), ("title", t["col_title"], 520), ("where", t["col_where"], 300)])
        self.findings.bind("<<TreeviewSelect>>", lambda _e: self._show_finding())
        pane.add(top, weight=4)
        bottom = ttk.Frame(pane, padding=(0, 8, 0, 0))
        self.detail = tk.Text(bottom, height=5, bg=PANEL, fg=TEXT, insertbackground=TEXT, relief="flat", wrap="word",
                              font=self.font, padx=12, pady=10, highlightthickness=0)
        self.detail.pack(fill="both", expand=True)
        self.detail.tag_configure("h", font=(self.font[0], self.font[1] + 1, "bold"))
        self.detail.tag_configure("m", foreground=MUTED)
        self.detail.tag_configure("code", font=self.mono, foreground=GREEN)
        self.detail.configure(state="disabled")
        pane.add(bottom, weight=1)

    def _routes_tab(self) -> None:
        ttk, t = self.ttk, self.t
        tab = ttk.Frame(self.tabs, padding=(0, 10, 0, 0))
        self.tabs.add(tab, text=t["routes"])
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Label(bar, text=t["filter"], style="Muted.TLabel").pack(side="left", padx=(0, 6))
        combo = ttk.Combobox(bar, textvariable=self.route_filter, state="readonly", width=16,
                             values=[t["all"], t["open_only"]])
        combo.pack(side="left")
        combo.bind("<<ComboboxSelected>>", lambda _e: self._fill_routes())
        self.routes = self._tree(tab, [("method", t["col_method"], 80), ("path", t["col_path"], 380),
                                       ("auth", t["col_auth"], 60), ("evidence", t["col_evidence"], 300),
                                       ("where", t["col_where"], 260)])

    def _stack_tab(self) -> None:
        ttk, tk, t = self.ttk, self.tk, self.t
        tab = ttk.Frame(self.tabs, padding=(0, 10, 0, 0))
        self.tabs.add(tab, text=t["stack"])
        self.stack_text = tk.Text(tab, bg=PANEL, fg=TEXT, relief="flat", wrap="word", font=self.font, padx=14,
                                  pady=12, highlightthickness=0)
        self.stack_text.pack(fill="both", expand=True)
        self.stack_text.tag_configure("h", foreground=CYAN, font=(self.font[0], self.font[1], "bold"))
        self.stack_text.configure(state="disabled")

    # ------------------------------------------------------------------ actions
    def _pick_folder(self) -> None:
        from tkinter import filedialog
        path = filedialog.askdirectory(title=self.t["folder"])
        if path:
            self.folder.set(path)
            if not self.name.get():
                self.name.set(Path(path).name)

    def _pick_review(self) -> None:
        from tkinter import filedialog
        path = filedialog.askopenfilename(title=self.t["review"], filetypes=[("JSON", "*.json"), ("*", "*")])
        if path:
            self.review.set(path)

    def _pick_out(self) -> None:
        from tkinter import filedialog
        path = filedialog.askdirectory(title=self.t["out"])
        if path:
            self.out.set(path)

    def _start(self) -> None:
        if self.busy:
            return
        folder = Path(self.folder.get().strip()).expanduser()
        if not self.folder.get().strip():
            self.status.set(self.t["pick_first"])
            return
        if not folder.is_dir():
            self.status.set(self.t["not_folder"])
            return
        name = self.name.get().strip() or folder.resolve().name
        ignore = [g.strip() for g in self.ignore.get().split(",") if g.strip()]
        review = Path(self.review.get().strip()).expanduser() if self.review.get().strip() else None
        out = Path(self.out.get().strip() or Path.home() / "HexForge Map").expanduser()
        self.busy = True
        self.scan_btn.configure(state="disabled")
        self.progress.configure(mode="indeterminate")
        self.progress.start(12)
        self.status.set(self.t["scanning"].format(name=name))
        started = time.time()

        def work():
            try:
                doc, html = run_scan(folder, out, name, self.offline.get(), ignore, review)
                self.events.put(("done", doc, html, time.time() - started))
            except Exception as exc:  # noqa: BLE001 - shown to the user
                self.events.put(("error", f"{exc.__class__.__name__}: {exc}", traceback.format_exc(), 0))

        threading.Thread(target=work, daemon=True).start()

    def _poll(self) -> None:
        try:
            while True:
                kind, a, b, secs = self.events.get_nowait()
                self.busy = False
                self.progress.stop()
                self.progress.configure(mode="determinate", value=100 if kind == "done" else 0)
                self.scan_btn.configure(state="normal")
                if kind == "done":
                    self.doc, self.html = a, b
                    self._render()
                    self.status.set(self.t["done"].format(secs=secs, files=a["project"].get("files_read", 0))
                                    + f" · {b}")
                else:
                    self.status.set(f"{self.t['error']}: {a}")
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def _open_map(self) -> None:
        if self.html:
            webbrowser.open(self.html.resolve().as_uri())

    def _open_out(self) -> None:
        if self.html:
            _reveal(self.html.parent)

    def _export(self, kind: str) -> None:
        from tkinter import filedialog

        from .render.reports import render_markdown, render_sarif
        if not self.doc or not self.html:
            return
        ext = {"json": ".json", "sarif": ".sarif", "md": ".md"}[kind]
        path = filedialog.asksaveasfilename(initialdir=str(self.html.parent), defaultextension=ext,
                                            initialfile=self.html.stem.replace("-map", "") + ("-map" if kind == "json" else "") + ext)
        if not path:
            return
        if kind == "json":
            text = json.dumps(self.doc, indent=2, ensure_ascii=False)
        elif kind == "sarif":
            text = json.dumps(render_sarif(self.doc), indent=2)
        else:
            text = render_markdown(self.doc)
        Path(path).write_text(text, encoding="utf-8")
        self.status.set(self.t["saved"].format(path=path))

    # ------------------------------------------------------------------ results
    def _render(self) -> None:
        doc = self.doc
        score = doc["score"]
        self.grade.configure(text=score["grade"], fg=GRADE_COLOR.get(score["grade"], TEXT))
        self.project_label.configure(text=doc["project"]["name"])
        for child in self.counts.winfo_children():
            child.destroy()
        for sev in SEVERITIES:
            n = score["counts"].get(sev, 0)
            if n:
                self.tk.Label(self.counts, text=f"● {n} {self.t['sev'][sev]}", bg=PANEL, fg=SEV_COLOR[sev], font=self.font).pack(side="left", padx=(0, 14))
        routes = doc["routes"]
        self.routes_label.configure(text=self.t["routes_line"].format(n=len(routes), open=sum(r["auth"] == "no" for r in routes)))
        for btn in (self.open_btn, self.folder_btn, self.export_btn):
            btn.configure(state="normal")
        self._fill_findings()
        self._fill_routes()
        self._fill_stack()

    def _fill_findings(self) -> None:
        tree = self.findings
        tree.delete(*tree.get_children())
        if not self.doc:
            return
        want = self.sev_filter.get()
        needle = self.search.get().strip().lower()
        shown = 0
        for i, f in enumerate(self.doc["findings"]):
            if f.get("status", "open") != "open":
                continue
            if want in SEVERITIES and f["severity"] != want:
                continue
            where = f"{f['file']}:{f['line']}"
            if needle and needle not in (f["title"] + " " + where + " " + f.get("rule_id", "")).lower():
                continue
            tree.insert("", "end", iid=str(i), values=(self.t["sev"][f["severity"]].upper(), f["title"], where), tags=(f["severity"],))
            shown += 1
        if not shown and not self.doc["findings"]:
            self._set_detail([(self.t["no_findings"], "m")])

    def _show_finding(self) -> None:
        sel = self.findings.selection()
        if not sel or not self.doc:
            return
        f = self.doc["findings"][int(sel[0])]
        parts = [(f["title"] + "\n", "h"),
                 (f"{f['severity'].upper()} · {f.get('cwe') or ''} · STRIDE {''.join(f.get('stride') or [])} · "
                  f"{f['file']}:{f['line']} · {f.get('rule_id', '')}\n\n", "m")]
        if f.get("snippet"):
            parts += [(self.t["evidence"] + "\n", "m"), (f["snippet"] + "\n\n", "code")]
        if f.get("note"):
            parts += [(f["note"] + "\n\n", "")]
        if f.get("fix"):
            parts += [(self.t["fix"] + ": ", "m"), (f["fix"], "")]
        self._set_detail(parts)

    def _set_detail(self, parts: list[tuple[str, str]]) -> None:
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        for text, tag in parts:
            self.detail.insert("end", text, tag or ())
        self.detail.configure(state="disabled")

    def _fill_routes(self) -> None:
        tree = self.routes
        tree.delete(*tree.get_children())
        if not self.doc:
            return
        only_open = self.route_filter.get() == self.t["open_only"]
        mark = {"yes": "✓", "no": "✗", "unknown": "?"}
        for r in self.doc["routes"]:
            if only_open and r["auth"] != "no":
                continue
            tag = {"no": "open", "unknown": "unknown"}.get(r["auth"], "dim")
            tree.insert("", "end", values=(r["method"], r["path"], mark.get(r["auth"], "?"), r.get("auth_evidence", ""),
                                           f"{r['file']}:{r['line']}"), tags=(tag,))

    def _fill_stack(self) -> None:
        doc = self.doc
        text = self.stack_text
        text.configure(state="normal")
        text.delete("1.0", "end")
        p = doc["project"]
        for label, values in (("Languages", p.get("languages")), ("Frameworks", p.get("frameworks")), ("Auth", p.get("auth"))):
            if values:
                text.insert("end", label + "\n", "h")
                text.insert("end", ", ".join(values) + "\n\n")
        by_kind: dict[str, list[str]] = {}
        for c in doc.get("components", []):
            by_kind.setdefault(c.get("kind", ""), []).append(c.get("label", c.get("id", "")))
        for kind, label in (("service", "Services"), ("data", "Data stores"), ("secret", "Secrets & config"),
                            ("external", "Third parties")):
            if by_kind.get(kind):
                text.insert("end", label + "\n", "h")
                text.insert("end", "\n".join("· " + x for x in by_kind[kind]) + "\n\n")
        for note in doc.get("notes", []):
            text.insert("end", "· " + str(note) + "\n")
        text.configure(state="disabled")


def _say(text: str) -> None:
    if sys.stderr is not None:  # a windowed build on Windows has no console
        print(text, file=sys.stderr)


def selftest(folder: Path, report: Path) -> int:
    """Open the window, scan a folder, check the results, close. Used by CI on each OS."""
    import tkinter as tk

    root = tk.Tk()
    app = App(root, lang="en")
    out = report.parent / "selftest-maps"
    app.folder.set(str(folder))
    app.offline.set(True)
    app.out.set(str(out))
    result: dict = {"ok": False}

    def check() -> None:
        if app.busy or (app.doc is None and "failed" not in app.status.get()):
            root.after(200, check)
            return
        doc = app.doc or {}
        result.update(ok=bool(doc) and bool(app.findings.get_children()) and bool(app.html and app.html.exists()),
                      grade=(doc.get("score") or {}).get("grade"), findings=len(app.findings.get_children()),
                      routes=len(app.routes.get_children()), status=app.status.get(), version=__version__)
        root.destroy()

    root.after(300, app._start)
    root.after(600, check)
    root.after(60_000, root.destroy)
    root.mainloop()
    report.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return 0 if result["ok"] else 1


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--version" in argv:
        _say(f"HexForge Map {__version__}")
        return 0
    try:
        import tkinter as tk
    except ImportError:
        _say("The desktop app needs Tk (tkinter). Install python3-tk, or use `hexforge-map scan`.")
        return 1
    if len(argv) >= 3 and argv[0] == "--selftest":
        return selftest(Path(argv[1]), Path(argv[2]))
    root = tk.Tk()
    app = App(root)
    if argv and Path(argv[0]).is_dir():
        app.folder.set(argv[0])
        app.name.set(Path(argv[0]).resolve().name)
        if "--scan" in argv:
            root.after(200, app._start)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
