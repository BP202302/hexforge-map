"""Route detection for Go, Java/Kotlin (Spring), PHP (Laravel) and Ruby (Rails, Sinatra).

Same contract as routes.py: pattern based, no build step, and an auth check it cannot
see is reported as "no auth check found", never as proof that a route is open.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from ..model import Route
from ..walker import SourceFile
from .routes import AUTH_RE, _auth_of, _call_args, _join, _line_of


def _block_end(text: str, open_brace: int, limit: int = 200_000) -> int:
    """Index of the '}' that closes the '{' at open_brace (strings and // comments skipped)."""
    depth = 0
    quote = ""
    i = open_brace
    end = min(len(text), open_brace + limit)
    while i < end:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "'\"`":
            quote = ch
        elif ch == "/" and text.startswith("//", i):
            nl = text.find("\n", i)
            i = end if nl == -1 else nl
            continue
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return end


def _strings(args: str) -> list[str]:
    return [a or b for a, b in re.findall(r"\"([^\"]*)\"|'([^']*)'", args)]


# --------------------------------------------------------------------------- Go

GO_IMPORT = re.compile(r'"net/http"|gin-gonic/gin|labstack/echo|go-chi/chi|gofiber/fiber|gorilla/mux')
GO_UPPER = ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "Any")
GO_TITLE = ("Get", "Post", "Put", "Patch", "Delete", "Options", "Head", "All", "Connect")


def _go_framework(text: str) -> str:
    for needle, label in (("gin-gonic/gin", "Gin"), ("labstack/echo", "Echo"), ("go-chi/chi", "chi"),
                          ("gofiber/fiber", "Fiber"), ("gorilla/mux", "gorilla/mux")):
        if needle in text:
            return label
    return "Go net/http"


GO_ROUTER_TYPE = (r"\*?(?:gin\.(?:RouterGroup|Engine|IRoutes|IRouter)|echo\.(?:Group|Echo)|chi\.Router|"
                  r"fiber\.(?:Router|App)|mux\.Router|http\.ServeMux)")


class _GoScope:
    """Groups, middleware and chi blocks declared in one Go file."""

    def __init__(self, text: str):
        self.text = text
        # v1 := r.Group("/api/v1", mw...)  |  s := r.PathPrefix("/admin").Subrouter()
        self.groups: dict[str, tuple[str, str, str]] = {}
        for m in re.finditer(r"(\w+)\s*:?=\s*(\w+)\.(?:Group\(\s*\"([^\"]*)\"|PathPrefix\(\s*\"([^\"]*)\"\s*\)\.Subrouter\(\s*\))", text):
            var, parent = m.group(1), m.group(2)
            path = m.group(3) if m.group(3) is not None else m.group(4)
            rest = ""
            if m.group(3) is not None:
                args = _call_args(text, text.index("(", m.start(3) - 2))
                rest = args.split(",", 1)[1] if "," in args else ""
            pprefix, pauth, pev = self.groups.get(parent, ("", "no", ""))
            auth, ev = _auth_of(rest)
            if auth != "yes":
                auth, ev = self.used(parent, m.start()) if pauth != "yes" else (pauth, pev)
            self.groups[var] = (_join(pprefix, path), auth, ev)
        # chi: r.Route("/admin", func(r chi.Router) {...}) and r.Group(func(r chi.Router) {...})
        self.blocks: list[tuple[int, int, str]] = []
        for m in re.finditer(r"\.(Route\(\s*\"([^\"]*)\"\s*,|Group\()\s*func\s*\(\s*\w+\s", text):
            brace = text.find("{", m.end())
            if brace != -1:
                self.blocks.append((brace, _block_end(text, brace), m.group(2) or ""))
        self.blocks.sort()

    def used(self, var: str, pos: int) -> tuple[str, str]:
        """Auth middleware added with var.Use(...) before pos."""
        text = self.text
        for m in re.finditer(rf"(?<![\w.]){re.escape(var)}\.Use\s*\(", text[:pos]):
            auth, ev = _auth_of(_call_args(text, m.end() - 1))
            if auth == "yes":
                return "yes", f"{ev} via {var}.Use (line {_line_of(text, m.start())})"
        return "no", ""

    def at(self, recv: str, pos: int) -> tuple[str, str, str]:
        """(prefix, auth, evidence) for something registered on recv at pos."""
        text = self.text
        prefix, auth, ev = "", "no", ""
        for start, end, bprefix in self.blocks:
            if start < pos < end:
                prefix = _join(prefix, bprefix) if bprefix else prefix
                inner = text[start:pos]
                for um in re.finditer(r"\.Use\s*\(", inner):
                    a, e = _auth_of(_call_args(inner, um.end() - 1))
                    if a == "yes":
                        auth, ev = "yes", f"{e} in route group (line {_line_of(text, start + um.start())})"
        gprefix, gauth, gev = self.groups.get(recv, ("", "no", ""))
        prefix = _join(prefix, gprefix) if gprefix else prefix
        if auth != "yes" and gauth == "yes":
            auth, ev = gauth, gev
        if auth != "yes":
            auth, ev = self.used(recv, pos)
        return prefix, auth, ev


def _go_register_funcs(text: str) -> list[tuple[str, str, int, int]]:
    """func Register(r *gin.RouterGroup) {...} -> (name, param, body start, body end)."""
    out = []
    for m in re.finditer(rf"func\s+(\w+)\s*\(\s*(\w+)\s+{GO_ROUTER_TYPE}\s*[,)]", text):
        brace = text.find("{", m.end())
        if brace != -1:
            out.append((m.group(1), m.group(2), brace, _block_end(text, brace)))
    return out


def go_mounts(files: list[SourceFile]) -> dict[str, list[tuple[str, str, str]]]:
    """Where each route-registering function is called: name -> [(prefix, auth, evidence)]."""
    go = [f for f in files if f.ext == ".go" and not f.rel.endswith("_test.go") and GO_IMPORT.search(f.text)]
    names = {name for f in go for name, *_ in _go_register_funcs(f.text)}
    mounts: dict[str, list[tuple[str, str, str]]] = {}
    if not names:
        return mounts
    for f in go:
        scope = _GoScope(f.text)
        for m in re.finditer(r"(?:\w+\.)?(\w+)\(\s*(\w+)(?:\.Group\(\s*\"([^\"]*)\"[^)]*\))?\s*\)", f.text):
            if m.group(1) not in names:
                continue
            prefix, auth, ev = scope.at(m.group(2), m.start())
            mounts.setdefault(m.group(1), []).append((_join(prefix, m.group(3) or ""), auth, f"{ev} in {f.rel}" if ev else ""))
    return mounts


def go_routes(f: SourceFile, mounts: dict | None = None) -> list[Route]:
    text = f.text
    if f.ext != ".go" or f.rel.endswith("_test.go") or not GO_IMPORT.search(text):
        return []
    fw = _go_framework(text)
    scope = _GoScope(text)
    funcs = _go_register_funcs(text)
    mounts = mounts or {}
    routes: list[Route] = []

    def add(method: str, path: str, recv: str, pos: int, args: str) -> None:
        if not path.startswith("/"):
            return
        prefix, sauth, sev = scope.at(recv, pos)
        auth, ev = _auth_of(args)
        if auth != "yes" and sauth == "yes":
            auth, ev = sauth, sev
        outer = [("", "no", "")]
        for name, param, start, end in funcs:
            if start < pos < end and recv == param and name in mounts:
                outer = mounts[name]
        for oprefix, oauth, oev in outer:
            full = _join(_join(oprefix, prefix) if prefix else oprefix, path) if oprefix or prefix else path
            a, e = (auth, ev) if auth == "yes" or oauth != "yes" else (oauth, f"{oev} where it is registered")
            routes.append(Route(method, full, f.rel, _line_of(text, pos), fw, a, e))

    upper = "|".join(GO_UPPER)
    title = "|".join(GO_TITLE)
    for m in re.finditer(rf"(\w+)\.({upper}|{title})\(\s*\"([^\"]*)\"", text):
        args = _call_args(text, text.index("(", m.start(2)))
        rest = args.split(",", 1)[1] if "," in args else ""
        method = m.group(2).upper()
        add("ANY" if method in {"ANY", "ALL"} else method, m.group(3), m.group(1), m.start(), rest)

    # http.HandleFunc("/x", h), mux.Handle("GET /x/{id}", h), r.HandleFunc("/x", h).Methods("POST")
    for m in re.finditer(r"(\w+)\.(?:HandleFunc|Handle)\(\s*\"([^\"]*)\"", text):
        args = _call_args(text, text.index("(", m.start()))
        rest = args.split(",", 1)[1] if "," in args else ""
        pattern = m.group(2)
        method = "ANY"
        pm = re.match(r"([A-Z]+)\s+(\S+)$", pattern)
        if pm:
            method, pattern = pm.group(1), pm.group(2)
        tail = text[m.start(): m.start() + len(args) + 120]
        mm = re.search(r"\)\s*\.Methods\(\s*\"(\w+)\"", tail)
        if mm:
            method = mm.group(1).upper()
        add(method, pattern, m.group(1), m.start(), rest)
    return routes


# --------------------------------------------------------------------------- Spring

_ANN = r"@\w+(?:\((?:[^()]|\([^()]*\))*\))?\s*"
_MAPPING = re.compile(
    rf"((?:{_ANN})*)@(Get|Post|Put|Patch|Delete|Request)Mapping\b(\((?:[^()]|\([^()]*\))*\))?\s*((?:{_ANN})*)")
SPRING_DECISIONS = r"permitAll|authenticated|fullyAuthenticated|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|access|denyAll|anonymous|rememberMe"


def spring_security_rules(files: list[SourceFile]) -> dict:
    """Ordered URL rules from SecurityFilterChain configs, plus the anyRequest() default."""
    rules: list[tuple[str, str | None, str, str]] = []
    default: tuple[str, str] | None = None
    starter = False
    for f in files:
        name = PurePosixPath(f.rel).name
        if name in {"pom.xml", "build.gradle", "build.gradle.kts"} and "spring-boot-starter-security" in f.text:
            starter = True
        if f.ext not in {".java", ".kt"}:
            continue
        text = f.text
        if not re.search(r"SecurityFilterChain|WebSecurityConfigurerAdapter|authorizeHttpRequests|authorizeRequests|authorizeExchange", text):
            continue
        for m in re.finditer(rf"(?:requestMatchers|antMatchers|mvcMatchers|pathMatchers)\s*\(([^)]*)\)\s*\.\s*({SPRING_DECISIONS})\b", text):
            method = re.search(r"HttpMethod\.(\w+)", m.group(1))
            where = f"{m.group(2)}() in {f.rel} (line {_line_of(text, m.start())})"
            for pattern in re.findall(r"\"([^\"]+)\"", m.group(1)):
                rules.append((pattern, method.group(1) if method else None, m.group(2), where))
        for m in re.finditer(rf"authorize\(\s*(?:HttpMethod\.(\w+)\s*,\s*)?\"([^\"]+)\"\s*,\s*({SPRING_DECISIONS})\b", text):
            rules.append((m.group(2), m.group(1), m.group(3), f"{m.group(3)} in {f.rel} (line {_line_of(text, m.start())})"))
        dm = re.search(rf"anyRequest\(\)\s*\.\s*({SPRING_DECISIONS})\b|authorize\(\s*anyRequest\s*,\s*({SPRING_DECISIONS})", text)
        if dm and default is None:
            decision = dm.group(1) or dm.group(2)
            default = (decision, f"anyRequest().{decision}() in {f.rel} (line {_line_of(text, dm.start())})")
    return {"rules": rules, "default": default, "starter": starter, "configured": bool(rules or default)}


def _ant(pattern: str) -> re.Pattern[str]:
    out = re.escape(pattern.rstrip("/") or "/")
    out = out.replace(r"/\*\*", "(?:/.*)?").replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
    out = re.sub(r"\\\{[^}]*\\\}", "[^/]+", out)
    return re.compile(f"^{out}/?$")


def _spring_decision(path: str, method: str, sec: dict) -> tuple[str, str]:
    probe = re.sub(r"\{[^}]*\}", "x", path)
    for pattern, rmethod, decision, where in sec["rules"]:
        if rmethod and method not in {rmethod, "ANY"}:
            continue
        if _ant(pattern).match(probe):
            return ("no", where) if decision in {"permitAll", "anonymous"} else ("yes", where)
    if sec["default"]:
        decision, where = sec["default"]
        return ("no", where) if decision in {"permitAll", "anonymous"} else ("yes", where)
    if sec["starter"]:
        return "unknown", "Spring Security defaults may require login"
    return "no", ""


def spring_routes(f: SourceFile, sec: dict) -> list[Route]:
    text = f.text
    if f.ext not in {".java", ".kt"} or not re.search(r"@(?:Rest)?Controller\b", text):
        return []
    routes: list[Route] = []
    for cm in re.finditer(rf"((?:{_ANN})+)(?:(?:public|open|final|abstract|internal|data)\s+)*class\s+\w+", text):
        anns = cm.group(1)
        if not re.search(r"@(?:Rest)?Controller\b", anns):
            continue
        prefix = ""
        rm = re.search(r"@RequestMapping\s*\(((?:[^()]|\([^()]*\))*)\)", anns)
        if rm:
            paths = _strings(rm.group(1))
            prefix = paths[0] if paths else ""
        class_auth, class_ev = _auth_of(anns.replace(rm.group(0), "") if rm else anns)
        brace = text.find("{", cm.end())
        if brace == -1:
            continue
        body_end = _block_end(text, brace)
        body = text[brace:body_end]
        for mm in _MAPPING.finditer(body):
            kind, args = mm.group(2), (mm.group(3) or "()")[1:-1]
            if kind == "Request":
                methods = re.findall(r"RequestMethod\.(\w+)", args) or ["ANY"]
            else:
                methods = [kind.upper()]
            arg_wo_params = re.sub(r"(?:params|headers|produces|consumes)\s*=\s*(?:\{[^}]*\}|\[[^\]]*\]|\"[^\"]*\")", "", args)
            paths = _strings(arg_wo_params) or [""]
            decorators = (mm.group(1) or "") + (mm.group(4) or "")
            for path in paths:
                full = _join(prefix, path) if (prefix or path) else "/"
                if not full.startswith("/"):
                    full = "/" + full
                for method in methods:
                    auth, ev = _auth_of(decorators)
                    if auth != "yes" and class_auth == "yes":
                        auth, ev = "yes", f"{class_ev} on controller"
                    if auth != "yes":
                        a2, e2 = _spring_decision(full, method.upper(), sec)
                        if a2 != "no" or e2:
                            auth, ev = a2, e2
                    routes.append(Route(method.upper(), full, f.rel, _line_of(text, brace + mm.start(2)),
                                        "Spring", auth, ev))
    return routes


# --------------------------------------------------------------------------- Laravel

LARAVEL_VERBS = ("get", "post", "put", "patch", "delete", "options", "any", "match")
RESOURCE_ACTIONS = [
    ("index", "GET", ""), ("create", "GET", "/create"), ("store", "POST", ""), ("show", "GET", "/{id}"),
    ("edit", "GET", "/{id}/edit"), ("update", "PUT", "/{id}"), ("destroy", "DELETE", "/{id}"),
]


def _laravel_mw_auth(mw: str) -> tuple[str, str]:
    mw = re.sub(r"withoutMiddleware\s*\([^)]*\)", "", mw)
    if re.search(r"['\"](?:auth(?::[\w,]+)?|can:[^'\"]+|verified|role:[^'\"]+|permission:[^'\"]+)['\"]", mw):
        m = re.search(r"['\"]((?:auth|can|verified|role|permission)[^'\"]*)['\"]", mw)
        return "yes", f"middleware {m.group(1)}"
    return _auth_of(mw)


def laravel_controllers(files: list[SourceFile]) -> dict[str, list[tuple[str, set[str] | None, set[str] | None]]]:
    """Controllers that call $this->middleware('auth') in their constructor."""
    out: dict[str, list[tuple[str, set[str] | None, set[str] | None]]] = {}
    for f in files:
        if f.ext != ".php" or "Controller" not in f.text:
            continue
        cm = re.search(r"class\s+(\w+Controller)\b", f.text)
        if not cm:
            continue
        for m in re.finditer(r"\$this->middleware\(\s*([^;]*?)\)((?:\s*->\s*(?:only|except)\([^)]*\))*)\s*;", f.text):
            mw, chain = m.group(1), m.group(2)
            if re.search(r"optional|guest", mw):
                continue  # auth.api:optional reads the user if present; the route stays open
            first = re.match(r"\s*(\[[^\]]*\]|['\"][^'\"]*['\"])", mw)
            auth, ev = _laravel_mw_auth(first.group(1) if first else mw)
            if auth != "yes":
                continue
            only = re.search(r"->only\(\s*\[?([^\])]*)", chain) or re.search(r"['\"]only['\"]\s*=>\s*\[?([^\]]*)", mw)
            exc = re.search(r"->except\(\s*\[?([^\])]*)", chain) or re.search(r"['\"]except['\"]\s*=>\s*\[?([^\]]*)", mw)
            out.setdefault(cm.group(1), []).append((
                f"{ev} in {cm.group(1)}",
                set(re.findall(r"['\"](\w+)['\"]", only.group(1))) if only else None,
                set(re.findall(r"['\"](\w+)['\"]", exc.group(1))) if exc else None,
            ))
    return out


def _controller_auth(controllers: dict, controller: str | None, action: str | None) -> tuple[str, str]:
    for ev, only, exc in controllers.get(controller or "", []):
        if action and only is not None and action not in only:
            continue
        if action and exc is not None and action in exc:
            continue
        return "yes", ev
    return "no", ""


def laravel_routes(f: SourceFile, controllers: dict) -> list[Route]:
    text = f.text
    if f.ext != ".php" or "Route::" not in text:
        return []
    rel = PurePosixPath(f.rel)
    base = "/api" if rel.name == "api.php" and "routes" in rel.parts else ""

    groups: list[tuple[int, int, str, str, str]] = []
    for m in re.finditer(r"(?:->|::)group\s*\(", text):
        start = text.rfind("Route::", 0, m.start())
        if start == -1:
            continue
        chain = text[start: m.start()]
        if re.search(r"[;{}]", chain):
            continue
        args = _call_args(text, m.end() - 1)
        fn = re.search(r"function\s*\([^)]*\)\s*(?:use\s*\([^)]*\)\s*)?\{", args)
        if not fn:
            continue
        brace = m.end() - 1 + 1 + fn.end() - 1
        end = _block_end(text, brace)
        options = args[: fn.start()]
        pm = re.search(r"prefix\(\s*['\"]([^'\"]*)['\"]", chain) or re.search(r"['\"]prefix['\"]\s*=>\s*['\"]([^'\"]*)['\"]", options)
        mw = " ".join(re.findall(r"middleware\(([^)]*)\)", chain))
        om = re.search(r"['\"]middleware['\"]\s*=>\s*(\[[^\]]*\]|['\"][^'\"]*['\"])", options)
        if om:
            mw += " " + om.group(1)
        auth, ev = _laravel_mw_auth(mw) if mw.strip() else ("no", "")
        groups.append((brace, end, pm.group(1) if pm else "", auth, ev + f" on route group (line {_line_of(text, start)})" if auth == "yes" else ""))

    def context(pos: int) -> tuple[str, str, str]:
        prefix, auth, ev = base, "no", ""
        for start, end, gprefix, gauth, gev in sorted(groups):
            if start < pos < end:
                prefix = _join(prefix, gprefix) if gprefix else prefix
                if gauth == "yes":
                    auth, ev = gauth, gev
        return prefix, auth, ev

    routes: list[Route] = []

    def target(args: str) -> tuple[str | None, str | None]:
        m = re.search(r"\[\s*\\?([\w\\]*?)(\w+Controller)::class\s*,\s*['\"](\w+)['\"]\s*\]", args)
        if m:
            return m.group(2), m.group(3)
        m = re.search(r"['\"](?:[\w\\]*\\)?(\w+Controller)@(\w+)['\"]", args)
        if m:
            return m.group(1), m.group(2)
        m = re.search(r"(\w+Controller)::class", args)
        return (m.group(1), "__invoke") if m else (None, None)

    def emit(method: str, path: str, pos: int, tail: str, controller: str | None, action: str | None) -> None:
        prefix, gauth, gev = context(pos)
        full = _join(prefix, path.strip("/") and "/" + path.strip("/"))
        if not full.startswith("/"):
            full = "/" + full
        auth, ev = _laravel_mw_auth(" ".join(re.findall(r"->middleware\(([^)]*)\)", tail)))
        if auth != "yes" and gauth == "yes":
            auth, ev = gauth, gev
        if auth != "yes":
            auth, ev = _controller_auth(controllers, controller, action)
        routes.append(Route(method, full or "/", f.rel, _line_of(text, pos), "Laravel", auth, ev))

    verbs = "|".join(LARAVEL_VERBS)
    for m in re.finditer(rf"Route::({verbs})\s*\(", text):
        args = _call_args(text, m.end() - 1)
        tail_end = text.find(";", m.end() + len(args))
        tail = text[m.end() + len(args): tail_end if tail_end != -1 else len(text)]
        if m.group(1) == "match":
            mm = re.match(r"\s*\[([^\]]*)\]\s*,\s*['\"]([^'\"]*)['\"]", args)
            if not mm:
                continue
            methods = [x.upper() for x in re.findall(r"['\"](\w+)['\"]", mm.group(1))]
            path = mm.group(2)
        else:
            pm = re.match(r"\s*['\"]([^'\"]*)['\"]", args)
            if not pm:
                continue
            methods, path = ["ANY" if m.group(1) == "any" else m.group(1).upper()], pm.group(1)
        controller, action = target(args)
        for method in methods:
            emit(method, path, m.start(), tail, controller, action)

    for m in re.finditer(r"Route::(apiResource|resource)\s*\(\s*['\"]([^'\"]+)['\"]", text):
        args = _call_args(text, text.index("(", m.start()))
        tail_end = text.find(";", m.end())
        tail = text[m.end(): tail_end if tail_end != -1 else len(text)]
        cm = re.search(r"(\w+Controller)::class|['\"](?:[\w\\]*\\)?(\w+Controller)['\"]", args)
        controller = (cm.group(1) or cm.group(2)) if cm else None
        only = re.search(r"->only\(\s*\[?([^\])]*)", tail) or re.search(r"['\"]only['\"]\s*=>\s*\[?([^\]]*)", args)
        exc = re.search(r"->except\(\s*\[?([^\])]*)", tail) or re.search(r"['\"]except['\"]\s*=>\s*\[?([^\]]*)", args)
        keep = set(re.findall(r"['\"](\w+)['\"]", only.group(1))) if only else None
        drop = set(re.findall(r"['\"](\w+)['\"]", exc.group(1))) if exc else set()
        parts = m.group(2).split(".")
        base_path = "/".join(f"{p}/{{{p.rstrip('s')}}}" for p in parts[:-1]) + ("/" if len(parts) > 1 else "") + parts[-1]
        for action, method, suffix in RESOURCE_ACTIONS:
            if m.group(1) == "apiResource" and action in {"create", "edit"}:
                continue
            if (keep is not None and action not in keep) or action in drop:
                continue
            emit(method, base_path + suffix, m.start(), tail, controller, action)
    return routes


# --------------------------------------------------------------------------- Rails

RAILS_RESOURCES = [
    ("index", "GET", ""), ("create", "POST", ""), ("new", "GET", "/new"), ("show", "GET", "/:id"),
    ("edit", "GET", "/:id/edit"), ("update", "PATCH", "/:id"), ("destroy", "DELETE", "/:id"),
]
RAILS_RESOURCE = [
    ("show", "GET", ""), ("create", "POST", ""), ("new", "GET", "/new"), ("edit", "GET", "/edit"),
    ("update", "PATCH", ""), ("destroy", "DELETE", ""),
]


def _symbols(text: str) -> set[str]:
    return {a or b for a, b in re.findall(r":(\w+)|['\"](\w+)['\"]", text)}


def rails_controllers(files: list[SourceFile]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for f in files:
        rel = f.rel
        if f.ext != ".rb" or not rel.endswith("_controller.rb") or "controllers/" not in rel:
            continue
        key = rel.split("controllers/", 1)[1][: -len("_controller.rb")]
        cm = re.search(r"class\s+[\w:]+\s*<\s*([\w:]+)", f.text)
        parent = None
        if cm and cm.group(1).endswith("Controller") and cm.group(1) not in {"ActionController::Base", "ActionController::API"}:
            parent = re.sub(r"(?<!^)(?=[A-Z])", "_", cm.group(1)[: -len("Controller")].replace("::", "/")).lower().replace("/_", "/")
        callbacks = []
        for m in re.finditer(r"^\s*(skip_before_action|before_action|before_filter|skip_before_filter)\s+([^\n]+)", f.text, re.M):
            line = m.group(2)
            names = re.findall(r":(\w+[!?]?)", line.split("only:")[0].split("except:")[0])
            only = re.search(r"only:\s*(\[[^\]]*\]|:\w+)", line)
            exc = re.search(r"except:\s*(\[[^\]]*\]|:\w+)", line)
            for name in names:
                if not AUTH_RE.search(name) and not re.search(r"login|logged_in|signed_in|authorize|doorkeeper", name):
                    continue
                callbacks.append((m.group(1).startswith("skip"), name,
                                  _symbols(only.group(1)) if only else None, _symbols(exc.group(1)) if exc else None,
                                  f"before_action :{name} in {f.rel}"))
        out[key] = {"parent": parent, "callbacks": callbacks, "file": f.rel,
                    "bangs": set(re.findall(r"def\s+(\w+)!", f.text))}
    # A plain `authenticate_user` next to an `authenticate_user!` is the optional variant:
    # it reads the user if a token is present and lets everyone else through.
    bangs = {b for info in out.values() for b in info["bangs"]} | {
        cb[1][:-1] for info in out.values() for cb in info["callbacks"] if cb[1].endswith("!")}
    for info in out.values():
        info["callbacks"] = [cb for cb in info["callbacks"] if cb[1].endswith(("!", "?")) or cb[1] not in bangs]
    return out


def _rails_auth(controllers: dict, key: str, action: str, depth: int = 0) -> tuple[str, str]:
    info = controllers.get(key)
    if info is None or depth > 6:
        if key != "application" and "application" in controllers and depth == 0:
            return _rails_auth(controllers, "application", action, depth + 1)
        return ("unknown", "controller not found") if depth == 0 else ("no", "")
    parent = info["parent"] or ("application" if key != "application" else None)
    auth, ev = _rails_auth(controllers, parent, action, depth + 1) if parent else ("no", "")
    if auth == "unknown":
        auth, ev = "no", ""
    for skip, _name, only, exc, where in info["callbacks"]:
        if only is not None and action not in only:
            continue
        if exc is not None and action in exc:
            continue
        auth, ev = ("no", f"skip_before_action in {info['file']}") if skip else ("yes", where)
    return auth, ev


def rails_routes(f: SourceFile, controllers: dict) -> list[Route]:
    if PurePosixPath(f.rel).name != "routes.rb" or "routes.draw" not in f.text:
        return []
    frames: list[dict] = []
    routes: list[Route] = []

    def prefix() -> str:
        out = ""
        for fr in frames:
            if fr["kind"] == "member":
                out = re.sub(r"/:\w+_id$", "/:id", out)
            elif fr["kind"] == "collection":
                out = re.sub(r"/:\w+_id$", "", out)
            elif fr["path"]:
                out = _join(out, fr["path"])
        return out

    def module() -> str:
        return "/".join(fr["module"] for fr in frames if fr.get("module"))

    def resource_ctrl() -> str | None:
        for fr in reversed(frames):
            if fr["kind"] == "resource":
                return fr["controller"]
        return None

    def emit(method: str, path: str, lineno: int, controller: str | None, action: str) -> None:
        full = _join(prefix(), path) if path else (prefix() or "/")
        if not full.startswith("/"):
            full = "/" + full
        auth, ev = _rails_auth(controllers, controller, action) if controller else ("unknown", "controller not found")
        routes.append(Route(method, full, f.rel, lineno, "Rails", auth, ev))

    for idx, raw in enumerate(f.text.splitlines(), 1):
        line = raw.split("#", 1)[0] if not re.search(r"['\"][^'\"]*#[^'\"]*['\"]", raw) else raw
        if re.match(r"\s*end\b", line):
            if frames:
                frames.pop()
            continue
        opens = bool(re.search(r"\bdo\b\s*(\|[^|]*\|)?\s*$", line))
        frame = None
        if m := re.match(r"\s*namespace\s+:(\w+)", line):
            frame = {"kind": "scope", "path": "/" + m.group(1), "module": m.group(1)}
        elif m := re.match(r"\s*scope\b(.*)", line):
            args = m.group(1)
            pm = re.search(r"(?:path:\s*)?['\"](/?[^'\"]+)['\"]", args)
            mm = re.search(r"module:\s*[:'\"](\w+)", args)
            frame = {"kind": "scope", "path": ("/" + pm.group(1).lstrip("/")) if pm and "module:" not in args.split(pm.group(0))[0][-8:] else "",
                     "module": mm.group(1) if mm else ""}
        elif re.match(r"\s*(member)\s+do", line):
            frame = {"kind": "member", "path": ""}
        elif re.match(r"\s*(collection)\s+do", line):
            frame = {"kind": "collection", "path": ""}
        elif m := re.match(r"\s*(resources|resource)\s+:(\w+)(.*)$", line):
            plural = m.group(1) == "resources"
            name, opts = m.group(2), m.group(3)
            cm = re.search(r"controller:\s*['\":](\w+)", opts)
            controller = "/".join(x for x in (module(), cm.group(1) if cm else (name if plural else name + "s")) if x)
            only = re.search(r"only:\s*(\[[^\]]*\]|:\w+)", opts)
            exc = re.search(r"except:\s*(\[[^\]]*\]|:\w+)", opts)
            keep = _symbols(only.group(1)) if only else None
            drop = _symbols(exc.group(1)) if exc else set()
            for action, method, suffix in (RAILS_RESOURCES if plural else RAILS_RESOURCE):
                if (keep is not None and action not in keep) or action in drop:
                    continue
                emit(method, "/" + name + suffix, idx, controller, action)
            frame = {"kind": "resource", "path": "/" + name + (f"/:{name.rstrip('s')}_id" if plural else ""),
                     "controller": controller}
        elif m := re.match(r"\s*(get|post|put|patch|delete|match)\s+(?:['\"]([^'\"]+)['\"]|:(\w+))(.*)$", line):
            verb, path, sym, opts = m.group(1), m.group(2), m.group(3), m.group(4)
            to = re.search(r"(?:to:|=>)\s*['\"]([\w/]+)#(\w+)['\"]", opts)
            if to:
                controller, action = to.group(1), to.group(2)
                if module() and "/" not in controller:
                    controller = f"{module()}/{controller}"
            else:
                cm = re.search(r"controller:\s*['\":]([\w/]+)", opts)
                am = re.search(r"action:\s*['\":](\w+)", opts)
                controller = cm.group(1) if cm else resource_ctrl()
                action = am.group(1) if am else (sym or (path or "").strip("/").split("/")[-1])
            methods = [verb.upper()]
            if verb == "match":
                via = re.search(r"via:\s*(\[[^\]]*\]|:\w+)", opts)
                methods = [x.upper() for x in _symbols(via.group(1))] if via else ["ANY"]
            for method in methods:
                emit(method, "/" + (path or sym).lstrip("/"), idx, controller, action)
        elif m := re.match(r"\s*root\s+(?:to:\s*)?['\"]([\w/]+)#(\w+)['\"]", line):
            emit("GET", "", idx, m.group(1), m.group(2))
        if opens:
            frames.append(frame or {"kind": "other", "path": ""})
    return routes


def sinatra_routes(f: SourceFile) -> list[Route]:
    if f.ext != ".rb" or not re.search(r"sinatra|Sinatra::Base", f.text):
        return []
    routes = []
    lines = f.lines
    for idx, line in enumerate(lines):
        m = re.match(r"\s*(get|post|put|patch|delete)\s+['\"](/[^'\"]*)['\"].*\bdo\b", line)
        if not m:
            continue
        body = "\n".join(lines[idx + 1: idx + 10])
        auth, ev = _auth_of(body)
        if auth != "yes" and re.search(r"halt\s+40[13]", body):
            auth, ev = "yes", "halt 401/403"
        routes.append(Route(m.group(1).upper(), m.group(2), f.rel, idx + 1, "Sinatra", auth, ev))
    return routes


class Context:
    """Cross-file facts the per-file detectors need, computed once per scan."""

    def __init__(self, files: list[SourceFile]):
        exts = {f.ext for f in files}
        self.go = go_mounts(files) if ".go" in exts else {}
        self.spring = spring_security_rules(files) if exts & {".java", ".kt"} else {"rules": [], "default": None, "starter": False}
        self.laravel = laravel_controllers(files) if ".php" in exts else {}
        self.rails = rails_controllers(files) if ".rb" in exts else {}


def routes_for(f: SourceFile, ctx: Context) -> list[Route]:
    if f.ext == ".go":
        return go_routes(f, ctx.go)
    if f.ext in {".java", ".kt"}:
        return spring_routes(f, ctx.spring)
    if f.ext == ".php":
        return laravel_routes(f, ctx.laravel)
    if f.ext == ".rb":
        return rails_routes(f, ctx.rails) + sinatra_routes(f)
    return []
