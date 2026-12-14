"""Find HTTP entry points and whether each one shows an authentication check.

Everything here is pattern based. It is fast and needs no build step, but it can miss
routes that are built dynamically, and an auth check it cannot see is reported as
"no auth check found", never as proof that a route is open.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from ..model import Route
from ..walker import SourceFile

JS_EXT = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
HTTP_METHODS = ("get", "post", "put", "patch", "delete", "all", "options", "head")

# Names that usually mean "this handler checks who the caller is".
AUTH_WORDS = (
    r"requireAuth\w*|withAuth|isAuthenticated|isAuthorized|authenticate\w*|authorize\w*|"
    r"ensureAuthenticated|ensureLoggedIn|isLoggedIn|requireLogin|requireUser|requiresAuth|"
    r"login_required|loginRequired|jwt_required|token_required|auth_required|requires_auth|"
    r"verifyToken|verifyJwt|verifyJWT|checkJwt|jwtCheck|expressjwt|expressJwt|protect|"
    r"protectRoute|isAdmin|requireAdmin|requireRole|hasRole|checkRole|roles_required|"
    r"permission_required|authMiddleware|auth|AuthGuard|JwtAuthGuard|RolesGuard|"
    r"get_current_user|get_current_active_user|current_active_user|oauth2_scheme|"
    r"HTTPBearer|APIKeyHeader|IsAuthenticated|IsAdminUser|LoginRequiredMixin|"
    r"PermissionRequiredMixin|UserPassesTestMixin|getServerSession|getToken|currentUser|"
    r"getAuth|clerkMiddleware|getUser|getSession|jwtVerify|appendUserId|denyAll|"
    # Go, Spring, Laravel, Rails
    r"[A-Za-z]*Auth(?:Middleware|Required|Guard|Handler)\w*|RequireAuth\w*|JWTAuth\w*|JWTWithConfig|JWT|BasicAuth|echojwt|jwtauth|KeyAuth|"
    r"PreAuthorize|PostAuthorize|Secured|RolesAllowed|"
    r"authenticate_user!|authenticate_admin!|require_login|require_user|logged_in_user|"
    r"doorkeeper_authorize!|authorize_request|sanctum"
)
AUTH_RE = re.compile(rf"(?<![\w$])(?:{AUTH_WORDS})(?![\w$])")
PUBLIC_HINT = re.compile(r"AllowAny|skipAuth|@Public\(|public:\s*true|permitAll\(\)|isAnonymous\(\)", re.I)

# Callers of .get()/.post() that are HTTP clients, not servers.
CLIENT_RECEIVERS = {
    "axios", "http", "https", "fetch", "$http", "client", "httpClient", "request", "superagent",
    "cy", "api", "apiClient", "instance", "ky", "got", "this", "session", "requests", "httpx",
    "map", "cache", "params", "searchParams", "headers", "store", "localStorage", "res", "req",
    "response", "router.query", "config", "env", "os", "dict", "settings", "Object", "JSON",
}

SERVER_FACTORY = re.compile(
    r"(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:await\s+)?(?:express\s*\(|express\.Router\s*\(|"
    r"Router\s*\(|fastify\s*\(|Fastify\s*\(|new\s+Koa\s*\(|new\s+(?:Koa)?Router\s*\(|new\s+Hono\s*\(|"
    r"require\(\s*['\"]express['\"]\s*\)\s*\(\)|require\(\s*['\"]express['\"]\s*\)\.Router\s*\()"
)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _call_args(text: str, open_paren: int, limit: int = 4000) -> str:
    """Return the text between a '(' at open_paren and its matching ')'."""
    depth = 0
    quote = ""
    i = open_paren
    end = min(len(text), open_paren + limit)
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
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1:i]
        i += 1
    return text[open_paren + 1:end]


def route_group(path: str) -> str:
    segs = [s for s in path.split("/") if s and not s.startswith((":", "{", "<", "[", "*", "("))]
    if not segs:
        return "/"
    if segs[0].lower() in {"api", "rest", "v1", "v2", "v3", "internal"} and len(segs) > 1:
        return "/" + "/".join(segs[:2])
    return "/" + segs[0]


OPTIONAL_AUTH = re.compile(r"\s*\(\s*(?:false|False|optional\s*=\s*True|\{\s*optional\s*:\s*true\s*\})\s*\)")


def _auth_of(snippet: str) -> tuple[str, str]:
    if PUBLIC_HINT.search(snippet):
        return "no", "marked public"
    for m in AUTH_RE.finditer(snippet):
        if OPTIONAL_AUTH.match(snippet, m.end()):
            continue  # AuthMiddleware(false): optional auth, the route stays open
        return "yes", m.group(0)
    return "no", ""


def _join(prefix: str, path: str) -> str:
    if not prefix:
        return path or "/"
    return (prefix.rstrip("/") + "/" + path.lstrip("/")).rstrip("/") or "/"


# --------------------------------------------------------------------------- JavaScript


def _js_routes(f: SourceFile) -> list[Route]:
    text = f.text
    if not re.search(r"express|fastify|koa|Router|hono|@nestjs", text):
        return []
    receivers = {m.group(1) for m in SERVER_FACTORY.finditer(text)}
    if re.search(r"require\(['\"]express['\"]\)|from ['\"]express['\"]|fastify|koa", text):
        receivers |= {"app", "router", "server", "fastify", "api", "apiRouter", "routes"}
    receivers -= {r for r in CLIENT_RECEIVERS if r not in {"api"}} - {"app", "router", "server"}
    routes: list[Route] = []
    if not receivers:
        return _nest_routes(f)

    framework = "Fastify" if "fastify" in text.lower() else ("Koa" if "koa" in text.lower() else "Express")
    recv = "|".join(re.escape(r) for r in sorted(receivers, key=len, reverse=True))

    # app.use(auth) with no path protects everything after it; app.use('/x', auth) protects /x.
    global_auth_line = 0
    prefix_auth: list[tuple[str, int, str]] = []
    for m in re.finditer(rf"(?<![\w$.])(?:{recv})\.use\s*\(", text):
        args = _call_args(text, m.end() - 1)
        line = _line_of(text, m.start())
        pm = re.match(r"\s*['\"`]([^'\"`]+)['\"`]\s*,(.*)", args, re.S)
        if pm:
            ok, ev = _auth_of(pm.group(2))
            if ok == "yes":
                prefix_auth.append((pm.group(1), line, ev))
        else:
            ok, ev = _auth_of(args)
            if ok == "yes" and not global_auth_line:
                global_auth_line = line

    def protection(path: str, line: int) -> tuple[str, str]:
        if global_auth_line and line > global_auth_line:
            return "yes", f"global middleware (line {global_auth_line})"
        for prefix, pline, ev in prefix_auth:
            if path == prefix or path.startswith(prefix.rstrip("/") + "/") or _prefix_match(prefix, path):
                return "yes", f"{ev} on {prefix} (line {pline})"
        return "no", ""

    methods = "|".join(HTTP_METHODS)
    for m in re.finditer(rf"(?<![\w$.])(?:{recv})\.({methods})\s*\(\s*(['\"`])([^'\"`]*)\2", text):
        method, path = m.group(1).upper(), m.group(3)
        if not path.startswith("/") and path != "*":
            continue
        line = _line_of(text, m.start())
        args = _call_args(text, text.index("(", m.start()))
        auth, ev = _auth_of(args.split(",", 1)[1] if "," in args else "")
        if auth != "yes":
            auth2, ev2 = protection(path, line)
            if auth2 == "yes":
                auth, ev = auth2, ev2
        routes.append(Route(method, path, f.rel, line, framework, auth, ev))

    # router.route('/x').get(...).post(...)
    for m in re.finditer(rf"(?<![\w$.])(?:{recv})\.route\(\s*(['\"`])([^'\"`]+)\1\s*\)", text):
        tail = text[m.end(): m.end() + 1500].split(";", 1)[0]
        for mm in re.finditer(rf"\.({methods})\s*\(", tail):
            args = _call_args(tail, mm.end() - 1)
            auth, ev = _auth_of(args)
            line = _line_of(text, m.end() + mm.start())
            if auth != "yes":
                auth, ev = protection(m.group(2), line)
            routes.append(Route(mm.group(1).upper(), m.group(2), f.rel, line, framework, auth, ev))

    # fastify.route({ method: 'POST', url: '/x', preHandler: ... })
    for m in re.finditer(rf"(?<![\w$.])(?:{recv})\.route\(\s*\{{", text):
        args = _call_args(text, m.end() - 2)
        um = re.search(r"url\s*:\s*['\"`]([^'\"`]+)", args)
        mm = re.search(r"method\s*:\s*\[?\s*['\"`](\w+)", args)
        if um:
            auth, ev = _auth_of(args)
            routes.append(Route((mm.group(1) if mm else "ANY").upper(), um.group(1), f.rel,
                                _line_of(text, m.start()), framework, auth, ev))
    return routes + _nest_routes(f)


def _prefix_match(prefix: str, path: str) -> bool:
    if "*" in prefix or "(" in prefix:
        try:
            pattern = re.escape(prefix).replace(r"\*", ".*").replace(r"\(", "(").replace(r"\)", ")")
            return re.match(pattern, path) is not None
        except re.error:
            return False
    return False


def _nest_routes(f: SourceFile) -> list[Route]:
    text = f.text
    if "@Controller" not in text:
        return []
    routes: list[Route] = []
    for cm in re.finditer(r"((?:@\w+\([^)]*\)\s*)*)@Controller\(\s*(?:['\"`]([^'\"`]*)['\"`])?[^)]*\)\s*((?:@\w+\([^)]*\)\s*)*)export\s+class", text):
        prefix = "/" + (cm.group(2) or "").strip("/")
        class_auth, class_ev = _auth_of((cm.group(1) or "") + (cm.group(3) or ""))
        body_start = cm.end()
        nxt = text.find("@Controller", body_start)
        body = text[body_start: nxt if nxt != -1 else len(text)]
        for mm in re.finditer(r"((?:@\w+\([^)]*\)\s*)*)@(Get|Post|Put|Patch|Delete|All)\(\s*(?:['\"`]([^'\"`]*)['\"`])?\s*\)\s*((?:@\w+\([^)]*\)\s*)*)", body):
            decorators = (mm.group(1) or "") + (mm.group(4) or "")
            auth, ev = _auth_of(decorators)
            if auth != "yes" and class_auth == "yes":
                auth, ev = class_auth, f"{class_ev} on controller"
            path = _join(prefix, mm.group(3) or "")
            routes.append(Route(mm.group(2).upper(), path, f.rel, _line_of(text, body_start + mm.start(2)),
                                "NestJS", auth, ev))
    return routes


# --------------------------------------------------------------------------- Next.js


def _next_routes(f: SourceFile, middleware_auth: bool) -> list[Route]:
    rel = PurePosixPath(f.rel)
    parts = list(rel.parts)
    if rel.suffix not in JS_EXT:
        return []
    path = None
    methods: list[str] = []
    if "app" in parts and rel.stem == "route":
        i = len(parts) - 1 - parts[::-1].index("app")
        segs = [p for p in parts[i + 1:-1] if not (p.startswith("(") and p.endswith(")")) and not p.startswith("@")]
        path = "/" + "/".join(_next_seg(s) for s in segs)
        methods = re.findall(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", f.text)
    elif "pages" in parts and "api" in parts[parts.index("pages"):]:
        i = parts.index("pages")
        segs = parts[i + 1:]
        segs[-1] = PurePosixPath(segs[-1]).stem
        if segs[-1] == "index":
            segs = segs[:-1]
        path = "/" + "/".join(_next_seg(s) for s in segs)
        methods = ["ANY"]
    if path is None:
        if re.search(r"^\s*['\"]use server['\"]", f.text, re.M):
            routes = []
            for m in re.finditer(r"export\s+async\s+function\s+(\w+)", f.text):
                auth, ev = _auth_of(f.text[m.end(): m.end() + 1500])
                routes.append(Route("ACTION", f"server action {m.group(1)}()", f.rel, _line_of(f.text, m.start()),
                                    "Next.js", auth, ev))
            return routes
        return []
    auth, ev = _auth_of(f.text)
    if auth != "yes" and middleware_auth:
        auth, ev = "unknown", "middleware.ts may cover this route"
    line = 1
    routes = []
    for method in methods or ["ANY"]:
        m = re.search(rf"export\s+(?:async\s+)?(?:function|const)\s+{method}\b", f.text)
        if m:
            line = _line_of(f.text, m.start())
        routes.append(Route(method, path, f.rel, line, "Next.js", auth, ev))
    return routes


def _next_seg(seg: str) -> str:
    if seg.startswith("[[...") or seg.startswith("[..."):
        return "*"
    if seg.startswith("[") and seg.endswith("]"):
        return ":" + seg[1:-1]
    return seg


# --------------------------------------------------------------------------- Python


def _decorated_function(lines: list[str], start: int) -> tuple[list[str], int, list[str]]:
    """From a decorator line, return (decorators, def line index, first body lines)."""
    decorators: list[str] = []
    i = start
    while i < len(lines) and not re.match(r"\s*(async\s+)?def\s", lines[i]):
        decorators.append(lines[i].strip())
        i += 1
        if len(decorators) > 15:
            break
    sig: list[str] = []
    j = i
    while j < len(lines) and j < i + 12:
        sig.append(lines[j])
        if re.search(r"\)\s*(->[^:]+)?:\s*(#.*)?$", lines[j]):
            break
        j += 1
    indent = len(lines[i]) - len(lines[i].lstrip()) if i < len(lines) else 0
    body: list[str] = []
    for line in lines[j + 1: j + 16]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break  # the function ended; don't read the next one's decorators
        body.append(line)
    return decorators, i, sig + body


def _py_routes(f: SourceFile, views: dict[str, str]) -> list[Route]:
    text = f.text
    lines = f.lines
    routes: list[Route] = []
    is_flask = bool(re.search(r"flask", text, re.I))
    is_fastapi = bool(re.search(r"fastapi|APIRouter", text))
    if is_flask or is_fastapi:
        prefixes: dict[str, str] = {}
        protected: dict[str, str] = {}
        for m in re.finditer(r"(\w+)\s*=\s*(?:Blueprint|APIRouter)\((.*?)\)\s*$", text, re.M | re.S):
            args = _call_args(text, text.index("(", m.start()))
            pm = re.search(r"(?:url_prefix|prefix)\s*=\s*['\"]([^'\"]*)['\"]", args)
            if pm:
                prefixes[m.group(1)] = pm.group(1)
            dm = re.search(r"dependencies\s*=\s*\[(.*?)\]", args, re.S)
            if dm and AUTH_RE.search(dm.group(1)):
                protected[m.group(1)] = "router dependencies"
        for m in re.finditer(r"@(\w+)\.before_request\s*\n\s*(?:async\s+)?def\s+\w+\([^)]*\):\n((?:[ \t]+.*\n?){1,20})", text):
            if re.search(r"abort\(\s*40[13]|current_user|session\.get|redirect\(.*login|login_required", m.group(2)):
                protected[m.group(1)] = "before_request check"
        for idx, raw in enumerate(lines):
            m = re.match(r"\s*@(\w+)\.(route|get|post|put|patch|delete|api_route|websocket)\(\s*(?:path\s*=\s*)?['\"]([^'\"]*)['\"](.*)$", raw)
            if not m:
                continue
            recv, kind, path = m.group(1), m.group(2), m.group(3)
            rest = m.group(4)
            if kind == "route" or kind == "api_route":
                joined = " ".join(lines[idx: idx + 4])
                mm = re.search(r"methods\s*=\s*[\[\(]([^\]\)]*)[\]\)]", joined)
                methods = re.findall(r"['\"](\w+)['\"]", mm.group(1)) if mm else ["GET"]
            else:
                methods = [kind.upper()]
            decorators, def_idx, body = _decorated_function(lines, idx)
            auth, ev = _auth_of(" ".join(decorators[1:]) + rest)
            if auth != "yes":
                auth, ev = _auth_of("\n".join(body))
            if auth != "yes" and recv in protected:
                auth, ev = "yes", protected[recv]
            full = _join(prefixes.get(recv, ""), path)
            fw = "FastAPI" if is_fastapi and not is_flask else "Flask"
            for method in methods:
                routes.append(Route(method.upper(), full, f.rel, idx + 1, fw, auth, ev))

    if PurePosixPath(f.rel).name == "urls.py":
        for m in re.finditer(r"\b(?:re_)?path\(\s*r?['\"]([^'\"]*)['\"]\s*,\s*([\w.]+)(\.as_view\(\))?", text):
            target = m.group(2)
            if target in {"include", "admin.site.urls"}:
                continue
            path = "/" + m.group(1).lstrip("^").rstrip("$")
            view_src = views.get(target.split(".")[-1], "")
            auth, ev = _auth_of(view_src) if view_src else ("unknown", "view not found")
            routes.append(Route("ANY", path, f.rel, _line_of(text, m.start()), "Django", auth, ev))
        if "admin.site.urls" in text:
            m = re.search(r"path\(\s*['\"]([^'\"]*)['\"]\s*,\s*admin\.site\.urls", text)
            if m:
                routes.append(Route("ANY", "/" + m.group(1), f.rel, _line_of(text, m.start()), "Django", "yes",
                                    "Django admin login"))
    return routes


def _django_views(files: list[SourceFile]) -> dict[str, str]:
    """Map view names to the decorators/bases/first lines that define them."""
    out: dict[str, str] = {}
    for f in files:
        if f.ext != ".py" or "view" not in f.rel:
            continue
        lines = f.lines
        for i, line in enumerate(lines):
            m = re.match(r"\s*(?:async\s+)?def\s+(\w+)|\s*class\s+(\w+)\s*\(([^)]*)\)", line)
            if not m:
                continue
            name = m.group(1) or m.group(2)
            j = i - 1
            decorators = []
            while j >= 0 and lines[j].strip().startswith("@"):
                decorators.append(lines[j])
                j -= 1
            body = "\n".join(lines[i: i + 12])
            out[name] = "\n".join(decorators) + "\n" + body
    return out


# --------------------------------------------------------------------------- entry


_IMPORT_RES = [
    re.compile(r"(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['\"](\.{1,2}/[^'\"]+)['\"]\s*\)"),
    re.compile(r"import\s+(\w+)\s+from\s+['\"](\.{1,2}/[^'\"]+)['\"]"),
    re.compile(r"import\s+\*\s+as\s+(\w+)\s+from\s+['\"](\.{1,2}/[^'\"]+)['\"]"),
]


def _resolve(base: str, spec: str, known: set[str]) -> str | None:
    target = PurePosixPath(base).parent / spec
    parts: list[str] = []
    for part in target.parts:
        if part == "..":
            if parts:
                parts.pop()
        elif part != ".":
            parts.append(part)
    stem = "/".join(parts)
    for cand in [stem] + [stem + e for e in (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")] + \
                [f"{stem}/index{e}" for e in (".js", ".ts", ".mjs")]:
        if cand in known:
            return cand
    return None


def _mounts(files: list[SourceFile]) -> dict[str, list[tuple[str, str, str, str]]]:
    """Map a router file to the places that mount it: (parent file, prefix, auth, evidence)."""
    known = {f.rel for f in files}
    mounts: dict[str, list[tuple[str, str, str, str]]] = {}
    for f in files:
        if f.ext not in JS_EXT or ".use" not in f.text:
            continue
        imports: dict[str, str] = {}
        for pattern in _IMPORT_RES:
            for m in pattern.finditer(f.text):
                target = _resolve(f.rel, m.group(2), known)
                if target:
                    imports[m.group(1)] = target
        for m in re.finditer(r"(?<![\w$])[\w$]+\.use\s*\(\s*(['\"`])([^'\"`]+)\1\s*,", f.text):
            args = _call_args(f.text, f.text.index("(", m.start()))
            rest = args.split(",", 1)[1]
            target = None
            for ident in re.findall(r"[\w$]+", rest)[::-1]:
                if ident in imports:
                    target = imports[ident]
                    rest = re.sub(rf"(?<![\w$]){re.escape(ident)}(?![\w$])", "", rest)
                    break
            inline = re.search(r"require\(\s*['\"](\.{1,2}/[^'\"]+)['\"]\s*\)", rest)
            if not target and inline:
                target = _resolve(f.rel, inline.group(1), known)
                rest = rest.replace(inline.group(0), "")
            if target and target != f.rel:
                auth, ev = _auth_of(rest)
                mounts.setdefault(target, []).append((f.rel, m.group(2), auth, ev))
    return mounts


def _prefixes(rel: str, mounts: dict, depth: int = 0) -> list[tuple[str, str, str]]:
    """All (prefix, auth, evidence) a router file is reachable under, following nested mounts."""
    if rel not in mounts or depth > 4:
        return [("", "no", "")]
    out = []
    for parent, prefix, auth, ev in mounts[rel]:
        for pprefix, pauth, pev in _prefixes(parent, mounts, depth + 1):
            full = _join(pprefix, prefix)
            if pauth == "yes":
                out.append((full, pauth, pev))
            else:
                out.append((full, auth, f"{ev} where {prefix} is mounted" if auth == "yes" else ""))
    return out


def find_routes(files: list[SourceFile]) -> list[Route]:
    from . import routes_more

    more = routes_more.Context(files)
    views = _django_views(files)
    mounts = _mounts(files)
    middleware_auth = any(
        PurePosixPath(f.rel).stem == "middleware" and f.ext in JS_EXT and AUTH_RE.search(f.text)
        for f in files
    )
    routes: list[Route] = []
    seen: set[tuple[str, str, str, int]] = set()
    for f in files:
        found: list[Route] = []
        if f.ext in JS_EXT:
            found = _js_routes(f)
            if f.rel in mounts:
                mounted = []
                for r in found:
                    for prefix, auth, ev in _prefixes(f.rel, mounts):
                        nr = Route(r.method, _join(prefix, r.path) if r.path != "/" else (prefix or "/"),
                                   r.file, r.line, r.framework, r.auth, r.auth_evidence)
                        if nr.auth != "yes" and auth == "yes":
                            nr.auth, nr.auth_evidence = "yes", ev
                        mounted.append(nr)
                found = mounted
            found += _next_routes(f, middleware_auth)
        elif f.ext == ".py":
            found = _py_routes(f, views)
        else:
            found = routes_more.routes_for(f, more)
        for r in found:
            key = (r.method, r.path, r.file, r.line)
            if key in seen:
                continue
            seen.add(key)
            r.group = route_group(r.path) if r.method != "ACTION" else "server actions"
            routes.append(r)
    return routes
