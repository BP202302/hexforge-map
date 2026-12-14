"""Work out the stack from dependency manifests and environment-variable use."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import PurePosixPath

from ..model import Stack
from ..walker import SourceFile

# package name (lower case) -> (category, id, label)
CATALOG: dict[str, tuple[str, str, str]] = {
    # web frameworks
    "express": ("framework", "express", "Express"),
    "fastify": ("framework", "fastify", "Fastify"),
    "koa": ("framework", "koa", "Koa"),
    "@koa/router": ("framework", "koa", "Koa"),
    "koa-router": ("framework", "koa", "Koa"),
    "@nestjs/core": ("framework", "nestjs", "NestJS"),
    "next": ("framework", "nextjs", "Next.js"),
    "hono": ("framework", "hono", "Hono"),
    "flask": ("framework", "flask", "Flask"),
    "fastapi": ("framework", "fastapi", "FastAPI"),
    "django": ("framework", "django", "Django"),
    "djangorestframework": ("framework", "drf", "Django REST framework"),
    "starlette": ("framework", "starlette", "Starlette"),
    # Go
    "github.com/gin-gonic/gin": ("framework", "gin", "Gin"),
    "github.com/labstack/echo/v4": ("framework", "echo", "Echo"),
    "github.com/labstack/echo": ("framework", "echo", "Echo"),
    "github.com/go-chi/chi/v5": ("framework", "chi", "chi"),
    "github.com/go-chi/chi": ("framework", "chi", "chi"),
    "github.com/gofiber/fiber/v2": ("framework", "fiber", "Fiber"),
    "github.com/gorilla/mux": ("framework", "gorilla", "gorilla/mux"),
    "github.com/lib/pq": ("data", "postgres", "PostgreSQL"),
    "github.com/jackc/pgx/v5": ("data", "postgres", "PostgreSQL"),
    "github.com/go-sql-driver/mysql": ("data", "mysql", "MySQL"),
    "gorm.io/gorm": ("data", "sql-orm", "SQL database (GORM)"),
    "go.mongodb.org/mongo-driver": ("data", "mongodb", "MongoDB"),
    "github.com/redis/go-redis/v9": ("data", "redis", "Redis"),
    "github.com/golang-jwt/jwt/v5": ("auth", "jwt", "JWT (golang-jwt)"),
    "github.com/golang-jwt/jwt/v4": ("auth", "jwt", "JWT (golang-jwt)"),
    "github.com/stripe/stripe-go/v76": ("external", "stripe", "Stripe (payments)"),
    # Java / Kotlin (Maven group:artifact)
    "org.springframework.boot:spring-boot-starter-web": ("framework", "spring", "Spring Boot"),
    "org.springframework.boot:spring-boot-starter-webflux": ("framework", "spring", "Spring Boot"),
    "org.springframework.boot:spring-boot-starter-security": ("auth", "spring-security", "Spring Security"),
    "org.springframework.boot:spring-boot-starter-data-jpa": ("data", "sql-orm", "SQL database (JPA)"),
    "org.springframework.boot:spring-boot-starter-data-mongodb": ("data", "mongodb", "MongoDB"),
    "org.springframework.boot:spring-boot-starter-data-redis": ("data", "redis", "Redis"),
    "org.postgresql:postgresql": ("data", "postgres", "PostgreSQL"),
    "com.mysql:mysql-connector-j": ("data", "mysql", "MySQL"),
    "mysql:mysql-connector-java": ("data", "mysql", "MySQL"),
    "io.jsonwebtoken:jjwt-api": ("auth", "jwt", "JWT (jjwt)"),
    "io.jsonwebtoken:jjwt": ("auth", "jwt", "JWT (jjwt)"),
    "com.stripe:stripe-java": ("external", "stripe", "Stripe (payments)"),
    # PHP (Packagist)
    "laravel/framework": ("framework", "laravel", "Laravel"),
    "laravel/sanctum": ("auth", "sanctum", "Laravel Sanctum"),
    "laravel/passport": ("auth", "passport-php", "Laravel Passport"),
    "symfony/framework-bundle": ("framework", "symfony", "Symfony"),
    "firebase/php-jwt": ("auth", "jwt", "JWT (php-jwt)"),
    "stripe/stripe-php": ("external", "stripe", "Stripe (payments)"),
    "guzzlehttp/guzzle": ("external", "http-out", "Outbound HTTP"),
    # Ruby (RubyGems)
    "rails": ("framework", "rails", "Ruby on Rails"),
    "sinatra": ("framework", "sinatra", "Sinatra"),
    "devise": ("auth", "devise", "Devise"),
    "jwt": ("auth", "jwt", "JWT (ruby-jwt)"),
    "bcrypt-ruby": ("auth", "passwords", "Password hashing (bcrypt)"),
    "sqlite3-ruby": ("data", "sqlite", "SQLite"),
    "mysql2-ruby": ("data", "mysql", "MySQL"),
    "sidekiq": ("data", "redis", "Redis"),
    "httparty": ("external", "http-out", "Outbound HTTP"),
    "faraday": ("external", "http-out", "Outbound HTTP"),
    # data stores
    "pg": ("data", "postgres", "PostgreSQL"),
    "postgres": ("data", "postgres", "PostgreSQL"),
    "psycopg2": ("data", "postgres", "PostgreSQL"),
    "psycopg2-binary": ("data", "postgres", "PostgreSQL"),
    "psycopg": ("data", "postgres", "PostgreSQL"),
    "asyncpg": ("data", "postgres", "PostgreSQL"),
    "mysql": ("data", "mysql", "MySQL"),
    "mysql2": ("data", "mysql", "MySQL"),
    "pymysql": ("data", "mysql", "MySQL"),
    "mysqlclient": ("data", "mysql", "MySQL"),
    "sqlite3": ("data", "sqlite", "SQLite"),
    "better-sqlite3": ("data", "sqlite", "SQLite"),
    "mongodb": ("data", "mongodb", "MongoDB"),
    "mongoose": ("data", "mongodb", "MongoDB"),
    "pymongo": ("data", "mongodb", "MongoDB"),
    "motor": ("data", "mongodb", "MongoDB"),
    "redis": ("data", "redis", "Redis"),
    "ioredis": ("data", "redis", "Redis"),
    "sequelize": ("data", "sql-orm", "SQL database (Sequelize)"),
    "typeorm": ("data", "sql-orm", "SQL database (TypeORM)"),
    "prisma": ("data", "sql-orm", "Database (Prisma)"),
    "@prisma/client": ("data", "sql-orm", "Database (Prisma)"),
    "drizzle-orm": ("data", "sql-orm", "Database (Drizzle)"),
    "knex": ("data", "sql-orm", "SQL database (Knex)"),
    "sqlalchemy": ("data", "sql-orm", "SQL database (SQLAlchemy)"),
    "flask-sqlalchemy": ("data", "sql-orm", "SQL database (SQLAlchemy)"),
    "peewee": ("data", "sql-orm", "SQL database (peewee)"),
    "@supabase/supabase-js": ("data", "supabase", "Supabase"),
    "supabase": ("data", "supabase", "Supabase"),
    "firebase": ("data", "firebase", "Firebase"),
    "firebase-admin": ("data", "firebase", "Firebase"),
    "@aws-sdk/client-s3": ("data", "s3", "AWS S3"),
    "aws-sdk": ("external", "aws", "AWS"),
    "boto3": ("external", "aws", "AWS"),
    "@aws-sdk/client-dynamodb": ("data", "dynamodb", "DynamoDB"),
    "elasticsearch": ("data", "elasticsearch", "Elasticsearch"),
    "@elastic/elasticsearch": ("data", "elasticsearch", "Elasticsearch"),
    "multer": ("data", "uploads", "File uploads (disk)"),
    "formidable": ("data", "uploads", "File uploads (disk)"),
    # third parties
    "stripe": ("external", "stripe", "Stripe (payments)"),
    "@stripe/stripe-js": ("external", "stripe", "Stripe (payments)"),
    "paypal-rest-sdk": ("external", "paypal", "PayPal (payments)"),
    "@paypal/checkout-server-sdk": ("external", "paypal", "PayPal (payments)"),
    "openai": ("external", "openai", "OpenAI API"),
    "@anthropic-ai/sdk": ("external", "anthropic", "Anthropic API"),
    "anthropic": ("external", "anthropic", "Anthropic API"),
    "@google/generative-ai": ("external", "gemini", "Google Gemini API"),
    "google-generativeai": ("external", "gemini", "Google Gemini API"),
    "langchain": ("external", "llm", "LLM provider (LangChain)"),
    "twilio": ("external", "twilio", "Twilio (SMS)"),
    "@sendgrid/mail": ("external", "sendgrid", "SendGrid (email)"),
    "sendgrid": ("external", "sendgrid", "SendGrid (email)"),
    "nodemailer": ("external", "smtp", "Email (SMTP)"),
    "resend": ("external", "resend", "Resend (email)"),
    "axios": ("external", "http-out", "Outbound HTTP"),
    "node-fetch": ("external", "http-out", "Outbound HTTP"),
    "got": ("external", "http-out", "Outbound HTTP"),
    "requests": ("external", "http-out", "Outbound HTTP"),
    "httpx": ("external", "http-out", "Outbound HTTP"),
    "aiohttp": ("external", "http-out", "Outbound HTTP"),
    "@slack/web-api": ("external", "slack", "Slack API"),
    "googleapis": ("external", "google", "Google APIs"),
    # auth
    "passport": ("auth", "passport", "Passport"),
    "jsonwebtoken": ("auth", "jwt", "JWT (jsonwebtoken)"),
    "jose": ("auth", "jwt", "JWT (jose)"),
    "express-jwt": ("auth", "jwt", "JWT (express-jwt)"),
    "pyjwt": ("auth", "jwt", "JWT (PyJWT)"),
    "python-jose": ("auth", "jwt", "JWT (python-jose)"),
    "flask-login": ("auth", "session", "Flask-Login"),
    "flask-jwt-extended": ("auth", "jwt", "JWT (Flask-JWT-Extended)"),
    "next-auth": ("auth", "nextauth", "NextAuth / Auth.js"),
    "@auth/core": ("auth", "nextauth", "Auth.js"),
    "@clerk/nextjs": ("auth", "clerk", "Clerk"),
    "@auth0/nextjs-auth0": ("auth", "auth0", "Auth0"),
    "express-session": ("auth", "session", "Server sessions"),
    "cookie-session": ("auth", "session", "Cookie sessions"),
    "bcrypt": ("auth", "passwords", "Password hashing (bcrypt)"),
    "bcryptjs": ("auth", "passwords", "Password hashing (bcrypt)"),
    "argon2": ("auth", "passwords", "Password hashing (argon2)"),
}

ENV_PATTERNS = [
    re.compile(r"process\.env\.([A-Z][A-Z0-9_]{2,})"),
    re.compile(r"process\.env\[\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]\s*\]"),
    re.compile(r"import\.meta\.env\.([A-Z][A-Z0-9_]{2,})"),
    re.compile(r"os\.environ\[\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]\s*\]"),
    re.compile(r"os\.environ\.get\(\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]"),
    re.compile(r"os\.getenv\(\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]"),
    re.compile(r"config\(\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]"),
    re.compile(r"os\.(?:Getenv|LookupEnv)\(\s*\"([A-Z][A-Z0-9_]{2,})\""),
    re.compile(r"System\.getenv\(\s*\"([A-Z][A-Z0-9_]{2,})\""),
    re.compile(r"\b(?:env|getenv)\(\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]"),
    re.compile(r"ENV(?:\.fetch\(|\[)\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]"),
    re.compile(r"\$\{([A-Z][A-Z0-9_]{2,})(?::[^}]*)?\}"),
]

ENV_HINTS = [
    (re.compile(r"(DATABASE|POSTGRES|PG)_?(URL|URI|HOST)"), "data", "postgres", "PostgreSQL"),
    (re.compile(r"MONGO"), "data", "mongodb", "MongoDB"),
    (re.compile(r"REDIS"), "data", "redis", "Redis"),
    (re.compile(r"MYSQL"), "data", "mysql", "MySQL"),
    (re.compile(r"SUPABASE"), "data", "supabase", "Supabase"),
    (re.compile(r"STRIPE"), "external", "stripe", "Stripe (payments)"),
    (re.compile(r"OPENAI"), "external", "openai", "OpenAI API"),
    (re.compile(r"ANTHROPIC"), "external", "anthropic", "Anthropic API"),
    (re.compile(r"TWILIO"), "external", "twilio", "Twilio (SMS)"),
    (re.compile(r"SENDGRID"), "external", "sendgrid", "SendGrid (email)"),
    (re.compile(r"^(AWS|S3)_"), "external", "aws", "AWS"),
]

# Frameworks recognised from source imports, for repos without a readable manifest.
SOURCE_FRAMEWORKS = [
    (({".go"}, re.compile(r'"github\.com/gin-gonic/gin"')), "Gin"),
    (({".go"}, re.compile(r'"github\.com/labstack/echo')), "Echo"),
    (({".go"}, re.compile(r'"github\.com/go-chi/chi')), "chi"),
    (({".go"}, re.compile(r'"github\.com/gofiber/fiber')), "Fiber"),
    (({".go"}, re.compile(r'"net/http"')), "Go net/http"),
    (({".java", ".kt"}, re.compile(r"org\.springframework\.web\.bind\.annotation")), "Spring Boot"),
    (({".php"}, re.compile(r"Illuminate\\")), "Laravel"),
    (({".rb"}, re.compile(r"Rails\.application\.routes\.draw")), "Ruby on Rails"),
]

_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*(==|>=|~=|<=|>|<|!=)?\s*([A-Za-z0-9_.\-+*]*)")


def _normalize_py(name: str) -> str:
    return re.sub(r"\[.*\]", "", name).strip().lower().replace("_", "-")


def _clean_version(version: str) -> str:
    version = version.strip().lstrip("^~=v><").split(" ")[0]
    return version if re.match(r"^\d+(\.\d+)*([\-+.][0-9A-Za-z.]+)?$", version) else ""


def _service_label(root: str, frameworks: set[str]) -> str:
    names = ", ".join(sorted(frameworks)) or "App"
    where = root or "repo root"
    return f"{names} service ({where})"


def detect_stack(files: list[SourceFile]) -> Stack:
    stack = Stack()
    service_frameworks: dict[str, set[str]] = {}

    def record(name: str, version: str, ecosystem: str, manifest: str) -> None:
        key = name.lower()
        stack.deps.add(key)
        if version:
            stack.packages.append((ecosystem, name, version, manifest))
        entry = CATALOG.get(key) or CATALOG.get(_normalize_py(key))
        if not entry:
            return
        category, ident, label = entry
        root = str(PurePosixPath(manifest).parent)
        root = "" if root == "." else root
        if category in {"data", "external"}:
            stack.uses.setdefault(root, set()).add(ident)
        if category == "framework":
            stack.frameworks.add(label)
            service_frameworks.setdefault(root, set()).add(label)
        elif category == "data":
            stack.datastores.setdefault(ident, label)
        elif category == "external":
            stack.externals.setdefault(ident, label)
        elif category == "auth":
            stack.auth.setdefault(ident, label)

    for f in files:
        name = PurePosixPath(f.rel).name
        if name == "package.json":
            try:
                data = json.loads(f.text)
            except json.JSONDecodeError:
                continue
            if not isinstance(data, dict):
                continue
            stack.languages.add("JavaScript/TypeScript")
            for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                deps = data.get(section) or {}
                if isinstance(deps, dict):
                    for dep, ver in deps.items():
                        if isinstance(dep, str) and isinstance(ver, str):
                            record(dep, _clean_version(ver) if section != "devDependencies" else "", "npm", f.rel)
        elif re.match(r"requirements.*\.txt$", name):
            stack.languages.add("Python")
            for raw in f.text.splitlines():
                raw = raw.split("#", 1)[0].strip()
                if not raw or raw.startswith(("-", "git+", "http")):
                    continue
                m = _REQ_LINE.match(raw)
                if m:
                    pkg, op, ver = m.group(1), m.group(2), m.group(3)
                    record(_normalize_py(pkg), ver if op == "==" else "", "PyPI", f.rel)
        elif name == "pyproject.toml":
            stack.languages.add("Python")
            try:
                data = tomllib.loads(f.text)
            except tomllib.TOMLDecodeError:
                continue
            deps = list((data.get("project") or {}).get("dependencies") or [])
            poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
            deps += [k for k in poetry if k.lower() != "python"]
            for dep in deps:
                if not isinstance(dep, str):
                    continue
                m = _REQ_LINE.match(dep)
                if m:
                    record(_normalize_py(m.group(1)), m.group(3) if m.group(2) == "==" else "", "PyPI", f.rel)
        elif name == "go.mod":
            stack.languages.add("Go")
            for m in re.finditer(r"^\s*(?:require\s+)?([a-z0-9][\w.\-]*\.[a-z]{2,}/[^\s]+)\s+(v[0-9][^\s]*)", f.text, re.M):
                record(m.group(1), m.group(2).lstrip("v").split("+")[0], "Go", f.rel)  # OSV lists Go versions without the v
        elif name == "pom.xml":
            stack.languages.add("Java/Kotlin")
            props = dict(re.findall(r"<([\w.\-]+)>([^<${}]+)</\1>", f.text))
            for m in re.finditer(r"<dependency>(.*?)</dependency>", f.text, re.S):
                g = re.search(r"<groupId>\s*([^<\s]+)", m.group(1))
                a = re.search(r"<artifactId>\s*([^<\s]+)", m.group(1))
                v = re.search(r"<version>\s*([^<\s]+)", m.group(1))
                if g and a:
                    ver = v.group(1) if v else ""
                    pm = re.fullmatch(r"\$\{([^}]+)\}", ver)
                    if pm:
                        ver = props.get(pm.group(1), "")
                    record(f"{g.group(1)}:{a.group(1)}", _clean_version(ver), "Maven", f.rel)
        elif name in {"build.gradle", "build.gradle.kts"}:
            stack.languages.add("Java/Kotlin")
            for m in re.finditer(r"(?:implementation|api|compileOnly|runtimeOnly)\s*\(?\s*['\"]([\w.\-]+):([\w.\-]+)(?::([\w.\-]+))?['\"]", f.text):
                record(f"{m.group(1)}:{m.group(2)}", _clean_version(m.group(3) or ""), "Maven", f.rel)
        elif name == "composer.json":
            try:
                data = json.loads(f.text)
            except json.JSONDecodeError:
                continue
            if not isinstance(data, dict):
                continue
            stack.languages.add("PHP")
            for section in ("require", "require-dev"):
                deps = data.get(section) or {}
                if isinstance(deps, dict):
                    for dep, ver in deps.items():
                        if isinstance(dep, str) and "/" in dep:
                            record(dep, "", "Packagist", f.rel)
        elif name == "composer.lock":
            try:
                data = json.loads(f.text)
            except json.JSONDecodeError:
                continue
            for pkg in (data.get("packages") or []) if isinstance(data, dict) else []:
                if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                    record(pkg["name"], _clean_version(str(pkg.get("version", ""))), "Packagist", f.rel)
        elif name == "Gemfile":
            stack.languages.add("Ruby")
            for m in re.finditer(r"^\s*gem\s+['\"]([\w.\-]+)['\"]", f.text, re.M):
                record(m.group(1), "", "RubyGems", f.rel)
        elif name == "Gemfile.lock":
            stack.languages.add("Ruby")
            specs = re.search(r"^\s*specs:\n((?:\s{4}\S.*\n?)+)", f.text, re.M)
            for m in re.finditer(r"^ {4}([\w.\-]+) \(([0-9][^)\s,]*)\)", specs.group(1) if specs else "", re.M):
                record(m.group(1), m.group(2), "RubyGems", f.rel)
        elif name == "Pipfile":
            stack.languages.add("Python")
            for m in re.finditer(r"^([A-Za-z0-9_.\-]+)\s*=", f.text, re.M):
                record(_normalize_py(m.group(1)), "", "PyPI", f.rel)

        spring_config = f.ext in {".yml", ".yaml", ".properties"} and re.search(r"(^|/)application[\w\-]*\.(ya?ml|properties)$", f.rel)
        if f.ext in {".go", ".java", ".kt", ".php", ".rb"} or spring_config:
            for pattern in ENV_PATTERNS:
                for m in pattern.finditer(f.text):
                    files_for = stack.env_vars.setdefault(m.group(1), [])
                    if f.rel not in files_for:
                        files_for.append(f.rel)
            lang = {".go": "Go", ".java": "Java/Kotlin", ".kt": "Java/Kotlin", ".php": "PHP", ".rb": "Ruby"}.get(f.ext)
            if lang:
                stack.languages.add(lang)
            for pattern, label in SOURCE_FRAMEWORKS:
                if f.ext in pattern[0] and pattern[1].search(f.text):
                    stack.frameworks.add(label)
        if f.ext in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".vue", ".svelte"}:
            for pattern in ENV_PATTERNS:
                for m in pattern.finditer(f.text):
                    files_for = stack.env_vars.setdefault(m.group(1), [])
                    if f.rel not in files_for:
                        files_for.append(f.rel)
            if f.ext == ".py":
                stack.languages.add("Python")
                if re.search(r"^\s*(from flask import|import flask)", f.text, re.M):
                    stack.frameworks.add("Flask")
                if re.search(r"^\s*(from fastapi import|import fastapi)", f.text, re.M):
                    stack.frameworks.add("FastAPI")

    if "Go net/http" in stack.frameworks and stack.frameworks & {"Gin", "Echo", "chi", "Fiber", "gorilla/mux"}:
        stack.frameworks.discard("Go net/http")

    for var in stack.env_vars:
        for pattern, category, ident, label in ENV_HINTS:
            if pattern.search(var):
                target = stack.datastores if category == "data" else stack.externals
                target.setdefault(ident, label)

    # Collapse nested service roots: a framework found in a manifest under a root that
    # already has one is still its own service (monorepo), so keep all of them.
    for root, frameworks in service_frameworks.items():
        stack.services[root] = _service_label(root, frameworks)
    if not stack.services and stack.languages:
        stack.services[""] = _service_label("", stack.frameworks)
    return stack

