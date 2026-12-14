"""Pattern rules for risky code, risky configuration and leaked secrets.

Secret patterns are adapted from gitleaks (https://github.com/gitleaks/gitleaks,
MIT License, Copyright (c) 2019 Zachary Rice). See NOTICE for details.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from ..model import Finding
from ..walker import SourceFile

JS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte"}
PY = {".py"}
GO = {".go"}
JVM = {".java", ".kt"}
PHP = {".php"}
RB = {".rb", ".erb"}
MORE = GO | JVM | PHP | RB
CODE = JS | PY | {".html", ".htm"}
CONFIG = {".json", ".yml", ".yaml", ".toml", ".env", ".ini", ".cfg", ".conf", ".properties", ".xml", ".tf"}

# Request-controlled values, for the "user input reaches a dangerous call" rules.
USER_INPUT = (
    r"(?:req|request|ctx\.request|ctx)\.(?:query|body|params|headers|cookies|args|form|values|json|files|data|GET|POST)"
    r"|request\.(?:args|form|values|json|get_json|data|files|GET|POST|query_params|path_params)"
    r"|searchParams\.get|params\.\w+|formData\.get"
)
# The same idea for Go, Java, PHP and Ruby.
USER_INPUT_MORE = (
    r"r\.URL\.Query\(\)\.Get|r\.(?:FormValue|PostFormValue)|c\.(?:Query|Param|PostForm|QueryParam|FormValue|DefaultQuery)\("
    r"|chi\.URLParam|mux\.Vars|request\.getParameter|getHeader\("
    r"|\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$request->(?:input|get|query|all|post)\b|request\(\)->(?:input|get)"
    r"|params\[|params\.(?:require|fetch|permit)"
)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    stride: tuple[str, ...]
    pattern: re.Pattern[str]
    exts: frozenset[str]
    cwe: str = ""
    fix: str = ""
    confidence: str = "medium"


def _r(id, title, severity, stride, pattern, exts, cwe="", fix="", confidence="medium", flags=0):
    return Rule(id, title, severity, tuple(stride), re.compile(pattern, flags), frozenset(exts), cwe, fix, confidence)


CODE_RULES: list[Rule] = [
    # Injection
    _r("sql-string-build", "SQL query built from strings", "high", "TI",
       r"(?i)\b(?:query|execute|executemany|raw|prepare)\s*\(\s*(?:f['\"][^'\"\n]*\b(?:select|insert|update|delete)\b[^'\"\n]*\{|['\"][^'\"\n]*\b(?:select|insert|update|delete)\b[^'\"\n]*['\"]\s*(?:\+|%\s*[(\w]|\.format\())",
       JS | PY, "CWE-89", "Use parameterized queries or the ORM's bound parameters; never put request data into the SQL text."),
    _r("sql-concat", "SQL statement concatenated with a variable", "medium", "TI",
       r"['\"]\s*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^'\"\n]*['\"]\s*\+\s*[\w$]", JS | PY, "CWE-89",
       "Use placeholders and pass values separately.", "low", re.I),
    _r("sql-template-literal", "SQL statement in a template literal with interpolation", "high", "TI",
       r"`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{", JS, "CWE-89",
       "Use placeholders (?, $1, :name) and pass values separately.", flags=re.I),
    _r("nosql-where", "MongoDB $where or string-built query", "high", "TI",
       r"\$where\s*:|\.find\(\s*\{\s*\$where", JS | PY, "CWE-943",
       "Do not run JavaScript in queries; validate types before passing request data to Mongo filters."),
    _r("command-exec-js", "Shell command built from strings", "high", "TE",
       r"\b(?:exec|execSync|spawn|spawnSync)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)", JS, "CWE-78",
       "Use execFile/spawn with an argument array and no shell; allow-list the values."),
    _r("command-exec-py", "Shell command with shell=True or os.system", "high", "TE",
       r"\bos\.system\s*\(|\bsubprocess\.\w+\([^)]*shell\s*=\s*True|\bos\.popen\s*\(", PY, "CWE-78",
       "Call subprocess.run([...]) with a list of arguments and shell=False."),
    _r("eval-js", "Dynamic code evaluation", "high", "TE",
       r"(?<![\w.$])eval\s*\((?!\s*\))|new\s+Function\s*\(|vm\.runIn\w+Context\s*\(|setTimeout\(\s*['\"`]", JS, "CWE-95",
       "Remove eval; parse data with JSON.parse or a real parser."),
    _r("eval-py", "Dynamic code evaluation", "high", "TE",
       r"(?<![\w.])(?:eval|exec)\s*\((?!\s*\))", PY, "CWE-95",
       "Remove eval/exec; use ast.literal_eval or json.loads for data."),
    _r("unsafe-deserialize", "Unsafe deserialization", "high", "TE",
       r"\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)|\bunserialize\s*\(|\bmarshal\.loads\s*\(|\bjsonpickle\.decode\s*\(",
       JS | PY, "CWE-502", "Use JSON or yaml.safe_load; never deserialize data a client can send."),
    _r("xxe", "XML parser may resolve external entities", "medium", "IT",
       r"noent\s*:\s*true|resolve_entities\s*=\s*True|XMLParser\([^)]*resolve_entities|libxmljs", JS | PY, "CWE-611",
       "Disable external entities (noent: false) or use defusedxml in Python."),
    _r("path-traversal", "File path built from request data", "high", "IT",
       rf"(?:sendFile|readFile\w*|createReadStream|send_file|send_from_directory|open|unlink\w*|writeFile\w*)\s*\([^)]*(?:{USER_INPUT})",
       JS | PY, "CWE-22", "Resolve the path, then check it stays inside an allowed folder; prefer IDs over file names."),
    _r("ssrf", "Server requests a URL taken from the request", "high", "IS",
       rf"(?:\b(?:axios|got|fetch|request|needle|requests|httpx|urlopen|http|https|superagent)|\))(?:\.(?:get|post|put|patch|request|head|urlopen))?\s*\(\s*(?:{USER_INPUT})",
       JS | PY, "CWE-918", "Allow-list hosts, block private address ranges and do not follow redirects blindly."),
    _r("open-redirect", "Redirect target taken from the request", "medium", "S",
       rf"redirect\s*\(\s*(?:{USER_INPUT})", JS | PY, "CWE-601",
       "Only redirect to relative paths or an allow-list of hosts."),
    # Output encoding
    _r("xss-dom", "HTML written from data without encoding", "medium", "TI",
       r"\.innerHTML\s*=(?!\s*['\"`]\s*['\"`]?\s*;)|\.outerHTML\s*=|document\.write\s*\(|insertAdjacentHTML\s*\(",
       JS | {".html", ".htm"}, "CWE-79", "Use textContent or a sanitizer such as DOMPurify."),
    _r("xss-react", "dangerouslySetInnerHTML", "medium", "TI",
       r"dangerouslySetInnerHTML", JS, "CWE-79", "Sanitize the HTML (DOMPurify) or render it as text."),
    _r("xss-angular-bypass", "Angular sanitizer bypassed", "medium", "TI",
       r"bypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\(", JS, "CWE-79",
       "Avoid bypassSecurityTrust*; sanitize the value instead."),
    _r("xss-template", "Template output marked safe or rendered from a string", "medium", "TI",
       r"render_template_string\s*\(|\|\s*safe\b|Markup\s*\(|mark_safe\s*\(|v-html\s*=|\{@html\s", CODE,
       "CWE-79", "Render with auto-escaping; never mark request data as safe."),
    # Crypto and tokens
    _r("weak-hash", "Weak hash (MD5/SHA-1)", "medium", "IS",
       r"createHash\(\s*['\"](?:md5|sha1)['\"]|hashlib\.(?:md5|sha1)\s*\(|\bmd5\s*\(", JS | PY, "CWE-328",
       "Use bcrypt/argon2 for passwords and SHA-256 or better elsewhere.", "low"),
    _r("jwt-no-verify", "JWT accepted without verifying it", "critical", "SE",
       r"jwt\.decode\([^)]*verify(?:_signature)?['\"]?\s*[:=]\s*False|algorithms\s*[:=]\s*\[\s*['\"]none['\"]|ignoreExpiration\s*:\s*true|jwt\.decode\s*\(",
       JS | PY, "CWE-347", "Verify the signature with jwt.verify / jwt.decode(..., algorithms=[...]) and a secret.", "low"),
    _r("hardcoded-jwt-secret", "JWT signed with a hard-coded secret", "high", "SE",
       r"jwt\.(?:sign|encode|verify|decode)\((?:[^()]|\([^()]*\))*,\s*['\"][^'\"]{3,}['\"]", JS | PY, "CWE-798",
       "Load the signing key from a secret store or environment variable and rotate it."),
    _r("insecure-random", "Math.random used for a token or id", "low", "S",
       r"(?i)(?:token|secret|password|otp|nonce|session\w*id)\w*\s*[:=][^\n;]*Math\.random\(", JS, "CWE-330",
       "Use crypto.randomBytes / crypto.randomUUID."),
    # Transport and config
    _r("tls-verify-off", "TLS certificate checks disabled", "high", "IT",
       r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=?\s*['\"]?0|verify\s*=\s*False|ssl\._create_unverified_context",
       JS | PY | CONFIG, "CWE-295", "Keep certificate verification on; trust a private CA explicitly if you need one."),
    _r("cors-wildcard", "CORS allows any origin", "medium", "I",
       r"origin\s*:\s*['\"]\*['\"]|Access-Control-Allow-Origin['\"]?\s*[,:]\s*['\"]\*|cors\(\s*\)|CORS\(\s*app\s*\)|allow_origins\s*=\s*\[\s*['\"]\*['\"]|CORS_ORIGIN_ALLOW_ALL\s*=\s*True",
       JS | PY | CONFIG, "CWE-942", "List the exact origins that may call the API, especially with credentials."),
    _r("debug-on", "Debug mode enabled", "medium", "I",
       r"app\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True\b|FLASK_DEBUG\s*=\s*1", PY | CONFIG, "CWE-489",
       "Turn debug off in production; the debugger can run code and leak stack traces.", flags=re.M),
    _r("cookie-flags", "Session cookie without Secure/HttpOnly", "medium", "IS",
       r"(?:secure|httpOnly|httponly)\s*:\s*false|SESSION_COOKIE_SECURE\s*=\s*False|SESSION_COOKIE_HTTPONLY\s*=\s*False|set_cookie\([^)]*httponly\s*=\s*False",
       JS | PY, "CWE-614", "Set Secure, HttpOnly and SameSite on session cookies."),
    _r("hardcoded-session-secret", "Session/app secret hard-coded", "high", "SE",
       r"(?:secret|SECRET_KEY|secret_key)\s*[:=]\s*['\"](?!\s*['\"])(?![A-Z_]+['\"])[^'\"\s]{4,}['\"]", JS | PY, "CWE-798",
       "Read the secret from the environment and keep it out of the repo.", "low"),
    _r("directory-listing", "Directory listing exposed", "medium", "I",
       r"serveIndex\s*\(|autoindex\s+on", JS | CONFIG, "CWE-548",
       "Remove directory listings; serve only the files you mean to publish."),
    _r("helmet-off", "Security headers turned off", "low", "I",
       r"helmet\([^)]*contentSecurityPolicy\s*:\s*false|frameguard\s*:\s*false|X-Frame-Options['\"]?\s*[,:]\s*['\"]ALLOWALL",
       JS, "CWE-693", "Keep CSP and frame protection on; tune them instead of disabling."),
    _r("upload-unrestricted", "File upload without type or size limits", "medium", "TD",
       r"multer\(\s*\{\s*dest\s*:|multer\(\s*\)|upload\.(?:any|array)\s*\(", JS, "CWE-434",
       "Limit size and allowed types, store outside the web root and rename files."),
    _r("regex-dos", "Regular expression built from request data", "medium", "D",
       rf"new\s+RegExp\s*\(\s*(?:{USER_INPUT})|re\.compile\s*\(\s*(?:{USER_INPUT})", JS | PY, "CWE-1333",
       "Escape user input before building a regex, or use plain string matching."),
    # Go, Java/Kotlin, PHP, Ruby
    _r("sql-sprintf-go", "SQL query built with fmt.Sprintf", "high", "TI",
       r"fmt\.Sprintf\(\s*\"[^\"\n]*\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^\"\n]*%[sv]", GO, "CWE-89",
       "Pass values as query arguments ($1 or ?) instead of formatting them into the SQL text.", flags=re.I),
    _r("sql-concat-more", "SQL statement concatenated with a variable", "high", "TI",
       r"\"\s*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^\"\n]*\"\s*(?:\+|\.)\s*\$?[\w(]", GO | JVM | PHP,
       "CWE-89", "Use prepared statements with bound parameters.", flags=re.I),
    _r("sql-interpolation-php", "SQL query with request data or interpolated variables", "high", "TI",
       r"(?:mysqli?_query|->query|->exec|->prepare|DB::(?:raw|select|statement|unprepared)|(?:where|select|orderBy|having)Raw)\s*\([^;\n]*(?:\$_(?:GET|POST|REQUEST|COOKIE)|\$request->|\"[^\"\n]*\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE)\b[^\"\n]*\$\w)",
       PHP, "CWE-89", "Use bindings: DB::select('... where id = ?', [$id]) or Eloquent query methods.", flags=re.I),
    _r("sql-interpolation-rb", "SQL fragment with string interpolation", "high", "TI",
       r"\.(?:where|find_by_sql|execute|exec_query|select|order|joins|group|having|pluck|exists\?)\s*\(?\s*\"[^\"\n]*#\{",
       RB, "CWE-89", "Pass values as bind parameters: where(\"id = ?\", id) or a hash condition."),
    _r("command-exec-go", "Shell command run through sh -c", "high", "TE",
       r"exec\.Command(?:Context)?\(\s*(?:\w+,\s*)?\"(?:sh|bash|/bin/sh|/bin/bash|cmd(?:\.exe)?|powershell)\"\s*,\s*\"(?:-c|/c|/C|-Command)\"",
       GO, "CWE-78", "Run the program directly with an argument list and allow-list the values.", "low"),
    _r("command-exec-java", "Runtime.exec / ProcessBuilder with a built command", "high", "TE",
       r"Runtime\.getRuntime\(\)\.exec\s*\([^)]*(?:\+|\$\{|String\.format)|new\s+ProcessBuilder\s*\([^)]*(?:\+|\"(?:sh|bash|cmd)\")",
       JVM, "CWE-78", "Pass an argument array without a shell and allow-list the values."),
    _r("command-exec-php", "Shell command built from variables", "high", "TE",
       r"\b(?:exec|shell_exec|system|passthru|popen|proc_open)\s*\([^;\n]*\$|`[^`\n]*\$\w", PHP, "CWE-78",
       "Avoid the shell; if unavoidable, use escapeshellarg on every value and an allow-list."),
    _r("command-exec-rb", "Shell command with string interpolation", "high", "TE",
       r"(?:\bsystem|\bexec|\bspawn|IO\.popen|Open3\.\w+|%x)\s*[\(\[{]?\s*\"[^\"\n]*#\{|`[^`\n]*#\{",
       RB, "CWE-78", "Pass the command as separate arguments: system(\"ls\", dir), and allow-list the values."),
    _r("kernel-open-rb", "Kernel#open or send with request data", "high", "TE",
       r"(?<![\w.])(?:open|URI\.open)\s*\(\s*params\[|\.(?:send|public_send|constantize)\s*\(?\s*params\[", RB, "CWE-94",
       "Never pass request data to open/send/constantize; map it to an allow-listed value first."),
    _r("eval-more", "Dynamic code evaluation", "high", "TE",
       r"(?<![\w>$])eval\s*\(|\bassert\s*\(\s*\$|preg_replace\s*\(\s*['\"].*/e['\"]|\b(?:instance_eval|class_eval|module_eval)\s*\(",
       PHP | RB, "CWE-95", "Remove eval; parse data with a real parser."),
    _r("unsafe-deserialize-more", "Unsafe deserialization", "high", "TE",
       r"\bunserialize\s*\(|new\s+ObjectInputStream\s*\(|\bXMLDecoder\s*\(|\.enableDefaultTyping\s*\(|Marshal\.load\s*\(|YAML\.(?:load|unsafe_load)\s*\(|\bgob\.NewDecoder\(\s*r\.Body",
       PHP | JVM | RB | GO, "CWE-502", "Use JSON (or YAML.safe_load) and never deserialize objects a client can send.", "low"),
    _r("file-include-php", "File include path from the request", "critical", "TE",
       r"\b(?:include|require)(?:_once)?\s*\(?\s*[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)", PHP, "CWE-98",
       "Never include a path a client controls; map allowed names to fixed files."),
    _r("path-traversal-more", "File path built from request data", "high", "IT",
       rf"(?:os\.(?:Open|ReadFile|Create|Remove)|http\.ServeFile|filepath\.Join|c\.File|new\s+File|Paths\.get|Files\.\w+|file_get_contents|fopen|readfile|unlink|send_file|File\.(?:read|open|delete))\s*\([^)\n]*(?:{USER_INPUT_MORE})",
       MORE, "CWE-22", "Clean the path, check it stays inside an allowed folder, and prefer ids over file names."),
    _r("ssrf-more", "Server requests a URL taken from the request", "high", "IS",
       rf"(?:http\.(?:Get|Post|Head)|http\.NewRequest\w*\([^,]+,|new\s+URL|RestTemplate\(\)\.\w+|\.getForObject|WebClient\.create|file_get_contents|curl_init|Http::(?:get|post)|Net::HTTP\.get\w*|URI\.parse|HTTParty\.\w+|Faraday\.get)\s*\(\s*(?:URI\()?\s*(?:{USER_INPUT_MORE})",
       MORE, "CWE-918", "Allow-list hosts, block private address ranges and don't follow redirects blindly."),
    _r("open-redirect-more", "Redirect target taken from the request", "medium", "S",
       rf"(?:http\.Redirect\(\s*\w+,\s*\w+,|c\.Redirect\(\s*[\w.]+,|sendRedirect\(|redirect_to\s*\(?|redirect\(\)->away\(|header\(\s*['\"]Location:[^)]*\.)\s*(?:{USER_INPUT_MORE})",
       MORE, "CWE-601", "Only redirect to relative paths or an allow-list of hosts."),
    _r("xss-more", "Output marked safe or echoed without escaping", "medium", "TI",
       r"\.html_safe\b|(?<![\w.])raw\s*\(?\s*(?:params|@)|<%==|\{!!\s*\$|echo\s+\$_(?:GET|POST|REQUEST)|template\.(?:HTML|JS)\s*\(|th:utext",
       MORE | {".html", ".htm"}, "CWE-79", "Let the template engine escape output; never mark request data as safe."),
    _r("mass-assignment", "Mass assignment of every request field", "high", "T",
       r"params\.permit!|\$guarded\s*=\s*\[\s*\]|->(?:fill|update|create)\(\s*\$request->all\(\)\s*\)|::create\(\s*\$request->all\(\)",
       PHP | RB, "CWE-915", "Permit or validate only the fields a user may set."),
    _r("csrf-disabled", "CSRF protection turned off", "low", "T",
       r"csrf\(\)\s*\.\s*disable\(\)|csrf\s*\(\s*(?:AbstractHttpConfigurer::disable|\w+\s*->\s*\w+\.disable\(\)|\{\s*disable\(\)|\{\s*it\.disable\(\))|skip_before_action\s+:verify_authenticity_token|protect_from_forgery\s+with:\s*:null_session|protected\s+\$except\s*=\s*\[\s*['\"]\*['\"]",
       JVM | PHP | RB, "CWE-352", "Keep CSRF protection on for cookie-based sessions; only token-authenticated APIs can skip it."),
    _r("weak-hash-more", "Weak hash (MD5/SHA-1)", "medium", "IS",
       r"\b(?:md5|sha1)\.(?:New|Sum)\(|MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\"|\b(?:md5|sha1)\s*\(\s*\$|Digest::(?:MD5|SHA1)",
       MORE, "CWE-328", "Use bcrypt/argon2 for passwords and SHA-256 or better elsewhere.", "low"),
    _r("tls-verify-off-more", "TLS certificate checks disabled", "high", "IT",
       r"InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)|['\"]verify['\"]\s*=>\s*false|withoutVerifying\(\)|VERIFY_NONE|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllCerts|X509TrustManager\s*\{",
       MORE, "CWE-295", "Keep certificate verification on; trust a private CA explicitly if you need one.", "low"),
    _r("debug-on-more", "Debug or stack traces exposed", "medium", "I",
       r"^\s*APP_DEBUG\s*=\s*true|include-stacktrace\s*[:=]\s*always|gin\.SetMode\(\s*gin\.DebugMode|config\.consider_all_requests_local\s*=\s*true",
       {".properties", ".yml", ".yaml", ".go", ".rb"}, "CWE-489",
       "Turn debug output off in production.", "low", re.M),
    _r("cors-wildcard-more", "CORS allows any origin", "medium", "I",
       r"AllowOrigins\s*:\s*\[\]string\{\s*\"\*\"|AllowAllOrigins\s*:\s*true|@CrossOrigin\s*(?:\(\s*(?:origins\s*=\s*)?\"\*\"\s*\))?\s*$|allowedOrigins\(\s*\"\*\"|['\"]allowed_origins['\"]\s*=>\s*\[\s*['\"]\*['\"]|origins\s+['\"]\*['\"]",
       MORE | {".php"}, "CWE-942", "List the exact origins that may call the API.", flags=re.M),
    _r("firebase-open-rules", "Firebase rules allow anyone to read or write", "critical", "IT",
       r"allow\s+(?:read|write|read\s*,\s*write)\s*:\s*if\s+true|['\"]\.(?:read|write)['\"]\s*:\s*(?:true|['\"]true['\"])",
       {".rules", ".json"}, "CWE-284", "Require request.auth and check ownership in the rules."),
    _r("supabase-service-role-client", "Supabase service-role key used in client code", "critical", "EI",
       r"(?:NEXT_PUBLIC|VITE|REACT_APP|PUBLIC)_\w*SERVICE_ROLE", JS | CONFIG, "CWE-522",
       "The service-role key bypasses RLS; keep it on the server only and rotate it."),
    _r("logging-secrets", "Secret or password written to logs", "low", "IR",
       r"(?:console\.log|logger\.\w+|print|logging\.\w+)\s*\([^)]*\b(?:password|passwd|secret|token|apiKey|api_key)\b",
       JS | PY, "CWE-532", "Do not log credentials; log an id or a masked value."),
]

SECRET_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    ("aws-access-key", "AWS access key ID", re.compile(r"\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b")),
    ("github-token", "GitHub token", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[0-9a-zA-Z]{36}|github_pat_\w{82})\b")),
    ("gitlab-token", "GitLab token", re.compile(r"\b(glpat-[0-9a-zA-Z\-_]{20})\b")),
    ("slack-token", "Slack token", re.compile(r"\b(xox[baprs]-[0-9a-zA-Z-]{10,48})\b")),
    ("slack-webhook", "Slack webhook URL", re.compile(r"(https://hooks\.slack\.com/services/[A-Za-z0-9+/]{43,56})")),
    ("stripe-key", "Stripe secret key", re.compile(r"\b((?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,99})\b")),
    ("google-api-key", "Google API key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    ("openai-key", "OpenAI API key", re.compile(r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})\b")),
    ("anthropic-key", "Anthropic API key", re.compile(r"\b(sk-ant-(?:api03|admin01)-[a-zA-Z0-9_\-]{80,120})")),
    ("twilio-key", "Twilio API key", re.compile(r"\b(SK[0-9a-fA-F]{32})\b")),
    ("sendgrid-key", "SendGrid API key", re.compile(r"\b(SG\.[a-zA-Z0-9=_\-.]{66})\b")),
    ("npm-token", "npm access token", re.compile(r"\b(npm_[a-zA-Z0-9]{36})\b")),
    ("private-key", "Private key", re.compile(r"(-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----)")),
    ("jwt", "Hard-coded JSON Web Token", re.compile(r"\b(ey[a-zA-Z0-9]{17,}\.ey[a-zA-Z0-9/_\-]{17,}\.(?:[a-zA-Z0-9/_\-]{10,}={0,2})?)")),
    ("db-url-password", "Database URL with a password", re.compile(r"((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:/\s'\"]+:[^@/\s'\"]{3,}@[^\s'\"]+)")),
    ("generic-secret", "Hard-coded credential", re.compile(
        r"(?i)\b(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|password|passwd)\b"
        r"\s*[:=]\s*['\"]([A-Za-z0-9_\-+/=!@#$%^&*.]{12,})['\"]")),
]

PLACEHOLDER = re.compile(r"(?i)example|placeholder|changeme|your[_-]|xxxx|dummy|sample|<|\*\*\*|redacted|test_?key|fake")


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(c / len(value) * math.log2(c / len(value)) for c in counts.values())


def redact(secret: str) -> str:
    secret = secret.strip()
    if len(secret) <= 8:
        return "*" * len(secret)
    return secret[:4] + "…" + "*" * 6 + f" ({len(secret)} chars)"


def _is_test_file(rel: str) -> bool:
    lower = rel.lower()
    return bool(re.search(r"(^|/)(tests?|__tests__|spec|specs|e2e|cypress|fixtures?|mocks?|examples?|docs?)(/|$)|\.(test|spec)\.\w+$|_test\.py$|test_\w+\.py$", lower))


_QUOTED = re.compile(r"(['\"`])([^'\"`]{4,})\1")


def _snippet(line: str, hide_literals: bool = False) -> str:
    """Trim a source line for display and never let a secret through."""
    line = line.strip()
    for _rule_id, _title, pattern in SECRET_RULES:
        line = pattern.sub(lambda m: m.group(0).replace(m.group(1), redact(m.group(1))), line)
    if hide_literals:
        line = _QUOTED.sub(lambda m: m.group(1) + redact(m.group(2)) + m.group(1), line)
    return line if len(line) <= 220 else line[:217] + "…"


HIDE_LITERALS = {"hardcoded-jwt-secret", "hardcoded-session-secret"}


def scan_file(f: SourceFile) -> list[Finding]:
    findings: list[Finding] = []
    test_file = _is_test_file(f.rel)
    name = PurePosixPath(f.rel).name

    # Committed env files and key files are findings by themselves.
    if (name == ".env" or (name.startswith(".env.") and not re.search(r"example|sample|template|dist|test|travis|ci$|ci\.|defaults?$", name))) and f.text.strip():
        findings.append(Finding(
            "env-file-committed", "Environment file committed to the repo", "high", ["I"], f.rel, 1,
            "", "CWE-538", "Remove it from git history, rotate every value in it and add it to .gitignore.", "high"))
    if PurePosixPath(f.rel).suffix in {".pem", ".key"} and "PRIVATE KEY" in f.text:
        findings.append(Finding(
            "private-key-file", "Private key file committed", "critical", ["I", "S"], f.rel, 1, "", "CWE-321",
            "Remove the key from the repo and its history, then issue a new one.", "high"))

    lines = f.lines
    # Minified bundles are third-party code compiled into one line; code rules only add noise there.
    minified = f.ext in JS and len(f.text) > 2000 and len(f.text) / max(1, len(lines)) > 250
    dev_config = bool(re.search(r"(^|[/_.\-])(dev|development|local|test|testing)([_.\-]|$)", name.rsplit(".", 1)[0] + "."))
    for rule in CODE_RULES:
        if f.ext not in rule.exts and not (name.startswith(".env") and ".env" in rule.exts):
            continue
        if minified or (dev_config and rule.id in {"debug-on", "debug-on-more", "cors-wildcard", "cors-wildcard-more"}):
            continue
        for m in rule.pattern.finditer(f.text):
            lineno = f.text.count("\n", 0, m.start()) + 1
            line = lines[lineno - 1] if lineno - 1 < len(lines) else ""
            if re.search(r"hexforge:\s*ignore|nosec|noqa:\s*S", line):
                continue
            severity = rule.severity
            confidence = rule.confidence
            if test_file:
                severity, confidence = "info", "low"
            if rule.id == "jwt-no-verify" and not re.search(r"verify|none|ignoreExpiration", m.group(0), re.I):
                # A plain jwt.decode() in JS reads claims without checking the signature.
                if f.ext in PY:
                    continue
                severity = "medium" if not test_file else "info"
            findings.append(Finding(rule.id, rule.title, severity, list(rule.stride), f.rel, lineno,
                                    _snippet(line, rule.id in HIDE_LITERALS), rule.cwe, rule.fix, confidence))

    for rule_id, title, pattern in SECRET_RULES:
        for m in pattern.finditer(f.text):
            value = m.group(1)
            if PLACEHOLDER.search(value) or (rule_id in {"generic-secret", "jwt"} and entropy(value) < 3.0):
                continue
            if rule_id == "generic-secret" and re.search(r"process\.env|os\.environ|getenv|\$\{", m.group(0)):
                continue
            if rule_id == "generic-secret":
                at = f.text.rfind("\n", 0, m.start()) + 1
                if re.match(r"\s*(?:#|//|\*|/\*|--|;)", f.text[at:m.start()]):
                    continue  # a commented-out default, not a live credential
            if test_file and rule_id in {"generic-secret", "jwt"}:
                # Test passwords and sample tokens are noise; real provider keys in tests still count.
                continue
            lineno = f.text.count("\n", 0, m.start()) + 1
            line = lines[lineno - 1] if lineno - 1 < len(lines) else ""
            if re.search(r"hexforge:\s*ignore|gitleaks:allow", line):
                continue
            severity = "critical" if rule_id in {"aws-access-key", "private-key", "stripe-key", "github-token", "openai-key", "anthropic-key"} else "high"
            if "_test_" in value or value.startswith(("sk_test_", "rk_test_")):
                severity = "medium"
            if test_file:
                severity = "low"
            findings.append(Finding(
                f"secret-{rule_id}", f"{title} in source", severity, ["I", "S"], f.rel, lineno,
                _snippet(line.replace(value, redact(value)), True), "CWE-798",
                "Revoke and rotate this credential, remove it from git history and load it from a secret store.",
                "high" if rule_id not in {"generic-secret", "jwt"} else "medium"))
    return findings
