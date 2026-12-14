<div align="center">

# HexForge Map

**See your app the way an attacker does: one command turns your repo into an interactive security map, and your coding agent draws the attack paths.**

[Live demo](https://hexforgeai.dev/map/) · [Download](#download) · [Quick start](#quick-start) · [Agent skill](#let-your-coding-agent-review-it) · [GitHub Action](#github-action)

![HexForge Map: click an attack path and it lights up across the map](docs/assets/demo.gif)

</div>

Most security scanners give you a list of 300 lines. HexForge Map gives you a **picture**:
where the internet gets in, which routes check auth and which don't, what talks to your
database, where the secrets are and which third parties get your data. Then it lets your
coding agent (Claude Code, Codex, Cursor, OpenCode) do what scanners can't: throw out the
false positives, find the missing ownership checks, and chain the findings into attack paths
you can click.

- **One HTML file.** No server, no account, no telemetry. Open it, send it, attach it to a PR.
- **Zero dependencies.** Python 3.11+ standard library only.
- **Agent-checked, not agent-invented.** Every claim the agent adds must quote the code at the
  file and line it names, or the map rejects it and says so.
- **Fits in CI.** SARIF for GitHub code scanning, Markdown for the job summary, `--fail-on high`.

## Download

No Python needed. Grab a file from the [latest release](https://github.com/BP202302/hexforge-map/releases/latest):

| | Desktop app (window, buttons, tabs) | Lite (command line only, smaller) |
|---|---|---|
| **Windows** | `HexForgeMap-<version>-windows-x64.exe` | `hexforge-map-lite-<version>-windows-x64.exe` |
| **macOS (Apple silicon)** | `HexForgeMap-<version>-macos-arm64.zip` | `hexforge-map-lite-<version>-macos-arm64.tar.gz` |
| **macOS (Intel)** | `HexForgeMap-<version>-macos-x64.zip` | `hexforge-map-lite-<version>-macos-x64.tar.gz` |
| **Linux** | `HexForgeMap-<version>-linux-x64.tar.gz` | `hexforge-map-lite-<version>-linux-x64.tar.gz` |

Each release has a `SHA256SUMS-<target>.txt` file to check the download. The binaries are
not code-signed yet: on Windows choose **More info → Run anyway**, on macOS right-click the
app and choose **Open** (or run `xattr -d com.apple.quarantine "HexForge Map.app"`).

![The HexForge Map desktop app](docs/assets/app.png)

Pick a folder, press **Scan**, and you get the grade, every finding with its code, the
routes with no auth check, the stack, and a button that opens the full map. It speaks
English and Spanish (set `HEXFORGE_LANG=es` to force Spanish). With Python installed you can
also start it with `hexforge-map gui` or `hexforge-map-gui`.

## Quick start

```bash
# run it once, nothing installed
uvx --from git+https://github.com/BP202302/hexforge-map hexforge-map scan . --open

# or install it
pipx install git+https://github.com/BP202302/hexforge-map
hexforge-map scan path/to/your/app --open
```

```
HexForge Map · vulnerable-shop · grade F
  15 routes, 11 with no auth check found · 16 high, 7 medium, 1 low
  HIGH     Sensitive-looking route POST /admin/backup with no auth check found  (admin/app.py:26)
  HIGH     Shell command with shell=True or os.system  (admin/app.py:29)
  HIGH     SQL statement in a template literal with interpolation  (api/src/server.js:26)
  ...
  wrote hexforge-map.html
```

Try it on the deliberately broken shop in this repo:

```bash
git clone https://github.com/BP202302/hexforge-map && cd hexforge-map
python -m hexforge_map scan examples/vulnerable-shop --review examples/vulnerable-shop.review.json --open
```

## What's on the map

![The vulnerable-shop map](docs/assets/map.png)

| Column | What HexForge Map finds |
|---|---|
| **Outside** | The internet, and the browser client (front-end code runs on users' machines, so it's untrusted). |
| **Entry points** | Every HTTP route, grouped by path, with **auth ✓ / ✗ / ?** per route and the line that proves it. Express routers are followed through `app.use("/api/x", requireAuth, router)` mounts, and so are Gin/Echo groups, Spring Security rules, Laravel route groups and Rails `before_action`. |
| **Your code** | Each service in the repo (a monorepo with an Express API and a Flask admin shows as two). |
| **Data & secrets** | Databases, caches, file uploads, and every secret-looking env var or committed key. |
| **Third parties** | Payment, email, AI and analytics SDKs, outbound HTTP, and your open-source dependencies (checked against OSV). |

The dashed red line is the trust boundary. Click any box to see its routes, files and
findings with the exact snippet and a fix. Findings carry STRIDE and CWE tags, and the
whole repo gets an exposure grade from A to F (a heuristic to track over time, not a verdict).

## Let your coding agent review it

The scan is the evidence layer. The review is where an agent reads the actual handlers and
decides. Install the skill:

```bash
npx skills add BP202302/hexforge-map
```

or copy [`skills/hexforge-map`](skills/hexforge-map) into `.claude/skills/` (Claude Code),
`.codex/skills/` (Codex), `.cursor/skills/` (Cursor) or `.opencode/skills/` (OpenCode).
Then ask: *"map the security of this repo"*.

The agent runs the scan, reads every unauthenticated route and every high finding in the
code, and writes a [`review.json`](skills/hexforge-map/references/REVIEW.md):

- **dismiss** false positives (with a reason, always shown on the map),
- **adjust** severities,
- **add** what patterns can't see, like a refund endpoint with no ownership check,
- **threats**: attack paths through the map's components, which light up when you click them.

![An attack path highlighted across the map](docs/assets/attack-path.png)

Agents make things up sometimes. So every added finding must quote code that really exists
within three lines of the file and line it cites. The demo review includes one invented
claim on purpose; the map rejects it and lists it under *Rejected review claims*.

## Outputs

```bash
hexforge-map scan . \
  -o map.html            # the interactive map (default: hexforge-map.html)
  --json map.json        # everything, for `hexforge-map render` and other tools
  --md SECURITY-MAP.md   # a summary for PRs and job logs
  --sarif results.sarif  # GitHub code scanning
  --fail-on high         # exit 2 if an open finding is high or worse
```

`hexforge-map render map.json --review review.json -o map.html` redraws a saved scan with a review merged in.

## GitHub Action

```yaml
name: security-map
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  map:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: BP202302/hexforge-map@main
        with:
          fail-on: high
```

The map, JSON, Markdown and SARIF are uploaded as the `hexforge-map` artifact, findings show
up in the Security tab, and the Markdown summary lands on the job page.

## What it understands today

| | |
|---|---|
| **Routes** | Express, Fastify, Koa, NestJS, Next.js (app router, pages API, server actions, middleware), Flask, FastAPI, Django, Go (Gin, Echo, chi, Fiber, gorilla/mux, net/http), Spring (Java and Kotlin, including Spring Security rules), Laravel, Rails, Sinatra |
| **Code rules** | 55 rules across JavaScript/TypeScript, Python, Go, Java/Kotlin, PHP and Ruby: SQL and NoSQL injection, command injection, eval, unsafe deserialization, XXE, path traversal, SSRF, open redirect, DOM/React/Angular/template XSS, weak hashing, JWT without verification, CORS open to any origin, debug mode, cookie flags, open Firebase rules, Supabase service key in the client, ReDoS, PHP file inclusion, mass assignment, disabled CSRF, TLS verification turned off and more |
| **Secrets** | AWS, GitHub, GitLab, Slack, Stripe, Google, OpenAI, Anthropic, Twilio, SendGrid, npm, private keys, JWTs, database URLs with passwords, generic high-entropy secrets; committed `.env` files. Values are always redacted in every output. |
| **Dependencies** | Pinned versions from `package.json`, `requirements*.txt`, `pyproject.toml`, `Pipfile`, `go.mod`, `pom.xml`, `build.gradle`, `composer.json`/`composer.lock`, `Gemfile`/`Gemfile.lock`, checked against [OSV.dev](https://osv.dev) |

Real-world check: the [OWASP Juice Shop map](https://hexforgeai.dev/map/juice-shop.html)
(737 files, 128 routes) builds in about 4 seconds.

## Privacy

Everything runs on your machine. The only network call is the OSV dependency lookup, which
sends package names and versions (never code) to `api.osv.dev`. `--offline` turns it off.
Secret values are redacted before they reach any output.

## Limits, honestly

- It's static pattern matching plus heuristics. It will miss things, and "no auth check
  found" means exactly that: the scanner didn't see one. The agent review is there to close
  that gap, and it's still not a pentest.
- Auth detection looks for common middleware, guards and decorators. Custom schemes show as
  `?` until the agent confirms them.
- Dependency findings need a pinned version (ranges like `^4.17.0` are not looked up).
- Add a `.hexforgeignore` file (one glob per line) or `--ignore` for generated or vendored code.

Suppress a single line with `// hexforge: ignore`, `# nosec` or `gitleaks:allow`.

## Contributing

New framework or rule? Add a fixture under `tests/`, then `python -m pytest`. The rules live in
`hexforge_map/detect/rules.py` and each is one regex, a severity, STRIDE letters, a CWE and a
one-line fix.

## Credits

HexForge Map stands on [gitleaks](https://github.com/gitleaks/gitleaks) (secret patterns, MIT),
[OSV.dev](https://osv.dev) (vulnerability data), STRIDE, CWE, SARIF and the
[Agent Skills](https://agentskills.io) format. Full list and licenses in [NOTICE.md](NOTICE.md).

MIT © HexForge Security. Part of [HexForge](https://hexforgeai.dev).
