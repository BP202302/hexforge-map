# HexForge Map: vulnerable-shop

**Exposure grade F** · 16 high, 7 medium, 1 low · 15 routes (11 with no auth check found) · Express, Flask

## Review summary

Four ways in, three of them need no account. The JWT secret is in the source, so anyone can mint an admin token; the login query is injectable; and the Flask admin app has no auth at all and shells out on POST /admin/backup. Fix order: rotate and move the JWT secret, parameterize the login query, put the admin app behind auth, then the SSRF.

## Attack paths

- **Mint an admin token with the leaked JWT secret, then refund any order** (critical): Internet → /api/orders → Express service (api) → Secrets & config → PostgreSQL
- **SQL injection in login dumps the users table** (critical): Internet → /api/auth → Express service (api) → PostgreSQL
- **Unauthenticated admin backup runs a shell command** (critical): Internet → /admin → Flask service (admin) → Secrets & config
- **Link preview fetches internal URLs (SSRF)** (high): Internet → /api/preview → Express service (api) → Outbound HTTP

## Findings

| ID | Severity | Finding | Where | STRIDE |
|---|---|---|---|---|
| F001 | high | Session/app secret hard-coded | `admin/app.py:9` | Spoofing, Elevation of privilege |
| F002 | high | Sensitive-looking route GET /admin/reports with no auth check found | `admin/app.py:13` | Elevation of privilege, Information disclosure |
| F003 | high | Sensitive-looking route POST /admin/import with no auth check found | `admin/app.py:19` | Elevation of privilege, Information disclosure |
| F004 | high | Unsafe deserialization | `admin/app.py:21` | Tampering, Elevation of privilege |
| F005 | high | Sensitive-looking route POST /admin/backup with no auth check found | `admin/app.py:26` | Elevation of privilege, Information disclosure |
| F006 | high | Shell command with shell=True or os.system | `admin/app.py:29` | Tampering, Elevation of privilege |
| F007 | high | Environment file committed to the repo | `api/.env:1` | Information disclosure |
| F008 | high | Database URL with a password in source | `api/.env:2` | Information disclosure, Spoofing |
| A001 | high | Any signed-in user can read or refund any order (no ownership check) | `api/src/routes/orders.js:6` | Elevation of privilege, Tampering |
| F009 | high | File path built from request data | `api/src/routes/products.js:11` | Information disclosure, Tampering |
| F010 | high | Shell command built from strings | `api/src/routes/products.js:14` | Tampering, Elevation of privilege |
| F011 | high | JWT signed with a hard-coded secret | `api/src/server.js:17` | Spoofing, Elevation of privilege |
| F012 | high | SQL statement in a template literal with interpolation | `api/src/server.js:26` | Tampering, Information disclosure |
| F014 | high | Server requests a URL taken from the request | `api/src/server.js:36` | Information disclosure, Spoofing |
| F015 | high | DELETE /api/users/:id changes data with no auth check found | `api/src/server.js:40` | Spoofing, Elevation of privilege |
| F016 | high | Sensitive-looking route GET /admin/export with no auth check found | `api/src/server.js:45` | Elevation of privilege, Information disclosure |
| F017 | medium | Template output marked safe or rendered from a string | `admin/app.py:16` | Tampering, Information disclosure |
| F018 | medium | Debug mode enabled | `admin/app.py:34` | Information disclosure |
| F020 | medium | File upload without type or size limits | `api/src/routes/products.js:7` | Tampering, Denial of service |
| F021 | medium | POST /api/products changes data with no auth check found | `api/src/routes/products.js:13` | Spoofing, Elevation of privilege |
| F022 | medium | PUT /api/products/:id changes data with no auth check found | `api/src/routes/products.js:17` | Spoofing, Elevation of privilege |
| F023 | medium | CORS allows any origin | `api/src/server.js:12` | Information disclosure |
| F024 | medium | dangerouslySetInnerHTML | `web/src/Review.jsx:2` | Tampering, Information disclosure |
| F019 | low | Stripe secret key in source | `api/.env:1` | Information disclosure, Spoofing |

1 finding(s) dismissed by review.

---

Limits: Pattern-based static analysis: it reads code, it does not run it. "No auth check found" means none was visible in the route definition or its middleware, not that the route is proven open. Routes built at run time, and frameworks other than Express, Fastify, Koa, NestJS, Next.js, Flask, FastAPI and Django, may be missing.
