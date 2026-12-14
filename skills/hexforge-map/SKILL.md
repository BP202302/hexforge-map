---
name: hexforge-map
description: Draw a one-page security map of the current repository (entry points, auth, data stores, secrets, third parties) and review it like a pentester. Use when the user asks for a threat model, a security review or audit of their own app, "what could an attacker do here", an attack surface overview, or before shipping/launching a web app or API.
---

# HexForge Map

You turn the repository into an interactive security map and then do the part a
scanner can't: decide which findings are real, find what the patterns missed,
and draw the attack paths. The tool gives you evidence; you give it judgment.
Every claim you add is checked against the code, so stay grounded.

## 1. Scan

Run from the repository root. Prefer whichever runner exists:

```bash
uvx --from git+https://github.com/BP202302/hexforge-map hexforge-map scan . --json .hexforge/map.json -o -
# or: pipx run --spec git+https://github.com/BP202302/hexforge-map hexforge-map scan . --json .hexforge/map.json -o -
# or, if already installed: hexforge-map scan . --json .hexforge/map.json -o -
```

Add `--offline` if the user doesn't want package names sent to osv.dev, or if
the network is blocked. Nothing else ever leaves the machine.

If the user's own message named folders to skip (generated code, vendored
libraries, challenge fixtures), pass each with `--ignore 'glob'`.

## 2. Read the map

Open `.hexforge/map.json`. The parts you need:

- `routes`: every entry point with `auth` = `yes`, `no` or `unknown` and the evidence.
- `findings`: rule hits with `id`, `file`, `line`, `snippet`, `confidence`.
- `components`: ids like `actor:internet`, `entry:api-users`, `service:api`,
  `data:postgres`, `secret:config`, `external:stripe`. Paths and threats must
  use these ids.

## 3. Review like an attacker

Work through these in order, opening the real code each time:

1. **Unauthenticated routes.** For every route with `auth: "no"` or `"unknown"`,
   check the handler and any middleware. Is it meant to be public (login,
   webhooks with signature checks, health)? Dismiss with a reason. Is it
   sensitive? Keep it, or raise severity.
2. **Authorization, not just authentication.** For routes that do check auth,
   look for missing ownership checks (IDOR): does the handler compare the
   record's owner with the caller? The scanner cannot see this; you can.
3. **High findings.** Confirm each one is reachable from a route with user
   input. Dismiss false positives (test-only code, constant input, already
   escaped) with a one-line reason.
4. **Secrets.** Is the value real or a placeholder? Is it a test key? Adjust.
5. **What patterns miss:** business-logic flaws, mass assignment, missing rate
   limits on login/reset, webhook endpoints without signature verification,
   unsafe file handling, tenant isolation.
6. **Attack paths.** Chain findings into 2 to 5 concrete paths from
   `actor:internet` to something valuable. Rank by impact.

## 4. Write the review

Write `.hexforge/review.json` following `references/REVIEW.md` exactly. Rules:

- Every `add` needs `file`, `line` and an `evidence` string copied verbatim
  from that line (or within 3 lines). Claims whose evidence isn't found are
  rejected and listed as rejected on the map. Don't guess.
- Every dismissal needs a reason.
- Threat `path` uses component ids from the map, in order.

## 5. Render and report

```bash
hexforge-map render .hexforge/map.json --review .hexforge/review.json --root . \
  -o .hexforge/map.html --md .hexforge/SECURITY-MAP.md
```

(Use the same `uvx --from ...` prefix as step 1 if it isn't installed.)

Then tell the user, briefly: the grade, the top attack path in one sentence,
the 3 fixes that matter most in order, and where the HTML map is. Offer to
fix the first one. Suggest adding `.hexforge/` to `.gitignore` if it isn't.

## Boundaries

- Only scan code the user owns or is authorized to review.
- This is static reading. Never send requests to a live deployment to "verify".
- Don't print secret values; the tool already redacts them, keep it that way.
