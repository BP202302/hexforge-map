# Review file format (`review.json`)

HexForge Map merges this file into a scan with `hexforge-map render map.json --review review.json --root .`
(or `hexforge-map scan . --review review.json`). Every field is optional.

```json
{
  "by": "Claude Code",
  "summary": "Two sentences on the overall posture and the fix order.",
  "dismiss": [
    {"id": "F007", "reason": "Health check; returns a constant."}
  ],
  "adjust": [
    {"id": "F019", "severity": "low", "reason": "Test-mode key."}
  ],
  "add": [
    {
      "title": "Any user can refund any order (no ownership check)",
      "severity": "high",
      "file": "api/src/routes/orders.js",
      "line": 6,
      "evidence": "router.post(\"/:id/refund\"",
      "stride": ["E", "T"],
      "cwe": "CWE-639",
      "component": "entry:api-orders",
      "why": "requireAuth runs, but the handler never compares req.user.id with the order owner.",
      "fix": "Query with WHERE id = $1 AND user_id = $2."
    }
  ],
  "notes": [
    {"component": "secret:config", "text": "Rotate the JWT secret; git history keeps it."}
  ],
  "threats": [
    {
      "title": "Forge a token with the leaked secret, then refund any order",
      "severity": "critical",
      "stride": ["S", "E"],
      "path": ["actor:internet", "entry:api-orders", "service:api", "data:postgres"],
      "findings": ["F011", "A001"],
      "description": "What the attacker does, step by step, in two or three sentences."
    }
  ]
}
```

## Fields

| Field | Rules |
|---|---|
| `dismiss[].id` | A finding id from the map (`F001`…). `reason` is required, or the dismissal is ignored. |
| `adjust[].severity` | `critical`, `high`, `medium`, `low` or `info`. |
| `add[].file` / `line` | Relative to the repo root. Paths that leave the root are rejected. |
| `add[].evidence` | Text copied from the code. It must appear within 3 lines of `line`, ignoring whitespace. Otherwise the claim is rejected and shown as rejected on the map. |
| `add[].component` | Optional. A component id; defaults to the component that owns the file. |
| `add` ids | Added findings get ids `A001`, `A002`… in order, so a threat in the same file can cite them. |
| `stride` | Letters from `S T R I D E` (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege). |
| `threats[].path` | Component ids in attack order. Unknown ids are dropped. |
| `threats[].findings` | Finding ids (`F…` or `A…`) that make the path work. Unknown ids are dropped. |

Text fields are capped in length and rendered as plain text, never HTML.
