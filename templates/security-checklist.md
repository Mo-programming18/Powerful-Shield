# Security check ledger

The full checklist is not fixed: it is generated per project from the modules that apply. `ledger.py init` creates `ledger.json` with every check of every active module, and `ledger.py render` prints it as a table. Without Python, keep the table below by hand, taking check IDs from the references.

## Ledger fields

```json
{
  "scope": "Local source at commit abc123 and the app on localhost. Production not tested.",
  "modules": { "DB": { "applicable": true, "reason": "PostgreSQL through Prisma, src/db.ts" } },
  "checks": [{
    "id": "API-03", "title": "Object-level authorization (IDOR/BOLA)",
    "status": "VULNERABLE",
    "method": "dynamic",
    "evidence": "As user A, GET /api/orders/2 (owned by B) returned 200. tests/idor.mjs",
    "reason": "",
    "findings": ["PS-001"],
    "initial_status": ""
  }],
  "findings": [{
    "id": "PS-001", "title": "Any user can read other users' orders",
    "severity": "HIGH", "state": "confirmed", "status": "open",
    "files": ["src/routes/orders.ts:41"],
    "evidence": "...", "impact": "...", "remediation": "...",
    "mapping": "API1:2023, A01:2025, CWE-639",
    "verification": { "method": "", "result": "", "evidence": "" }
  }]
}
```

- `status` of a check: PASS, VULNERABLE, NEEDS FIX, NOT APPLICABLE, NOT VERIFIED.
- `method`: `static` (code trace), `dynamic` (request or executed code), `tool`, `config`.
- `evidence` is required for the first three statuses; a specific `reason` for the last two.
- `state` of a finding: `confirmed` or `potential`. `status`: `open`, `fix-unverified`, `fixed`, or `accepted` (the user's decision, with `accepted_reason`).
- After a verified fix, change the check to PASS, and put the earlier status in `initial_status`.
- Changing a module's `applicable` by hand: add or remove its checks too. To add your own check, use an `X-01` style ID.
- Update checks with `ledger.py set`; after a verified fix add `--keep-initial`. Findings are written into the JSON directly.

## Table form

| Check | Status | Method | Evidence or reason | Findings |
|---|---|---|---|---|
| API-03 Object-level authorization | VULNERABLE | dynamic | User A read B's order | PS-001 |
| DB-04 NoSQL injection | NOT APPLICABLE | - | PostgreSQL only | - |
| DB-09 Backups and recovery | NOT VERIFIED | - | Hosting dashboard not accessible | - |
