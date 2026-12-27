# AUTHZ — Authorization and access control

**Activate when** roles, per-user or per-tenant data, or admin functions exist, or when the app needs them and has none. **Skip when** every visitor may see and do everything the app offers. Apply the dynamic assessment rule to each check.

Broken access control is A01 in the OWASP Top 10:2025, and scanners find it poorly because they do not know who *should* have access. Build the matrix yourself.

## The access matrix

Rows: every endpoint and action. Columns: anonymous, user on own data, user on others' data, other tenant, each staff role, admin. Fill in the *intended* answer first, from the product's logic; ask the user when it is unclear. Then fill in the *actual* answer from code and tests. Every difference is a finding.

### AUTHZ-01 — Authorization on the server for every operation
- **When:** always for this module.
- **Check:** the check runs before the side effect, on every path to the data: page loader, API, server action, export, job. Layout-level or middleware-only checks do not protect direct calls (BE-12).
- **Fix:** put the check in the data access or service layer, denying by default.

### AUTHZ-02 — Resource ownership
- **When:** records belong to users.
- **Check:** read, list, update, delete and related objects, files included. Creating a child under someone else's parent is a common miss.
- **Test:** the two-user method in API-03.
- **Fix:** ownership inside the query, not a separate step that can be forgotten.

### AUTHZ-03 — Role checks and admin routes
- **When:** privileged roles exist.
- **Check:** the role is read from a trusted source (database or verified claim the user cannot edit). Supabase `user_metadata` is user-editable; `app_metadata` is not. Look for string mistakes and "not guest" logic. Do unknown roles deny?
- **Test:** every admin endpoint as an ordinary user.
- **Fix:** a central role or permission helper. Introduce RBAC only when the app has real roles, using the simplest model that fits.

### AUTHZ-04 — Vertical privilege escalation
- **When:** roles can be assigned or changed.
- **Check:** can a user change their own role, invite someone at a higher role than their own, accept an invitation meant for another, or make themselves the first admin through a setup route? See API-05.
- **Fix:** server-side rules on who may grant what; close setup routes after use.

### AUTHZ-05 — Tenant isolation
- **When:** organisations, workspaces or stores exist.
- **Check:** the tenant comes from verified membership, not a header, subdomain or body value. Also caches, search indexes, file paths, background jobs and analytics.
- **Test:** user in tenant A with tenant B's identifiers.
- **Fix:** a mandatory tenant scope, with database policies as a second layer.

### AUTHZ-06 — Row-level security and database rules
- **When:** Supabase, Firebase, or PostgreSQL RLS is used.
- **Check:** RLS on for *every* exposed table; policies not simply `true`; `USING` and `WITH CHECK` both correct for writes; column changes such as `role` limited; views and `SECURITY DEFINER` functions not bypassing RLS; storage bucket policies. Firebase: no `allow read, write: if true` or "any signed-in user". The service role ignores RLS, so its server code must do its own checks.
- **Test:** query with the public key as anonymous, as A and as B, on a local or approved instance.
- **Fix:** per-operation policies with migrations (approval needed).

### AUTHZ-07 — Stale permissions
- **When:** roles or membership are cached in tokens or sessions.
- **Check:** how long does a removed admin or member keep access? Are share links and API keys revoked too?
- **Fix:** short lifetimes, or a fresh lookup for sensitive actions.

### AUTHZ-08 — Step-up for critical actions
- **When:** the app has high-impact actions: payouts, email change, account deletion, key creation.
- **Check:** is recent authentication or a second confirmation required?
- **Judge:** normally LOW or MEDIUM hardening.
- **Fix:** re-authentication for those actions only.

## Sources
OWASP cheat sheets: Authorization, Insecure Direct Object Reference Prevention, Transaction Authorization. ASVS 5.0 chapter V8.
