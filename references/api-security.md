# API — API security

**Activate when** the server exposes callable interfaces: REST, GraphQL, RPC, tRPC, WebSocket, SSE, server actions, webhooks. If only the *client* of an external API is here, assess the client side and mark server checks NOT VERIFIED. Apply the dynamic assessment rule to each check.

Work from the endpoint table made in Phase 1. Each check applies to *every* endpoint, not a sample.

### API-01 — Inventory and exposure
- **When:** always for this module.
- **Check:** compare the table with documentation, the frontend's calls and the router's own route listing. Look for forgotten versions (`/v1`), test, debug and internal routes.
- **Fix:** remove or protect what is not needed.

### API-02 — Authentication on each endpoint
- **When:** any endpoint is not meant to be public.
- **Check:** where auth is applied, and what is registered outside it. Every public endpoint should be public *on purpose*.
- **Test:** call each protected endpoint with no credentials, then with an invalid and an expired one. Expect 401 and no data or side effect.
- **Fix:** secure by default, with an explicit public list.

### API-03 — Object-level authorization (IDOR/BOLA)
- **When:** an endpoint takes an identifier.
- **Check:** does the query include the owner or tenant from the *session*? IDs also hide in bodies, headers, file names, nested objects, batch arrays and GraphQL `node(id)`.
- **Test:** as user A, use user B's ID to read, update and delete. UUIDs reduce guessing but are not authorization.
- **Fix:** scope the query (`WHERE id = ? AND owner_id = ?`); return 404 or 403 consistently.

### API-04 — Function-level authorization
- **When:** endpoints differ in required privilege.
- **Check:** admin and staff operations check the role on the server, for every method on the path.
- **Test:** call admin endpoints as an ordinary user; switch methods; try method override headers if supported.
- **Fix:** a central guard, denying by default.

### API-05 — Mass assignment
- **When:** request bodies are written to models.
- **Check:** `Model.create(req.body)`, `data: body`, `{...body}`, `Object.assign(user, body)`. Which sensitive columns exist (`role`, `isAdmin`, `balance`, `ownerId`, `emailVerified`, `price`)?
- **Test:** add such a field to a normal request, then read the record back.
- **Fix:** pick allowed fields explicitly or use a strict schema. Database-level column rights help with Supabase and similar.

### API-06 — Excessive data exposure
- **When:** responses include records.
- **Check:** whole rows returned (`SELECT *`, no `select`), password hashes, tokens, other users' emails, internal notes. The UI hiding a field does not matter.
- **Fix:** explicit response shapes per audience.

### API-07 — Injection through parameters
- **When:** input reaches a database, search engine, directory or template.
- **Check:** see DB-03 and DB-04 for queries and BE-02 for commands. Filters, sort columns and field names are often forgotten because they cannot be bound as parameters.
- **Fix:** bind values; allow-list identifiers.

### API-08 — Filtering, pagination and export
- **When:** list, search or export endpoints exist.
- **Check:** can a filter widen the scope (`?userId=`, `?include=user.password`, `?where=`)? Is there a maximum page size? Do counts reveal other tenants' data?
- **Fix:** apply the tenant scope after user filters; cap limits; allow-list filterable fields.

### API-09 — CORS
- **When:** cross-origin access is configured, or browsers call the API from another origin.
- **Check:** reflected `Origin` with `Access-Control-Allow-Credentials: true`, `null` allowed, prefix, suffix or unescaped-dot matching. `*` without credentials on public data is fine. CORS is not access control: it does not stop non-browser clients.
- **Test:** `Origin: https://evil.example` and look-alikes such as `https://yourapp.com.evil.example`.
- **Fix:** exact allow-list, and `Vary: Origin`.

### API-10 — Methods, content types and status codes
- **When:** always for HTTP APIs.
- **Check:** unexpected methods rejected; GET has no side effects; content type enforced; errors do not reveal whether an object exists or who is registered; success codes are not returned for failures.
- **Fix:** strict routing and consistent errors.

### API-11 — GraphQL specifics
- **When:** GraphQL exists.
- **Check:** authorization in resolvers (not only at the root), depth, complexity and alias limits, batching used to avoid rate limits, introspection and suggestions in production (informational by themselves).
- **Fix:** per-field or per-type authorization, cost limits.

### API-12 — WebSocket and realtime
- **When:** WebSocket, SSE, Supabase Realtime, Pusher or similar exist.
- **Check:** authentication at connection, `Origin` check for cookie auth, authorization *per message and per channel*, validation of messages, revocation when a session ends.
- **Test:** as user A, subscribe to user B's channel.
- **Fix:** authorise each subscription and event on the server.

Rate limits are covered in BE-11, webhooks in INT-02.

## Sources
OWASP API Security Top 10:2023; cheat sheets: Authorization, Mass Assignment, GraphQL, REST Security. ASVS 5.0 chapter V4.
