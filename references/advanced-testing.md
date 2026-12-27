# ADV — Advanced security testing

**Activate when** a server handles state changes or valuable operations. For a static site with no server interface, skip the module. Contents: three checks not owned by another module, then the attack matrix for Phase 4.

### ADV-01 — Race conditions
- **When:** an operation reads a value, decides, then writes: balances, stock, coupons, votes, invitations, one-time tokens, "one per user".
- **Check:** is the decision atomic? `find` then `update` in application code is not, and an ordinary transaction at the default isolation level may not be either.
- **Test:** 5-20 parallel identical requests on local test data, then count the results.
- **Fix:** conditional update (`UPDATE ... WHERE stock >= ?` and check affected rows), unique constraint, row lock, or idempotency key. An in-memory lock fails with several instances.

### ADV-02 — Business logic and workflow bypass
- **When:** there are multi-step processes or rules with value: checkout, approval, trials, referrals, booking.
- **Check:** write down the intended sequence and the rules, then ask what happens when a step is skipped, repeated, reordered or done with values from another order. Negative, zero, fractional and huge quantities; rounding; expired offers; refund after use; self-referral.
- **Test:** call the last step directly.
- **Fix:** an explicit server-side state machine that checks the current state at every transition.

### ADV-03 — Denial-of-service weaknesses
- **When:** the server is reachable by untrusted clients.
- **Check:** by *reading*, find work that grows with input without a limit: unbounded queries, nested GraphQL, catastrophic regex, image or archive expansion, synchronous heavy work, large bodies. Limits themselves are in BE-11.
- **Test:** isolated function with a modest input that shows the growth. Never flood anything.
- **Fix:** caps, timeouts, queues, a linear-time expression.

## Attack matrix

Use a row only when its signal is present. "Owner" is the check where the result is recorded, so nothing is counted twice.

| Attack | Signal that makes it applicable | Owner | Safe confirmation |
|---|---|---|---|
| XSS (reflected, stored, DOM) | User data reaches HTML, DOM or a URL attribute | FE-02, FE-03 | Unique marker with `<b>` or a harmless script setting a variable; check how it renders |
| CSRF | Cookie or basic auth plus state change | BE-08 | Foreign `Origin`, no token; did the state change? |
| SQL injection | Input in SQL text | DB-03 | True versus false condition, or quote error |
| NoSQL injection | Request objects in filters | DB-04 | `{"$ne": null}` in place of a string |
| Command injection | Input reaches a process | BE-02 | Local marker output only |
| SSRF | Server fetches a user-influenced URL | BE-03 | A listener you run on localhost |
| IDOR | Endpoint takes an identifier | API-03, AUTHZ-02 | User A requests user B's test record |
| Privilege escalation | Roles exist | AUTHZ-03, AUTHZ-04 | Ordinary user calls an admin action |
| Authentication bypass | Protected areas exist | AUTHN-01, AUTHN-11, API-02 | Missing, corrupt or partial credential; other methods and path forms |
| Authorization bypass | Rules differ per user | AUTHZ-01, BE-12 | Call the handler directly, around the UI and middleware |
| Session hijacking | Sessions exist | AUTHN-07, FE-04 | Cookie flags, token readable by script |
| Session fixation | Server sessions exist | AUTHN-08 | Is the ID unchanged after login? |
| JWT flaws | The app verifies JWTs | AUTHN-09 | Altered payload, `none`, expired, wrong audience |
| Race condition | Check-then-act | ADV-01 | Small parallel burst |
| Business logic | Multi-step or valuable flow | ADV-02 | Skip or repeat a step |
| Parameter tampering | Client sends price, role, status | RE-04 | Changed value, then inspect the stored state |
| Mass assignment | Body written to a model | API-05 | Extra privileged field, read back |
| Open redirect | Redirect target from input | BE-10 | `//example.com` variants |
| Path traversal | Path from input | BE-04 | A marker file you placed outside the base folder |
| File upload | Uploads exist | BE-05 | Harmless HTML or SVG with a marker; wrong type; oversize |
| Webhook forgery and replay | Inbound webhooks exist | INT-02 | Unsigned, altered, repeated |
| Denial of service | Unbounded work | ADV-03, BE-11 | Code reading; modest bounded input |
| Insecure deserialization | Native serialization or unsafe YAML/XML | BE-09 | Harmless type marker, locally |
| Prompt injection | An LLM reads untrusted content | INT-06 | Marker instruction in a test document |
| Request smuggling, cache poisoning | Custom proxy or CDN chain | INFRA-05 | Configuration review; live tests only with approval, since they can affect other users |

For the mechanism behind an attack, see `seed-labs.md`.
