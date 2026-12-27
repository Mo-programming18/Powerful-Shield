# Phase 2 — Security assessment

Goal: a list of *candidate* issues, and an honest status for every applicable check. Still read-only.

## Order

1. SEC and REPO first: a leaked live credential is urgent, so tell the user immediately rather than waiting for the report.
2. AUTHN and AUTHZ, then API, BE and DB: most serious web compromises are here.
3. INT and ADV where money or valuable actions are involved.
4. FE, RE, DEP, INFRA.

Read a module's reference when you start it.

## Method: follow the data, not the keywords

For each endpoint in the Phase 1 table:

1. **Source**: what can the attacker control? Body, query, path, headers, cookies, uploaded files, webhook bodies, URL fragments, `postMessage`, and data stored earlier by another user.
2. **Path**: which validation, authentication and authorization actually run on this route? Read the middleware registration, not just the handler. Framework defaults count when you have confirmed they are on.
3. **Sink**: query, shell, file system, outbound request, HTML, redirect, deserializer, permission change, money movement.
4. **Verdict**: is there a control between source and sink that works for this context? HTML escaping does not protect a SQL query, and a check on `GET` does not protect `DELETE`.

Then compare endpoints with each other. If nine of ten handlers check ownership, the tenth is the finding.

Run static tools in parallel with your reading. Treat their output as leads: open each reported location and decide. Do not paste raw scanner output as findings.

## Candidate record

Location (`file:line`), source, sink, missing control, the attacker needed (anonymous, user, other tenant), expected impact, and how to confirm it. Without a plausible attacker and impact it is at most INFORMATIONAL.

**Split findings by who must act.** If one part can be fixed now and another needs approval or the user's own action (ignoring `.env` versus rotating its keys), record two findings. Otherwise a half-finished item can be neither closed nor shown as progress.

**Overlapping checks.** Some checks look at one flaw from two sides (API-03, AUTHZ-02 and DB-06). Investigate once, record one finding, and link it from each check with "see API-03" as evidence.

## Filter false positives

Reject or downgrade, noting why, when:
- the input is not attacker-controlled (constants, trusted deploy-time environment values);
- the framework already neutralises it (React escaping text, a parameterised tagged template);
- it exists only in tests, examples or dead code that is not shipped;
- the value is public by design (publishable keys, a Firebase web config, a Supabase anon key). The question there is whether the rules behind it are safe.

**Exit criteria:** each check in each active module has a preliminary status with evidence or a reason, and candidates are recorded.
