# AUTHN — Authentication and session security

**Activate when** login, tokens, sessions or an auth provider exist, or when the app has private data, admin functions or state changes that need identity and has none (then record that gap under AUTHN-01). **Skip when** all content is public and nothing needs an identity.

First establish **who does the work**. With a provider (Auth.js, Better Auth, Clerk, Auth0, Supabase Auth, Firebase Auth, Cognito), hashing and token issuing are theirs: do not test the vendor. Test the *integration*, and mark dashboard-only settings NOT VERIFIED with the exact setting the user should look at.

### AUTHN-01 — Authentication present and enforced on the server
- **When:** anything needs an identity.
- **Check:** the server derives identity from a verified session or token, never from a client-sent `userId`, `email` or header. For Supabase server code, authorise with a verified call such as `getUser()` or `getClaims()`, not the unverified `getSession()` user. For Firebase, `verifyIdToken`.
- **Test:** remove, corrupt and swap the credential.
- **Fix:** one verified session helper, used everywhere.

### AUTHN-02 — Password storage
- **When:** the app stores passwords itself.
- **Check:** algorithm and parameters. MD5, SHA-*, unsalted or reversible storage is HIGH or worse.
- **Fix:** Argon2id with at least 19 MiB memory, 2 iterations, parallelism 1 (OWASP). bcrypt is acceptable in existing systems with cost 10 or more; it ignores input past 72 bytes, so limit or handle long passwords. scrypt with N=2^17, r=8, p=1 (or N=2^15, p=3) is a good choice where it is built in, as in Node, and avoids a new dependency. PBKDF2-HMAC-SHA256 with 600,000 iterations where FIPS is needed. Migrate by rehashing at next login.

### AUTHN-03 — Login abuse protection
- **When:** the app handles password or OTP login.
- **Check:** known passwords in seed code that could run in production, throttling per IP and per IP-and-account pair, with a higher or alert-only limit per account alone, OTP attempt limits, no default accounts. Permanent lockout lets attackers lock users out.
- **Test:** about 20 failed attempts on your test account.
- **Fix:** progressive delay or a limiter (BE-11), breached-password checks, MFA for admins.

### AUTHN-04 — Account enumeration
- **When:** login, registration or reset exist.
- **Check:** different message, status or clear timing for known and unknown accounts.
- **Judge:** usually LOW. Registration often reveals it by design; say so rather than exaggerate.
- **Fix:** the same response, and comparable work (a dummy hash) for unknown accounts.

### AUTHN-05 — Registration and password policy
- **When:** self-registration exists.
- **Check:** role or verified flags accepted from the client (API-05), email verified before it grants trust, duplicate accounts through case or Unicode variants, sensible minimum length without arbitrary composition rules. Can someone pre-register a victim's email and keep access after the victim signs in with OAuth?
- **Fix:** server-set roles, normalised unique emails, verification before linking.

### AUTHN-06 — Password reset, change and recovery
- **When:** recovery exists.
- **Check:** token from a CSPRNG, stored hashed, single use, short-lived, bound to the account. Reset link built from the `Host` header can send the token to an attacker. Token leaked by `Referer`, logs or API response. Existing sessions ended after reset. Password or email change requires re-authentication.
- **Test:** reuse a token; use A's token for B; send a changed `Host` header.
- **Fix:** as above, with the base URL from configuration.

### AUTHN-07 — Session cookies
- **When:** cookies carry sessions.
- **Check:** on the real `Set-Cookie`: `HttpOnly`, `Secure` in production, `SameSite=Lax` or stricter, narrow `Domain`, ideally the `__Host-` prefix. A missing `Secure` on `http://localhost` is expected: look at the production configuration.
- **Fix:** set the flags explicitly.

### AUTHN-08 — Session lifecycle
- **When:** server sessions or tokens exist.
- **Check:** ID from a CSPRNG (128 bits recommended when you generate it yourself), new ID after login and privilege change (fixation), idle and absolute expiry, logout ends the session *on the server*, IDs never accepted from the URL.
- **Test:** compare the ID before and after login; replay the old cookie after logout.
- **Fix:** regenerate on login, destroy on logout. For stateless tokens: short lifetime plus a revocable refresh token.

### AUTHN-09 — JWT validation
- **When:** the app verifies JWTs itself.
- **Check:** `verify`, not `decode`; algorithm allow-list fixed on the server; `exp`, `iss`, `aud` checked; `kid`, `jku` and `jwk` headers not trusted; HMAC secret strong and not a fallback such as `|| "secret"`; no sensitive data in the payload.
- **Test:** changed payload, `alg: none`, expired token, token for another audience. Test a weak secret only against the source code.
- **Fix:** a maintained library with explicit options, and a failure at startup when the secret is missing.

### AUTHN-10 — OAuth and OIDC client
- **When:** social or enterprise login exists.
- **Check:** `state` and PKCE used, `nonce` for OIDC, exact redirect URIs, client secret on the server only, accounts linked by provider subject and not by unverified email.
- **Fix:** rely on a maintained library's defaults and remove custom overrides.

### AUTHN-11 — Alternative paths and bypass
- **When:** more than one way in exists: API keys, mobile endpoints, magic links, impersonation, "remember me", test logins.
- **Check:** the weakest route has the same protections, API keys are hashed, scoped and revocable, impersonation is logged, no backdoor flag works in production. Is MFA enforced by the server, or only by a redirect in the UI?
- **Test:** complete the first factor only, then call the API directly.
- **Fix:** one policy for all paths.

### AUTHN-12 — Machine and admin access
- **When:** cron, internal or admin entry points exist.
- **Check:** shared secrets are strong and compared in constant time, and an unset secret does not disable the check: `header === process.env.CRON_SECRET` passes if both are undefined.
- **Fix:** fail closed; prefer platform identity.

## Sources
OWASP cheat sheets: Authentication, Password Storage, Session Management, Forgot Password, Credential Stuffing Prevention, OAuth2. ASVS 5.0 chapters V6, V7, V9, V10.
