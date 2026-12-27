# BE — Backend security

**Activate when** server code exists: a server, serverless or edge functions, server actions, SSR loaders. **Skip when** the site is purely static. Do not create a backend to satisfy a check. Apply the dynamic assessment rule to each check.

Who may call what is covered in AUTHN and AUTHZ; interface behaviour in API. This module covers what the server does with the input.

### BE-01 — Input validation at the trust boundary
- **When:** the server accepts any input.
- **Check:** body, query, params, headers, cookies and files validated server-side for type, length, range and format before use. TypeScript types and `as` casts do not exist at runtime. Send wrong types, arrays, objects, negative numbers, huge strings, `null`, NaN.
- **Fix:** schema validation (use the project's library) at the entry point, rejecting unknown fields.

### BE-02 — Command and code injection
- **When:** `child_process`, `exec`, `spawn` with a shell, `subprocess(shell=True)`, `eval`, `new Function`, `vm`, dynamic `import` or `require`, or templates compiled from user input.
- **Check:** can input reach it, including as an *argument* (a value starting with `-` becomes an option)?
- **Test:** a harmless marker command, locally only.
- **Fix:** a library instead of a shell; `execFile` or `spawn` with an argument array and `--`; allow-list values; never compile user templates.

### BE-03 — SSRF
- **When:** the server fetches a URL influenced by a user: previews, webhooks, imports, image proxies, PDF rendering, `next/image` remote patterns.
- **Check:** can it reach `localhost`, private ranges, link-local metadata (`169.254.169.254`), IPv6 forms, or non-HTTP schemes? Redirects and DNS rebinding defeat checks done only on the original string.
- **Test:** point it at a listener you started on localhost.
- **Fix:** allow-list hosts. If arbitrary URLs are a feature: https only, resolve and check every address, connect to the checked address, re-check or disable redirects, limit size and time, and block egress at the network level too.

### BE-04 — Path traversal and file downloads
- **When:** file paths, archive entries or storage keys are built from input.
- **Check:** `../`, encoded and double-encoded forms, backslashes on Windows, absolute paths, symlinks, archive entries that escape (zip slip). `path.join` does not protect.
- **Fix:** look files up by ID. Otherwise resolve, then require the result to be inside the base directory (compare with a trailing separator). Check ownership of the file as well.

### BE-05 — File uploads
- **When:** uploads exist.
- **Check:** size and count limits, type judged by content rather than by the client's `Content-Type` or name, generated names, storage outside the web root or in a bucket, served with `Content-Disposition: attachment` and `nosniff` or from another domain. SVG and HTML served inline are stored XSS. Presigned URLs: limited size, type, key and lifetime.
- **Fix:** allow-list types, generate names, re-encode images, scan where the risk justifies it.

### BE-06 — Error handling and information exposure
- **When:** always for a server.
- **Check:** stack traces, SQL text, file paths and versions in responses. Trigger errors with malformed JSON, wrong types and unknown IDs. Also failures that *open* access: a `catch` that continues, an auth service timeout treated as success.
- **Fix:** generic message plus a correlation ID to the client, detail in the server log, fail closed.

### BE-07 — Debug mode and development features
- **When:** always for a server.
- **Check:** `NODE_ENV`, Django or Flask `DEBUG`, `APP_DEBUG`, GraphQL playgrounds, `/debug`, `/metrics`, Actuator, seed or test-login routes, API docs that expose internal endpoints. Check the *production* configuration, not only the development one.
- **Fix:** off by default, enabled explicitly in development; protect operational endpoints.

### BE-08 — CSRF
- **When:** the browser attaches credentials automatically (cookies, basic auth) and requests change state. **Not applicable** when only an `Authorization` header set by code is used.
- **Check:** built-in framework protection first, and that it is not disabled. Otherwise: tokens, `Sec-Fetch-Site` or `Origin` verification, SameSite. `SameSite=Lax` alone leaves gaps: sibling subdomains, and state changes on GET. Endpoints that parse JSON from a `text/plain` body can be reached by a simple cross-site form.
- **Test:** send the request with `Origin: https://evil.example` and `Sec-Fetch-Site: cross-site`, without a token.
- **Fix:** framework protection; else a synchroniser token (stateful) or signed double-submit cookie (stateless); or reject cross-site `Sec-Fetch-Site` with an `Origin` fallback. Never change state on GET.

### BE-09 — Unsafe deserialization and object handling
- **When:** `pickle`, `yaml.load`, `unserialize`, Java or .NET native serialization, `node-serialize`, XML parsing, or deep merge of request bodies.
- **Check:** can untrusted bytes reach them? XML external entities enabled? `__proto__` or `constructor.prototype` accepted by a merge?
- **Fix:** plain JSON plus a schema, safe loaders, external entities off, null-prototype objects or key filtering.

### BE-10 — Open redirects
- **When:** a redirect target comes from input (`next`, `returnUrl`, `callbackUrl`).
- **Check:** `//evil.example`, `/\evil.example`, `https:evil.example`, user-info tricks (`good.com@evil.example`).
- **Judge:** LOW alone; higher when it can leak OAuth codes or tokens.
- **Fix:** allow only known paths: parse against your own origin, then compare origins.

### BE-11 — Rate limiting and resource limits
- **When:** the server is reachable by untrusted clients.
- **Check:** limits on login, reset, OTP, sign-up, search, exports, uploads, email or SMS sending and paid API calls. In-memory counters do not work across serverless or several instances. Is the client IP taken from a spoofable `X-Forwarded-For`? Also body size, timeouts, page size, GraphQL depth, catastrophic regular expressions.
- **Test:** 20-30 quick local requests. Never a load test without approval.
- **Fix:** platform or framework limiter, keyed by account and IP, returning 429. Shared storage where there are several instances (ask before adding infrastructure).

### BE-12 — Framework trust boundaries
- **When:** a full-stack framework is used.
- **Check:** authorization placed *only* in middleware or proxy: matchers miss routes, and bypass flaws have occurred (Next.js CVE-2025-29927). Every exported server action is a public endpoint and needs its own auth, authorization and validation. Personalised responses cached or statically rendered and served to others. Data over-fetched into client component props.
- **Fix:** repeat the check next to the data access; mark personalised responses private or dynamic. For known framework vulnerabilities, see DEP-02.

### BE-13 — Security logging
- **When:** the app has accounts, money or admin actions.
- **Check:** are failed logins, permission denials, role changes and payment events logged with who, what and when? Are passwords, tokens or full bodies logged? Can input forge log lines?
- **Fix:** structured logs with redaction. Someone must be able to see them.

## Sources
OWASP cheat sheets: Input Validation, OS Command Injection Defense, Server Side Request Forgery Prevention, File Upload, CSRF Prevention, Deserialization, Error Handling, Logging. ASVS 5.0 chapters V1, V2, V5, V13, V15, V16.
