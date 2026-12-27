# FE — Frontend security

**Activate when** HTML, templates or client JavaScript are served. **Skip when** the project is a pure API or worker. Apply the dynamic assessment rule from `SKILL.md` to each check: "When" says what must exist first.

The browser belongs to the attacker. Frontend work protects *users* (against XSS, clickjacking) and limits exposure. It never enforces permissions.

### FE-01 — Secrets and sensitive data in client code
- **When:** any client code exists.
- **Check:** source, built output (`dist`, `.next/static`, `build`), inline HTML state (`__NEXT_DATA__`, RSC payloads, `window.__STATE__`). Look for private keys, admin SDK credentials, internal URLs, full user objects passed as props. Variables with public prefixes (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `NUXT_PUBLIC_`, `PUBLIC_`) are published at build time.
- **Judge:** publishable keys (Stripe `pk_`, Supabase anon or publishable, Firebase web config, restricted Maps keys) are public by design. Check their restrictions and the rules behind them instead. A Supabase `service_role` or secret key, Stripe `sk_`, or an LLM provider key is a real leak.
- **Fix:** move the call to the server, rotate the key, return only needed fields. In Next.js, `import "server-only"` guards server modules.

### FE-02 — XSS through unsafe rendering
- **When:** dynamic content is rendered.
- **Check:** `dangerouslySetInnerHTML`, `v-html`, `{@html}`, `bypassSecurityTrust*`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, jQuery `.html()`, unescaped template output (`<%-`, `{{{ }}}`, `|safe`). Trace whether user data reaches it, including stored data, Markdown and CMS content.
- **Judge:** normal React, Vue and Angular interpolation escapes text. Do not report it.
- **Fix:** render as text. If HTML is required, sanitise with a maintained library (DOMPurify) at render time, with an allow-list.

### FE-03 — DOM-based injection and unsafe URLs
- **When:** client code reads `location`, `hash`, query, `postMessage`, `document.referrer` or storage.
- **Check:** flow into DOM sinks, `eval`, `new Function`, string `setTimeout`, `href`, `src` or navigation. Frameworks do not reliably block `javascript:` in user-supplied links. Also prototype pollution from deep merges of URL data.
- **Fix:** parse with `new URL()`, allow only `https:` (and `mailto:` if needed), remove dynamic code execution.

### FE-04 — Sensitive data in browser storage
- **When:** `localStorage`, `sessionStorage`, IndexedDB, service worker cache or readable cookies are used.
- **Check:** session tokens, refresh tokens, personal data. Any XSS can read them. Also what remains after logout.
- **Fix:** HttpOnly cookies for sessions; keep only non-sensitive preferences. If the auth provider's SDK stores tokens in the browser by design, record the residual risk and strengthen FE-02 and FE-05 rather than rewriting the auth.

### FE-05 — Content Security Policy
- **When:** HTML is served.
- **Check:** header or meta, on real responses. Weak signs: `unsafe-inline` for scripts without nonce or hash, `unsafe-eval`, wildcards, broad CDNs, missing `object-src`, `base-uri`, `frame-ancestors`.
- **Judge:** a missing CSP is normally LOW defence-in-depth, more if there is an XSS. On a static page with no user input, accounts or third-party scripts it is INFORMATIONAL at most. If the headers are set by a host you cannot see: NOT VERIFIED.
- **Fix:** list what the app really loads, start with `Content-Security-Policy-Report-Only`, use nonces or hashes with `strict-dynamic`, then enforce with approval. Nonces require dynamic rendering, so static pages need hashes. Baseline: `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`, extended per need. `frame-ancestors` does not work in a meta tag.

### FE-06 — Clickjacking
- **When:** pages have authenticated or state-changing UI.
- **Check:** `frame-ancestors` or `X-Frame-Options`. Is embedding a real feature?
- **Fix:** `frame-ancestors 'none'` or the exact partner origins.

### FE-07 — Third-party scripts
- **When:** external scripts, tag managers, widgets or iframes are loaded.
- **Check:** who controls each, whether it is still needed, runs on login or payment pages, or uses unpinned URLs or abandoned domains. SRI on static CDN files; `sandbox` on untrusted iframes.
- **Fix:** remove, self-host or pin with SRI, keep off sensitive pages.

### FE-08 — Cross-window messaging
- **When:** `postMessage` is used, or pages open other origins.
- **Check:** listener verifies `event.origin` exactly (not `includes` or `endsWith`) and validates data; sender never uses `*` for sensitive data.
- **Fix:** exact origin allow-list plus schema validation.

### FE-09 — Client-only validation and authorization
- **When:** forms, role-based UI or route guards exist.
- **Check:** list each client-side rule (price, limits, role, hidden buttons, guarded routes) and find its server counterpart. Hand each missing one to API, AUTHZ or RE-04. With no server at all, "protected" pages in a static site are public.
- **Fix:** enforce on the server; keep the client rule for usability.

### FE-10 — Production build configuration
- **When:** a build step exists.
- **Check:** development mode or dev server in production, debug panels, verbose console logs with user data. Source maps are covered in RE-02.
- **Fix:** production mode and stripped debug code.

## Sources
OWASP cheat sheets: Cross Site Scripting Prevention, DOM based XSS Prevention, Content Security Policy, HTTP Headers. ASVS 5.0 chapter V3.
