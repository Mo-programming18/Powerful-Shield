# RE — Reverse engineering and tampering protection

**Activate when** code is delivered to a client: browser, mobile web view, extension, desktop shell. **Skip when** nothing is.

Be honest with the user: anything sent to a browser can be read, copied and changed. Obfuscation raises effort; it does not create security. The goal is that a person who understands the client completely still gains nothing, because the server decides everything that matters. Do RE-04 and RE-05 before cosmetic measures.

### RE-01 — Minification and obfuscation
- **When:** there is a production build.
- **Check:** production mode, minified output, development-only code removed.
- **Judge:** minification is standard. Heavy obfuscation costs performance and debugging and can trigger security software, and it is justified only for something specific that must be client-side. Not having it is INFORMATIONAL at most.
- **Fix:** the build tool's normal minification. Obfuscate only with the user's approval, only on selected modules, and test afterwards.

### RE-02 — Source maps
- **When:** there is a production build.
- **Check:** `.map` files in the output or deployed site, `sourceMappingURL` comments, settings such as `productionBrowserSourceMaps` or `build.sourcemap`.
- **Judge:** usually LOW. Higher when maps reveal secrets or unprotected endpoints, but then those are the real finding.
- **Fix:** disable, or upload privately to the error tracker (`hidden` maps) and delete before deploy.

### RE-03 — Exposed internal logic
- **When:** the client contains business rules.
- **Check:** pricing formulas, fraud or scoring rules, licence checks, answers to quizzes, unreleased features and flags, admin code shipped to everyone, internal hostnames and comments.
- **Fix:** compute on the server and send results; load admin code separately, behind server authorization.

### RE-04 — Parameter, price and role tampering
- **When:** the client sends values that affect money, permissions or state.
- **Check:** list every such value: price, total, discount, quantity, currency, role, plan, `userId`, status, score. For each, does the server look it up or recompute it?
- **Test:** change the value in a direct request: price 1, quantity -1 or 0.001, another currency, another user's ID, `role: admin`. Check the *stored* result.
- **Fix:** the client sends identifiers and choices only; the server loads prices, calculates totals and takes identity from the session. See INT-01 for payments.

### RE-05 — Client-side enforcement of paid or restricted features
- **When:** plans, trials, limits or gated content exist.
- **Check:** is premium content already in the payload and merely hidden? Are limits counted in the browser? Is the entitlement checked by the endpoint that delivers the value?
- **Fix:** check entitlement on the server for every delivery.

### RE-06 — Scraping and automated abuse
- **When:** the app has valuable public data, sign-up, inventory, or costly operations.
- **Check:** sequential IDs, unlimited listing, missing limits (BE-11), bots on forms.
- **Judge:** public content can always be scraped. Aim to make abuse slow, visible and costly.
- **Fix:** limits per account and IP, page caps, platform bot protection, alerts on unusual volume. Add a CAPTCHA only where abuse is real, and verify its token on the server.

### RE-07 — Integrity checks
- **When:** data leaves the server and comes back as trusted (signed links, state in cookies, webhooks, offline licences), or third-party scripts are loaded.
- **Check:** is there an HMAC or signature, with expiry and purpose, compared in constant time? `hash(secret + data)` with SHA-256 is open to length extension. SRI for static third-party scripts (FE-07).
- **Fix:** HMAC through a standard library, or keep the state on the server. An "integrity check" run in the browser cannot protect the server.

## Sources
OWASP Top 10:2025 A06 and A08; WSTG business logic tests (WSTG-BUSL). ASVS 5.0 chapters V2, V15.
