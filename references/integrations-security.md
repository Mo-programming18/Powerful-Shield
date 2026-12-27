# INT — Integrations: payments, webhooks, email, LLMs and other third parties

**Activate when** the app calls or is called by external services. Each check is active only for an integration that is present: no payment provider means INT-01 is NOT APPLICABLE, not a finding. Test only *your* side, in the provider's test mode and with test keys. Never create real charges, and never attack the provider.

### INT-01 — Payments
- **When:** a payment provider is integrated.
- **Check:** amount, currency and items are set by the server from its own price list. Fulfilment happens on a verified webhook or a server-side status lookup, not on the success redirect. The paid amount, currency and order are compared with what was expected. Refunds and coupons are authorised and limited. Card data never touches the server.
- **Test (test mode only):** change the price or quantity; open the success URL without paying; replay the webhook; reuse a coupon in parallel.
- **Fix:** server price lookup, idempotent fulfilment keyed by the payment or event ID.

### INT-02 — Inbound webhooks
- **When:** an external service calls the app.
- **Check:** signature verified on the *raw* body with the provider's library, constant-time comparison, timestamp tolerance, event ID stored so replays do nothing, missing secret fails closed, event types allow-listed.
- **Test:** no signature, wrong signature, changed body, the same valid event twice, an old timestamp.
- **Fix:** verify before parsing, then process idempotently.

### INT-03 — Outbound webhooks and callbacks
- **When:** users can register a URL that the server calls.
- **Check:** SSRF (BE-03), signing of what you send, no secrets in the payload.
- **Fix:** as in BE-03, plus an HMAC signature.

### INT-04 — Email and SMS
- **When:** the app sends messages.
- **Check:** CR/LF in header fields, user HTML in messages, the recipient controlled by the client (an open relay), limits on sending (cost and spam), links built from the `Host` header.
- **Fix:** server-side templates, fixed recipients, limits.

### INT-05 — Consuming third-party APIs
- **When:** external responses are used.
- **Check:** responses validated like user input, TLS verification on, timeouts, redirects limited, sensible behaviour when the service fails (deny, not allow).
- **Fix:** schema validation, timeouts, fail closed.

### INT-06 — LLM and AI features
- **When:** the app calls a language model.
- **Check:** API key on the server only; authentication and spending limits on the endpoint; untrusted content (user text, web pages, documents) can steer the model, so what can the model *do*? Tools must run with the user's own permissions; model output is untrusted when rendered (XSS, image-link exfiltration), executed or put in a query; system prompts hold no secrets; other users' data is not in context or retrieval results.
- **Test:** ask it, inside a supplied document, to call a tool or reveal another user's marker data.
- **Judge:** prompt injection cannot be filtered away completely. Rate what it leads to, not that the model can be persuaded.
- **Fix:** least-privilege tools, authorization in the tool code, confirmation of consequential actions, output encoding, retrieval filtered by permission.

### INT-07 — Third-party access and scopes
- **When:** the app holds OAuth tokens or API keys for other services.
- **Check:** minimum scopes, encrypted token storage, revocation on disconnect, per-user separation.
- **Fix:** reduce scopes, encrypt, delete when no longer needed.

## Sources
OWASP cheat sheets: Third Party Payment Gateway Integration, LLM Prompt Injection Prevention, Server Side Request Forgery Prevention. OWASP API Security Top 10:2023 API10. OWASP Top 10 for LLM Applications.
