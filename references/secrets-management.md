# SEC — Environment variables and secret management

**Activate** always; the individual checks still depend on what exists. **The rule that matters most here:** find secrets without spreading them. Never print a value in chat, commands, reports or tests. List `.env` key names with:

```
python "PS/scripts/secret_scan.py" --env-keys <file>
```

Use gitleaks or TruffleHog with redaction when installed (`tools.md`). Otherwise use `secret_scan.py`, a small fallback that always masks values and finds only common formats, and state that limitation. It misses, for example, passwords passed as plain function arguments in seed files, so read those yourself.

### SEC-01 — Hardcoded secrets in the working tree
- **When:** always.
- **Check:** source, config, tests, notebooks, scripts, Docker and CI files, documentation, mobile config.
- **Judge:** placeholders, test-mode keys and public-by-design keys (FE-01) are not leaks. For real ones, severity depends on power and exposure: a live payment or cloud admin key in a public repo is CRITICAL.
- **Fix:** move to the environment, *and* have the user rotate it.

### SEC-02 — Secrets in Git history
- **When:** the project is a git repository.
- **Check:** scan all branches. A shallow clone hides history: check `git rev-parse --is-shallow-repository`. Deleting a file does not remove it from history.
- **Fix:** rotation first; it is the only real fix. Rewriting history is optional, disruptive, and needs approval.

### SEC-03 — Env files and .gitignore
- **When:** env files are used.
- **Check:** `git ls-files` for tracked `.env*`; ignore rules cover all variants and still allow `.env.example`; the example has no real values; env files are not copied into Docker images (`.dockerignore`) or served by the web server.
- **Fix:** ignore rules; untrack with `git rm --cached` (approval needed), then rotate.

### SEC-04 — Server secrets reaching the client
- **When:** a client bundle exists.
- **Check:** public-prefixed names whose purpose is secret (`NEXT_PUBLIC_*SECRET*`, `VITE_*PRIVATE*`), bundler `define` or `env` blocks that inline values, server modules imported by client code. Scan the built output if there is one.
- **Fix:** rename, move to the server, rotate, rebuild.

### SEC-05 — Production configuration
- **When:** the app is deployed or deployable.
- **Check:** required variables validated at startup, no insecure fallback (`process.env.JWT_SECRET || "dev"`), different secrets per environment, preview deployments without production secrets.
- **Fix:** fail at startup when a secret is missing.

### SEC-06 — Secrets in logs, errors and URLs
- **When:** the app logs or calls external services.
- **Check:** logging of headers, whole environments, request bodies or connection strings; tokens in query strings; error trackers without scrubbing; committed log files.
- **Fix:** redact in the logger; send tokens in headers.

### SEC-07 — Rotation and scope
- **When:** long-lived credentials exist.
- **Check:** is there an owner and a way to rotate without downtime? Are keys limited by permission, IP or domain? Usually NOT VERIFIED from code: ask.
- **Fix:** scoped keys, short-lived identity (OIDC) for CI, a written rotation procedure.

### SEC-08 — Secret storage in the platform
- **When:** deployment configuration is visible.
- **Check:** plain secrets in `vercel.json`, `wrangler.toml`, Compose, Kubernetes manifests or Terraform state.
- **Fix:** the platform's secret store.

## Rotation order to give the user
1. Create the new credential. 2. Deploy it. 3. Revoke the old one. 4. Review the provider's logs for misuse since the exposure date. If abuse is plausible, revoke first and accept the downtime.

## Sources
OWASP cheat sheet: Secrets Management. ASVS 5.0 chapter V13.
