# DEP — Dependency security

**Activate when** a package manifest, lockfile or third-party script exists. **Skip when** the project has no external code. Apply the dynamic assessment rule to each check.

Auditing reads the lockfile and needs no install. Installing executes package scripts, so do not install just to audit an unfamiliar project.

### DEP-01 — Lockfile and integrity
- **When:** a manifest exists.
- **Check:** one lockfile, committed, matching the manifest; `resolved` URLs point to the expected registry over HTTPS; integrity hashes present; CI uses a frozen install (`npm ci`, `--frozen-lockfile`); `npm audit signatures` on an installed npm tree.
- **Fix:** commit the lockfile, use a frozen install.

### DEP-02 — Known vulnerabilities, direct and transitive
- **When:** a manifest or lockfile exists.
- **Check:** `npm audit --json` or the ecosystem's tool, or `osv-scanner`. For each hit: is it shipped to production (`--omit=dev`), is the vulnerable function reachable, does the app meet the preconditions?
- **Look up current advisories** for the core framework at its installed version, since training knowledge goes out of date. Framework flaws can be critical on their own: the React Server Components RCEs (CVE-2025-55182 in 2025 and CVE-2026-126187 in 2026), and the Next.js middleware bypass (CVE-2025-29927). Check the official advisory page, not a blog.
- **Judge:** report the advisory's rating and your own for this app.
- **Fix:** see "Updating safely".

### DEP-03 — Outdated and end-of-life packages
- **When:** a manifest exists.
- **Check:** `npm outdated` or equivalent; end-of-life runtimes (Node, Python, PHP) and framework majors that no longer get security fixes.
- **Judge:** old is not vulnerable. End of life is a real, usually LOW or MEDIUM, gap.
- **Fix:** plan the upgrade; do not perform a major upgrade without approval.

### DEP-04 — Deprecated or abandoned packages
- **When:** a manifest exists.
- **Check:** the deprecation notice in the lockfile or registry, archived repositories, no release for years in a *security-relevant* package (auth, crypto, parsing).
- **Fix:** replace only where there is a real reason, with approval.

### DEP-05 — Unused packages
- **When:** a manifest exists.
- **Check:** `knip` or `depcheck` where available, then confirm by hand: config files, scripts, plugins, dynamic imports, peer dependencies and types are common false positives.
- **Fix:** remove one at a time, then build and test.

### DEP-06 — Supply-chain risk
- **When:** a manifest exists.
- **Check:** misspelled or invented package names (AI-generated code sometimes imports packages that do not exist, and attackers register them), internal package names that could be claimed publicly, git or URL dependencies, unexpected install scripts, very new versions.
- **Fix:** pin, use scoped names for private packages, and consider a release cooldown (`min-release-age` in recent npm, `minimumReleaseAge` in pnpm) and blocking install scripts by default with an allow-list. A cooldown also delays urgent security fixes, so exempt those deliberately.

### DEP-07 — Client libraries outside the package manager
- **When:** scripts come from a CDN or are copied into `vendor/` or `public/`.
- **Check:** identify name and version, look up advisories, SRI (FE-07).
- **Fix:** bring them under the package manager or update them.

## Updating safely

1. Prefer the smallest version that fixes the issue; read its changelog.
2. Patch and minor: update, then test, type check and build. Compare with the baseline.
3. Transitive: update the parent first. An `overrides` or `resolutions` entry is a temporary measure; note why it exists.
4. Major: ask first, with the breaking changes that affect *this* code.
5. Never run `npm audit fix --force`: it installs versions outside the declared range, including breaking majors.
6. If no fix exists: is the function reachable, can the input be restricted, can the feature be turned off? Record the accepted risk.

## Sources
OWASP cheat sheets: NPM Security, Vulnerable Dependency Management. OWASP Top 10:2025 A03. ASVS 5.0 chapter V15.
