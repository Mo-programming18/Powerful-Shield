# Tools — selection, commands and traps

Contents: rules · which tool when · Strix · Claude security review · static analysis · secrets · dependencies · infrastructure · dynamic testing · fallbacks.

## Rules

- `scripts/discover.py` reports which tools are installed. A tool being described here does not mean it is available.
- Commands were taken from official documentation in December 2026. If a flag fails, read `--help`; do not guess, and never report a failed run as a clean result.
- Write tool output to `<workdir>`, not the project. An exit code other than 0 often means "findings", not "crashed".
- Installing needs the user's agreement. Offer the one or two tools that add the most here.
- Mind what leaves the machine: say so before using a tool that uploads code, project names or credentials.

## Which tool when

| Need | First choice | Without it |
|---|---|---|
| Authorization, business logic | Your own reading and two-user tests | No scanner replaces this |
| Code patterns | Semgrep | Grep for the sinks listed in the modules, then trace |
| Secrets | gitleaks or TruffleHog | `scripts/secret_scan.py` (limited) |
| JavaScript packages | `npm`, `pnpm` or `yarn audit` | osv-scanner, or look up advisories |
| Other or mixed ecosystems | osv-scanner, `pip-audit`, `composer audit`, `govulncheck` | Look up advisories |
| Docker, IaC | Trivy | Read against INFRA |
| GitHub Actions | zizmor | Read against REPO-05 |
| Running web app | ZAP baseline (passive), Playwright, HTTP requests | Small scripts with the runtime at hand |
| Autonomous pentest | Strix | Phases 3 and 4 by hand |

## Strix

Open-source AI agents that attack an application in a Docker sandbox (https://github.com/usestrix/strix, Apache-2.0).

**Needs:** Docker running, `STRIX_LLM` (model id) and `LLM_API_KEY`. The user sets the key; never ask for it in chat. Native Windows is not documented, so suggest WSL2.
**Tell the user before running, and get a yes:**
- code and findings go to the chosen LLM provider, and usage costs money (`--max-budget` limits it);
- a local folder is mounted *live and writable*: scan a copy without `.env` files, never the working tree;
- telemetry is on by default: `STRIX_TELEMETRY=0`;
- it performs real attacks, so the authorization table in `SKILL.md` applies fully.

```bash
STRIX_TELEMETRY=0 strix -n -t <copy-of-project> --scan-mode quick --max-budget 5
STRIX_TELEMETRY=0 strix -n -t <copy> -t http://localhost:3000 --instruction-file scope.md
```

Scan modes: `quick`, `standard`, `deep` (default). Change-only: `--scope-mode diff --diff-base origin/main`. The app may be reachable from the sandbox under a different host name than `localhost`. Headless exit codes: 0 no findings, 1 error, 2 vulnerabilities found. Results are in `strix_runs/<run-name>`. State scope, exclusions and "no destructive actions" in the instruction file. Reproduce each result yourself before recording it as confirmed.

## Claude security review

`/security-review` reviews the *current branch diff*, traces data flow, and filters to high-confidence HIGH and MEDIUM issues. By design it excludes denial of service, rate limiting, outdated dependencies, missing hardening and more, so silence there is not a PASS here. Use it in Phase 7 on your fixes. The matching GitHub Action (`anthropics/claude-code-security-review`) can review pull requests, but its documentation says it is not hardened against prompt injection: use it only for trusted pull requests, and require approval for outside contributors.

Its method is worth copying for the whole project: learn the project's own secure patterns first, look for deviations, trace input to sink, then challenge each finding separately.

## Static analysis: Semgrep

```bash
semgrep scan --config p/default --metrics=off --json -o <workdir>/semgrep.json <project>
```

Add packs for the detected stack, such as `p/javascript`, `p/react` or `p/python`. Rule packs are downloaded, so it needs a connection. `--config auto` contacts the registry with the project URL: avoid it for private code. `scan` exits 0 even with findings unless `--error` is given. Windows support is beta and needs `PYTHONUTF8=1`. Alternatives: Bandit (Python), Brakeman (Rails), gosec (Go), `eslint-plugin-security` if already installed.

## Secrets

```bash
gitleaks git --redact --report-format json --report-path <workdir>/gitleaks-git.json <project>
gitleaks dir --redact --report-format json --report-path <workdir>/gitleaks-dir.json <project>
trufflehog git file://<project> --no-verification --json
```

- Always `--redact`. `detect` and `protect` are deprecated in gitleaks since 8.19. Exit 1 means leaks *or* an error, so read the output.
- TruffleHog by default **logs in to the provider with each credential it finds**. Use `--no-verification` unless the user agrees. Its JSON contains raw secrets: do not print or keep it, extract only detector, file and line.

## Dependencies

```bash
npm audit --json                 # add --omit=dev for what ships
npm audit signatures             # needs an installed tree
osv-scanner scan source -r --format json <project>
```

`npm audit` sends package names and versions to the registry. Never use `npm audit fix --force`. A reported count is not a severity: triage as in DEP-02.

## Infrastructure

```bash
trivy config --format json -o <workdir>/trivy-config.json <project>
trivy fs --scanners vuln,misconfig --format json -o <workdir>/trivy-fs.json <project>
trivy image <image>
zizmor --offline --format=json <project>
```

zizmor returns 11-14 for findings, 1-3 for problems running.

## Dynamic testing

- **HTTP requests:** `curl` or a short script in the project's runtime, saved to `<workdir>/tests/` for replay. Best for access control.
- **Browser:** Playwright or an available browser tool, for XSS, CSP, cookies, storage.
- **ZAP baseline**, passive (spider plus observation, no attacks):
  ```bash
  docker run -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t <url>
  ```
  `zap-api-scan.py` *does* attack by default; `-S` makes it passive. From a container, the host is usually `host.docker.internal`. Exit 1 and 2 mean findings.
- **sqlmap, nuclei, ffuf, nmap:** noisy, and rarely needed when you have the source. Only locally or with explicit permission.

## Fallbacks

Without a scanner, do the review by hand and say so: "Semgrep is not installed; the sinks were searched and traced manually." Mark a check NOT VERIFIED only when the manual route cannot answer it.

If a skill or plugin already installed covers part of the job (browser testing, code review, framework guidance), use it for that part. The rules in `SKILL.md` still apply.
