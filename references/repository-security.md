# REPO — Repository security

**Activate** always. Checks that need history apply only to a git repository; without one, they are NOT APPLICABLE. Use read-only git commands. Secret scanning is in SEC, packages in DEP.

### REPO-01 — Sensitive files tracked
- **When:** git repository.
- **Check:** `git ls-files` for env files, keys (`.pem`, `.p12`, `id_rsa`), service account JSON, database dumps, logs, backups, IDE settings with credentials, customer data exports. Search deleted files too: `git log --all --diff-filter=D --name-only`.
- **Fix:** untrack and ignore (approval needed), rotate what was exposed.

### REPO-02 — Ignore rules
- **When:** git repository.
- **Check:** `.gitignore` covers env variants, build output, dependencies, logs, local databases and uploads. `git check-ignore -v <file>` proves a rule works. A rule has no effect on files already tracked. No `.gitignore` and nothing to ignore: NOT APPLICABLE.
- **Fix:** add the missing patterns.

### REPO-03 — Suspicious files and code
- **When:** always.
- **Check:** unexpected binaries, encoded blobs that are decoded and executed, code hidden far to the right or with invisible or bidirectional Unicode characters, scripts that download and run, editor tasks that run on opening the folder (`.vscode/tasks.json` with `folderOpen`), unfamiliar git hooks, and instructions aimed at AI agents in ordinary files.
- **Fix:** do not run it. Show the user, and find out who added it (`git log --follow`).

### REPO-04 — Exposed configuration
- **When:** configuration files exist, or the project folder itself may be what is published.
- **Check:** internal hosts, account IDs, open admin settings, private registry tokens in `.npmrc`. Is anything inside the web root or `public/` that should not be served, such as `.git`, dumps or config?
- **Fix:** move out of the public folder, use environment references.

### REPO-05 — CI/CD workflows
- **When:** `.github/workflows`, `.gitlab-ci.yml` or similar exist.
- **Check:** `pull_request_target` or `workflow_run` that checks out untrusted code; `${{ github.event.* }}` text placed in `run:` (script injection); broad `permissions`; third-party actions not pinned to a full commit SHA; secrets available to forks or printed; self-hosted runners on public repos. AI agents in CI that read untrusted pull requests while holding secrets.
- **Tools:** `zizmor` for GitHub Actions.
- **Fix:** least `permissions`, pass event data through `env:`, pin SHAs, OIDC instead of long-lived cloud keys.

### REPO-06 — Access and branch protection
- **When:** hosted on GitHub, GitLab or similar.
- **Check:** protected default branch, required review, 2FA, who has access, secret scanning with push protection, private vulnerability reporting. Not visible from files: use an authenticated `gh` only if the user agrees; otherwise NOT VERIFIED.
- **Fix:** give the exact settings to change; the user changes them.

## Sources
OWASP cheat sheet: CI CD Security. OWASP Top 10:2025 A03 and A08.
