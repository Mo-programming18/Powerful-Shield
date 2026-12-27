# INFRA — Infrastructure and deployment security

**Activate when** Docker, CI/CD, hosting, proxy, cloud or header configuration exists, or the project is a website or app that is, or will be, deployed. If the hosting is unknown, INFRA-01, 02 and 11 are NOT VERIFIED (tell the user how to check them), and checks for absent technology are NOT APPLICABLE. Each check applies only to infrastructure that is present: no Dockerfile means INFRA-04 is NOT APPLICABLE. Do not add containers, proxies or cloud services. Platform settings you cannot see are NOT VERIFIED, with the setting named. Do not scan ports on hosts the user has not authorised.

### INFRA-01 — HTTPS and TLS
- **When:** the app is deployed, or TLS is configured here.
- **Check:** HTTP redirects to HTTPS, TLS 1.2 or later, valid certificate, no mixed content, HSTS. Managed platforms normally handle TLS: confirm with one request if permitted.
- **Fix:** start HSTS with a short `max-age`; `includeSubDomains` and `preload` are hard to undo and need approval.

### INFRA-02 — Security headers
- **When:** HTTP responses are served.
- **Check:** on real responses, or in the configuration: CSP (FE-05), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, HSTS, `Cache-Control: no-store` on private responses. Error pages and API routes often miss them. Set them in one place, since duplicates conflict.
- **Judge:** missing headers are LOW or INFORMATIONAL without an exploit. `X-XSS-Protection` is obsolete: do not recommend it.
- **Fix:** framework, proxy or platform configuration.

### INFRA-03 — Exposed ports and services
- **When:** Compose, firewall, Kubernetes or cloud network configuration exists.
- **Check:** databases, caches, dashboards, debuggers (`--inspect=0.0.0.0`), Docker socket, metrics open to the internet. Published Docker ports can bypass host firewall rules.
- **Fix:** bind to `127.0.0.1` or a private network; publish only the proxy.

### INFRA-04 — Containers
- **When:** a Dockerfile or image exists.
- **Check:** runs as root, unpinned or end-of-life base image, secrets in `ENV`, `ARG` or layers, `COPY . .` without `.dockerignore`, development dependencies in the final stage, `privileged`, mounted Docker socket.
- **Tools:** `trivy config`, `trivy image`, `hadolint`.
- **Fix:** multi-stage build, `USER` non-root, pinned base, build secrets by mount.

### INFRA-05 — Reverse proxy
- **When:** Nginx, Caddy, Apache, Traefik or a CDN is configured.
- **Check:** `X-Forwarded-*` overwritten rather than passed on, the app's "trust proxy" setting matching the real number of hops, Nginx `alias` traversal (a location without a trailing slash), dotfiles served, body size and timeouts, origin reachable directly around the CDN, private responses cached.
- **Fix:** per item.

### INFRA-06 — Production settings
- **When:** production configuration exists.
- **Check:** debug off (BE-07), production start command (not `next dev`, `flask run` or `nodemon`), directory listing off, preview deployments protected and not using production data.
- **Fix:** separate environments.

### INFRA-07 — Pipelines and deployment secrets
- **When:** CI/CD deploys the app.
- **Check:** workflow security (REPO-05), who can trigger a production deploy, scope and lifetime of deploy credentials, secrets in build logs or artifacts.
- **Fix:** environment protection rules, OIDC.

### INFRA-08 — Cloud storage
- **When:** S3, R2, GCS, Azure Blob, Supabase or Firebase Storage is used.
- **Check:** public read, write or *list*; bucket policies and block-public-access; presigned URL lifetime; bucket CORS; private files with guessable names in a public bucket.
- **Fix:** private by default, with short signed URLs after an authorization check.

### INFRA-09 — Cloud and serverless permissions
- **When:** IAM, Terraform, CloudFormation, Pulumi or function configuration exists.
- **Check:** wildcard actions or resources, public function URLs without auth, shared roles, state files with secrets, metadata service allowing IMDSv1 when SSRF is possible.
- **Tools:** `trivy config` or `checkov`.
- **Fix:** least privilege (approval needed).

### INFRA-10 — Domains and DNS
- **When:** domains are listed in the configuration.
- **Check:** CNAMEs to services no longer in use (takeover), cookies scoped to the parent domain with untrusted subdomains, SPF, DKIM and DMARC if the app sends email.
- **Fix:** give the user the records to change.

### INFRA-11 — Hosting, domain and upload hygiene
- **When:** the site is, or will be, published.
- **Check:** only intended files are uploaded: `.git/`, `.env`, backups and reports must not be reachable (with permission, request `/.git/HEAD` and `/.env` on the live site). Hosting, registrar and DNS accounts use strong unique passwords and two-step login, few people have access, domain lock and auto-renew are on. For a static site this is often the main risk.
- **Fix:** deploy a build folder rather than the repository root; give the user the account steps.

## Sources
OWASP cheat sheets: HTTP Headers, Transport Layer Security, Docker Security, Nodejs Docker, Infrastructure as Code Security. ASVS 5.0 chapters V12, V13.
