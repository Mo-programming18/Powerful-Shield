#!/usr/bin/env python3
"""Read-only project discovery for powerfull-shield.

Reports languages, frameworks, components, candidate entry points and installed
security tools, each with the file that proves it, and proposes modules.
It is heuristic: a person or agent must confirm the evidence.
Never prints file contents. Needs only the standard library.
"""
import argparse, json, os, re, shutil, subprocess, sys
from pathlib import Path

SKIP = {"node_modules", ".git", ".next", ".nuxt", ".svelte-kit", "dist", "build", "out", "vendor",
        "venv", ".venv", "__pycache__", "coverage", ".turbo", ".cache", "target", "bin", "obj",
        ".idea", "strix_runs", ".output", ".vercel", "bower_components"}
LANG = {".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
        ".ts": "TypeScript", ".tsx": "TypeScript", ".py": "Python", ".rb": "Ruby", ".php": "PHP",
        ".go": "Go", ".java": "Java", ".kt": "Kotlin", ".cs": "C#", ".rs": "Rust", ".vue": "Vue",
        ".svelte": "Svelte", ".astro": "Astro", ".html": "HTML", ".htm": "HTML", ".ejs": "Template",
        ".hbs": "Template", ".pug": "Template", ".erb": "Template", ".twig": "Template",
        ".jinja": "Template", ".sql": "SQL", ".prisma": "Prisma", ".graphql": "GraphQL"}
CODE = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".py", ".rb", ".php", ".go", ".java", ".kt",
        ".cs", ".rs", ".vue", ".svelte", ".astro"}
MAX_BYTES = 600_000

# dependency name (regex, full match) -> (category, label)
DEPS = [
    (r"react|react-dom|preact", "frontend", "React"), (r"vue", "frontend", "Vue"),
    (r"@angular/core", "frontend", "Angular"), (r"svelte", "frontend", "Svelte"),
    (r"solid-js", "frontend", "Solid"), (r"astro", "frontend", "Astro"),
    (r"next", "fullstack", "Next.js"), (r"nuxt", "fullstack", "Nuxt"),
    (r"@sveltejs/kit", "fullstack", "SvelteKit"), (r"@remix-run/.*", "fullstack", "Remix"),
    (r"@tanstack/(react-)?start", "fullstack", "TanStack Start"),
    (r"express", "backend", "Express"), (r"fastify", "backend", "Fastify"), (r"koa", "backend", "Koa"),
    (r"hono", "backend", "Hono"), (r"@nestjs/core", "backend", "NestJS"), (r"@hapi/hapi", "backend", "Hapi"),
    (r"django", "backend", "Django"), (r"flask", "backend", "Flask"), (r"fastapi", "backend", "FastAPI"),
    (r"rails", "backend", "Rails"), (r"sinatra", "backend", "Sinatra"),
    (r"laravel/framework", "backend", "Laravel"), (r"symfony/framework-bundle", "backend", "Symfony"),
    (r"github.com/(gin-gonic/gin|labstack/echo|gofiber/fiber|go-chi/chi).*", "backend", "Go web framework"),
    (r"spring-boot.*", "backend", "Spring Boot"),
    (r"graphql|@apollo/server|graphql-yoga|type-graphql|graphene|strawberry-graphql", "api", "GraphQL"),
    (r"@trpc/server", "api", "tRPC"), (r"socket\.io|ws|channels|pusher", "api", "WebSocket/realtime"),
    (r"pg|postgres|psycopg2?(-binary)?|asyncpg|@neondatabase/serverless|@vercel/postgres", "database", "PostgreSQL client"),
    (r"mysql2?|mysqlclient|pymysql", "database", "MySQL client"),
    (r"mongodb|mongoose|pymongo|motor", "database", "MongoDB client"),
    (r"better-sqlite3|sqlite3|@libsql/client", "database", "SQLite client"),
    (r"mssql|tedious", "database", "SQL Server client"),
    (r"redis|ioredis|@upstash/redis", "database", "Redis client"),
    (r"@prisma/client|prisma", "database", "Prisma"), (r"drizzle-orm", "database", "Drizzle ORM"),
    (r"typeorm", "database", "TypeORM"), (r"sequelize", "database", "Sequelize"), (r"knex", "database", "Knex"),
    (r"kysely", "database", "Kysely"), (r"sqlalchemy|flask-sqlalchemy|sqlmodel", "database", "SQLAlchemy"),
    (r"@supabase/(supabase-js|ssr)|supabase", "baas", "Supabase"),
    (r"firebase|firebase-admin", "baas", "Firebase"), (r"convex", "baas", "Convex"),
    (r"appwrite|node-appwrite", "baas", "Appwrite"), (r"pocketbase", "baas", "PocketBase"),
    (r"next-auth|@auth/.*", "auth", "Auth.js"), (r"better-auth", "auth", "Better Auth"),
    (r"@clerk/.*", "auth", "Clerk"), (r"@auth0/.*|auth0", "auth", "Auth0"), (r"passport", "auth", "Passport"),
    (r"lucia", "auth", "Lucia"), (r"jsonwebtoken|jose|pyjwt|python-jose", "auth", "JWT library"),
    (r"bcrypt(js)?|argon2(-cffi)?|@node-rs/(argon2|bcrypt)|passlib", "auth", "Password hashing"),
    (r"express-session|cookie-session|iron-session", "auth", "Session library"),
    (r"django-allauth|flask-login|devise|laravel/sanctum|aws-amplify", "auth", "Auth framework"),
    (r"stripe|@stripe/.*|stripe-php", "payments", "Stripe"), (r"@paypal/.*", "payments", "PayPal"),
    (r"@lemonsqueezy/.*|@paddle/.*|@polar-sh/.*|razorpay|square|braintree|@mollie/.*", "payments", "Payment provider"),
    (r"svix|@octokit/webhooks", "integration", "Webhooks"),
    (r"nodemailer|resend|@sendgrid/mail|postmark|mailgun.*|twilio", "integration", "Email/SMS"),
    (r"@aws-sdk/client-s3|aws-sdk|@google-cloud/storage|@azure/storage-blob|cloudinary|uploadthing|boto3", "integration", "Cloud storage"),
    (r"openai|@anthropic-ai/.*|anthropic|ai|@ai-sdk/.*|langchain|@langchain/.*|@google/(genai|generative-ai)", "integration", "LLM"),
    (r"multer|formidable|busboy|@fastify/multipart|express-fileupload", "upload", "File upload"),
    (r"helmet|@fastify/helmet|secure-headers", "protection", "Security headers"),
    (r"express-rate-limit|rate-limiter-flexible|@upstash/ratelimit|@fastify/rate-limit|slowapi|flask-limiter|rack-attack", "protection", "Rate limiting"),
    (r"zod|joi|yup|valibot|ajv|class-validator|express-validator|pydantic|arktype", "protection", "Input validation"),
    (r"csrf-csrf|csurf|lusca|flask-wtf|@fastify/csrf-protection", "protection", "CSRF protection"),
    (r"dompurify|isomorphic-dompurify|sanitize-html|bleach|nh3", "protection", "HTML sanitising"),
    (r"cors|@fastify/cors|flask-cors|django-cors-headers", "protection", "CORS configuration"),
]

# path pattern -> (category, label)
PATHS = [
    (r"(^|/)pages/api/.+\.(js|ts|jsx|tsx)$", "endpoint", "Next.js API route"),
    (r"(^|/)app/(.+/)?route\.(js|ts)$", "endpoint", "Next.js route handler"),
    (r"(^|/)server/(api|routes)/.+\.(js|ts)$", "endpoint", "Server route"),
    (r"(^|/)\+(server|page\.server|layout\.server)\.(js|ts)$", "endpoint", "SvelteKit server file"),
    (r"(^|/)(netlify/functions|api)/.+\.(js|ts|py|go)$", "endpoint", "Serverless function (candidate)"),
    (r"(^|/)supabase/functions/.+/index\.ts$", "endpoint", "Supabase edge function"),
    (r"(^|/)(middleware|proxy)\.(js|ts)$", "middleware", "Framework middleware"),
    (r"(^|/)(schema\.prisma|drizzle\.config\.(js|ts))$", "database", "ORM schema or config"),
    (r"(^|/)migrations?/.+\.(sql|js|ts|py|rb|php)$", "database", "Migrations"),
    (r"(^|/)(firestore|storage|database)\.rules(\.json)?$", "baas", "Firebase rules"),
    (r"(^|/)supabase/config\.toml$", "baas", "Supabase project"),
    (r"(^|/)[^/]*Dockerfile[^/]*$", "infra", "Dockerfile"),
    (r"(^|/)(docker-)?compose[^/]*\.ya?ml$", "infra", "Compose"),
    (r"(^|/)\.github/workflows/[^/]+\.ya?ml$", "ci", "GitHub Actions"),
    (r"(^|/)(\.gitlab-ci\.yml|Jenkinsfile|azure-pipelines\.yml|bitbucket-pipelines\.yml|\.circleci/config\.yml)$", "ci", "CI pipeline"),
    (r"(^|/)(vercel\.json|netlify\.toml|wrangler\.(toml|jsonc?)|fly\.toml|render\.yaml|railway\.(json|toml)|Procfile|app\.ya?ml|firebase\.json|serverless\.ya?ml)$", "infra", "Hosting config"),
    (r"(^|/)(nginx[^/]*\.conf|Caddyfile|\.htaccess|httpd\.conf|traefik[^/]*\.(ya?ml|toml))$", "infra", "Proxy or web server"),
    (r"\.(tf|tfvars|bicep)$", "infra", "Infrastructure as code"),
    (r"(^|/)(k8s|kubernetes|helm|charts)/.+\.ya?ml$", "infra", "Kubernetes"),
    (r"(^|/)(_headers|_redirects)$", "infra", "Static host headers"),
    (r"(^|/)\.env(\.[\w.-]+)?$", "env", "Environment file"),
    (r"\.(pem|key|p12|pfx|jks)$|(^|/)id_(rsa|ed25519)$|service[-_]?account[^/]*\.json$", "sensitive-file", "Key or credential file"),
    (r"\.(dump|bak|sqlite3?|db)$", "sensitive-file", "Database file or backup"),
    (r"\.map$", "sourcemap", "Source map outside build folders"),
]

# source pattern -> (category, label)
CONTENT = [
    (r"\b(app|router|server|api|fastify)\s*\.\s*(get|post|put|patch|delete|all)\s*\(\s*['\"`]/", "endpoint", "Route registration"),
    (r"^\s*@(app|router|bp|blueprint|api)\w*\.(route|get|post|put|patch|delete)\(", "endpoint", "Python route"),
    (r"@(Get|Post|Put|Patch|Delete|Request)(Mapping)?\(", "endpoint", "Controller route"),
    (r"\bRoute::(get|post|put|patch|delete|resource|any)\(", "endpoint", "Laravel route"),
    (r"^\s*(re_)?path\(\s*r?['\"]", "endpoint", "Django URL"),
    (r"http\.HandleFunc\(", "endpoint", "Go handler"),
    (r"^\s*['\"]use server['\"]", "endpoint", "Server action"),
    (r"\bcreateServer\s*\(|\bBun\.serve\(|\bDeno\.serve\(", "backend", "HTTP server"),
    (r"node:sqlite|\bimport sqlite3\b|new\s+PDO\(|mysqli_connect\(|sql\.Open\(", "database", "Direct database access"),
    (r"password_hash|password_verify|\bbcrypt\b|\bargon2|scryptSync|pbkdf2|[Ss]et-[Cc]ookie|setCookie\(|cookies\(\)|req\.session|jwt\.(sign|verify|decode)", "auth", "Session, token or password handling"),
    (r"\b(isAdmin|is_admin|role\s*(===?|!==?|:)\s*['\"]|hasRole|requireRole|\brole\s+(TEXT|VARCHAR|ENUM|Role)\b)", "roles", "Role logic"),
    (r"(/|['\"`])admin\b", "admin", "Admin area reference"),
    (r"webhook", "webhook", "Webhook reference"),
    (r"type=['\"]file['\"]|multipart/form-data|formData\(\)", "upload", "File upload"),
    (r"dangerouslySetInnerHTML|v-html|\.innerHTML\s*=|bypassSecurityTrust|document\.write\(|\{@html", "dom-sink", "Raw HTML sink"),
    (r"\blocalStorage\b|\bsessionStorage\b", "browser-storage", "Browser storage"),
    (r"\bfetch\(\s*['\"`]https?://|axios\.\w+\(\s*['\"`]https?://", "external-api", "Hardcoded external URL"),
    (r"Content-Security-Policy", "protection", "CSP reference"),
]
TOOLS = ["semgrep", "gitleaks", "trufflehog", "osv-scanner", "trivy", "strix", "zizmor", "hadolint",
         "checkov", "bandit", "pip-audit", "docker", "npm", "pnpm", "yarn", "git", "gh", "nuclei", "sqlmap"]


def read(p):
    try:
        if p.stat().st_size > MAX_BYTES:
            return ""
        return p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def dependencies(rel, path):
    """Yield (name, version) from a manifest."""
    name, text = path.name.lower(), read(path)
    if name == "package.json":
        try:
            data = json.loads(text)
        except ValueError:
            return
        for key in ("dependencies", "devDependencies", "optionalDependencies"):
            block = data.get(key)
            if isinstance(block, dict):
                for k, v in block.items():
                    yield k, str(v)
    elif name == "composer.json":
        try:
            yield from ((k, str(v)) for k, v in json.loads(text).get("require", {}).items())
        except (ValueError, AttributeError):
            return
    elif re.fullmatch(r"requirements.*\.txt", name):
        for m in re.finditer(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*([=<>~!][^#;\s]*)?", text, re.M):
            yield m.group(1).lower(), m.group(2) or ""
    elif name in ("pyproject.toml", "pipfile"):
        for m in re.finditer(r"^\s*[\"']?([A-Za-z0-9_.-]+)[\"']?\s*(?:=|[<>~]=|\[|[\"'],?\s*$)", text, re.M):
            yield m.group(1).lower(), ""
    elif name == "gemfile":
        for m in re.finditer(r"^\s*gem\s+['\"]([^'\"]+)", text, re.M):
            yield m.group(1), ""
    elif name == "go.mod":
        for m in re.finditer(r"^\s*(?:require\s+)?([\w.-]+\.[a-z]+/\S+)\s+(v\S+)", text, re.M):
            yield m.group(1), m.group(2)
    elif name in ("pom.xml", "build.gradle", "build.gradle.kts"):
        for m in re.finditer(r"(spring-boot[\w-]*)", text):
            yield m.group(1), ""


MANIFEST = re.compile(r"^(package\.json|composer\.json|requirements.*\.txt|pyproject\.toml|pipfile|gemfile|go\.mod|pom\.xml|build\.gradle(\.kts)?|cargo\.toml|.*\.csproj)$", re.I)
LOCK = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb", "npm-shrinkwrap.json",
        "poetry.lock", "uv.lock", "pipfile.lock", "composer.lock", "gemfile.lock", "go.sum", "cargo.lock"}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("project")
    ap.add_argument("--out", help="write JSON here (outside the project)")
    a = ap.parse_args()
    root = Path(a.project).resolve()
    if not root.is_dir():
        sys.exit(f"Not a folder: {root}")

    comps, langs, manifests, locks, count, large = {}, {}, [], [], 0, []

    def add(cat, label, rel, extra=""):
        item = comps.setdefault(cat, {}).setdefault(label, {"evidence": [], "count": 0})
        item["count"] += 1
        limit = 200 if cat == "endpoint" else 5
        entry = rel + (f" ({extra})" if extra else "")
        if len(item["evidence"]) < limit and entry not in item["evidence"]:
            item["evidence"].append(entry)

    content = [(re.compile(p, re.M | re.I if c == "webhook" else re.M), c, l) for p, c, l in CONTENT]
    paths = [(re.compile(p, re.I), c, l) for p, c, l in PATHS]
    deps = [(re.compile(p, re.I), c, l) for p, c, l in DEPS]

    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP)
        for f in sorted(files):
            p = Path(d) / f
            if p.is_symlink():
                continue
            rel = p.relative_to(root).as_posix()
            count += 1
            ext = p.suffix.lower()
            if ext in LANG:
                langs[LANG[ext]] = langs.get(LANG[ext], 0) + 1
            for rx, c, l in paths:
                if rx.search(rel):
                    add(c, l, rel)
            if f.lower() in LOCK:
                locks.append(rel)
            if MANIFEST.match(f):
                manifests.append(rel)
                for name, ver in dependencies(rel, p):
                    for rx, c, l in deps:
                        if rx.fullmatch(name):
                            add(c, l, rel, f"{name} {ver}".strip())
            if ext in CODE or ext in (".html", ".htm", ".ejs", ".hbs", ".erb"):
                if p.stat().st_size > MAX_BYTES:
                    large.append(rel)
                    continue
                text = read(p)
                for rx, c, l in content:
                    for m in rx.finditer(text):
                        # start(0) can sit on leading blank lines, so count to the first non-space
                        at = m.start() + len(m.group(0)) - len(m.group(0).lstrip())
                        add(c, l, rel, f"line {text.count(chr(10), 0, at) + 1}")
                        if c != "endpoint":
                            break

    has = lambda *c: any(x in comps for x in c)
    git = (root / ".git").exists()
    if not git:
        try:
            git = subprocess.run(["git", "-C", str(root), "ls-files", "--error-unmatch", "."],
                                 capture_output=True, timeout=20).returncode == 0
        except (OSError, subprocess.SubprocessError):
            git = False
    tracked = []
    if git:
        try:
            r = subprocess.run(["git", "-C", str(root), "ls-files"], capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=30)
            tracked = [f for f in r.stdout.splitlines() if re.search(r"(^|/)\.env(\.[\w.-]+)?$", f)
                       and not re.search(r"\.(example|sample|template|dist)$", f)]
        except (OSError, subprocess.SubprocessError):
            pass
    server = has("backend", "endpoint", "fullstack", "middleware")
    client = has("frontend", "fullstack") or any(x in langs for x in ("HTML", "Template", "Vue", "Svelte", "Astro"))
    data = has("database", "baas")
    identity = has("auth", "baas")
    needs_id = has("admin", "roles") or (server and data)
    deployed = has("infra", "ci")
    web = client or server

    def mod(on, yes, no):
        return {"applicable": bool(on), "reason": yes if on else no}
    modules = {
        "FE": mod(client, "Client code or templates found", "No client code found"),
        "BE": mod(server, "Server code found", "No server code found"),
        "API": mod(server or has("baas"), "Callable server interface found", "No server interface found"),
        "AUTHN": mod(identity or needs_id,
                     "Authentication code found" if identity else "No authentication found, but the app appears to need it: review as a gap",
                     "No authentication found and no sign that it is needed"),
        "AUTHZ": mod(identity or needs_id, "Accounts, roles, admin area or stored data found", "No roles, accounts or private data found"),
        "DB": mod(data, "Database, ORM or BaaS found: confirm it is really connected", "No database found"),
        "SEC": mod(True, "Always applies", ""),
        "RE": mod(client, "Code is delivered to a client", "Nothing is delivered to a client"),
        "REPO": mod(True, "Always applies" + ("" if git else " (not a git repository: history checks do not apply)"), ""),
        "DEP": mod(manifests, "Package manifest found", "No package manifest found: check HTML for third-party scripts"),
        "INFRA": mod(deployed or web, "Deployment or CI configuration found" if deployed else "Website or app with unknown hosting: checks that need it are NOT VERIFIED",
                     "No infrastructure configuration and nothing to deploy"),
        "INT": mod(has("payments", "integration", "webhook", "external-api"), "External service or webhook found", "No integration found"),
        "ADV": mod(server or has("baas"), "Server-side state or operations found", "No server-side operations found"),
    }
    result = {
        "project": str(root), "files_seen": count, "git": git, "languages": dict(sorted(langs.items(), key=lambda x: -x[1])),
        "tracked_env_files": tracked, "manifests": manifests, "lockfiles": locks, "components": comps, "modules": modules,
        "tools": {t: bool(shutil.which(t)) for t in TOOLS},
        "not_read_too_large": large,
        "folder_names_never_scanned": sorted(SKIP),
        "note": "Heuristic result. Confirm the evidence; absence here is not proof of absence.",
    }
    if a.out:
        out = Path(a.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"Project: {root}  files: {count}  git: {git}")
    print("Languages:", ", ".join(f"{k} {v}" for k, v in result["languages"].items()) or "none")
    for c in sorted(comps):
        for l, i in comps[c].items():
            print(f"  [{c}] {l} x{i['count']}: {', '.join(i['evidence'][:3])}")
    if tracked:
        print("WARNING env files tracked by git:", ", ".join(tracked))
    print("Modules:")
    for k, v in modules.items():
        print(f"  {'ON ' if v['applicable'] else 'off'} {k:6} {v['reason']}")
    print("Installed tools:", ", ".join(t for t, ok in result["tools"].items() if ok) or "none")
    if large:
        print("Too large to read, check by hand:", ", ".join(large[:5]))
    print(result["note"])


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
