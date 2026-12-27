# Phase 1 — Project discovery

Goal: know what this application is, so that every later check has a reason. Read-only: no installs, no edits, no traffic.

## 1. Run the detector, then correct it

```
python "PS/scripts/discover.py" <project> --out <workdir>/discovery.json
```

It lists languages, frameworks, components, likely route files and installed security tools, with the file that proves each one, and proposes modules. It works from file names and simple patterns, so it can miss things and be fooled by examples or dead code. Open the evidence files and confirm. In a monorepo, treat each deployable app separately.

## 2. Build the architecture map

Answer from the code, citing files:

- **What does it do**, who uses it, and what is worth stealing or abusing: personal data, money, credits, admin powers, compute?
- **Frontend**: framework, rendering (static, SPA, SSR), what is served publicly.
- **Backend**: runtime, framework, entry points, middleware and the *order* it runs in.
- **Endpoints**: every route, server action, RPC method, GraphQL operation, WebSocket event, cron endpoint and webhook. For each: method, path, intended audience (public, user, owner, admin), and where that is enforced.
- **Data**: databases, ORM, sensitive tables or collections, object storage, caches.
- **Identity**: provider, session or token type, roles, where roles are stored.
- **External services**: what is called, which credentials are used, what calls back in.
- **Deployment**: platform, containers, proxy, CI/CD, environments.
- **Existing protections**: validation library, auth middleware, rate limiter, headers, CSRF defence, RLS, logging. Note how each is applied, because an inconsistent protection is where the bugs are.

The endpoint table is the most valuable product of this phase. Do not sample it: list all of them, or say how many were not listed.

Framework interfaces that are easy to miss:
- **Next.js**: `app/**/route.*`, `pages/api/**`, functions under `"use server"` (each exported one is callable by anyone who can send a POST), `middleware.*` or `proxy.*` and its `matcher`, rewrites in `next.config.*`.
- **Express, Fastify, Koa, Hono, Nest**: nested routers, routes registered *before* the auth middleware, `app.all`, static folders.
- **Nuxt, SvelteKit, Remix, Astro**: `server/api/**`, `+server.*`, `+page.server.*` actions, `loader` and `action` exports, Astro actions.
- **Django, Rails, Laravel, Spring, ASP.NET, Flask, FastAPI**: route files, auto-registered admin and debug or docs routes, model-derived CRUD routers.
- **Supabase, Firebase, Appwrite**: the browser talks to the database directly, so the *rules* are the backend. DB and AUTHZ apply even with no server code.

## 3. Decide modules

Mark each module in the router active or not, with a reason. Three cases need thought:

- **No auth found.** If the app only publishes public content, AUTHN is not applicable. If it has private data, an admin area or state-changing endpoints, activate AUTHN and AUTHZ: the missing protection is the finding.
- **Component in dependencies only.** An unused `mongoose` package does not make a MongoDB database. Look for a connection.
- **Component referenced but external.** If the frontend calls an API whose code is not here, API is present but not accessible: assess the client side and mark the server checks NOT VERIFIED.

## 4. Choose tools

Read `references/tools.md`. List what is installed, what is not, and what you will use instead. Offer to install a tool only when it adds real coverage, and let the user decide.

## 5. Start the ledger

Run `ledger.py init`, then edit the modules to match your conclusions.

**Exit criteria:** architecture map with file evidence, complete endpoint table, every module decided with a reason, tool plan. Give the user a short summary: what the app is, active modules, skipped modules and why.
