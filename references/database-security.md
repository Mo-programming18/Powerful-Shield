# DB — Database security

**Activate when** a database, ORM or backend-as-a-service is really connected (not just listed as a dependency). **Skip when** nothing is persisted. Never connect to a database using credentials you found, unless the user asked for it and named that database. Prefer reading schema and migrations. Never run write queries against real data.

### DB-01 — Connection and credentials
- **When:** a connection is configured.
- **Check:** credentials from the environment and not in code, TLS for remote connections with certificate checking on (`rejectUnauthorized: false` is a gap), no default passwords, separate credentials per environment.
- **Fix:** environment or secret manager, verified TLS. See SEC for leaks.

### DB-02 — Network exposure
- **When:** you can see the hosting configuration.
- **Check:** ports published to all interfaces (`"5432:5432"` in Compose), public database hosts, no authentication on Redis, MongoDB or Elasticsearch, public admin tools (phpMyAdmin, Prisma Studio).
- **Fix:** private network or `127.0.0.1:` binding, IP allow-list.

### DB-03 — SQL injection
- **When:** SQL is used, directly or through an ORM.
- **Check:** string building in queries, and the escape hatches: Prisma `$queryRawUnsafe`, `$executeRawUnsafe`, `Prisma.raw`; Drizzle `sql.raw`; Knex `raw`; Sequelize `literal` and `query`; TypeORM string `where`; Django `raw` and `extra`; Rails string `where`; Supabase `.or()` or `.filter()` with interpolated input. Dynamic `ORDER BY`, table and column names. Stored procedures that build SQL. Second-order use of stored values.
- **Judge:** tagged templates such as Prisma `$queryRaw` with `${}` and Drizzle `sql` with `${}` are parameterised, so they are not findings.
- **Test:** compare a true with a false condition, or a single quote causing an error. No data-changing payloads.
- **Fix:** bound parameters; allow-list identifiers.

### DB-04 — NoSQL injection
- **When:** MongoDB, Firestore, DynamoDB or Elasticsearch is used.
- **Check:** request objects placed directly in filters, so `{"$ne": null}` or `?user[$ne]=` becomes an operator; `$where`; user-built aggregation stages or search DSL.
- **Test:** send an object where a string is expected, especially at login.
- **Fix:** enforce primitive types by schema; keep Mongoose `sanitizeFilter` or strict casting on; disable server-side JavaScript.

### DB-05 — Least privilege
- **When:** you can see roles, grants or the connection user.
- **Check:** the app connects as a superuser or owner, or uses a service-role key for ordinary user requests. Do migrations and runtime share one account?
- **Fix:** separate runtime and migration roles (approval needed).

### DB-06 — User-level data isolation
- **When:** the database holds data of several users.
- **Check:** queries scoped to owner or tenant; RLS and rules in AUTHZ-06; ORM relations (`include`) that load other users' records.
- **Fix:** scoped repository functions, database policies as a second layer.

### DB-07 — Sensitive data at rest
- **When:** personal, financial, health or credential data is stored.
- **Check:** passwords (AUTHN-02); reset tokens and API keys hashed; third-party tokens encrypted; card numbers not stored at all; a retention or deletion path; real data in seeds or fixtures.
- **Fix:** collect less, hash or encrypt with keys held outside the database.

### DB-08 — Schema and migrations
- **When:** schema or migrations are in the project.
- **Check:** unique constraints behind "one per user" rules, foreign keys, non-negative checks on balance and stock, safe defaults (a `role` default of `admin`), migrations that disable RLS or grant to `public`.
- **Fix:** add constraints by migration, after checking existing data (approval needed).

### DB-09 — Backups and recovery
- **When:** production data exists.
- **Check:** dumps in the repository or web root, backup access and encryption, whether a restore was ever tested. This is usually not visible from code: mark NOT VERIFIED and ask.
- **Fix:** automatic, access-controlled backups with a tested restore.

## Sources
OWASP cheat sheets: SQL Injection Prevention, Query Parameterization, NoSQL Security, Database Security. ASVS 5.0 chapters V1, V14.
