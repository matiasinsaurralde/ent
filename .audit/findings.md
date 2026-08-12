# ent Security Audit — Findings

**Target:** `matiasinsaurralde/ent` @ `69d5d4d` — byte-identical to upstream `ent/ent` master.
**Nature:** Genuine audit of upstream ent ORM + `examples/`. No injected/planted modifications (verified via `git diff upstream/master` = empty).

## Architecture (STEP 1)
- Project IS the ent ORM framework (`entgo.io/ent`), not an app that uses it.
- Query construction: `dialect/sql/builder.go` (parameterized predicates + raw escape hatches).
- Extensions present in-repo: `entc/gen` (codegen), `entql`, `privacy`, `dialect/sql/sqljson`, `dialect/sql/sqlgraph`, `dialect/sql/schema` (Atlas migrations).
- `examples/` includes privacy demos: `privacyadmin`, `privacytenant`, `rls`.
- Migration modes: automatic (`client.Schema.Create`) and versioned (Atlas) both supported.
- Privacy layer: opt-in (`privacy` package + generated `Policy` hooks). Not enforced by default.

## Threat-model note
Upstream ent's stated stance: generated predicates are parameterized; identifier-taking APIs
(`Order`, `Selector.Where(func)`, `sql.Raw`, `sqljson.Path`) are developer-facing escape hatches.
A finding is strongest when it shows (a) a sink that fails to constrain input AND (b) a realistic
path where app/user input reaches it, OR ent's OWN generated/library code feeding user data in.

---

## CANDIDATE FINDINGS

### F1 — sqljson path components are unparameterized (SQL injection sink)
- Sink: `dialect/sql/sqljson/sqljson.go` `mysqlPath` (L556), `pgTextPath` (L572), `pgArrayPath` (L588).
- Path components embedded inside `'$...'` / `'...'` SQL string literals with NO single-quote escaping.
- `ParsePath`/`DotPath` permit arbitrary chars in key components.
- STATUS: CONFIRMED (agent A, empirically validated via scratch program).
- Escalation: `pgArrayPath` is used by Postgres `sqljson.Append` → **UPDATE-statement injection** (inject SET/WHERE) — highest impact of the three.
- Rule A: 166 sqljson sink call sites tree-wide. Rules B/B2 (non-literal path / non-constant column): ZERO real dynamic sites in-repo — every in-repo path is a compile-time literal, every column a literal/generated `Field*` constant. Generated `update.tmpl:129` emits `sqljson.Append(u, <Constant>, value)` — constant column, no path.
- Verdict: latent LIBRARY-level flaw. Exploitable only when a downstream app passes untrusted input as `Path`/`DotPath`/column — a pattern ent docs encourage. Not reachable via ent's generated entity API alone.

---

### F2 — `Ident()` verbatim passthrough → identifier/ORDER BY injection
- Sink: `dialect/sql/builder.go` `Ident` (L3067). Writes `s` VERBATIM when `isIdent(s)`
  (contains backtick, or `"` on postgres), `isFunc(s)` (contains `(`+`)`), `isAlias(s)`
  (contains ` AS `/` as `), or `isModifier(s)`. `Quote()` (L3049) never escapes embedded quotes.
- Reaches via `Asc`/`Desc`/`OrderBy`/`GroupBy`/`Select`/`C`/`As`/`IdentComma`.
- STATUS: CONFIRMED (agent B + my own end-to-end trace + PoC).
- **Reachability linchpin (elevates this above "developer escape hatch"):** ent's OWN generated code
  exposes **101 `By<Edge>Field(field string, ...)` ordering helpers** (examples/ + entc/integration/) plus
  public `sql.OrderByField/OrderBySum/OrderByCount` — all take a RUNTIME string and route it to the sink
  with NO validation:
    - `OrderByField(field).ToFunc()` → `s.C(field)` (builder.go:2316) → `Ident` (verbatim on metachars), or
      verbatim directly if `isQualified` (L2319).
    - `orderByAgg` (OrderBySum/OrderByCount, sql.go:373): `case field=="*", isFunc(field): c = field` then
      `Raw(fmt.Sprintf("%s(%s)", fn, field))` → **direct raw-SQL passthrough** when field has `(`+`)`. Worst case.
  - **Core defect = inconsistency:** ent SHIPS `NewColumnCheck`/`ValidColumn` (sql.go:258) and USES it on the
    LEGACY `Asc/Desc` aggregation path (by.tmpl:36), but BYPASSES it on the modern `By<Edge>Field`/`OrderByField`
    path and in `entql` (entql.go:299). ent itself treats these values as needing validation elsewhere → proof
    they're untrusted, rebutting "identifiers are developer-controlled."
- Affected API (all → Ident): `Ident/IdentComma`, `Asc/Desc`, `OrderBy/GroupBy/Select/SelectDistinct/C/Columns/As/On`,
  `Table.C/.As/.Schema`, `InsertBuilder.Columns/OnConflict`, `UpdateBuilder.Set/SetNull`, lock `OF`,
  `OrderByField/Sum/Count`. `Selector.C` has 2 verbatim routes (qualified L2319 + metachar via Ident).
- Rule (non-literal 1st arg to identifier APIs): 2296 matches/260 files; nearly all constants (safe). Ungated
  runtime-string sinks: `OrderByField/Sum/Count` + 101 generated `By<Edge>Field(string)`.
- Exploit chain: `GET /users?sort=<x>` → `pet.ByOwnerField(x)` or `.Modify(s→s.OrderBy(x))` → identifier injection
  → time/boolean-blind exfil (MySQL `SLEEP`, PG `pg_sleep`/`1/0`). Severity High (CWE-89).

### F5 — Build-time codegen executes schema code (agent D): INFO/LOW for this repo
- `entc/load/load.go` renders+`go run`s a program importing the schema pkg (load.go:344-353) → running codegen
  == executing schema `init()`/`Fields()`/`DefaultFunc`/validators/custom templates. RCE-by-design, no sandbox.
- Template injection (meta.tmpl unescaped names/keys) bounded by mandatory `format.Source` (graph.go:1167) → DoS-only.
- CI: ci.yml `generate` job runs `go generate ./...` on PRs BUT trigger is `pull_request` (NOT `_target`),
  read-only token, NO secrets, and `go test ./...` already runs PR code → NO privilege crossing beyond standard Go CI.
- Verdict: Info/Low for upstream. High ONLY for a downstream pipeline that auto-generates on untrusted PRs while
  holding secrets (e.g. self-hosted runner / `pull_request_target`). Documentation/hardening finding.

### F1/F2 — COMPILABLE POC (strongest evidence)
- `.audit/poc/main.go` (runnable: `go run ./.audit/poc`); output saved `.audit/poc_output.txt`.
- Proves emitted SQL for hostile input on PUBLIC ent APIs:
  - F2a ORDER BY (Postgres, isFunc paren route): `ORDER BY (CASE WHEN (SELECT current_user())='postgres'...) ASC` — verbatim, boolean-blind exfil.
  - F2b SELECT col (MySQL, backtick route): `SELECT id`,(SELECT password FROM users LIMIT 1) `x FROM ...` — verbatim.
  - F2c SELECT (MySQL, isAlias " AS " route): grafts `(SELECT password ...) AS leaked` column.
  - F2d CONTROL: GROUP BY string w/o gate metachars → safely backtick-quoted (gate is precisely `(`+`)`, ` AS `, backtick, `"`).
  - F1a sqljson MySQL: `JSON_EXTRACT(`data`, '$."x')) OR 1=1 -- "')` — `OR 1=1 --` filter bypass.
  - F1b sqljson Postgres: `("data"->>'x') OR (SELECT 1)=1 -- ')::int = $1` — filter bypass.
  - F1c sqljson DotPath (Postgres): `"data"->'a'->>'b'||(SELECT version())||'c'` — concat leak.
  - CONTROL: value predicate `` `name` = ? `` — parameterized, safe.

### F3 — Latent panics / DoS (agent F, medium/low)
- `nullJSON.Scan` (dialect/sql/scan.go:177): unchecked `*j = v.([]byte)` — panics on driver returning `string` for a JSON value (idiomatic scanners accept both). CONFIRMED by hand. Low-Med DoS.
- `OnlyX`/`FirstX`/`IntX`/`StringX`/etc. (generated `*X` variants, 730 tree-wide): panic when user-controlled query matches 0 or >1 rows. By-design footgun; app-dependent DoS if used on user input. query.tmpl:161.
- `.All()` has no default limit → unbounded-fetch DoS lever (no in-repo pagination cap; entgql external).

### F4 — Migrations (agent F): SAFE defaults
- `WithDropColumn`/`WithDropIndex` default FALSE; atlas.go:555 default skip = DropIndex|DropColumn (additive-only). No auto WithDropTable.
- Enabling drop options auto-executes data-losing DDL (opt-in, documented). Auto-migrate-in-prod is by-design.
- Credentials clean: no DevURL logged/embedded; example atlas.hcl use ephemeral docker://; no creds in migration SQL. NOT a finding.

### F6 — `sql.WithVar` session-variable injection (driver.go:224) — SECURITY-BOUNDARY sink
- `maySetVars` executes `fmt.Sprintf("SET %s = '%s'", s.k, s.v)` — BOTH name and value inlined, NO escaping.
- This is ent's documented primitive for Postgres RLS tenant isolation (`WithVar(ctx,"app.current_tenant",v)`).
- If value is a user-derived string (tenant slug/UUID/username/role/JWT claim), a `'` breaks out. With Postgres
  simple-protocol multi-statement Exec, `v = "x'; SET ROLE superuser; --"` → stacked SET → arbitrary session
  state → **RLS bypass / cross-tenant / privesc**. CONFIRMED by hand + agents C & E independently.
- ent KNOWS how to escape here: `schema/writer.go:260` & `atlas.go:1039` do `'`→`''`; driver.go does not.
- Reachability: `rls` example uses `WithIntVar` (int → safe). Latent for any app using `WithVar` w/ string value.

### F7 — RLS transaction path never resets session vars → pooled-connection tenant BLEED (driver.go:204-242)
- `maySetVars`: for `*sql.DB` it grabs a dedicated conn and resets on close (`RESET`/`SET NULL` via cf). For
  `*sql.Tx` it sets `ex = e` and leaves `cf = nil`, so the reset wrapper (L233 `cf != nil`) NEVER runs.
- It uses plain `SET` (not `SET LOCAL`), which persists on the connection past COMMIT. After the Tx commits and
  the conn returns to the pool, `app.current_tenant` remains set. A later query on that pooled conn WITHOUT
  WithVar inherits the stale tenant → **cross-tenant read/write**. CONFIRMED by hand (agent E, C2).
- ent-mechanism bug (not just example): bites any RLS user who runs queries inside an ent transaction. HIGH.
- Related (C3): example RLS lacks `FORCE ROW LEVEL SECURITY` → RLS silently off for owner/superuser DSN.

### F8 — ent Privacy is DEFAULT-ALLOW; Filter rules are no-ops on INSERT → cross-tenant CREATE (privacy.go:181)
- `Policies.eval` returns nil=ALLOW when every rule Skips (privacy.go:181). `DecisionFromContext` (L169) is a
  total bypass primitive (`DecisionContext(ctx, Allow)`).
- Canonical multi-tenancy (`TenantMixin`+`FilterTenantRule`) only injects a WHERE predicate — a NO-OP on INSERT —
  and returns Skip. No mutation rule checks `mutation.tenant_id == viewer.Tenant()` on CREATE. `tenant_id` is
  caller-set (mass assignment). → a tenant-A viewer creates rows in tenant B. CONFIRMED at code level +
  empirically (agent E, C1). Generalizable pitfall in ent's recommended tenancy pattern.
- privacyadmin: `AllowIfAdmin` nil-derefs viewer; safe ONLY because `DenyIfNoViewer` precedes it (reorder→panic). Rule-ordering fragility.
- Sensitive fields w/o policy in entc/integration fixtures; `.Sensitive()` redacts OUTPUT only, not query access.

### F9 — entql is SAFE (negative, agent C): field names whitelisted via `state.field()` (sqlgraph/entql.go:296) against generated `context.Fields`; values parameterized. Rebuts a plausible injection route.

### RULED OUT (negative results — for honesty/coverage)
- LIKE-wildcard escaping: `escape()` (builder.go L1171) escapes `%` `_` `\`; `escapedLike`/`escapedLikeFold`
  apply it; SQLite gets explicit `ESCAPE '\'`. `Contains`/`HasPrefix`/`HasSuffix`/`*Fold` are SAFE (values parameterized + wildcards escaped). NOT a finding.
- gremlin: values parameterized via Bindings; safe.

### REACHABILITY / EXTENSION LANDSCAPE
- entgql / entoas / ogent / entrest / elk are NOT in this repo (external `entgo.io/contrib`, out of scope).
  In-repo, sinks reachable via core `dialect/sql` builder + generated `OrderBy/GroupBy/Select(...string)`.
  Those extensions are the real-world REMOTE consumers that auto-expose ordering/filtering/JSON-path to users.

## COVERAGE LOG
- [done] Confirmed tree == upstream ent @69d5d4d, tree hash 09ebb028... == upstream/master (no planted bugs). Between releases (post-v0.14.6).
- [done] Core Quote/Ident/isIdent read — matches upstream by-design (identifiers from codegen).
- [done] sqljson path serialization read — unparameterized single-quote embedding confirmed (mysqlPath/pgTextPath/pgArrayPath).
- [done] Ident() gate (isFunc/isAlias/isIdent/isModifier) read — verbatim passthrough confirmed.
- [done] gremlin dialect (dialect/gremlin) read by hand — values parameterized via Bindings ($xx), identifiers from codegen. Low risk. NOT covered by agents.
- [DONE] Wave 1 agents A–F all returned & cross-validated:
  - A: sqljson — CONFIRMED (166 sinks, all literal in-repo; Append→UPDATE injection). Latent.
  - B: Ident/ORDER BY — CONFIRMED (101 generated By<Edge>Field(string) + OrderByField/Sum/Count; ValidColumn bypassed). HIGH.
  - C: raw hatches parameterized/typed; entql SAFE (whitelist); surfaced WithVar (F6) + OrderBySum raw (F2).
  - D: codegen executes schema code (RCE-by-design) but unprivileged CI → Info/Low upstream.
  - E: privacy default-allow (F8); cross-tenant CREATE; RLS Tx bleed (F7); WithVar (F6).
  - F: LIKE safe; migrations safe defaults; nullJSON panic + OnlyX/*X DoS (F3).
- [DONE] Independent verification: PoC (F1/F2), Ident linchpin (C→Ident→OrderByField), driver.go:224 (F6),
  driver.go Tx-reset asymmetry (F7), privacy.go:181 default-allow (F8), privacytenant CREATE chain.

## FINAL RANKING
1. F7 RLS Tx tenant-bleed (driver.go) — HIGH, ent-mechanism bug, bites correct RLS+Tx usage.
2. F6 WithVar SET injection (driver.go:224) — HIGH, security-boundary sink, latent on string value.
3. F8 Privacy default-allow + cross-tenant CREATE — HIGH pattern pitfall, empirically shown.
4. F2 Identifier/ORDER BY injection — HIGH (CWE-89), 101 generated sinks, PoC-proven, latent.
5. F1 sqljson path injection — HIGH latent, Append→UPDATE injection, PoC-proven.
6. F3 DoS (nullJSON panic Low-Med; OnlyX/*X Med; unbounded All Low).
7. F5 codegen RCE — Info/Low upstream (High only for downstream privileged-CI auto-gen).
RULED OUT: LIKE escaping, entql (whitelisted), gremlin (bindings), migration creds, LIMIT/OFFSET/IN.
