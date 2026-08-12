# Agent E — Privacy layer & privacy example apps audit

Scope: `privacy/`, `examples/privacyadmin`, `examples/privacytenant`, `examples/rls`, plus a
completeness scan of all example/integration schemas. Repo is byte-identical upstream
`entgo.io/ent` master. These are examples/tests (local sqlite/postgres, no network service);
severity below is "if a real app copies the pattern".

---

## 1. Privacy decision-flow semantics (`privacy/privacy.go`)

Three sentinel errors: `Allow` (21), `Deny` (25), `Skip` (29). Rules return one (or `nil`).

**Combined schema+mixin policy — `Policies.eval` (168-182):**
1. `DecisionFromContext` first (169-171): if a decision is bound in ctx it is returned
   immediately, **before any rule runs** — total override (see §6 bypass).
2. Iterate policies in order (172-180): `nil` or `Skip` → continue; `Allow` → return `nil`
   (short-circuit ALLOW); anything else (`Deny`/other error) → return it (STOP).
3. **After the loop → `return nil` (181) = ALLOW.**

**Single policy — `QueryPolicy.EvalQuery` (185-194) / `MutationPolicy.EvalMutation` (197-206):**
iterate rules; `nil`/`Skip` → continue; anything else (incl. `Allow`) → return it. After loop
→ `return nil`. Note: inside a QueryPolicy, `Allow` is returned as-is and only becomes
"terminate-allow" one level up in `Policies.eval`.

**KEY SYSTEMIC PROPERTY: ent privacy is DEFAULT-ALLOW / fail-open.** When every rule returns
`Skip`, the operation is permitted. Safety depends entirely on the schema author ending the
policy with a terminal deny. `privacy_test.go:38-56` confirms: an all-`Skip` policy yields
`nil`.

`DecisionContext` (212-217) stores a decision (ignores nil/Skip); `DecisionFromContext`
(220-226) maps a stored `Allow`→`nil`. `Allowf/Denyf/Skipf` wrap sentinels with `%w`, so
`errors.Is` classification survives wrapping.

**Enforcement wiring (generated):** mutations run `<type>.Policy.EvalMutation` inside the
mandatory `Hooks[0]` (`runtime/runtime.go:27-33,43-49,59-65`); queries run
`<type>.Policy.EvalQuery` inside `prepareQuery` on the core path
(`user_query.go:411`, `group_query.go:411`, `tenant_query.go:338`), NOT merely as an optional
interceptor. Mixin/schema order is fixed at codegen (`NewPolicies(mixin0, mixin1, schema)`,
runtime.go:26/42/58) → BaseMixin → TenantMixin → schema.

---

## 2. Interceptor / raw-path bypass surface (task item 4)

- Privacy is enforced at the **ent builder layer only**. `EvalQuery` in `prepareQuery` and
  `EvalMutation` in `Hooks[0]` cannot be skipped by interceptor manipulation (they are not
  interceptors). Good.
- **But anything below the builder bypasses privacy entirely:** raw `sql.DB`/driver access,
  `client.Schema.*` (migrations run with no policy), and the `sql/modify` `.Modify()` predicate
  feature. (`.Modify` is not enabled in these examples — no `func …Modify` generated — but is a
  standard opt-in feature that side-steps `prepareQuery`.) `Debug()` does NOT bypass (it only
  wraps the driver with logging).
- `privacy.DecisionContext(ctx, privacy.Allow)` is a **total bypass primitive**: it disables all
  rules for every operation using that ctx. Used legitimately+narrowly in
  `privacytenant/rule/rule.go:80` (one `Select`). Footgun: a broadly-threaded allow-context
  disables isolation for everything downstream.

---

## 3. `examples/privacyadmin` — CORRECT demo, minor caveats

`User.Policy()` (schema/user.go:28): Mutation = `DenyIfNoViewer → AllowIfAdmin → AlwaysDenyRule`
(proper default-deny, terminal deny present). Query = `AlwaysAllowRule`.
- Ordering is correct: `AllowIfAdmin` (rule.go:30) dereferences `view.Admin()` without a nil
  check, but `DenyIfNoViewer` runs first and denies nil viewers. **If those two were reordered,
  a missing-viewer query/mutation would nil-panic.** (Latent, not currently a bug.)
- Query is world-readable, but `User` only has a `name` field — intentional per test
  (`example_test.go:58-63`). No sensitive data. No finding.

---

## 4. `examples/privacytenant` — read/update/delete isolation is solid; CREATE + Tenant gaps

Structure: BaseMixin (Query: `DenyIfNoViewer → AllowIfAdmin`; Mutation: `DenyIfNoViewer`) →
TenantMixin (`FilterTenantRule`, both query+mutation) → schema policy. `FilterTenantRule`
(rule.go:42-63) injects `WhereTenantID(=viewer.tenant)` via the entql Filter interface, then
returns `Skip`.

Verified correct: query/update/delete are tenant-scoped (WHERE injected); missing viewer denied;
admin is a **global** super-viewer that bypasses the tenant filter on queries
(`AllowIfAdmin`→`Allow` short-circuits `Policies.eval` before TenantMixin runs — example_test.go:102
= admin sees all 4 users, by design); admins are blocked from tenant-specific *mutations*
(BaseMixin mutation has no AllowIfAdmin) — example_test.go:126.

### 4a. FINDING (High if copied) — cross-tenant CREATE forgery via caller-supplied tenant_id
`FilterTenantRule` adds a WHERE predicate. **On INSERT there is no WHERE**, so the filter is a
no-op for `Create`, and the User mutation policy has **no terminal deny** → falls through to
default-ALLOW (§1). `tenant_id` on create comes from caller `SetTenant(...)`, validated only by
`check()` to be *present* (user_create.go), never compared to `viewer.Tenant()`. No forcing hook
exists.

**Empirically confirmed** (scratch test, since removed): a NON-admin viewer scoped to tenant
`hub` successfully created a `User` with `tenant_id = lab` (`SetName("evil").SetTenant(lab)`),
and lab's viewer then saw it. Cross-tenant write / data-planting.

### 4b. FINDING (Medium) — empty Group create into another tenant
`DenyMismatchedTenants` (rule.go:67-95, Create-only) checks group.tenant == member-users' tenant,
but `Skip`s when `len(users)==0` (rule.go:75-77), and never checks group.tenant == viewer.tenant.
Confirmed: hub viewer created a `Group` with `tenant_id = lab` (no users). Same INSERT gap as 4a.

### 4c. FINDING (Low) — Tenant enumeration across tenants
`Tenant` embeds only BaseMixin (no TenantMixin, schema/tenant.go:20-24). For a non-admin viewer,
Query = `DenyIfNoViewer`(Skip) `AllowIfAdmin`(Skip) → default-ALLOW. Confirmed: hub's non-admin
viewer read **all** tenant rows (`GitHub`+`GitLab`). Any authenticated tenant can enumerate every
tenant id/name.

Privilege escalation: `viewer.UserViewer{Role, T}` is a plain exported struct set by app code;
`Admin()` is binary/global with no per-tenant scoping. A real app conflating "tenant-admin" with
this global `Admin` grants cross-tenant read. Role is not a DB field here, so no role
mass-assignment in this example.

---

## 5. `examples/rls` — Postgres RLS; correct for demoed flow, sharp pooling/injection edges

Policy (migrations/…101.sql:6): `CREATE POLICY tenant_isolation ON users AS PERMISSIVE FOR ALL
TO PUBLIC USING (tenant_id = current_setting('app.current_tenant')::integer)`. Tenant set via
`sql.WithIntVar(ctx,"app.current_tenant",id)` (example_test.go:54).

Mechanism — `dialect/sql/driver.go maySetVars` (193-244):
- **No var in ctx → returns shared conn, runs nothing (195-197).** Query then hits
  `current_setting('app.current_tenant')` with **no second `missing_ok` arg** → Postgres raises
  "unrecognized configuration parameter" → **fail-closed** (query errors, does not leak). Good…
  *unless* the chosen pooled connection carries a stale value (see below).
- **`*sql.DB` path (the example's path):** grabs a dedicated `Conn` (208), runs
  `SET app.current_tenant='…'`, and installs a cleanup that runs `RESET` **before** returning the
  connection to the pool (218, 233-242). Safe against bleed.
- **`*sql.Tx` path (231-243): NO reset is installed** (`cf` is nil for Tx, so the reset wrapper is
  skipped). It uses plain `SET`, not `SET LOCAL`. A plain `SET` **persists on the connection after
  COMMIT** for the whole session. → **FINDING (High if used): setting the tenant var inside an ent
  transaction leaves `app.current_tenant` set on the pooled connection after commit.** A later
  operation that reuses that connection *without* setting the var inherits the previous tenant →
  cross-tenant read/write bleed (and it converts the otherwise fail-closed "no var" case into a
  silent wrong-tenant result). Not exercised by the example (it never uses an explicit tx), but the
  driver is core and RLS+tx is a natural combination.

Other RLS notes:
- **No `FORCE ROW LEVEL SECURITY`** (migration only `ENABLE`, line 4). RLS is bypassed for the
  table owner/superuser. Isolation depends on the app connecting as the non-owner `app` role
  (test comment lines 29-31). Connect with the superuser/`ATLAS_URL` DSN by mistake → RLS silently
  off, full cross-tenant. Deployment footgun; not enforced in-repo.
- **`tenants` table has no RLS** → tenant enumeration (mirrors §4c).
- USING with no explicit `WITH CHECK` → Postgres reuses USING as the INSERT check, so RLS *does*
  block create-forgery here (unlike §4a) — provided the var is set.
- **SQL-injection sharp edge:** `maySetVars` builds `fmt.Sprintf("SET %s = '%s'", name, value)`
  (driver.go:224) with **no escaping of name or value**. `WithIntVar` is integer-safe, but
  `WithVar` with any untrusted string value/name is injectable (`value = "1'; DROP …; --"`). Latent
  in a security-sensitive helper.

---

## 6. Completeness gate — bug-shape rules + validated scan

| Rule (checkable) | Instance result |
|---|---|
| R1: QueryRule returns `Allow` before the tenant filter → filter skipped | HIT (by design): `AllowIfAdmin` in BaseMixin query short-circuits before TenantMixin `FilterTenantRule` (admin = global). §4 |
| R2: tenant-scoped mutation whose Create path takes caller `tenant_id` with no force/deny | HIT: privacytenant User (4a) & Group (4b); confirmed empirically |
| R3: filter-only policy with **no terminal deny** → default-allow catches uncovered ops (INSERT) | HIT: privacytenant User/Group mutation; root cause of R2 |
| R4: entity with a tenant/owner field but NO privacy policy (isolation only in app code) | HIT: rls (isolation delegated to DB RLS + correct app usage); §4c Tenant |
| R5: RLS session var not reset on pooled/tx connection | HIT: `*sql.Tx` path, driver.go:231-243 |
| R6: schema with sensitive fields and empty/absent `Policy()` | see scan below |

**Scan — schemas with sensitive fields (password/token/secret/role/tenant/owner) and NO privacy
policy** (across `examples/*/ent/schema`, `entc/integration/*/ent/schema`):
- `entc/integration/ent/schema/user.go` — `password` (String, `.Sensitive()`), `role` (Enum incl.
  "admin"): no policy. `.Sensitive()` only redacts String()/JSON output — it does **not** restrict
  query/mutation; password hash is still selectable and role is freely settable (mass-assignment to
  admin) by any caller.
- `entc/integration/ent/schema/fieldtype.go` — `password`, `role`: no policy.
- `entc/integration/hooks/ent/schema/user.go` — `password` (`.Sensitive()`): no policy.
- `examples/jsonencode/…/pet.go`, `examples/migration/{card,pet,session}.go` (session `token`),
  `entc/integration/{multischema,edgefield}/…` (`owner_id`), `examples/rls/…/tenant.go`
  (`tenant_id`): owner/token/tenant fields, no policy.

Honest caveat: ent privacy is **opt-in**, and every schema above is a *feature-demonstration
fixture* (json/migration/edgefield/hooks/multischema), not an authorization demo — absence of a
policy is expected there. The scan's value is showing the default posture: copy these schemas and
you get **zero** authorization on password/role/owner/token fields, and (given §1 default-allow)
adding a partial policy that only `Skip`s still allows everything.

---

## 7. Concrete chains

- **C1 cross-tenant write (privacytenant, confirmed).** Entry: authenticated NON-admin viewer of
  tenant A (`viewer.UserViewer{T: A}`). Rule that fails: `FilterTenantRule` only adds a WHERE
  (no-op on INSERT) and returns `Skip`; no terminal deny → default-ALLOW (§1). Action:
  `client.User.Create().SetName("x").SetTenant(B).Save(ctxA)`. Impact: row planted in tenant B;
  B's viewers read it. Group variant via empty-group create (C1b, 4b).
- **C2 cross-tenant read via RLS bleed (rls, by code analysis).** Entry: request R1 sets tenant A
  inside an ent transaction and commits; the connection returns to the pool with
  `app.current_tenant=A` still set (driver.go:231-243, plain `SET`, no reset). Later request R2
  reuses that connection and runs a query with **no** var set → RLS reads tenant A's rows for R2.
  Impact: silent cross-tenant read/write; also defeats the fail-closed "no var" guard.
- **C3 RLS off entirely.** Entry: app process connects with an owner/superuser DSN (or someone
  drops the app-role separation). No `FORCE RLS` → USING clause ignored for owner → all tenants
  visible.
- **C4 tenant enumeration (privacytenant/rls, confirmed).** Any authenticated tenant lists every
  `Tenant` row (no policy/RLS on the tenant table).

---

## 8. Severity & honest caveats

- Nothing here is a memory-safety/RCE bug; all are authorization-model gaps in **examples/tests**
  with no network reachability (in-memory sqlite / local postgres in a skipped CI test).
- The **decision-flow semantics themselves are sound and behave as documented** — the recurring
  root cause is that ent privacy is **default-allow**, so a filter/`Skip`-only policy silently
  permits any op it doesn't explicitly constrain (notably INSERT), and admin/`Allow`
  short-circuits before later rules. These are correct-but-sharp primitives.
- The examples faithfully demonstrate what they claim (read/update/delete tenant isolation,
  default-deny-without-viewer, admin bypass, RLS happy path). They are **not** complete
  copy-paste-safe authz layers: a real app must add a create-time tenant-forcing hook (fixes
  C1/4a/4b), a terminal deny on every mutation policy (fixes the default-allow fall-through),
  `SET LOCAL`/reset discipline or `set_config(...,true)` + `FORCE RLS` for RLS (fixes C2/C3), and a
  policy on the tenant table (fixes C4). The `WithVar` string-interpolation (driver.go:224) is a
  latent injection in core code for callers passing untrusted values.
