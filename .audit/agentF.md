# Agent F Audit — LIKE semantics, row-scanning, migrations, DoS/panic

Repo: entgo.io/ent @ 69d5d4d (upstream master). Read-only audit.

## (a) LIKE / pattern predicates — MITIGATED (escaping present & complete)

Files: `dialect/sql/builder.go`, `dialect/sql/sql.go`.

- **Values parameterized: YES.** Every predicate emits `b.Arg(...)` (bound placeholder), never string interpolation of the value. e.g. `Like` builder.go:1161-1166 `b.Ident(col).WriteOp(OpLike); b.Arg(pattern)`.
- **Wildcards escaped: YES** for the substring helpers. `escape()` (builder.go:1171-1191) prefixes `%`, `_`, `\` with `\`.
  - `escapedLike` (1193-1202) → used by `HasPrefix` (1236, `"","%"`) `HasSuffix` (1280, `"%",""`) `Contains` (1323, `"%","%"`). Calls `escape(word)` then `b.Arg(left+w+right)`.
  - `escapedLikeFold` (1205-1228) → `HasPrefixFold`/`HasSuffixFold`/`ContainsFold`. Escapes then lowercases; MySQL `COLLATE ... LIKE`, Postgres `ILIKE`, SQLite `lower() LIKE`.
  - `EqualFold` (1296-1317): MySQL/SQLite use `=` (no wildcard interpretation → no escape needed, correct); **Postgres uses `ILIKE` and DOES escape** (1308-1309 `w,_:=escape(sub)`). Correct — without it `EqualFold("a%")` would be a filter bypass.
- **ESCAPE clause:** SQLite emits ` ESCAPE '\'` when escaped (1199/1224/1268); MySQL/Postgres rely on their default LIKE escape char `\`.
- `sql.go` `FieldContains`/`FieldHasPrefix[Fold]`/`FieldHasSuffix[Fold]`/`FieldContainsFold`/`FieldEqualFold` (sql.go:145-190) all delegate to the escaping predicates. Consistent.
- **Raw `Like(col, pattern)` does NOT escape** — by design (explicit raw-pattern API); wildcards are caller intent.
- **ReDoS: none.** Only regexp from user-reachable code is static `reReturning = regexp.MustCompile((?i)^\s?RETURNING)` (writer.go:274). No regexp built from user input.

Concrete: `user.NameContains("a%b")` → MySQL/PG `name LIKE ?` arg=`%a\%b%`; SQLite `name LIKE ? ESCAPE '\'` arg=`%a\%b%`. The user `%` is neutralized → matches literal `a%b`. **No leading-wildcard injection / no filter bypass / no scan-amplification via wildcards.**

Caveat (low): MySQL `NO_BACKSLASH_ESCAPES` sql_mode (non-default) disables `\` as LIKE escape → escaping would be bypassable. Ent assumes default mode.

**Verdict: not vulnerable — this is the correctly-mitigated state (this class was historically the ent LIKE-injection issue). Informational.**

## (b) Row scanning — one genuine latent panic

File: `dialect/sql/scan.go`.

- `ScanOne` (17-39): guards column count (`n!=1`→err, :23) and multiplicity (:35). No panic.
- `ScanSlice` (87-125): reflection fully guarded — non-ptr/nil/non-slice → error (94-105); `scanType` unsupported → error (159); `len(cols)>len(fields)` → error (110-112); `rows.Scan` errors returned not panicked. Robust.
- **`nullJSON.Scan` (172-179): `*j = v.([]byte)` — UNCHECKED type assertion → PANIC** if the driver delivers a non-`[]byte` (e.g. `string`) for a struct field ent treats as JSON (`supportsScan`=false path, scan.go:236 → `nullJSONType`). Reachable via public `ScanSlice`/struct-scan. Real trigger: SQLite (mattn) returns TEXT columns as `string` → `interface conversion: interface {} is string, not []byte`. Genuine robustness bug; DoS only if scanned column type is attacker-influenced (usually schema-fixed). **Severity Low-Med.**

### Panicking `*X` generated variants (DoS lever on user input)
Templates: `entc/gen/template/builder/query.tmpl`, `base.tmpl`.
- `OnlyX` (query.tmpl:159-165) & `OnlyIDX` (188): `if err!=nil { panic(err) }` → **panic on 0 rows (NotFound) OR >1 rows (NotSingular)**.
- `Int/String/Bool/Float64[s]X` (base.tmpl:263-297): panic on 0 or >1 results.
- `AllX`/`CountX`/`ExistX`/`IDsX`/`ScanX`/`SaveX`/`ExecX`: panic on any error.
- `FirstX`/`FirstIDX` (106-113,131-137): `if err!=nil && !IsNotFound(err)` → do NOT panic on empty but return nil/zero (caller nil-deref risk).

## (c) Migrations — destructive ops opt-in; no credential exposure

Files: `dialect/sql/schema/{migrate,atlas}.go`, examples.
- `WithDropColumn`/`WithDropIndex` **default FALSE** (migrate.go:68-82). `Atlas.init` sets default `skip = DropIndex|DropColumn` (atlas.go:555-564) → additive-only unless opted in. **No `WithDropTable` option — Create never auto-drops tables.** `cleanSchema`/`DropTable` (atlas.go:191-206) runs only on the throwaway replay dev-DB.
- `client.Schema.Create` → `a.create` (atlas.go:593-658) inspects the connected DB, plans, and **applies DDL directly to that DB inside a Tx**. Auto-migration-against-prod is real but by-design. With `WithDropColumn(true)`/`WithDropIndex(true)` it will execute data-losing DDL automatically. **Genuine destructive option — opt-in, documented.**
- **Credentials: clean.** No `DevURL`/`dev-url` field logged or embedded in `dialect/sql/schema/*.go`. Example `atlas.hcl` use ephemeral `dev = "docker://..."` or `sqlite://file?mode=memory` (no creds); README `--dev-url` likewise. Generated `examples/**/migrations/*.sql` contain no credentials. `a.url` may carry a password but ent only passes it to `sqlclient.OpenURL` (atlas.go:145,222,603) — not logged by ent.

## (d) LIMIT/OFFSET, IN-list, unbounded queries

- **LIMIT/OFFSET are ints, not user strings.** `limit *int`/`offset *int` (builder.go:1690-1691); `Limit(int)`/`Offset(int)` (1926/1932); emitted via `strconv.Itoa(*s.limit)` (2658/2662). No injection surface.
- **IN-list parameterized.** `In` (builder.go:1055-1071) → `b.Args(args...)`; empty args → `False()` (no `IN ()` syntax error / no injection).
- **`.All()` has NO default limit** (query.tmpl:198-206) → unbounded fetch = memory-exhaustion DoS lever if exposed on user-filterable queries. No in-repo pagination cap (entgql lives in the external `ent/contrib` module; not in this repo).

## Completeness gate

**Rule A — unescaped LIKE wrap sites:**
`rg -n '\+ *"%"|"%" *\+|Arg\(left \+|Arg\(strings.ToLower\(w\)' dialect/sql/builder.go` → 5 wrap sites: escapedLike:1197, escapedLikeFold:1213/1216/1222, EqualFold-pg:1309. Cross-check `rg -n '\bescape\(' dialect/` → **every wrap site is preceded by `escape()`** (1195,1207,1308). **ZERO unescaped wrap sites.** Only raw `Like()` passes pattern through un-escaped, by design. Escaping is complete tree-wide (escape() defined+used only in builder.go).

**Rule B — panicking X variants:**
`rg -c 'func \([a-z0-9]+ \*[A-Za-z0-9]+\) [A-Za-z0-9]+X\(ctx context.Context' --glob '!*_test.go'` → **730** X-wrapper methods tree-wide (**680** for the enumerated Only/First/All/IDs/Count/Exist/Int.../Scan/Save/Exec set). All panic on error.

## Chains & severity

1. **Panic-DoS on user input (Medium, by-design footgun):** `T.Query().Where(field.EQ(userInput)).OnlyX(ctx)` — attacker supplies a value matching 0 or >1 rows → `OnlyX` panics (query.tmpl:161). Same for `...IntX()/StringX()` on non-unique/absent selects. Under net/http the per-request recover yields 500 + dropped conn; in a non-HTTP goroutine or unrecovered handler it crashes the process. App owns `recover`/error-variant choice; ent documents these panic.
2. **nullJSON scan panic (Low-Med, genuine bug):** struct-scan of a JSON field on a driver returning `string` (SQLite TEXT) → `v.([]byte)` panic (scan.go:177).
3. **Destructive migration (Low, opt-in):** `Schema.Create(ctx, schema.WithDropColumn(true))` against prod auto-executes column-drop DDL = data loss. Genuine but explicit + documented; default is safe (additive-only).
4. **Unbounded `.All()` (Low, by-design):** user-filterable `.All()` without `.Limit()` → memory-exhaustion DoS.
5. **LIKE wildcard injection: MITIGATED / N-A** — values parameterized, wildcards escaped; only residuals are app misuse of raw `Like()` and MySQL `NO_BACKSLASH_ESCAPES` (non-default).

No ReDoS. No LIMIT/OFFSET or IN-list injection. No credential logging/embedding.
