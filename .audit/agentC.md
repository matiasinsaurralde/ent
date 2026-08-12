# Agent C — Raw-SQL escape hatches & entql→SQL translation audit

Repo: `entgo.io/ent` @ upstream master. Scope: `dialect/sql/builder.go`, `dialect/sql/sql.go`,
`dialect/sql/sqljson/`, `dialect/sql/sqlgraph/`, `entql/`, `entc/gen/template/`.

## 0. Core trust model (established from primitives)

`dialect/sql/sql.go:5-12` states the contract explicitly: the builders "**don't check the given
SQL syntax nor validate or escape user-inputs. ~All validations are expected to be happened in the
generated ent package.**"

Two primitives implement it:

- **Values** → `Builder.Arg`/`Args`/`Argf` (`builder.go:3247-3306`) always emit a placeholder
  (`?` / `$n`) and push the value into `b.args`. Parameterized. Safe.
- **Identifiers** → `Builder.Ident`→`Quote` (`builder.go:3049-3083`). `Quote` wraps with `` ` ``
  (or `"` for pg) but **does NOT escape/double an embedded quote char**: `return quote+ident+quote`.
  Moreover `Ident` emits the string **verbatim (unquoted)** when `isFunc(s)` (contains `(` and `)`),
  `isModifier(s)`, or `isAlias(s)` (contains " AS ") — `builder.go:3070-3081`, `3588-3603`.

⇒ Identifiers are trusted by construction. Any untrusted string reaching `Ident` is an injection
(trivially so if it contains `()` or `AS`). The whole security posture depends on identifiers being
schema-derived constants or schema-validated at the generated-code layer.

## 1. Per-API table (raw-text / escape-hatch surface)

| API (file:line) | Writes raw? | Column/ident | Value | Verdict |
|---|---|---|---|---|
| `Raw(s)` `builder.go:2981` | **yes, verbatim** | n/a | n/a | (c) documented dev hatch |
| `Expr(s,args)` `:2988` / `ExprP` `:767` | **yes, verbatim** `s` | — | args parameterized | (c) dev hatch |
| `ExprFunc(fn)` `:3005` | raw Builder access | dev | dev | (c) dev hatch |
| `P(fns...)` `:760` | raw Builder access | dev | dev | (c) dev hatch |
| `Selector.Where/OnP/Having(p)` | via Predicate | `Ident` | `Arg` | (b) ident trusted / values param |
| Predicate `EQ/NEQ/LT/GT/In/Like/...` `:867-1367` | no | `Ident(col)` | `Arg`/`Args` | (b)/param — safe |
| `Contains/HasPrefix/EqualFold/*Fold` `:1193-1333` | no | `Ident(col)` | `Arg` (LIKE-escaped) | param — safe |
| `ColumnsEQ/ColumnsHasPrefix/CompositeGT/LT` | no | `Ident(colN)` | `Arg` | (b) both cols are idents |
| `Func` `Lower/Count/Max/Sum/Avg` `:1443-1522` | no | `Ident(ident)` | — | (b) ident trusted |
| `orderByAgg`→`Raw(Sprintf("%s(%s)",fn,c))` `sql.go:373-392` | **yes** | `fn` const; `c`=`field` raw **iff `isFunc(field)`/`*`**, else `s.C()` | — | (b/c) see Chain B |
| `OrderBy(cols)` `:2524` / `joinOrder` `:2716` | no | `Ident` | — | (b) + gen `checkColumn` |
| `OrderExpr/OrderExprFunc` `:2545-2558` | raw Builder | dev | dev | (c) dev hatch |
| `Select/AppendSelect*` `:1752-1811` | no | `Ident` | — | (b) |
| `From/Join/LeftJoin/.../On/OnP` `:1884-2361` | no | `ref()`/`Ident`; `On`→ColumnsEQ | — | (b) idents trusted |
| `Union/Except/Intersect`(+All) `setOpQuerier` `:2233-2307` | no | `op` from `setOpType` consts | — | (b) op is typed const |
| `With/WithRecursive/CTE` `:2764-2860` | no | `Ident(name)` | — | (b) |
| `WindowBuilder` `:2860-2934` | fn-driven | `Ident`/`PartitionExpr` | — | (b)/(c) |
| `Wrapper{format}` `:2936-2947` `Sprintf(format,query)` | fmt only | — | — | (b) no lib construction site; format dev-set |
| `Insert/Update/Delete Set/Add/Where` `:168-760` | no | `Ident(col)` | `Arg` | param — safe |
| `Selector.Limit/Offset` → `strconv.Itoa(*int)` `:2656-2663` | int→dec | — | — | (b) `*int`, not string — safe |
| `For/ForUpdate/ForShare` lock `:2449-2693` | `Strength`/`Action` typed; `Tables`→`IdentComma` | | | (b) |
| `sql.WithVar(ctx,name,value)` `driver.go:95,224` | **`SET %s = '%s'` value NOT escaped** | name raw | **value inlined, unescaped** | (c) dev hatch — see Chain C |
| `sqljson.Path/DotPath/HasKey/Value*` | **path seg inlined into `'...'` literal, unescaped** | — | value param | **(a) injection footgun — Chain A** |
| entql `Schema.EvalP`→`field()` `sqlgraph/entql.go:296-300` | no | **whitelisted** vs `context.Fields` | `Arg` | (b) validated — safe |

## 2. entql → SQL path (Tasks 3 & 4) — SAFE

- `entql/entql.go` builds an AST of `Field{Name}`, `Value{V}`, `Op`, `Func` — data only, no SQL.
- Translation `dialect/sql/sqlgraph/entql.go`:
  - Every field ref funnels through `state.field()` (`:296`) which does
    `expect(ok || context.ID.Column==f.Name, "field %q was not found…")` against
    `context.Fields` (generated schema map) **before** `selector.C(name)`. Unknown names panic→error.
  - Values → `args()`(`:302`)→`b.Arg`/`b.Args` (parameterized).
  - Operators indexed via fixed `binary`/`nary`/`strFunc`/`nullFunc` tables (`:124-149`) — no string
    passthrough.
  - `has_edge` resolves edge by name via `context.Edges[name]` whitelist (`:244`); JOIN/step columns
    (`edge.Spec.Table/Columns/Rel`, `edge.To.ID.Column`) come from the schema graph.
- `sqlgraph/graph.go` `HasNeighbors[With]`/`NewStep`/`countAlias` build JOINs from
  `Step{From,To,Edge}` = generated `NodeSpec`/`EdgeSpec`. `fmt.Sprintf("%s_edge",…)` aliases derive
  from `s.*.Table` (schema) and pass through `.As()`→`Ident`. No runtime identifier.
- **Validated** (throwaway in-module test, now removed): malicious entql field name
  `name") UNION SELECT 1--` → `err: field "…" was not found for node "User"` (rejected, not emitted);
  malicious value `x') OR 1=1--` → `WHERE "users"."name" = $1  args=[x') OR 1=1--]` (parameterized).
- Generated predicates (`entc/gen/template/dialect/sql/predicate.tmpl`) use `{{$f.Constant}}`,
  `{{$e.TableConstant}}`, `{{$.ID.Constant}}` (compile-time schema consts) for idents and `{{$arg}}`
  (param) for values. Dynamic OrderBy/GroupBy (`by.tmpl:36,60`) validate client-supplied field names
  via `checkColumn`→`sql.NewColumnCheck` (`sql.go:258`).

## 3. Completeness gate — rule + tree-wide site list

Rules run tree-wide (non-test):
```
rg -n 'Sprintf\(.*(SELECT|WHERE|FROM|ORDER|GROUP|HAVING|JOIN|LIMIT|OFFSET|VALUES|INSERT|UPDATE|DELETE|\bAS\b|,)' dialect/
rg -n 'WriteString\([^)]*\+' dialect/
rg -n "\"'\" *\+|\+ *\"'\"|Sprintf\([^)]*'%[sv]" dialect/ entc/gen/     # value-into-'...'-literal
```
Validated against a known raw path: `sqljson.HasKey("data", Path("a') UNION SELECT password FROM users--"))`
produced (test output):
- mysql: ``JSON_EXTRACT(`data`, '$."a') UNION SELECT password FROM users--"')``
- pg:    `"data"->'a') UNION SELECT password FROM users--'`
- sqlite:``JSON_TYPE(`data`, '$."a') UNION SELECT password FROM users--"')``
- pg DotPath("a.b'c"): `"data"->'a'->'b'c'` (breaks out).

Classified sites:
| Site | Class |
|---|---|
| `sqljson/sqljson.go:565` `."`+p+`"` (mysqlPath), `:582` `'`+s+`'` (pgTextPath), `:597` bare `s` (pgArrayPath) | **(a) BUG — Chain A** |
| `driver.go:224` `SET %s = '%s'` (value) | (c) dev hatch, unescaped — Chain C |
| `sql.go:390` `Raw(Sprintf("%s(%s)",fn,c))` | (b/c) `c` raw only if `isFunc(field)` — Chain B |
| `sqlgraph/graph.go:262,305,312,331,338,364,369` `%s_edge`/`count_%s` aliases | (b) `s.*.Table` = schema |
| `sqlgraph/graph.go:1499` `LAST_INSERT_ID(%s)` w/ `s.Table().C(c.ID.Column)` | (b) schema col, quoted |
| `builder.go:2119/2123` `"t"+Itoa(len(joins))`, `:2658/2662` Itoa(*limit/*offset), `:660` | (b) ints — safe |
| `builder.go:2250` `" "+q.op+" "`, `:2619` `join.kind`, `:2697` `string(op.Type)` | (b) typed consts |
| `builder.go:2946` `Sprintf(w.format,query)` | (b) no lib construction; format dev-set |
| `schema/mysql.go:283`,`postgres.go:257`,`sqlite.go` `INSERT … VALUES` w/ type names | (b) schema type names, migration-time |
| `schema/mysql.go:281`/`postgres.go:255`/`sqlite.go:202` `('%s')` type, **unescaped** | (b) schema-derived (Go type names cannot contain `'`) — low |
| `schema/writer.go:260-268`, `atlas.go:1039` `'…'` **with `ReplaceAll("'","''")`** | (b) **properly escaped** (proves maintainers know the pattern) |
| `dialect/dialect.go:*` Sprintf | logging only |
| `dialect/gremlin/**` | separate query lang, uses bindings |

## 4. Exploit chains

### Chain A — sqljson JSON-path SQL injection (primary finding)
Entry: application builds a JSON predicate whose **path segment** is attacker-controlled, e.g.
`db.User.Query().Where(func(s){ sqljson.HasKey("data", sqljson.DotPath(r.URL.Query().Get("k")))(s) })`
or `sqljson.ValueEQ(col, v, sqljson.Path(userKey))`.
Flow: `Path/DotPath` → `PathOptions.Path` → `pgTextPath`(`:582`) / `mysqlPath`(`:565`) /
`pgArrayPath`(`:597`).
Sink: segment concatenated into a single-quoted SQL string literal **without doubling `'`**.
`ParsePath` (`:607`) does not reject/він escape `'`. No dialect path escapes it (pg has *zero*
validation; mysql only picks quote-style via `isIdentifier`/`isQuoted`).
Impact: full SQLi (UNION/stacked/boolean) in the WHERE/ORDER of an otherwise-safe ent query.
Value args stay parameterized, so this is the one place a "structured, safe-looking" helper emits
attacker text as raw SQL.
Severity: **High if reachable**. Honest reachability caveat: **not reachable from default generated
code** — the only generated sqljson call is `update.tmpl:129 sqljson.Append(u, <FieldConstant>, value)`
(schema const + param value, no user path). Requires the app to pass untrusted data as a path
segment. But unlike `Raw`/`Expr`, these helpers are **not documented as unsafe**, look safe, and
`DotPath(string)` invites passing a user-supplied path — a realistic footgun (dynamic JSON filters
in REST/GraphQL layers).

### Chain B — OrderBySum/OrderByCount raw field
`sql.OrderBySum(field)`/`OrderByCount` → `orderByAgg` → if `isFunc(field)` (contains `()`) or `*`,
`c = field` is placed **raw** into `Raw(fmt.Sprintf("%s(%s)",fn,c))` (`sql.go:385-390`). A field like
`x) FROM t; --(` bypasses quoting. Reachability: developer must pass untrusted input to these
aggregation helpers; generated `ByField`/`ByCount` order paths use `checkColumn` validation, so the
default path is safe. (c)/(b) — dev-hatch footgun.

### Chain C — WithVar session-variable value injection
`sql.WithVar(ctx, name, value)` → `driver.go:224 fmt.Sprintf("SET %s = '%s'", k, v)`. Both `name`
(raw) and `value` (single-quoted, **unescaped**) are inlined; `SET` cannot use placeholders on most
drivers, but the value is not `'`-doubled. If an app sets a session var (e.g. Postgres RLS
`app.current_tenant`) from user input containing `'`, injection into the `SET` executes before every
query. Reachability: developer-controlled API; but RLS tenant IDs are a plausible untrusted source.
(c) dev hatch, unescaped.

## 5. Bottom line
The entql→SQL pipeline and all first-class query/predicate builders are safe: identifiers are
schema-derived constants or schema-validated (`field()` whitelist, `NewColumnCheck`), values are
always parameterized, LIMIT/OFFSET are `*int`. The genuine gaps are **value/path inlining without
escaping** in three developer-facing surfaces — **`sqljson` path segments (Chain A, the only one that
looks safe but isn't), `OrderBySum/Count` raw field (B), and `WithVar` value (C)** — none reachable
from default generated code, all requiring the application to feed untrusted data into an
identifier/path/session-var position. The adjacent `schema/writer.go`/`atlas.go` `'`-doubling shows
the escape is known and simply not applied in `sqljson`/`driver.go`.
