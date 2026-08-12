# Agent D — entgo.io/ent codegen supply-chain & generated-API injection audit

Scope: (a) build-time (code-generation) supply-chain RCE; (b) template injection into
generated code; (c) injectable identifier/path params in GENERATED code. Repo byte-identical
to upstream master. No fixes attempted.

---

## 1. BUILD-TIME EXECUTION MECHANISM (RCE-in-CI by design)

### Exact call chain
`//go:generate go run -mod=mod entgo.io/ent/cmd/ent generate ./schema`
→ `cmd/ent/ent.go` `main` → `base.GenerateCmd` (`cmd/internal/base/base.go:145`, Run at :160,
`entc.Generate(path, cfg, opts)` at :191)
→ `entc/entc.go:57 Generate` → `:82 generate` → `:369 generate` → `:29 LoadGraph`
→ `load.Config.Load()` (`entc/load/load.go:65`).

### The `load` build-and-run step (the trust boundary), file:line
`entc/load/load.go`:
1. `:117 load()` — `packages.Load` type-checks the schema pkg with `NeedTypes` (no execution
   yet), discovers every exported type implementing `ent.Interface` (`:144-159`).
2. `:74 buildTmpl.ExecuteTemplate("main", …)` — renders a **Go `main` program** from
   `entc/load/template/main.tmpl` + the embedded `schema.go` (`//go:embed template/main.tmpl schema.go`
   at `:275`). `main.tmpl:16` imports the user pkg as `entschema "<PkgPath>"`; `:19-23` instantiates
   every discovered schema `entschema.Foo{}`; `main()` (`:25-35`) calls `MarshalSchema` on each and
   prints JSON.
3. `:84 format.Source`, `:88-94` writes it to `./.entc/entc_<pkg>_<unix>.go` (cwd, mode 0644),
   `:95 defer os.RemoveAll(".entc")`.
4. **`:96 gorun(target, c.BuildFlags)` → `:329 gorun` → `:344 gocmd` →
   `exec.Command("go", "run", <buildFlags…>, target)` (`:348`, `cmd.Run()` at `:353`).**
   This COMPILES and EXECUTES the generated program, which imports and runs the user's schema
   package. `-mod=mod` (from the go:generate line) also lets `go` resolve/download modules.
5. `:100-106` parses each stdout line via `UnmarshalSchema` (`schema.go:232`, `json.Unmarshal`).

### What attacker code executes
Everything reachable from importing + instantiating the schema runs in the `go run` process:
- package-level `var`/`init()` of the schema pkg and **any package it imports**;
- `MarshalSchema` (`entc/load/schema.go:185`) invokes `schema.Config()`, `Mixin()`, `Fields()`,
  `Edges()`, `Indexes()`, `Hooks()`, `Interceptors()`, `Policy()`, `Annotations()` — arbitrary
  user code. (`safe*` wrappers `schema.go:430-504` only `recover()` panics; they do not sandbox.)
- `field.Default(fn)` / `DefaultFunc` / validators bodies run whenever they execute at load or at
  later `graph.Gen()` template time.
- Custom templates (`--template dir|file|glob`, `entc.TemplateDir/Files/Glob`) and `Extension`
  hooks are `text/template`/Go executed in-process during `graph.Gen()`.

### Trust boundary (blunt statement)
**Running ent codegen on a schema package == executing that package's Go code.** The producer of
`ent/schema/*.go` (or any pkg it imports) is fully trusted with code execution on the generation
host. There is no sandbox, allowlist, or capability restriction. This is inherent to Go codegen
that reflects over compiled schemas.

---

## 2. TEMPLATE INJECTION INTO GENERATED CODE

Codegen uses **`text/template`** (`entc/gen/template.go:266`, `NewTemplate`), which performs **no
output escaping** (unlike `html/template`). Schema-derived strings are emitted into generated Go.

### Rule A (ripgrep) — schema string inside a Go/SQL string literal without quote/%q filter
```
rg -n '"\{\{[^}]*\.(Name|StorageKey|Label|Value|Comment|Column|Tag|Ident)[^}]*\}\}"' \
   entc/gen/template/ | grep -v 'quote\|printf\|%q\|json'
```
Real hits (the load-bearing ones, `entc/gen/template/meta.tmpl`):
- `:19  Label = "{{ $.Label }}"`
- `:22  {{ $.ID.Constant }} = "{{ $.ID.StorageKey }}"`
- `:27  {{ $field }} = "{{ $f.StorageKey }}"`   ← column name, verbatim in Go string const
- `:32  {{ $edge }}  = "{{ $e.Name }}"`
- `:140 {{ $e.Name }} {{ $enum }} = "{{ $e.Value }}"`  ← enum value, verbatim
- `:154 "{{ $e.Value }}"` (enum switch), `:157` field name inside an `fmt.Errorf` format string.
Dozens more are inside `//` comments (`mutation.tmpl`, `setter.tmpl`, `builder/update.tmpl`) where a
raw newline is already split out (`split $.Comment "\n"` at `ent.tmpl:217,232`).

A field/edge `Name`, `StorageKey`, `Label`, or enum `Value` containing a `"` or `\` breaks out of
the Go string literal. Field **names** also become identifiers via `pascal(f.Name)`
(`type.go:1108 Constant`, `:1153 StructField`) — and **`checkField` (`type.go:1021`) does NOT
validate `f.Name` as a Go identifier** (only non-empty, type, dup, sensitive/tag, enum, validator).
So a hostile name reaches identifier position too.

### Escaping mitigation that bounds this to DoS, not RCE
Every generated file is passed through `goimports`/`format.Source` (`graph.go:1161 assets.format`,
`imports.Process` at `:1167`). Invalid Go ⇒ generation ERRORS OUT. To achieve *compilable*
malicious injection an attacker must craft a valid Go fragment; the reachable breakout sites are
`const (...)` blocks (no code execution possible in constant exprs) and the enum `String()`/validator
funcs (constrained). Net effect of name/value injection is overwhelmingly **build breakage (DoS)**,
not code execution.

### Why this is not a privilege boundary
Whoever controls a field name / storage key / enum value **also authors the schema Go that is
`go run`-executed in §1** — they already have full RCE at generation time. Template injection into
generated code is a *weaker* primitive than what they already hold. It only becomes a real crossing
when schema strings derive from an **external untrusted source at generation time** (DB
introspection à la entimport, env vars, config), e.g. `field.String(os.Getenv("X"))` — an atypical
setup and out of this repo's tree.

---

## 3. GENERATED-API CLASSIFICATION (injectable identifier / JSON-path params)

### Type-safe (identifier = compile-time constant; values = bound params)
- Field predicates `user.NameEQ(v)`, `user.Name(v)` — `where.tmpl` uses `$f.StructField` names and
  the dialect predicate templates reference the `FieldName` **constant**; the value `v` always
  reaches `b.Arg(...)` (parameterized).
- Order options `ByName`, `ByAge` — generated as `sql.OrderByField(FieldName, …).ToFunc()`
  (`examples/start/ent/user/user.go:77-92`). Constant column.
- Generated sqljson usage is constant-fed: `sqljson.Append(u, user.FieldTags, value)`
  (`examples/migration/ent/user_update.go:197`). No user string flows into generated sqljson.

### Raw-string sinks — caller-supplied identifiers reaching `sql.Ident`/`sqljson`, UNESCAPED
- `GroupBy(field string, fields ...string)` and `Select(fields ...string)`
  (`*_query.go`, e.g. `examples/start/ent/user_query.go:350,371`). In `sqlScan` the raw strings go
  through `selector.C(f)` / `selector.Columns(...)` → `Builder.Ident` (`user_query.go:649-670`).
- `sql.Asc(column)`, `sql.Desc(column)`, `Selector.OrderBy(columns ...string)`
  (`dialect/sql/builder.go:2502,2509,2524`).
- `sqljson.HasKey/ValueEQ/…/DotPath/Path` (`dialect/sql/sqljson/sqljson.go`).

### The unescaped sinks (proof)
- **`Builder.Ident` does NOT escape embedded quote chars.** `builder.go:3067`: if the string
  contains the dialect quote char, `isIdent` (`:3428`, PG: `strings.Contains(s,'"')`) is true, so it
  falls to `default: b.WriteString(s)` — **written verbatim**. If it lacks a quote char, `Quote`
  (`:3049`) returns `quote + ident + quote` with **no inner-quote escaping**. Either way a `"`
  (PG) / `` ` `` (MySQL) in a caller column string yields identifier-quote breakout.
- **sqljson JSON-path — Rule B hit:** `sqljson.go:582 pgTextPath`:
  `b.WriteString("'" + s + "'")` writes a path segment inside a SQL single-quote literal with **no
  `'` escaping**; MySQL `mysqlPath` `:565` `."`+p+`"` inside `'$…'` similarly. `ParsePath`
  (`:607`, used by `DotPath`) only splits on `.`/`[]` and validates numeric indices — it does NOT
  reject `'`, `|`, `(`, `)`. A dotpath like `a'||version()||'` survives to the SQL verbatim.

**Model (matches ent's design):** ent parameterizes *values* but treats *identifiers/paths as
developer-trusted*. Generated code never feeds user input to these sinks, so generated code is safe
as generated. The sinks are injectable only if application code passes untrusted input as a
column/field/JSON-path argument to `GroupBy`/`Select`/`OrderBy`/`sqljson.*`.

---

## 4. COMPLETENESS GATE

### Build-time-RCE "repos-at-risk" checklist (all confirmed present here)
1. `//go:generate … ent … generate ./schema` directive — **40 `generate.go` files**
   (`grep -rn "go:generate" --include=*.go | grep ent`); e.g.
   `examples/*/ent/generate.go`, `entc/integration/*/ent/generate.go`.
2. `entc.Generate(...)` in a `generate.go`/`entc.go` — present
   (`examples/{jsonencode,encryptfield,entcpkg}/ent/entc.go`, `entc/integration/...`).
3. A schema package (`ent/schema/*.go`) — present throughout examples/integration.
4. CI that runs `go generate ./...` on PRs — **present** (see §5).

### Template-injection rule — validated
Rule A above returns real unescaped emissions (meta.tmpl :19,:22,:27,:32,:140,:157). Rule B returns
the concrete SQL sink (`sqljson.go:582`). Both rules find true instances.

---

## 5. CHAINS, PRIVILEGE, REACHABILITY, SEVERITY

### Chain A — untrusted PR → `go generate` → `entc/load` `go run` → RCE in CI
Reachability in THIS repo: **`.github/workflows/ci.yml`** triggers on `pull_request` (`:8`) and the
`generate` job runs `go generate ./... && go mod tidy` at repo root (`:73-74`), `examples/`
(`:75-77`) and `entc/integration/` (`:78-80`). A PR editing `**/ent/schema/*.go` (or adding an
imported pkg) ⇒ CI executes attacker Go via `exec go run` (§1).
- Required privilege: ability to open a PR whose CI auto-runs codegen.
- **Honest mitigations / non-novelty:** the trigger is `pull_request` (NOT
  `pull_request_target`), so fork PRs run with a **read-only `GITHUB_TOKEN` and no repo secrets**,
  on an ephemeral runner, and first-time contributors need maintainer approval. Crucially, the SAME
  workflow already runs `go test -race ./...` on the PR code (`ci.yml` unit/integration jobs) —
  which is **equivalent arbitrary code execution**. So `entc/load`'s `go run` does **not expand**
  this repo's attack surface beyond standard "CI builds/tests untrusted Go." Impact is bounded to
  runner compromise / egress / cache poisoning (`actions/cache`), not secret theft.
- Severity: **Informational/Low for upstream ent** (accepted Go-CI property, no secret exposure);
  **elevates to High only for a downstream project whose CI runs `go generate`/`entc.Generate` on
  untrusted PRs while holding secrets or a write token** — same precaution already required for
  `go test` on untrusted PRs. Document, don't "fix."

### Chain B — malicious schema field/annotation → template → injected generated code
field `Name`/`StorageKey`/enum `Value` (no identifier validation in `checkField`) → `text/template`
unescaped emission (meta.tmpl string literals) → generated Go.
- Reachability: bounded to **DoS (build break)** by the mandatory `goimports`/`format.Source` pass;
  compilable RCE via generated code is impractical (const-block / constrained-func breakout only).
- Privilege: the injector is already the trusted schema author (holds Chain-A RCE). Real boundary
  crossing only when field strings come from an external untrusted source at gen time (not in-tree).
- Severity: **Low** (DoS; not a privilege escalation in the normal model).

### Generated-API injection (§3) — application-layer
- SQL identifier / JSON-path injection is reachable **only if an app passes untrusted input** to
  `GroupBy`/`Select`/`OrderBy`/`sql.Asc`/`sqljson.*DotPath`. `sql.Ident`/`sqljson` do not escape
  identifiers/paths (proofs above). Generated code itself never does this.
- Severity: **Medium as a documentation/hardening finding** (sharp-edge API: values are safe,
  identifiers/paths are not; easy for downstream devs to misuse). Not a defect in generated output.

## Bottom line
The dominant, real mechanism is §1: **ent codegen executes the schema package (`go run` in
`entc/load`)** — RCE-by-design at generation time, and this repo's CI runs it on PRs, but it is
security-equivalent to the `go test ./...` the same CI already runs (no secret exposure under the
`pull_request` trigger). Template injection (§2) and the raw-string SQL sinks (§3) are genuine
unescaped-emission facts but are, respectively, DoS-bounded and application-misuse-bounded, not
upstream vulnerabilities.
