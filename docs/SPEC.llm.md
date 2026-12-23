<!-- SPDX-FileCopyrightText: 2026 Phosphor Works Team -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Stria v0.3 Language Specification (`SPEC.llm.md`)

> **Audience:** Compiler implementers and LLM coding agents. Every construct in Stria v0.3 is defined here. Features not listed (macros, traits/`impl`, value dot-methods, `&mut`, `'a` lifetimes, `async`/`await`, implicit casts, overloading, `null`) **do not exist**.

---

## 1. Lexical Rules, Complete Strict LL(2) Grammar & Precedence

- **Modules & Comments:** 1 UTF-8 `.stria` file = 1 module. Paths use `/` (`sys/vulkan`). Acyclic imports; no headers, preprocessor, or `*` globs. Comments: `// line` (no nested block comments).
- **Reserved keywords:** `module`, `import`, `cimport`, `cppimport`, `as`, `pub`, `fn`, `struct`, `table`, `enum`, `type`, `distinct`, `cap`, `capset`, `const`, `test`, `overlay`, `view`, `linear`, `cold`, `in`, `inout`, `move`, `mut`, `par`, `own`, `once`, `err`, `needs`, `fails`, `requires`, `ensures`, `let`, `var`, `if`, `else`, `match`, `for`, `independent`, `loop`, `break`, `continue`, `return`, `fail`, `defer`, `errdefer`, `with`, `scope`, `weak_section`, `upgrade`, `trust`, `catch`, `and`, `or`, `true`, `false`, `zeroed`. Contextual in `overlay`: `c`, `cpp`, `dispatch`.
- **Tokens & Termination:** Adjacent `|` lexes as two `|` tokens (never `||`). Newline terminates a statement unless the previous line ended in an infix operator, `,`, `(`, `[`, or `{`; `return`/`fail`/`break`/`continue` never cross a newline to their operand. Grouping is `(T)`/`(e)`; 1-tuple requires a trailing comma `(T,)`/`(e,)`; unit is `()`.
- **Literals:** Untyped int/float literals unify with expected numeric type (default `i32`/`f64`; suffixes `42u32`, `1.0f32`; `0xFF`, `0b1010`, `1_000`). Byte literal `'a'` has type `u8` (no `char` type). Strings are UTF-8 (`"hi\n"`).
- **Strict Precedence (high → low; marked families MUST use `()` when mixed):**
  1. Postfix: `.field`, `.0` (tuple index), `.[T]` (generic args), `.{...}` (struct lit), `[i]`, `(args)`, `?`
  2. Unary: `-`, `!`, `~`, `move`
  3. Multiplicative: `*`, `/`, `%`, `*%`
  4. Additive: `+`, `-`, `+%`, `-%`, `+|`, `-|`
  5. Bitwise / Shift *(cannot mix with 3, 4, or 7 without `()`)*: `&`, `|`, `^`, `<<`, `>>`
  6. Range *(non-chaining)*: `..`, `..=`
  7. Comparison *(non-chaining)*: `==`, `!=`, `<`, `<=`, `>`, `>=`
  8. Logical *(cannot mix `and` with `or` without `()`)*: `and`, `or`
  9. Coalesce & Catch *(lowest; right-assoc)*: `??`, then `catch`

```ebnf
file         = "module" mod_path { import_decl | top_decl } ;
mod_path     = IDENT { "/" IDENT } ;
import_decl  = "import" mod_path [ "as" IDENT ]
             | ( "cimport" | "cppimport" ) STRING "as" IDENT ;

top_decl     = { attr } [ "pub" ]
               ( fn_decl | struct_decl | table_decl | enum_decl | type_decl
               | cap_decl | capset_decl | const_decl | overlay_decl | test_decl ) ;
attr         = "@" IDENT [ "(" [ attr_arg { "," attr_arg } [ "," ] ] ")" ] ;
attr_arg     = [ IDENT "=" ] expr ;

fn_sig       = "fn" IDENT [ gen_params ] "(" [ param_list ] ")"
               [ "->" ret_type ] [ needs_clause ] [ fails_clause ] { contract } ;
fn_decl      = fn_sig block ;
gen_params   = "[" gen_param { "," gen_param } [ "," ] "]" ;
gen_param    = [ "err" | "linear" ] IDENT [ ":" bound { "+" bound } ] [ "=" type ]
             | "const" IDENT ":" type ;
bound        = IDENT ;
param_list   = param { "," param } [ "," ] ;
param        = [ "in" | "inout" | "move" ] IDENT ":" type ;
needs_clause = "needs" path { "," path } ;
fails_clause = "fails" type { "|" type } ;
contract     = ( "requires" | "ensures" ) "(" expr ")" ;

struct_decl  = [ "view" | "linear" ] "struct" IDENT [ gen_params ] "{" [ field_list ] "}" ;
field_list   = field_decl { "," field_decl } [ "," ] ;
field_decl   = IDENT ":" type ;
table_decl   = "table" IDENT "{" [ col_decl { "," col_decl } [ "," ] ] "}" ;
col_decl     = [ "cold" ] IDENT ":" type ;
enum_decl    = [ "linear" ] "enum" IDENT [ gen_params ] [ ":" IDENT ]
               "{" [ variant { "," variant } [ "," ] ] "}" ;
variant      = IDENT [ "(" type { "," type } [ "," ] ")" ] ;
type_decl    = "type" IDENT [ gen_params ] "=" [ "distinct" ] type ;
cap_decl     = [ "par" ] "cap" IDENT "{" { { attr } [ "mut" ] fn_sig } "}" ;
capset_decl  = "capset" IDENT "=" path { "," path } ;
const_decl   = "const" IDENT ":" type "=" expr ;
test_decl    = "test" STRING block ;
overlay_decl = "overlay" ( "c" | "cpp" ) STRING "{" { overlay_item } "}" ;
overlay_item = ( "fn" | "struct" | "enum" | "const" | "dispatch" ) IDENT { overlay_tok } ";" ;
overlay_tok  = "{" { overlay_tok } "}" | (* any token except ";" and "}" *) ;

(* Strict LL(1) type grammar; effectful returned fn_type must be parenthesized in ret_type *)
type         = "view" [ "(" IDENT ")" ] [ "mut" ]
               ( "[" type "]" | path [ "[" type_arg { "," type_arg } [ "," ] "]" ] )
             | "[" type [ ";" expr ] "]"
             | "(" [ type { "," type } [ "," ] ] ")"
             | fn_type
             | path [ "[" type_arg { "," type_arg } [ "," ] "]" ] ;
ret_type     = type ;   (* unparenthesized fn_type in ret_type may not have needs/fails *)
type_arg     = LITERAL | "true" | "false" | "{" expr "}" | type ;
fn_type      = { attr }
               ( "fn" [ "mut" ] | "par" "fn" [ "once" ] | "own" "fn" [ "mut" | "once" ] )
               "(" [ fn_param_type { "," fn_param_type } [ "," ] ] ")"
               [ "->" ret_type ] [ needs_clause ] [ fails_clause ] ;
fn_param_type= [ "in" | "inout" | "move" ] type ;
path         = IDENT { "." IDENT } ;

block        = "{" { stmt } "}" ;           (* last bare expr_stmt without '=' is tail value *)
stmt         = let_stmt | var_stmt | defer_stmt | with_stmt | scope_stmt
             | weak_stmt | for_stmt | return_stmt | break_stmt
             | continue_stmt | expr_stmt ;
let_stmt     = "let" pattern [ ":" type ] "=" expr ;
var_stmt     = "var" IDENT [ ":" type ] "=" expr ;
defer_stmt   = ( "defer" | "errdefer" ) expr ;
with_stmt    = "with" cap_bind { "," cap_bind } block ;
cap_bind     = path "=" [ "inout" ] expr ;
scope_stmt   = "scope" "|" IDENT "|" block ;
weak_stmt    = "weak_section" "(" expr ")" block "upgrade" "|" "inout" IDENT "|" block ;
for_stmt     = [ "independent" ] "for" [ "inout" ] pattern "in" expr block ;
return_stmt  = "return" [ expr ] ;
break_stmt   = "break" [ "@" IDENT ] [ expr ] ;
continue_stmt= "continue" [ "@" IDENT ] ;
expr_stmt    = expr [ "=" expr ] ;

expr         = lambda_expr | fail_expr | catch_expr ;
fail_expr    = "fail" expr ;
catch_expr   = coalesce_expr [ "catch" "|" ( IDENT | "_" ) [ "," ( IDENT | "_" ) ] "|" expr ] ;
coalesce_expr= bin_expr { "??" bin_expr } ;
bin_expr     = unary_expr { bin_op unary_expr } ; (* parsed per precedence levels 3..8 *)
unary_expr   = ( "-" | "!" | "~" ) unary_expr | "move" postfix | postfix ;
lambda_expr  = [ "par" | "own" ] "|" [ lparam { "," lparam } [ "," ] ] "|"
               ( "->" ret_type [ needs_clause ] [ fails_clause ] block
               | needs_clause [ fails_clause ] block
               | fails_clause block
               | expr ) ;
lparam       = "_" | [ "in" | "inout" | "move" ] IDENT [ ":" type ] ;
primary      = LITERAL | "true" | "false" | "." IDENT | IDENT | block
             | if_expr | match_expr | loop_expr | trust_expr
             | "(" [ expr { "," expr } [ "," ] ] ")"
             | "[" [ expr { "," expr } [ "," ] ] "]" ;
postfix      = primary { "." IDENT | "." INT_LITERAL
                       | "." "[" type_arg { "," type_arg } [ "," ] "]"
                       | "." "{" [ struct_fields ] "}"
                       | "[" expr "]"
                       | "(" [ call_arg { "," call_arg } [ "," ] ] ")"
                       | "?" } ;
struct_fields= ".." "zeroed"
             | field_init { "," field_init } [ "," [ ".." "zeroed" ] ] ;
field_init   = IDENT ":" expr ;
call_arg     = [ "in" | "inout" ] expr ;     (* `move x` parses as unary_expr *)
if_expr      = "if" expr block [ "else" ( if_expr | block ) ] ;
loop_expr    = "loop" [ "@" IDENT ] block ;
match_expr   = "match" expr "{" { pattern [ "if" expr ] "=>"
               ( block [ "," ] | expr_no_block ( "," | &"}" ) ) } "}" ;
               (* expr_no_block = expr whose leading primary excludes block *)
trust_expr   = "trust" "(" STRING ")" block ;
pattern      = "_" | [ "-" ] LITERAL | "true" | "false"
             | "." IDENT [ "(" [ pattern { "," pattern } [ "," ] ] ")" ]
             | path [ "(" [ pattern { "," pattern } [ "," ] ] ")" ]
             | "(" [ pattern { "," pattern } [ "," ] ] ")" ;
```

---

## 2. Types, Strings, Math & Exact Layouts

- **Prelude:** `bool`, `u1`..`u64`, `i8`..`i64`, `u128`, `i128`, `usize`, `isize`, `f32`, `f64`, `le16`/`le32`/`le64`/`be16`/`be32`/`be64`, `Never`, `Option[T]` (`Some(v)`/`None`), `Str`, `String`, `TempStr`, `CStr`, `Vec[T]`, `TempVec[T]`, `FixedVec[T, N]`, `Table[T]`, `Id[T]`, `BumpArena`, `ErrorTrace`, `Atomic[T]`, `WeakLock[T]`, `vec[T, N]` (`u8x16`, `f32x2`, `f32x4`), `Alloc`, `Scratch`, `Tasks`, `Threads`, `Blocking`, `Clock`, `Rng`, `Ffi`.
- **Uniform call syntax (zero value dot-methods):** `.` is strictly field access (`p.x`), tuple indexing (`pair.0`), module/type qualification (`vk.acquire_next`, `TempVec.push`, `vec.bitmask`), or `.Variant` enum inference. Struct literals use `Type.{ field: val }`. `..zeroed` is valid ONLY when every omitted field satisfies **`ZeroValid`**: `BitValid` (including open `extern(c) enum`), `bool`, `Id[T]` (`NULL`), `Option[T]` (`None` is **always** all-zero bytes by layout invariant), C nullable pointers inside `ffi_modules`, and structurally `[ZeroValid; N]`, tuples, and structs of `ZeroValid` fields (bans `linear`, owning `Affine`, closed Stria `enum`, and `view`). `distinct` wraps/unwraps via `OutputId.new(0)` / `OutputId.raw(id)`.
- **Strings & Formatting:** `Str` (`view [u8]`, valid UTF-8, may contain `\0`), `String` (`needs Alloc`), `TempStr` (`needs Scratch`), `CStr` (null-terminated; literals coerce at zero cost). Dynamic `Str -> CStr`: `cstr.with_cstr(s, |cs| { ... })` (256B stack buffer, spills via `Scratch`/`Alloc`, `fails InteriorNul`). Built-in formatting (`fmt.to(inout buf, "fps={fps} dt={dt:.2}")`, `TempStr.fmt(...)`, `String.fmt(...)`) interpolates `{...}` ONLY in format literals (`{{`/`}}` escape).
- **Zero implicit casts & uniform math (all profiles):**
  - Explicit casts: `u64.from(x)` (lossless), `u32.try_from(x)` (`Option[u32]`), `u32.trunc(x)` (wrap), `f32.to_i32_sat(x)` (`NaN -> 0`), `bitcast.[U](x)` (`T: BitValid`, `U: BitValid`, equal size).
  - On scalar integers, `+`, `-`, `*`, unary `-` (`MIN`), `/` (`0` or `MIN / -1`), and `%` (`0` or `MIN % -1`) **trap on overflow / invalid division in ALL build profiles** (debug AND release; RVSDG range analysis elides proven-safe checks). Explicit wrap: `+%`, `-%`, `*%`. Explicit saturate: `+|`, `-|`.
  - **SIMD `vec[T, N]`:** Float `vec[f32/f64, N]` supports `+`, `-`, `*`, `/`, `vec * scalar`. Integer `vec[T, N]` **forbids** trapping `+`/`-`/`*`/unary `-` and requires explicit `+%`, `-%`, `*%`, `+|`, `-|` (matching hardware SIMD & `@kernel`).
  - Signed `>>` is arithmetic right shift; shift count masks mod width; `clz`/`ctz` return bit-width on `0`; `mul_wide(a, b) -> (lo, hi)`. `FP_CONTRACT OFF` everywhere; FMA uses `f32.fma(a, b, c)`.
- **Ownership & structural bounds:**
  1. **`Plain` (`Copy`):** Primitives, `bool`, `Id[T]`, `vec[T, N]`, `[Plain; N]`, and `@flat` structs/enums of `Plain` fields (bitwise copyable, trivially droppable).
  2. **`BitValid` (subset of `Plain`):** All bit patterns valid AND **zero implicit padding** (`size_of == sum(field sizes)`): `u8`/`u16`/`u32`/`u64`/`u128`/`i*`, `f32`/`f64`, endian ints, open `extern(c) enum`, `vec` of those, `[BitValid; N]`, and `@flat` zero-padding structs of `BitValid` (NEVER `bool`, closed Stria `enum`, unmasked `u1..u63`, or implicitly padded structs—add explicit `_pad: [u8; K]` fields). Required by `bitcast`, safe `extern(c) union`, `BlockLayout`, and raw IPC/UBO bytes.
  3. **`Affine` (default generic bound `T`):** Escaping (`!view`) AND `!linear` move-only owning types (`Vec`, `Table`, `String`, `Atomic[T]`, owning structs) with deterministic reverse-declaration drop. Deep copy requires `T.clone(x)`.
  4. **`linear` (opt-in must-consume):** Declared on `linear struct`/`linear enum` (NEVER repeated on `let`/`var`). Any user struct/enum with a `linear` field MUST be declared `linear`; `Option[T]` and tuples `(A, B)` inherit `linear` if any element is `linear`; `[T; N]` and affine containers (`Vec`, `Table`, `FixedVec`, `TempVec`, `Task`) require `T: Affine` (`!linear`, `!view`). Every CFG exit path must consume (`move`) the value; `if`/`match`/`loop` joins must agree; overwriting a live `linear` `var` is an error.
  5. **`ArenaSafe`:** `!NeedsDrop` + `!linear` + non-`view` (recursively).
- **Exact layouts & qualifiers:** `@flat` (bans raw pointers, OS/GPU handles, locks, heap containers—`Id[T]` allowed), `@zero_pad` (materializes explicit zeroed `_padN` fields so struct copies/SROA preserve zeros for `==`/hash), `@packed` (bit-exact `u1`..`u64` lowered to shift/mask, no `view` to bitfields), `@layout(std140 | std430)` / `@repr(C)`, `@align(N | cacheline)`, `@abi_hash`, `@cold`, `@opt(speed)`, `@thread_confined` (forces `!Send`, `!Share`, `!Plain`), `@no_drop_alloc` (signature-transitive on fns, `fn_type`, and `cap` methods; lambdas infer it; may only drop `!HeapDrop` types—note `own fn*` is `HeapDrop`—and call `@no_drop_alloc` fns/closures/caps; built-in `Clock`/`Rng` methods are `@no_drop_alloc`).

---

## 3. Ownership, Parameter Modes & Airtight Non-Escaping `view`

- **Three parameter modes (mandatory call-site visibility, zero hidden mutation):**
  - `in x: T` *(default; optional `in` at call site)*: shared immutable borrow. Transitively freezes `view mut [T]` to read-only `view [T]`.
  - `inout x: T`: exclusive mutable borrow; requires a `var` or `inout` place; call site MUST write `inout x`. Moving out of an `inout` path is forbidden—use compiler intrinsics `core.swap(inout a, inout b)` or `core.replace(inout a, move v)`.
  - `move x: T`: transfers ownership. Place expressions MUST write `move x` (which is a unary expr, valid in calls, tuples `(move a, move b)`, struct literals, and returns); rvalues (literals, `Type.{...}`, lambdas, function returns) satisfy `move` directly.
- **Path-based Law of Exclusivity (CFG backward liveness):** A path (`a.b`, `t.col.pos`) has **N `in` borrows** OR **1 `inout` borrow** across its live CFG region (including loop back-edges). Disjoint static projections are independent. Closures capture **minimal projected paths** (`surfaces.col.pos`). Dynamic indexing (`xs[i]`) aliases `xs[*]`; use `slice.split_at_mut` or `Table.with_pair_mut`.
- **Airtight `view` rules (zero `'a` lifetimes):**
  - Non-escaping types: `view [T]`, `view mut [T]` (affine + non-escaping), `view struct`, `TempVec[T]`, `TempStr`, `TopoView[T]`, `ErrorTrace`, `ScopeHandle`, `Task[T]`. Built-in `Option[T]` and tuples `(A, B)` inherit `view`-ness; user generics `T` default to `!view`.
  - Cannot live in owning structs/containers/globals, `fails` error types, `own` closures, or `Channel`/`Thread.spawn`.
  - **Origin sets:** Returned `view` borrows from all `in`/`inout` params by default; narrow by param name (`-> view(buf) [u8]`). **`inout` `view` params** (and `view` fields in `inout view struct`s) are **origin-invariant**: `dst = rhs` is valid iff `origin(rhs) ⊆ origin(dst)`. Assigning `v = rhs` (or `core.replace`) to any `var` requires every origin in `origin(rhs)` to strictly outlive `v`'s declaration scope. `core.swap(inout a, inout b)` on `view` requires mutual origin compatibility (`origin(a) == origin(b)` for `inout` params).
  - **`match` guards:** Pattern bindings inside `match` guards (`if expr`) are strictly **`in`-borrowed**; ownership transfer occurs only once the guard succeeds and control enters the arm body.
- **`defer` / `errdefer`:** Run strictly LIFO on scope/error exit. Statically forbid `return`, `fail`, `?`, and escaping `break`/`continue` inside `defer`/`errdefer`. Checked at **every exit edge** where they can run: every `move`d binding must be statically live on that edge, and every `in`/`inout` binding unmoved and unborrowed.

---

## 4. First-Class `table` (SoA), `Id[T]` & Safe Zero-Check Traversal

```stria
table Surface {
    pos: vec[f32, 2], vel: vec[f32, 2], size: vec[f32, 2],
    alpha: f32, tex_id: u32, dirty: bool,
    cold title: String,
}
```

- **Layout:** 64-byte aligned dense hot columns + separate `cold` slab, 64-bit `Plain` `Id[T]` (`slot: u32, gen: u32`, `Id.[T].NULL` has `gen == 0`, slot retired at `gen == u32.MAX`), O(1) swap-remove, `reorder` preserving `Id[T]`, monotonic `epoch: u64`, unique `table_uid: u64`.
- **Borrow paths:** Accessing `surfaces.col.<f>` takes `in surfaces.#meta`. Structural ops (`Table.insert`, `Table.remove`, `Table.reorder`, `Table.reserve`) require `inout surfaces` (`inout surfaces.#meta`).
- **Built-in variadic column intrinsics:** `Table.each` and `Table.par_each` are compiler built-ins taking N column projections (`in t.col.a`, `inout t.col.b`, ...) that statically require **all columns to share the same root table binding `t`**, followed by a final lambda argument (`fn mut` for `each`; `par fn` for `par_each`). Standard ops: `Table.insert(inout t, move row) -> Id[T]`, `Table.remove(inout t, id) -> Option[T]`, `Table.get(t, id) -> Option[view Row]`, `Table.len(t) -> usize`.
- **Safe zero-check topology (`Topology[T]`):** Opaque stdlib type stamped with `(table_uid, epoch)` whose builder validates strict forest invariants (every index `< len`, acyclic, `parent != child`, every node visited at most once). Unified built-in `Table.walk_topology(topo, in t.col.a, inout t.col.b, |...| { ... })?` verifies `t.table_uid == topo.table_uid and t.epoch == topo.epoch` once AND enforces same-table columns—zero unchecked `RowIdx` ever exposed.
- **Deferred mutation & `BlockLayout`:** `TableCmd[T]` (`T: ArenaSafe`) batches `spawn`/`despawn` in `Scratch` (`TableCmd.apply(move cmds, inout t)`). `BlockLayout` carves aligned `BitValid` slices from 1 allocation via a monotonic `split_mut` cursor.

---

## 5. Capabilities (`needs` / `with`), Errors (`fails`), Arenas & Concurrency

- **Capabilities (`needs` / `with`):** Every `fn` declares `needs Cap1, Cap2` (or `capset` alias).
  - **Built-in `Share` caps:** `Alloc`, `Tasks`, `Threads`, `Blocking`, `Clock`, `Ffi` (gates raw C/C++ calls inside `ffi_modules`, discharged by `trust("...")` inside safe wrappers). **`!Share` caps:** `Scratch`, `Rng`.
  - **User `cap` handlers & re-entrancy safety:** Methods in `cap` are `fn` (immutable captures) by default; `par cap` (`Share`, usable in `par` closures) requires `par fn`; `mut fn` inside `!Share` caps takes an exclusive `inout` borrow of the capability. Any closure using a `!Share` cap or any `cap` with `mut fn` (directly or via a `needs Cap` callee) captures `inout Cap` (forcing it to `fn mut`/`once`, NEVER `fn`, and pinning `inout Cap` across its live range); calling any `needs Cap` function for such a cap borrows `inout Cap` at the call site. Bound via `with log.Log = log.Log.{ write: my_write } { ... }`.
- **Errors (`fails`) & Error Return Traces:** All `fails` error types must satisfy `Affine` (`!view + !linear`). `fails Err1 | Err2` compiles to a zero-cost tagged return union (`?` auto-widens `fails A` into `fails A | B`; `catch |e, trace|` handles inline; `match e` matches error types exhaustively). Traps jump to a `@cold` handler printing `.stria` stack traces and aborting. In `debug`/`test` (and `--error-traces`), `fail` and `?` error branches push a per-TU **`const StriaLoc*`** (survives C23, inlining, and incremental builds) onto a stacked TLS watermark buffer (never overwritten by nested `catch`/`errdefer`/C trampolines; `[Loc; 16]` copied on `Task` error return). `ErrorTrace` is a `view` type (zero-sized no-op in `release`, always typechecks).
- **Three memory tiers:**
  1. *Zero-Alloc (no `needs`):* `FixedVec`, `StaticPool`, slices. Proves zero allocation; hard-RT audio entrypoints add `@no_drop_alloc` to ban `free()` transitively.
  2. *Scoped Scratch (`needs Scratch`):* `TempVec`, `TempStr` (`view`, `T: ArenaSafe`). Every `needs Scratch` param and `with Scratch = inout arena` gets a unique static region ID `R_k`. All `TempVec`/`TempStr` constructors (even `.empty()`) require `needs Scratch`. Every `inout` op requiring `needs Scratch` (e.g., `TempVec.push`) statically requires **`region(arg) == active_Scratch_region`** (which also freezes outer `Scratch`-backed bindings across nested `with Scratch` and callee-supplied `needs Scratch` closures). Inner `R_k` cannot escape via `return`, block value, or outer `var`.
  3. *Heap (`needs Alloc`):* `Alloc` is sealed to owning `AllocHandle` values (never borrowing closures). `Vec`, `Table`, `String` store `alloc_id: u32` in the container header (`0` = immortal default allocator with zero atomic ops; `u32.MAX` = `UNBOUND` for empty `cap == 0`). On first allocation (`cap: 0 -> N`) under a custom `AllocHandle`, the container atomically retains `live_allocs` in the allocator slot registry and releases it on drop (backend destroyed only when `handle_rc == 0 and live_allocs == 0`); `realloc` always uses `container.alloc_id`.
- **Structured concurrency & interior mutability (zero `async`/`await`):**
  - `scope |s| { ... }` (`needs Tasks`): `ScopeHandle` `s` is **lexically confined to its defining `scope |s|` block** (cannot be passed to functions, returned, or captured by closures). `Scope.spawn(inout s, par || { ... })` takes `move f: par fn once(...)` (`!linear` return), may ONLY capture bindings strictly **outer** to *that* `scope |s|` block, and pins all captured `in`/`inout` borrows until `scope |s|` exits. `in` captures/columns require `Share`; `inout`/`move` captures/columns and returns require `Send`. `scope` waits unconditionally for all children on **every exit edge** (normal, `return`, `break`, `continue`, `?`, `fail`, trap). `Blocking` is withheld from `Tasks` workers.
  - `independent for`: enforces `par fn` capture rules (`Share` `in` captures & `Share` caps ONLY—zero `inout`/`move` outer captures, no `Scratch`, no `Ffi`), `Send` elements for `for inout x in slice` (disjoint slices/arrays/ranges only), and forbids `break`, `return`, `fail`, `?` in the body (`continue` allowed).
  - `WeakLock[T]`: `Send + Share` iff `T: Send + !view`, non-reentrant, unlocks on all exit edges; `weak_section(wlock) { ... } upgrade |inout data| { ... }` hides `T` from the unlocked fast path.
  - `Atomic[T]`: `Affine` (`!Plain`), `Send + Share`, lock-free scalars only (`bool`, `u8..u64`, `i8..i64`, `usize`, `isize`). All ops (`load`, `store`, `fetch_add`, `swap`, `compare_exchange`) take **`in a: Atomic[T]`** with mandatory explicit ordering (`.relaxed`, `.acquire`, `.release`, `.acq_rel`, `.seq_cst`). Types containing `Atomic`/`WeakLock`/`Channel` are `InteriorMut` (C codegen always passes `in` params by pointer and never emits `const`/read-only `restrict` on them).
  - Dedicated threads (`needs Threads`): `Thread.spawn(own || needs ... { ... })` takes `own fn once(...)` (`Send`, non-`view`, `!linear` captures). RT channels require `T: Plain + Send`.
  - **Deterministic testing:** `with Clock = sim.clock(0), Rng = sim.rng(42), Tasks = sim.det_pool(7) { ... }`.

---

## 6. Closure Lattice, Generics, `const` Eval, `@kernel` Shaders & Target Models

- **Complete closure/function lattice (prevents aliasing UAF, double-free & data races):**
  - **`linear` captures are forbidden in ALL closure types.** Multi-call closures (`fn`, `fn mut`, `par fn`, `own fn`, `own fn mut`) **cannot `move` out of captures**. Only `once` closures (`par fn once`, `own fn once`, consumed via `move`) may `move` out of captures.
  - `fn(...)`: non-escaping, immutable captures only (cannot use `!Share` or `mut fn` caps), `in`-callable, auto-captures lexical `Share` `needs`. (`fn <: fn mut`).
  - `fn mut(...)`: non-escaping, affine, allows `inout` captures (and `!Share`/`mut fn` caps), callable ONLY via `inout f` (or consumed inline).
  - `par fn(...)`: non-escaping, `Share`, **`Share` `in` captures & `Share` caps ONLY** (zero `inout`/`move` captures), concurrently `in`-callable (`Table.par_each`). (`par fn <: par fn once`).
  - `par fn once(...)`: non-escaping, affine, single-shot (`move`-callable, `Scope.spawn`), `Share` `in` + `Send` disjoint `inout` + `Send` `move`.
  - `own fn(...)` / `own fn mut(...)` / `own fn once(...)`: escaping, owned `!linear` captures only (`HeapDrop`), declares caller-provided `needs` explicitly (`own fn`: read-only captures, `Share` iff captures `Share`; `own fn mut`: `inout`-callable, mutable captures; `own fn once`: `move`-callable once, `Thread.spawn`).
- **Generics & pure `const` eval:** Definition-checked `[T, const N: usize, err E = Never]` (default `T: Affine` = `!view + !linear`; bounds `Plain`, `BitValid`, `ZeroValid`, `ArenaSafe`, `Send`, `Share`, `Flat`). Auto `==`/`hash` on `@flat @zero_pad`. Pure terminating `const` handles `size_of.[T]()`, `align_of.[T]()`, `offset_of.[T, field]()`, `static_assert(cond)`, and LUTs.
- **`@kernel` GPU Compute Shaders (v0: barrier-free, dual CPU + SPIR-V):**
  - Profiles: `@kernel(wg = (64, 1, 1), fp = .exact)` emits `NoContraction`, `SignedZeroInfNanPreserve 32`, `RoundingModeRTE 32`, and `DenormFlushToZero 32` (requires Vulkan 1.2 `shaderDenormFlushToZeroFloat32`; `dispatch_cpu` saves/restores MXCSR/FPCR), guaranteeing bit-exact `+`, `-`, `*`, `fma`, `NMin`/`NMax`, and integer/bit ops on non-subnormal inputs, with Vulkan-spec `/` (`<=2.5 ULP`) and `sqrt` (`<=3 ULP`, optional `div_exact`/`sqrt_exact`); or `fp = .fast_gpu` (ULP tests).
  - Integer ops in `@kernel` forbid trapping `+`/`-`/`*`/`/`/`%` (use `+%`/`+|`/`div_or`/`rem_or`). GPU buffer/push types must be `ZeroValid` GPU-legal types (`@layout(std430)` for storage slices; bans `bool`, `usize`, and closed Stria `enum`s; OOB read returns `zeroed`, OOB write is no-op; `std140` non-16B arrays cannot be sliced).
  - Invocation & reflection: `Kernel.dispatch_cpu(my_k, (gx, gy, gz), args...)` (deterministic single-threaded CPU execution—zero data races on shared `inout` slices), `Kernel.spirv(my_k) -> view [u32]`, compiler-generated `@flat @layout(std430)` `Kernel.Push[my_k]` (`<= 128B` default check, overrideable via `gpu.limit(.max_push)`), auto `set=0, binding=0..N` for storage slices. `--gpu-guard` loop watchdog exits only at workgroup-uniform points.
- **3-Tier Target Models:** `target.has(.avx2)` / `gpu.limit(.max_wg)` fold to constants in `native`/`baseline`, init-filled struct in `dynamic`.

---

## 7. C & C++ FFI Boundary & `stria.toml` Manifest

```toml
[package]
name = "compositor"
target_model = "baseline"            # "native" | "baseline" | "dynamic"
ffi_modules = ["sys/vulkan", "sys/wayland", "sys/sdl3"]
allow_ffi_deps = ["vk", "wl"]        # explicit root authorization for FFI in external deps

[dependencies]                       # pinned in deterministic stria.lock (SHA-256); --offline / --override supported
math = { path = "../stria-math" }
vk   = { git = "https://github.com/phosphorworks/stria-vk", rev = "a1b2c3d", sha256 = "..." }

[[dep_rules]]                        # transitive layered architectural firewall (incl. external deps)
from = ["core/**"]
forbid_transitive = ["ui/**", "sys/**"]

[[c_headers]]
module = "sys/vulkan"
header = "vulkan/vulkan.h"
pkg_config = ["vulkan"]
defines = ["VK_USE_PLATFORM_WAYLAND_KHR=1"]

[[c_sources]]                        # vendored C libs compiled directly into Stria's build graph
module = "sys/xxhash"
files = ["third_party/xxhash/xxhash.c"]
include_dirs = ["third_party/xxhash"]

[[cpp_headers]]                      # optional cached C++20 bridge TU (Phase 1.5)
module = "sys/luau"
header = "PhosphorScripting/LuauEngine.h"
std = "c++20"
link_libs = ["PhosphorScripting"]

[test]
no_tests = "error"
truncate_diff = 4096
```

- **Packages & Quarantine:** External Stria dependencies resolve to a single version per package in `stria.lock` (MVS / conflict error on incompatible majors) and import by declared alias (`import vk/swapchain`). Only `ffi_modules` may use `cimport`/`cppimport`, `overlay c`/`overlay cpp`, or `trust("...") { ... }` (which discharges `Ffi`), and external packages with `ffi_modules` require explicit `allow_ffi_deps` in the root `stria.toml` (`stria query deps` / `stria query audit-ffi`).
- **`overlay c`:** Supports `in`, `inout`, `out` (lifted to return), `nullable`, `slice(len)`, `mut_slice(len)`, `two_call_slice` (truncates to call-2 count; optional `retry_on = VK_INCOMPLETE`), `cstr`, `retains(owner)`, `owns`/`releases`, `error(...)`, `bitflags`, `vulkan_struct(sType, extends: Base)`, `callback(fn, ud, mode)`, and **`dispatch` tables** (fails load with `MissingSymbol` on NULL required `PFN_vk*`; optional extensions load into `Option[ExtDispatch]`). Cached C bridge TUs wrap Wayland `static inline` protocol helpers & macro constants.
- **Vulkan & Wayland:** Compiler/overlay intrinsics `vk.chain_in` (shallow-copies **all** chained structs on stack), `vk.chain_inout` (exclusive `inout`, typed `.pNext` writes + `defer` unlink), and `vk.chain_scope` (copies base slice + attached extensions into scope-owned storage—never points to loop-local stack vars). Intrusive C nodes (`wl_listener`, which has no `void* userdata`) live in an RC-backed fixed-address `CNodePool[T]` (same `pool_rc == 0 and live_nodes == 0` lifecycle as `AllocHandle`), referenced by an **owning `Affine` `ListenerGuard`** (storable in `Table`/`Vec`!) whose `drop` calls `wl_list_remove` and frees the node slot. (`linear` stays strictly for stack-scoped frame/command tokens like `SwapchainImage`/`CmdBuf`.) Direct `Id -> void*` packing requires `static_assert(size_of.[usize]() == 8)`.
- **C edge cases:** Non-escaping callback `fails E` stashes error+trace in stack trampoline (short-circuits on re-entry if `has_err`; single-threaded C sync only), and `fn mut` C callback trampolines carry a 1-byte `in_call: bool` flag trapping on recursive re-entry. `retains(owner)` rejects `view`. `extern(c) union` reads are safe iff all fields are `BitValid`. `extern(c) enum` is open (`_ =>` required). Packed C fields copy by value. Variadics wrap into fixed-arity overlay fns. No `longjmp` across Stria frames.
- **`cppimport` / `overlay cpp`:** By-value C++ struct import allowed ONLY for `std::is_trivially_copyable_v && std::is_standard_layout_v` with Stria-safe fields (+ bridge `static_assert(sizeof/alignof/offsetof)`); all other C++ classes are heap-boxed behind opaque `void*` (`try { delete p; } catch (...) { trap }`) with non-owning `view CppType`/`view mut CppType` for C++ `const T&`/`T&` returns. `std::string_view` maps to `view [u8]` by default (`Str` only via explicit `utf8` validation); `std::span` decomposes to `(ptr, len)`. C++ methods default to `inout` + `@thread_confined` unless certified `pure_const`/`send_safe`; overloaded C++ methods require explicit aliases in `overlay cpp`; `try/catch` maps to fixed-size `Plain` `CppError` (`code: i32, msg: [u8; 256], len: u16`—zero `Alloc`).

---

## 8. Anti-Prior Steering Table (LLM Cheat Sheet)

| If you reach for (Rust / C++ / Zig)... | Write in Stria instead |
| --- | --- |
| `&x`, `&mut x`, `'a` lifetime params | `x`, `inout x`, `view [T]`, `view(param) [T]` |
| `x.push(v)` / `gpu.begin()` dot-methods | `TempVec.push(inout x, v)` / `vk.begin(inout gpu)` |
| `foo(a) \|x\| { ... }` trailing lambda | `foo(a, \|x\| { ... })` |
| `Foo { a: 1 }` / `bitcast[u32](x)` | `Foo.{ a: 1 }` / `bitcast.[u32](x)` |
| `spawn(move \|\| ...)` | `Thread.spawn(own \|\| ...)` |
| `a.load()` / `Atomic.fetch_add(inout a, ...)` | `Atomic.load(a, .acquire)` / `Atomic.fetch_add(a, 1, .acq_rel)` |
| `a & b == c` / `x as u32` | `(a & b) == c`, `u32.try_from(x)` / `u32.trunc(x)` |
| `while c { ... }` / `a ? b : c` | `loop { if !c { break } ... }` or `for x in 0..n`; `if a { b } else { c }` |
| `async fn` / `Arc<Mutex<T>>` / `unsafe` | `scope \|s\|`, `Table.par_each`, `SpscRing`, `ffi_modules` wrapper |
| Unsure of C/C++ types or error cause | `stria query c`/`cpp` · `stria check --json` · `stria query cap-trace` |

---

## 9. Complete Verified Example (Compositor Frame Step)

```stria
module compositor/frame

import sys/vulkan as vk

pub type OutputId = distinct u32

@flat @zero_pad @layout(std430)
pub struct QuadPush {
    x: f32, y: f32, w: f32, h: f32,
    alpha: f32,
    tex_id: u32,
}

pub table Surface {
    pos: vec[f32, 2], vel: vec[f32, 2], size: vec[f32, 2],
    alpha: f32, tex_id: u32, dirty: bool,
    cold title: String,
}

pub fn render_frame(
    inout surfaces: Table[Surface],
    inout gpu:      vk.Device,
    inout arena:    BumpArena,
    out_id:         OutputId,
    dt:             f32,
) needs Tasks, Clock fails vk.Error | vk.SwapchainLost {
    let t0 = Clock.now_ns()

    // Disjoint columns mutated in parallel — `Scope.spawn` takes `par fn once`
    // and pins captured borrows until `scope` exits; `Table.par_each` takes `par fn`
    scope |s| {
        let t1 = Scope.spawn(inout s, par || {
            Table.par_each(inout surfaces.col.pos, in surfaces.col.vel, par |_, inout p, v| {
                p = p + (v * dt)
            })
        })
        let t2 = Scope.spawn(inout s, par || {
            Table.par_each(inout surfaces.col.alpha, in surfaces.col.dirty, par |_, inout a, d| {
                if d { a = f32.min(a + (dt * 4.0), 1.0) }
            })
        })
        Task.join(move t1)
        Task.join(move t2)
    }

    // Inner block scopes `errdefer`s so `submit_and_present` never double-consumes on `?`
    let (img, cmd) = {
        let img = vk.acquire_next(inout gpu, out_id)?
        errdefer vk.discard_image(inout gpu, move img)

        var cmd = vk.begin_cmd(inout gpu)?
        errdefer vk.abort_cmd(inout gpu, move cmd)

        with Scratch = inout arena {
            var quads = TempVec.[QuadPush].with_capacity(Table.len(surfaces))
            Table.each(
                in surfaces.col.pos, in surfaces.col.size,
                in surfaces.col.alpha, in surfaces.col.tex_id,
                |_, p, sz, a, tex| {
                    if a > 0.001 {
                        TempVec.push(inout quads, QuadPush.{
                            x: p.x, y: p.y, w: sz.x, h: sz.y, alpha: a, tex_id: tex,
                        })
                    }
                },
            )
            vk.record_quads(inout cmd, in img, TempVec.as_slice(quads))
        } // `arena` resets in O(1); `quads` cannot escape

        (move img, move cmd)
    }

    // `errdefer`s are out of scope; `submit_and_present` owns & consumes `cmd` and `img`
    vk.submit_and_present(inout gpu, move cmd, move img)?
    let _elapsed = Clock.now_ns() - t0
}
```
