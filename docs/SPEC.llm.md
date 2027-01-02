<!-- SPDX-FileCopyrightText: 2026 Phosphor Works Team -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Stria v0.4 language specification

This page defines the complete Stria v0.4 syntax, type system, ownership rules, concurrency rules, FFI boundary and
manifest schema for compiler implementers and coding agents. The compiler implements lexing, SoA AST construction,
strict LL(2) parsing, semantic and ownership checking, static monomorphized traits and `impl` blocks, C11 and C++23
bridge emission, JSON diagnostics and compiler queries. Features not listed here (macros, value dot-methods, `&mut`,
`'a` lifetimes, `async`/`await`, implicit casts, overloading and `null`) do not exist.

## 1. Lexical rules, strict LL(2) grammar and precedence

- Each UTF-8 `.stria` file defines one module with `/` paths (`sys/vulkan`). Imports are acyclic with no headers, no preprocessor and no `*` globs. Comments use `//`.
- Reserved keywords: `module`, `import`, `cimport`, `cppimport`, `as`, `pub`, `fn`, `struct`, `table`, `enum`, `type`, `distinct`, `trait`, `impl`, `cap`, `capset`, `const`, `test`, `overlay`, `view`, `linear`, `cold`, `in`, `inout`, `move`, `mut`, `par`, `own`, `once`, `err`, `needs`, `fails`, `requires`, `ensures`, `let`, `var`, `if`, `else`, `match`, `for`, `independent`, `loop`, `break`, `continue`, `return`, `fail`, `defer`, `errdefer`, `with`, `scope`, `weak_section`, `trust`, `catch`, `and`, `or`, `true`, `false`, `zeroed`. Contextual keywords: `Self` inside `trait` and `impl` blocks, `c`, `cpp`, `dispatch` in `overlay`, and `upgrade` in `weak_section`.
- Adjacent `|` lexes as two `|` tokens, never `||`.
- A newline terminates a statement unless the previous line ends with an infix operator, `,`, `(`, `[` or `{`. A leading `|>` on the next line also continues the expression. The keywords `return`, `fail`, `break` and `continue` never cross a newline to their operand.
- Grouping uses `(T)` and `(e)`. A 1-tuple requires a trailing comma `(T,)` or `(e,)`. Unit is `()`.
- Untyped integer and float literals unify with the expected numeric type (default `i32` and `f64`). Suffixes include `42u32`, `1.0f32`, `0xFF`, `0b1010` and `1_000`. Byte literals like `'a'` have type `u8`. There is no `char` type. Strings are UTF-8.

Strict operator precedence from highest to lowest (families marked strict require `()` when mixed):

1. Postfix: `.field`, `.0`, `.[T]`, `.{...}`, `[i]`, `(args)`, `?`
2. Unary: `-`, `!`, `~`, `move`
3. Multiplicative: `*`, `/`, `%`, `*%`
4. Additive: `+`, `-`, `+%`, `-%`, `+|`, `-|`
5. Bitwise and shift (strict against 3, 4 and 8): `&`, `|`, `^`, `<<`, `>>`
6. Range (non-chaining): `..`, `..=`
7. Pipe (left-associative, strict against 3, 4, 5 and 6 on the right): `|>`
8. Comparison (non-chaining): `==`, `!=`, `<`, `<=`, `>`, `>=`
9. Logical (strict between `and` and `or`): `and`, `or`
10. Coalesce and catch (lowest, right-associative): `??`, then `catch`

```ebnf
file         = "module" mod_path { import_decl | top_decl } ;
mod_path     = IDENT { "/" IDENT } ;
import_decl  = "import" mod_path [ "as" IDENT ]
             | ( "cimport" | "cppimport" ) STRING "as" IDENT ;

top_decl     = { attr } [ "pub" ]
               ( fn_decl | struct_decl | table_decl | enum_decl | type_decl
               | trait_decl | impl_decl | cap_decl | capset_decl | const_decl
               | overlay_decl | test_decl ) ;
attr         = "@" IDENT [ "(" [ attr_arg { "," attr_arg } [ "," ] ] ")" ] ;
attr_arg     = [ IDENT "=" ] expr ;

fn_sig       = "fn" IDENT [ gen_params ] "(" [ param_list ] ")"
               [ "->" ret_type ] [ needs_clause ] [ fails_clause ] { contract } ;
fn_decl      = fn_sig block ;
gen_params   = "[" gen_param { "," gen_param } [ "," ] "]" ;
gen_param    = [ "err" | "linear" ] IDENT [ ":" bound { "+" bound } ] [ "=" type ]
             | "const" IDENT ":" type ;
bound        = path ;
param_list   = param { "," param } [ "," ] ;
param        = [ "in" | "inout" | "move" ] IDENT ":" type ;
needs_clause = "needs" ( ".." | path { "," ( path | ".." ) } ) ;
fails_clause = "fails" ( ".." | type { "|" ( type | ".." ) } ) ;
contract     = ( "requires" | "ensures" ) "(" expr ")" ;

struct_decl  = [ "view" | "linear" ] "struct" IDENT [ gen_params ] "{" [ field_list ] "}" ;
field_list   = field_decl { "," field_decl } [ "," ] ;
field_decl   = IDENT ":" type [ "=" expr ] ;
table_decl   = "table" IDENT "{" [ col_decl { "," col_decl } [ "," ] ] "}" ;
col_decl     = [ "cold" ] IDENT ":" type ;
enum_decl    = [ "linear" ] "enum" IDENT [ gen_params ] [ ":" IDENT ]
               "{" [ variant { "," variant } [ "," ] ] "}" ;
variant      = IDENT [ "(" type { "," type } [ "," ] ")" ] ;
type_decl    = "type" IDENT [ gen_params ] "=" ( "distinct" type | type { "|" type } ) ;
trait_decl   = "trait" IDENT "{" { { attr } [ "pub" ] fn_sig } "}" ;
impl_decl    = "impl" [ gen_params ] ( path "for" type | type )
               "{" { { attr } [ "pub" ] fn_decl } "}"
             | "impl" path "as" IDENT [ "(" [ param { "," param } [ "," ] ] ")" ] [ needs_clause ]
               "{" { { attr } [ "mut" | "par" ] fn_decl } "}" ;
cap_decl     = [ "par" ] "cap" IDENT "{" { { attr } [ "mut" ] fn_sig } "}" ;
capset_decl  = "capset" IDENT "=" path { "," path } ;
const_decl   = "const" IDENT ":" type "=" expr ;
test_decl    = "test" STRING block ;
overlay_decl = "overlay" ( "c" | "cpp" ) STRING "{" { overlay_item } "}" ;
overlay_item = ( "fn" | "struct" | "enum" | "const" | "dispatch" ) IDENT { overlay_tok } ";" ;
overlay_tok  = "{" { overlay_tok } "}" | (* any token except ";" and "}" *) ;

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
var_stmt     = { attr } "var" IDENT [ ":" type ] [ "=" expr ] ;
               (* unattributed `var` requires `= expr`. `@workgroup var` requires `: type` and forbids `= expr`. *)
defer_stmt   = ( "defer" | "errdefer" ) expr ;
with_stmt    = "with" cap_bind { "," cap_bind } block ;
cap_bind     = path "=" [ "inout" ] expr
             | path [ "(" [ call_arg { "," call_arg } [ "," ] ] ")" ] ;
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
bin_expr     = unary_expr { bin_op unary_expr } ; (* parsed per precedence levels 3..9 *)
unary_expr   = ( "-" | "!" | "~" ) unary_expr | "move" postfix | postfix ;
lambda_expr  = [ "par" | "own" ] "|" [ lparam { "," lparam } [ "," ] ] "|"
               ( "->" ret_type [ needs_clause ] [ fails_clause ] block
               | needs_clause [ fails_clause ] block
               | fails_clause block
               | expr ) ;
lparam       = "_" | [ "in" | "inout" | "move" ] IDENT [ ":" type ] ;
primary      = LITERAL | "true" | "false" | "." IDENT | IDENT | block
             | if_expr | match_expr | loop_expr | trust_expr | embed_expr
             | "(" [ expr { "," expr } [ "," ] ] ")"
             | "[" [ expr { "," expr } [ "," ] ] "]" ;
postfix      = primary { "." IDENT | "." INT_LITERAL
                       | "." "[" type_arg { "," type_arg } [ "," ] "]"
                       | "." "{" [ struct_fields ] "}"
                       | "[" expr "]"
                       | "(" [ call_arg { "," call_arg } [ "," ] ] ")"
                       | "?" } ;
struct_fields= ".." ( "zeroed" | expr ) [ "," ]
             | field_init { "," field_init } [ "," [ ".." ( "zeroed" | expr ) [ "," ] ] ] ;
field_init   = IDENT ":" expr ;
call_arg     = [ "in" | "inout" ] ( "_" | expr ) ; (* `_` is allowed once in a pipe RHS. `move x` parses as unary_expr *)
if_expr      = "if" expr block [ "else" ( if_expr | block ) ] ;
loop_expr    = "loop" [ "@" IDENT ] block ;
match_expr   = "match" expr "{" { pattern [ "if" expr ] "=>"
               ( block [ "," ] | expr_no_block ( "," | &"}" ) ) } "}" ;
               (* expr_no_block = expr whose leading primary excludes block *)
trust_expr   = "trust" "(" STRING ")" block ;
embed_expr   = ( "@embed_bytes" | "@embed_str" ) "(" STRING ")" ;
pattern      = pattern_atom { "|" pattern_atom } ;
pattern_atom = "_" | [ "-" ] LITERAL | "true" | "false"
             | "." IDENT [ "(" [ pattern { "," pattern } [ "," ] ] ")" ]
             | path "{" [ field_pat { "," field_pat } [ "," [ ".." ] ] | ".." ] "}"
             | path [ "(" [ pattern { "," pattern } [ "," ] ] ")" ]
             | "(" [ pattern { "," pattern } [ "," ] ] ")" ;
field_pat    = IDENT [ ":" pattern ] ;
```

## 2. Types, strings, arithmetic and layouts

- **Prelude:** `bool`, `u1`..`u64`, `i8`..`i64`, `u128`, `i128`, `usize`, `isize`, `f32`, `f64`, `u16_le`, `u32_le`, `u64_le`, `u16_be`, `u32_be`, `u64_be`, `i16_le`, `i32_le`, `i64_le`, `i16_be`, `i32_be`, `i64_be`, `Never`, `Option[T]` (`Some(v)`/`None`), `Str`, `String`, `TempStr`, `CStr`, `Vec[T]`, `TempVec[T]`, `FixedVec[T, N]`, `Table[T]`, `Id[T]`, `BumpArena`, `ErrorTrace`, `Atomic[T]`, `WeakLock[T]`, `vec[T, N]` (`u8x16`, `f32x2`, `f32x4`), `Alloc`, `Scratch`, `Tasks`, `Threads`, `Blocking`, `Clock`, `Rng`, `Ffi`.
- **Uniform call syntax:** Stria has no value dot-methods. Use `.` strictly for field access (`p.x`), tuple indexing (`pair.0`), qualification (`vk.acquire_next`, `TempVec.push`, `vec.bitmask`) or `.Variant` inference. Struct literals use `Type.{ field: val }`. `distinct` wraps and unwraps via `OutputId.new(0)` and `OutputId.raw(id)`.
- **`..zeroed`, field defaults, and functional struct update (`..base`):** `..zeroed` is valid only when every omitted field satisfies `ZeroValid`. `ZeroValid` includes `BitValid` (including open `extern(c) enum`), `bool`, `Id[T]` (`NULL`), `Option[T]` (`None` is always all-zero bytes), C nullable pointers inside `ffi_modules` and arrays, tuples and structs of `ZeroValid` fields. It bans `linear`, owning `Affine`, closed Stria `enum` and `view`. Struct fields accept optional default expressions (`field: T = expr`) on non-`@union` structs. Omitting a defaulted field evaluates its default expression at the literal site and requires any capabilities that default uses. Struct and table-row literals accept `..base` to fill omitted fields from `base` (evaluating explicit fields before `base`). If the struct is `Plain`, `..base` copies `base` without consuming it. If the struct is affine, `..base` moves `base`, transfers omitted fields, drops overwritten affine fields, and rejects overriding `linear` fields. `@flat` structs derive field-by-field `==` and `!=` even without `@zero_pad`.
- **Strings and formatting:** `Str` is a valid UTF-8 `view [u8]` that may contain `\0`. `String` needs `Alloc`, and `TempStr` needs `Scratch`. `CStr` is null-terminated and literals coerce at zero cost. `cstr.with_cstr(s, |cs| { ... })` uses a 256-byte stack buffer, spills via `Scratch` or `Alloc` and fails with `InteriorNul`. Format calls (`fmt.to`, `TempStr.fmt`, `String.fmt`) interpolate `{...}` only in format literals (`{{` and `}}` escape).
- **Casts:** Explicit casts only: `u64.from(x)`, `u32.try_from(x)`, `u32.trunc(x)`, `f32.to_i32_sat(x)` (`NaN -> 0`) and `bitcast.[U](x)` (`T: BitValid`, `U: BitValid`, equal size).
- **Scalar arithmetic:** Integer `+`, `-`, `*`, unary `-` (`MIN`), `/` (`0` or `MIN / -1`) and `%` (`0` or `MIN % -1`) trap in all build profiles. Explicit wrap uses `+%`, `-%`, `*%`. Explicit saturate uses `+|`, `-|`. Signed `>>` is arithmetic right shift, shift count masks modulo bit-width, `clz`/`ctz` return bit-width on `0` and `mul_wide(a, b)` returns `(lo, hi)`. `FP_CONTRACT OFF` is default everywhere, and FMA uses `f32.fma(a, b, c)`.
- **SIMD arithmetic:** Float `vec[f32/f64, N]` supports `+`, `-`, `*`, `/` and `vec * scalar`. Integer `vec[T, N]` forbids trapping `+`, `-`, `*` and unary `-`, and requires `+%`, `-%`, `*%`, `+|` or `-|`. Integer SIMD vectors support `vec.shl`, `vec.shr`, `vec.rotl` and `vec.rotr` with uniform `count: u32` masked modulo lane width. Signed `vec.shr` is arithmetic and unsigned `vec.shr` is logical. Byte vectors (`u8x16`, `i8x16`, `vec[u8, 32]`, `vec[i8, 32]`) support `vec.shuffle(table, indices)` with `indices: vec[u8, N]`. Each lane selects `table[indices[i]]` when `indices[i] < N` and `0` otherwise.

| Ownership bound | Rule |
| --- | --- |
| `Plain` (`Copy`) | Primitives, `bool`, `Id[T]`, `vec[T, N]`, `[Plain; N]` and `@flat` structs/enums of `Plain` fields. Bitwise copyable and trivially droppable. |
| `BitValid` | Subset of `Plain` with all bit patterns valid and zero implicit padding (`size_of == sum(field sizes)`). Includes byte-sized ints, floats, endian ints, open `extern(c) enum`, `vec`, arrays and `@flat` zero-padding structs. Excludes `bool`, closed `enum` and unmasked `u1..u63`. |
| `Affine` | Default generic bound `T` (`!view` and `!linear`). Move-only owning types with deterministic reverse-declaration drop. Deep copy uses `T.clone(x)`. |
| `linear` | Opt-in must-consume types declared on `linear struct` or `linear enum`. `Option[T]` and tuples inherit `linear`. Arrays, affine containers, `Task`, `fails` and closures forbid `linear`. Every CFG exit path must consume the value. |
| `ArenaSafe` | `!NeedsDrop`, `!linear` and non-`view`, recursively. |

- **Layout attributes:** `@flat` bans raw pointers, OS/GPU handles, locks and heap containers (`Id[T]` allowed). `@zero_pad` materializes explicit zeroed `_padN` fields. `@packed` gives bit-exact `u1`..`u64` layout with no `view` to bitfields. Other attributes include `@layout(std140 | std430)`, `@repr(C)`, `@align(N | cacheline)`, `@abi_hash`, `@cold`, `@opt(speed)`, `@thread_confined` (`!Send`, `!Share`, `!Plain`) and `@no_drop_alloc`. `@no_drop_alloc` is signature-transitive on functions, `fn_type` and `cap` methods. `own fn*` is `HeapDrop`. `Clock` and `Rng` methods are `@no_drop_alloc`.

## 3. Ownership, parameter modes and non-escaping `view`

- **Parameter modes:** `in` (default, optional at call sites) is a shared immutable borrow that freezes `view mut [T]` to `view [T]`. `inout` is an exclusive mutable borrow on a `var` or `inout` place and requires `inout x` at call sites. Moving out of an `inout` path is forbidden, so use `core.swap` or `core.replace`. `move` transfers ownership as a unary expression (`move x` on places, implicit on rvalues).
- **Exclusivity:** Across CFG backward liveness (including loop back-edges), a path has either N `in` borrows or 1 `inout` borrow. Disjoint static projections are independent. Closures capture minimal projected paths (`surfaces.col.pos`). Dynamic indexing aliases `xs[*]`, so use `slice.split_at_mut` or `Table.with_pair_mut`.
- **Non-escaping `view`:** `view [T]`, `view mut [T]` (affine), `view struct`, `TempVec[T]`, `TempStr`, `TopoView[T]`, `ErrorTrace`, `ScopeHandle` and `Task[T]` cannot escape into owning structs, containers, globals, `fails` errors, `own` closures or channels. Built-in `Option[T]` and tuples inherit `view`-ness.
- **Origin sets:** A returned `view` borrows from all `in`/`inout` parameters unless narrowed by parameter name (`-> view(buf) [u8]`). Every `inout view` parameter is origin-invariant (`origin(rhs) <= origin(dst)`). Assigning `v = rhs` or calling `core.replace` requires every origin of `rhs` to outlive `v`'s scope. `core.swap` on `view` requires mutual origin compatibility.
- **Pipe operator (`|>`):** `lhs |> callee(a, b)` desugars to `callee(lhs, a, b)`. A bare or parenthesized callee (`lhs |> f`, `lhs |> mod.f`, `lhs |> f.[T]`, `lhs |> Type.method`, `lhs |> (make_fn(a))` or `lhs |> (|v| ...)`) calls `callee(lhs)`. A single `_` placeholder (`lhs |> f(a, _, b)`) places `lhs` in that slot. Multiple `_` placeholders or `inout _` are parse errors. Trailing `?` applies to the piped call (`lhs |> f(a)?` desugars to `f(lhs, a)?`). Piping never injects `inout` implicitly.
- **Richer pattern matching:** `match` supports arbitrarily nested enum, `Option`, tuple and struct destructuring (`Point { x, y: p }`, `Point { x, .. }`). It also supports top-level and nested or-patterns (`A | B`) and `if` guards (`pat if cond => body`). Every branch of an or-pattern must bind the exact same variable names with identical types. Pattern bindings inside `match` guards are `in`-borrowed only. Ownership transfers only after the guard returns `true`. Guarded arms are non-exhaustive and never cover a variant or value alone.
- **Explicit tail-call optimization (`@tailcall`):** Every recursive self-call inside a `@tailcall` function must sit in direct tail position. It forbids any surrounding operation, `?`, `catch`, `with`, `scope`, `weak_section`, closure boundary, or placement inside a `defer` or `errdefer` body. Tail arguments cannot borrow locals dropped before the jump. Both the C11 and native x86-64 backends lower `@tailcall` to an explicit O(1)-stack loop. The loop evaluates all new arguments into temporaries, runs lexical cleanups and jumps to function entry.
- **`defer` and `errdefer`:** Both run LIFO on exit and forbid `return`, `fail`, `?` and escaping `break` or `continue`. The checker validates every `defer` and `errdefer` at each exit edge where it can run.

## 4. First-class `table` (SoA), `Id[T]` and topology traversal

```stria
table Surface {
    pos: vec[f32, 2], vel: vec[f32, 2], size: vec[f32, 2],
    alpha: f32, tex_id: u32, dirty: bool,
    cold title: String,
}
```

- **Layout:** `Table[T]` stores 64-byte aligned hot columns and a separate `cold` slab. `Id[T]` is a 64-bit `Plain` handle (`slot: u32, gen: u32`, `Id.[T].NULL` has `gen == 0`, exhausted slots retire at `u32.MAX`). `Table[T]` tracks monotonic `epoch: u64` and unique `table_uid: u64`.
- **Borrow paths:** Projecting `t.col.<f>` borrows `in t.#meta`. Structural ops (`Table.insert`, `Table.remove`, `Table.reorder`, `Table.reserve`) require `inout t` (`inout t.#meta`).
- **Built-in column intrinsics:** `Table.each` and `Table.par_each` are variadic built-ins taking N column projections from the same root table binding plus a final lambda (`fn mut` for `each`, `par fn` for `par_each`). Standard ops: `Table.insert`, `Table.remove`, `Table.get`, `Table.len`.
- **Safe topology traversal:** Opaque `Topology[T]` stamps `(table_uid, epoch)` and validates strict forest invariants (all `< len`, acyclic, `parent != child`, unique visit). `Table.walk_topology(topo, in t.col.a, inout t.col.b, |...| { ... })?` verifies both identifiers once and traverses without exposing raw indices.
- **Deferred mutation and slabs:** `TableCmd[T]` (`T: ArenaSafe`) batches spawns and despawns in `Scratch`. `BlockLayout` carves aligned `BitValid` slices from one allocation through a monotonic `split_mut` cursor.

## 5. Capabilities, errors, arenas and concurrency

- **Capabilities:** Every `fn` lists `needs Cap1, Cap2` or a `capset` alias. `capset` declarations support nested and module-qualified aliases and reject cycles. Built-in `Share` caps are `Alloc`, `Tasks`, `Threads`, `Blocking`, `Clock` and `Ffi` (raw C/C++ capability discharged by `trust` inside `ffi_modules`). Built-in `!Share` caps are `Scratch` and `Rng`.
- **User capabilities and named handlers:** `cap` methods default to `fn`. `par cap` (`Share`) requires `par fn`. `mut fn` inside `!Share` caps borrows `inout Cap`. Any closure using a `!Share` or `mut fn` cap captures `inout Cap` and cannot be `fn`. Calling a `needs Cap` function for such a cap borrows `inout Cap`. Bind handlers inline with `with log.Log = log.Log.{ write: my_write } { ... }` or with a `const` handler (`pub const CONSOLE: Logger = Logger.{ log: console_log }`). Built-in record caps (`Clock`, `Rng`) also resolve as capability types for `const` and named handlers. Declare reusable named handlers with `impl Cap as Name(params...) [needs ...] { ... }` and bind them with `with Cap.Name(args...) { ... }`. Handler methods forbid `needs` clauses. Declare handler dependencies on the handler header so the checker validates them at each `with` site. Named handlers lower at compile time with zero heap allocation and zero vtables.
- **Errors and traces:** Every `fails` error type must satisfy `Affine` (`!view` and `!linear`). A non-`distinct` `type` alias can name an error union (`type AppErr = IoErr | ParseErr`), including nested and module-qualified error-set aliases with cycle detection. Error-set aliases flatten in `fails`, `?`, `catch` and exhaustive `match`. `?` widens `fails A` into `fails A | B`. `catch |e, trace|` handles errors inline, and `match e` matches exhaustively. Traps jump to a `@cold` handler printing `.stria` stack traces and aborting. Debug and test builds push per-TU `const StriaLoc*` pointers onto a stacked TLS watermark buffer on `fail` and `?` error edges. Worker tasks copy up to 16 locations on error return. `ErrorTrace` is a `view` type that becomes zero-sized in release builds.
- **Memory tiers:**
  1. Zero-alloc (no `needs`): `FixedVec`, `StaticPool` and slices. Hard-RT audio code adds `@no_drop_alloc` to ban `free()` transitively.
  2. Scoped `Scratch` (`needs Scratch`): `TempVec` and `TempStr` (`view`, `T: ArenaSafe`). Every `needs Scratch` parameter and `with Scratch = inout arena` gets a unique static region ID `R_k`. Every constructor requires `needs Scratch`, and every mutating `Scratch` op requires `region(arg) == active_Scratch_region`. Inner `R_k` cannot escape.
  3. Heap (`needs Alloc`): `with Alloc = custom_alloc { ... }` binds a mutable local or field whose type implements `std/mem.Allocator`. The binding pins `custom_alloc` exclusively (`E_SEMA_ALIAS_CONFLICT`) and provides `Alloc` inside the block. Compile-time region checks (`E_SEMA_ALLOC_ESCAPE`) reject escaping heap-owning values (`Vec`, `String`, `Table`, `BumpArena`, `WeakLock`, `Task`, `own fn*` or mutable views of them). The checker also rejects outer heap mutation, moving outer heap values inward, outer mutating closures, outer mutable capabilities and inner heap-owning allocator bindings. Plain non-heap values return freely. Concurrent constructs (`par`, `scope`, `Scope.spawn`, `Table.par_each`, `independent for`, `Tasks`, `Threads`) fail with `E_SEMA_ALLOC_CONCURRENT` inside `with Alloc`. The runtime suspends the active allocator hook inside allocator callbacks, drops block-local owning values before restoring the previous hook and traps on `AllocError.OutOfMemory`.
- **Structured concurrency:**
  - `scope |s| { ... }` (`needs Tasks`): `ScopeHandle` `s` is lexically confined to its defining `scope` block. `Scope.spawn(inout s, par || { ... })` takes `move f: par fn once(...)`, captures only bindings strictly outer to that `scope` block and pins captured borrows until `scope` exit. `in` captures require `Share`, and `inout`/`move`/returns require `Send`. `scope` joins all children on every exit edge. `Blocking` is withheld from `Tasks` workers.
  - `independent for`: enforces `par fn` capture rules (zero `inout` or `move` outer captures, no `Scratch` or `Ffi`), `Send` elements for `for inout x in slice` and forbids `break`, `return`, `fail` and `?` in the body.
  - `WeakLock[T]`: `Send + Share` when `T` is `Send` and non-`view`, non-reentrant and unlocks on all exit edges. `weak_section(wlock) { ... } upgrade |inout data| { ... }` hides `T` on the fast path.
  - `Atomic[T]`: affine (`!Plain`), `Send + Share`, lock-free scalars only. All ops take `in a: Atomic[T]` with explicit ordering (`.relaxed`, `.acquire`, `.release`, `.acq_rel`, `.seq_cst`). Types holding `Atomic`, `WeakLock` or `Channel` are `InteriorMut` and pass `in` by pointer with no C `const` or read-only `restrict`.
  - Dedicated threads (`needs Threads`): `Thread.spawn` and `Thread.spawn_with_stack` take `own fn once()` with `Send`, non-`view` and `!linear` captures. `std/sync/thread.Builder.stack_size` plumbs requested stack sizes through `Thread.spawn_with_stack`. RT channels require `T: Plain + Send`.
  - Deterministic testing: `with Clock = sim.clock(0), Rng = sim.rng(42), Tasks = sim.det_pool(7) { ... }`.

## 6. Closure lattice, generics, `const` eval, GPU shaders and target models

- **Closure rules:** `linear` captures are forbidden in all closures. Multi-call closures cannot move out of captures. Only `once` closures may move out of captures.

| Closure type | Escape | Captures and call mode |
| --- | --- | --- |
| `fn(...)` | No | Immutable captures and `Share` caps only. Callable via `in`. Subtype of `fn mut`. |
| `fn mut(...)` | No | Affine. Allows `inout` captures and `!Share`/`mut fn` caps. Callable via `inout f`. |
| `par fn(...)` | No | `Share`. `Share` `in` captures and `Share` caps only. Concurrently `in`-callable (`Table.par_each`). Subtype of `par fn once`. |
| `par fn once(...)` | No | Affine. Single-shot `move`-callable (`Scope.spawn`). `Share` `in`, `Send` disjoint `inout`, `Send` `move`. |
| `own fn(...)` | Yes | `HeapDrop`. Owned `!linear` read-only captures. `Share` when captures are `Share`. Explicit `needs`. |
| `own fn mut(...)` | Yes | `HeapDrop`. Owned `!linear` mutable captures. Callable via `inout f`. Explicit `needs`. |
| `own fn once(...)` | Yes | `HeapDrop`. Owned `!linear` captures, `move`-callable once (`Thread.spawn`). Explicit `needs`. |

- **Effect polymorphism on lambdas (`needs ..` and `fails ..`):** A higher-order function can declare `needs ..` or `fails ..` on its signature and `fn` parameters. Mixed forms such as `needs Alloc, ..` and `fails Err | ..` are also allowed. Each call monomorphizes the function with the exact `needs` capability set and `fails` error type of each callback. Pure infallible callbacks keep the instantiated call pure and infallible. Inside a `fails ..` body, `?` on a polymorphic call lowers to a zero-cost pass-through when instantiated infallibly. Callbacks with `needs Cap` or `fails E` require the caller to hold `Cap` and handle `E` with `?` or `catch`.
- **Zero-allocation `std/iter` combinators:** `std/iter` provides data-first `|>`-friendly combinators built on `std/traits`, scoped `fn mut` callbacks and effect polymorphism. Slice combinators (`fold`, `reduce`, `each`, `find`, `position`, `any`, `all`, `count`, `zip_each`, `zip_fold`, `enumerate_each`, `enumerate_fold`, `flat_map_fold`) allocate nothing. Trait reductions (`sum`, `min_val`, `max_val`) and `Option` combinators (`opt_map`, `opt_and_then`, `opt_filter`, `opt_unwrap_or`, `opt_unwrap_or_else`, `opt_or`, `opt_zip`) also allocate nothing. They require no `Alloc` capability unless the passed callback needs it. Explicit-output helpers (`map_into`, `filter_into`, `scan_into`, `flat_map_into`, `partition_into`) reuse caller-supplied `Vec` storage and require `needs Alloc` for growth. Allocating wrappers (`map`, `filter`, `zip`, `enumerate`, `flat_map`, `partition`, `scan`) also require `needs Alloc`.
- **Generics and `const`:** Definition-checked `[T, const N: usize, err E = Never]` with default `T: Affine` (`!view` and `!linear`). Built-in bounds: `Plain`, `BitValid`, `ZeroValid`, `ArenaSafe`, `Send`, `Share`, `Flat`. `@flat` derives `==` and `@flat @zero_pad` derives `hash`. Pure terminating `const` supports `size_of.[T]()`, `align_of.[T]()`, `offset_of.[T, field]()`, `static_assert(cond)` and lookup tables.
- **Compile-time asset embedding (`@embed_bytes` and `@embed_str`):** `@embed_bytes("path")` returns static `view [u8]` and `@embed_str("path")` returns static `Str` backed by deduplicated read-only data. Both require one string literal path relative to the owning package root (or source file directory when no `stria.toml` exists). The compiler rejects empty paths, NUL bytes, absolute paths, drive prefixes, `..` segments and symlinks escaping the package root. It also rejects directories, non-regular files and files larger than 64 MiB. `@embed_str` also enforces valid RFC 3629 UTF-8. Both work in expressions, `const` initializers, `Slice.len(...)` and constant byte indexing across C11, native and Wasm32 backends. Incremental checks hash embedded assets, and `--depfile` records both symlink paths and canonical targets.
- **Static traits and type-qualified `impl` blocks:** `trait Name { fn m(...) -> ... }` declares nominal static bounds with `Self`, `in`/`inout`/`move`, `view`, `needs` and `fails`. Inherent `impl Type { fn ... }` and trait `impl Trait for Type { fn ... }` blocks (including generic `impl[T: Bound, ...]`) resolve through explicit type-qualified calls (`Type.method(inout x, ...)`, `Type.[Args].method(...)`, `mod.Type.method(...)` and `T.method(...)`). Value dot-methods (`x.method(...)`) do not exist. Strict nominal coherence rejects duplicate or overlapping `impl Trait for Type` blocks, blanket `impl[T] Trait for T` blocks, signature mismatches and calls to undeclared bound methods on `T`. All dispatch monomorphizes statically with zero vtables and zero boxing. `std/traits` exports `Eq`, `Ord`, `Hash`, `Numeric` and `Float` with primitive and `String` implementations.
- **Curated `@spirv_ext` and `@spirv_cap` shader opt-ins:** Shader entry points (`@compute`, `@vertex` and `@fragment`) accept repeatable `@spirv_ext("SPV_...")` and `@spirv_cap(Capability)` attributes. `@spirv_ext` accepts one or more positional compile-time constant `Str` arguments from the curated Vulkan 1.2 and SPIR-V 1.5 extension allowlist. `@spirv_cap` accepts one or more positional curated SPIR-V 1.5 capability identifiers. Extension-backed capabilities automatically record their required `OpExtension`. The compiler deduplicates emitted `OpCapability` and `OpExtension` instructions in mandatory SPIR-V 1.5 header order and exposes non-empty `spirv_extensions` and `spirv_capabilities` arrays in `stria query shader`. Uncurated extensions, uncurated capabilities and non-shader functions fail at compile time with `E_SEMA_SHADER_ATTR`. Other non-entry declarations also fail at compile time. Use `@embed_bytes("shader.spv")` to bundle precompiled SPIR-V binaries for uncurated extensions or capabilities.
- **`@compute` GPU compute shaders:** `@compute` shaders emit Vulkan 1.2 SPIR-V 1.5 binaries. `@compute(wg = (64, 1, 1), fp = .exact)` emits `NoContraction`, `SignedZeroInfNanPreserve 32`, `RoundingModeRTE 32` and `DenormFlushToZero 32` (with MXCSR/FPCR save/restore in `Shader.dispatch_cpu`). Exact mode gives bit-exact `+`, `-`, `*`, `fma`, `NMin`, `NMax` and integer/bit ops on non-subnormal inputs. Division stays within 2.5 ULP and `sqrt` stays within 3 ULP. `fp = .fast_gpu` uses ULP-tolerance tests. Integer ops require `+%`, `+|`, `div_or` and `rem_or`. Compute parameters accept implicit `u32` or `u32x3` global IDs or explicit `@builtin(global_invocation_id)`, `@builtin(local_invocation_id)`, `@builtin(workgroup_id)`, `@builtin(num_workgroups)` (`u32x3`) and `@builtin(local_invocation_index)` (`u32`). Resource parameters accept explicit `@binding(set = S, binding = B)` or automatic sequential `(0, 0..N)` bindings when none carry `@binding`. Supported compute resources are `Uniform[T]` (`@layout(std140)`), `view [T]` and `view mut [T]` (`@layout(std430)`), `Sampler2D`, `Sampler2DArray`, `Sampler3D`, `SamplerCube`, `Sampler2DShadow`, `Texture2D`, `Sampler` and `StorageImage2D`. Fixed descriptor arrays (`[T; N]`) and read-only runtime descriptor arrays (`view [T]`) work for every descriptor handle type. `StorageImage2D` parameters and arrays accept optional `@format(...)` (default `rgba8`), `@readonly` (`NonWritable`) and `@writeonly` (`NonReadable`). Supported formats are `rgba8`, `rgba8_snorm`, `rgba16f`, `rgba32f`, `r32f`, `rg32f` (`f32x4` texels), `r32u`, `rgba8u`, `rgba16u`, `rgba32u` (`u32x4` texels), and `r32i`, `rgba8i`, `rgba16i`, `rgba32i` (`i32x4` texels). `StorageImage2D.image_load(img, coord: i32x2)` reads one texel, `StorageImage2D.image_store(img, coord: i32x2, val)` writes one texel, and `StorageImage2D.image_size(img)` returns `u32x2`. Storage slices require `ZeroValid` GPU-legal types (banning `bool`, `usize` and closed enums), return `zeroed` on OOB read and no-op on OOB write. Inside `@compute`, `@workgroup var name: T` declares workgroup-shared memory (`StorageClass::Workgroup`) with no initializer. Supported types are `f32`, `i32`, `u32`, GPU vectors, fixed-size arrays `[T; N]` and `@flat` structs. `gpu.barrier()` emits a workgroup control barrier inside `@compute`. `gpu.memory_barrier()` emits a device memory barrier in `@compute`, `@vertex` and `@fragment`. Shader atomic ops (`gpu.atomic_add`, `gpu.atomic_min`, `gpu.atomic_max`, `gpu.atomic_and`, `gpu.atomic_or`, `gpu.atomic_xor`, `gpu.atomic_exchange`, `gpu.atomic_compare_exchange`, `gpu.atomic_load`, `gpu.atomic_store`) operate on `i32` or `u32` storage buffer elements or `@workgroup` variables. `gpu.atomic_load(target)` takes no `inout` and returns the current value. `gpu.atomic_store(inout target, value)` requires `inout` on a writable target and returns `()`. `gpu.atomic_compare_exchange(inout target, expected, desired)` takes `expected` before `desired` and returns the previous value. All other read-modify-write atomics require `inout` on a writable target and return the previous value. `Shader.dispatch_cpu` runs storage-and-push `@compute` shaders deterministically on one CPU thread across C11, x86-64 and AArch64 backends. It rejects `@builtin(...)`, `@workgroup`, barriers, GPU atomics, `Uniform[T]`, textures, samplers and `StorageImage2D`. `Shader.spirv(fn_name)` returns `view [u32]` across C11, x86-64, AArch64 and Wasm32/Wasm64 backends. `Shader.Push[fn_name]` names the `@flat @layout(std430)` push struct (`<= 128B` default). `stria emit-spirv <path> [-o <out>] [--shader <name>]` writes raw Vulkan 1.2 SPIR-V 1.5 binaries. `stria query shader <path> [--json] [--shader <name>]` reflects bindings, inputs, outputs, builtins, push constants, workgroup sizes, execution modes and `@spec_const` declarations.
- **`@vertex` and `@fragment` graphics shaders:** Both attributes accept optional `fp = .fast_gpu` (default) or `fp = .exact` and emit Vulkan 1.2 SPIR-V 1.5 binaries. `Shader.spirv(fn_name)` returns the compiled `view [u32]` word slice across C11, x86-64, AArch64 and Wasm32/Wasm64 backends. `Shader.Push[fn_name]` names the `@flat @layout(std430)` push-constant struct. `@fragment` functions also accept `@early_fragment_tests` (`EarlyFragmentTests`) and `@depth(greater | less | unchanged)` (`DepthGreater`, `DepthLess`, `DepthUnchanged`), which requires a `@builtin(frag_depth)` output field. Shader parameters and return struct fields accept `@location(N)`, `@builtin(...)`, `@interp(...)` and `@index(0 | 1)`. `@index(0)` and `@index(1)` enable dual-source blending on `@fragment` `@location(0)` output fields and forbid mixing indexed and non-indexed fields on one location. Supported `@vertex` input builtins are `vertex_index`, `instance_index` (`i32` or `u32`), `base_vertex`, `base_instance` and `draw_index` (`i32`). Supported `@vertex` output builtins are `position` (`f32x4`), `point_size` (`f32`), `layer` (`i32`) and `viewport_index` (`i32`). Supported `@fragment` input builtins are `position`, `frag_coord` (`f32x4`), `front_facing`, `helper_invocation` (`bool`), `point_coord`, `sample_position` (`f32x2`), `sample_id`, `layer`, `viewport_index` (`i32`) and `sample_mask` (`u32`). Supported `@fragment` output builtins are `frag_depth` (`f32`) and `sample_mask` (`u32`). `@interp(...)` accepts `flat`, `noperspective`, `centroid` and `sample` on `@vertex` outputs and `@fragment` inputs. Integer `@vertex` outputs and `@fragment` inputs require `@interp(flat)`, while `@vertex` inputs and `@fragment` outputs forbid `@interp(...)`. Shaders can call non-recursive pure helper functions with shader-legal value types, lowering each helper to `OpFunctionCall`. Descriptor parameters accept `@binding(set = S, binding = B)` with `Uniform[T]` (`@layout(std140)`) and storage slices `view [T]` or `view mut [T]` (`@layout(std430)`). Descriptor parameters also accept `Sampler2D`, `Sampler2DArray`, `Sampler3D`, `SamplerCube`, `Sampler2DShadow`, `Texture2D`, `Sampler` and `StorageImage2D`. Fixed descriptor arrays (`[T; N]`) and read-only runtime descriptor arrays (`view [T]`) bind any descriptor handle type and emit `OpTypeArray` or `OpTypeRuntimeArray` with `RuntimeDescriptorArray`. Indexing a descriptor array inside a descriptor call accepts `u32`, `i32` or `gpu.non_uniform(idx)`. `gpu.non_uniform(idx)` decorates the index and descriptor chain with `NonUniform` and emits `ShaderNonUniform` plus the matching non-uniform indexing capability. Implicit-LOD methods (`sample`, `sample_bias` and `Sampler2DShadow.sample_compare`) require `@fragment`. Explicit-LOD and query methods (`sample_lod`, `sample_grad`, `gather`, `texel_fetch`, `size`, `query_levels`, `Sampler2DShadow.sample_compare_lod`, `Sampler2DShadow.gather_compare` and `StorageImage2D` ops) work in `@compute`, `@vertex` and `@fragment`. `Texture2D` combines a separate `Texture2D` and `Sampler` through `OpSampledImage` for sampling and gather calls. `query_levels` returns `u32` and emits `OpImageQueryLevels` with `ImageQuery`. `Sampler2DShadow` comparison sampling returns `f32`, and `gather_compare` returns `f32x4`. `gpu.discard()` has type `Never`, emits `OpKill` and works only in `@fragment`. `gpu.dpdx`, `gpu.dpdy` and `gpu.fwidth` emit screen-space derivatives and work only in `@fragment`. Built-in vector types include `f32x2`, `f32x3`, `f32x4`, `i32x2`, `i32x3`, `i32x4`, `u32x2`, `u32x3` and `u32x4` with `.xyzw` or `.rgba` swizzles. `gpu` math intrinsics lower in both SPIR-V and C11 `Shader.dispatch_cpu`, using `OpDot` (`dot`) and `GLSL.std.450` ops. Supported ops include `abs`, `min`, `max`, `clamp` (float and integer), `sign`, `floor`, `ceil`, `round`, `trunc`, `fract`, `step`, `smoothstep`, `mix` and `fma`. Trigonometric and exponential ops include `sin`, `cos`, `tan`, `asin`, `acos`, `atan`, `atan2`, `radians`, `degrees`, `pow`, `exp`, `exp2`, `log`, `log2`, `sqrt` and `inverse_sqrt`. Geometric ops include `length`, `distance`, `normalize`, `cross` (`f32x3`), `reflect`, `refract` and `face_forward`.
- **Target models and compile-time target dispatch:** Built-in `@flat` enums `TargetOs` (`.Linux`, `.FreeBSD`, `.MacOS`, `.Windows`, `.Wasi`) and `TargetArch` (`.X86_64`, `.Aarch64`, `.Wasm32`, `.Wasm64`) back the constants `target.os` and `target.arch`. The compiler derives both constants from `--target` or the host platform. Both constants evaluate in `const` declarations, `static_assert`, `if`, and `match`. When an `if` condition or `match` scrutinee folds from `target.os` or `target.arch`, Sema prunes untaken branches before typechecking. Pruned branches never fail on foreign symbols or emit foreign code. Top-level declarations (`import`, `cimport`, `cppimport`, `fn`, `struct`, `table`, `enum`, `const`, `type`, `trait`, `impl`, `cap`, `capset`, `overlay`, `static_assert`, `test`) and `impl` methods accept `@target(os = ..., arch = ...)`. Selectors allow `|` variant disjunctions such as `@target(os = .Linux | .FreeBSD)`. The compiler skips inactive declarations and imports before module loading and semantic resolution.

## 7. C and C++ FFI boundary and `stria.toml` manifest

```toml
[package]
name = "compositor"
target_model = "baseline"
ffi_modules = ["sys/vulkan", "sys/wayland", "sys/sdl3"]
allow_ffi_deps = ["vk", "wl"]

[dependencies]
math = { path = "../stria-math" }
vk   = { git = "https://github.com/phosphorworks/stria-libs", rev = "0123456789abcdef0123456789abcdef01234567", subdir = "stria-vk" }

[[dep_rules]]
from = ["core/**"]
forbid_transitive = ["ui/**", "sys/**"]

[[c_headers]]
module = "sys/vulkan"
header = "vulkan/vulkan.h"
pkg_config = ["vulkan"]
defines = ["VK_USE_PLATFORM_WAYLAND_KHR=1"]

[[c_sources]]
module = "sys/xxhash"
files = ["third_party/xxhash/xxhash.c"]
include_dirs = ["third_party/xxhash"]

[[cpp_headers]]
module = "sys/luau"
header = "PhosphorScripting/LuauEngine.h"
std = "c++23"
link_libs = ["PhosphorScripting"]

[[codegen]]
tool = "tools/sui-compile"
inputs = ["ui/**/*.sui"]
outputs = ["src/ui_gen.stria"]
args = ["ui/main.sui", "-o", "src/ui_gen.stria"]

[test]
no_tests = "error"
truncate_diff = 4096
```

- **Packages and quarantine:** External Stria packages resolve to one version per package in `stria.lock` (supporting `--offline` and `--override`) and import by alias (`import vk/swapchain`). A git dependency accepts an optional relative `subdir` path inside a pinned 40-character hexadecimal `rev` checkout. The compiler rejects `subdir` on non-git dependencies, rejects traversal or symlink escapes, and requires `stria.toml` inside the target directory. Multiple `subdir` dependencies from the same `(git, rev)` pair share one cached repository clone. Sibling `path` dependencies inside a `subdir` package stay inside the cloned repository root and deduplicate with matching `(git, rev, subdir)` entries. Each `stria.lock` entry records `subdir` when present, and `stria pkg tree` displays `@<short_rev>:<subdir>`. Only `ffi_modules` may use `cimport`, `cppimport`, `overlay c`, `overlay cpp` or `trust("...") { ... }`. External dependencies with `ffi_modules` require explicit root `allow_ffi_deps`.
- **`overlay c`:** Supports `in`, `inout`, `out` (lifted to return), `nullable`, `slice(len)`, `mut_slice(len)`, `two_call_slice` (truncates to call-2 count, optional `retry_on = VK_INCOMPLETE`), `cstr`, `retains(owner)`, `owns`, `releases`, `error(...)`, `bitflags`, `vulkan_struct(sType, extends: Base)`, `callback(fn, ud, mode)` and `dispatch` tables (fails load with `MissingSymbol` on NULL required symbols, `Option[ExtDispatch]` for optional extensions). Cached C bridge TUs wrap `static inline` helpers and macro constants.
- **Vulkan and Wayland:** `vk.chain_in` shallow-copies all chained structs on the stack. `vk.chain_inout` links via typed `.pNext` writes with `defer` unlink. `vk.chain_scope` allocates base slices and attached extensions in scope-owned storage. Intrusive C nodes (`wl_listener`) live in an RC-backed fixed-address `CNodePool[T]` paired with an owning affine `ListenerGuard` (storable in `Table` and `Vec`) whose `drop` calls `wl_list_remove` and frees the slot. Packing `Id[T]` into `void*` requires `static_assert(size_of.[usize]() == 8)`.
- **C edge cases:** Non-escaping callback `fails E` stashes error and trace in the stack trampoline (short-circuits on re-entry if `has_err`, single-threaded C sync only). `fn mut` C callback trampolines carry a 1-byte `in_call` flag that traps on recursive re-entry. `retains(owner)` rejects `view`. `extern(c) union` reads are safe only when all fields are `BitValid`. `extern(c) enum` is open (`_ =>` required). Packed C fields copy by value. Variadics wrap into fixed-arity overlay functions. `longjmp` cannot cross Stria frames.
- **Raw C function pointers and native dynamic ELF64:** `CFn[fn(A, B) -> R]` represents a nullable C-ABI function pointer (`Plain + ZeroValid + Send + Share`) with `CFn.null`, `CFn.is_null`, `CFn.addr`, `CFn.to_ptr`, `CFn.from_ptr`, `CFn.from_addr` and `CFn.from_fn`. `CFn.from_fn(fn_name)` converts a non-generic top-level Stria function with C-ABI types into a C callback thunk. Indirect `CFn` calls require `Ffi` (or `trust(...)`) and trap on NULL. On Linux x86-64, `build-native` emits static zero-libc ELF64 when no `@extern("C")` call is reachable and no dynamic-linking flag is set. When dynamic linking is active, it emits Full RELRO (`PT_GNU_RELRO` and `BIND_NOW`), separates read-only and executable segments, and resolves `DT_SONAME` on disk. `build-native` also accepts repeatable `--link <lib>`, repeatable `--rpath <dir>` (`DT_RUNPATH`) and `--dynamic-linker <path>`. Dynamic executables route threads and pool workers through glibc `pthread_create` for NPTL TLS safety. `std/os/errno` provides cross-OS `get_errno` and `set_errno`.
- **Native DWARF v5 debug info:** Pass `-g` or `--debug-info` to `stria build` or `stria build-native` to emit debug information. On native x86-64 ELF64 executables, the compiler emits DWARF v5 `.debug_info`, `.debug_abbrev`, `.debug_line`, `.debug_str`, and ELF `.symtab` function symbols. Omitting `-g` emits zero debug sections and preserves compact static binaries. On the C11 backend, `-g` forwards debug flags to the C compiler and isolates build cache keys.
- **`cppimport` and `overlay cpp`:** By-value C++ import applies only to `std::is_trivially_copyable_v && std::is_standard_layout_v` types with Stria-safe fields and bridge `static_assert` checks. Other C++ classes box behind opaque `void*` handles with non-owning `view CppType` and `view mut CppType` for C++ references. `std::string_view` maps to `view [u8]` (`Str` only via explicit `utf8` validation), and `std::span` decomposes to `(ptr, len)`. C++ methods default to `inout` and `@thread_confined`. Overloads require explicit aliases in `overlay cpp`. Exceptions map to fixed-size `Plain` `CppError` (`code: i32, msg: [u8; 256], len: u16`).
- **Build-time codegen hooks (`[[codegen]]`):** `stria.toml` accepts `[[codegen]]` tables with `tool`, `inputs` (files or `*`/`?`/`**` globs), `outputs` (relative file paths), and optional `args` (argv array). `stria check`, `build`, `build-native`, `run`, `test`, `emit-c`, and `emit-spirv` run each hook directly without a shell before loading modules. The compiler skips a hook when every declared output exists and is at least as new as `stria.toml`, a relative `tool`, and every matching input. Pass `--no-codegen` to skip codegen hooks. The LSP server skips codegen hooks automatically.
- **C and C++23 library export (`--emit-header` and `--emit-cpp-header`):** `stria build --emit staticlib|cdylib` and `stria emit-c --lib` export public entry-module types, constants, functions and inherent `impl` methods. `Plain` structs, `distinct` types and payload-free enums pass by value in C11. Non-`Plain` non-`linear` non-`view` public structs export as opaque heap handles (`typedef struct Prefix_T Prefix_T;`) with null-safe `Prefix_T_destroy(Prefix_T*)` destructors. Borrowed `in` handles pass `const Prefix_T*`, `inout` handles pass `Prefix_T*`, and consuming `move` handles free the box after moving the inner value. Box allocation uses aligned storage for over-aligned structs and traps on allocation failure or aliased mutable handles. Slices `view [T]`, `view mut [T]` and `Str` marshal as `(ptr, len)` pairs and trap on non-empty NULL pointers. C and C++ callers must pass valid UTF-8 bytes for `Str` parameters and use `view [u8]` for raw bytes. Fallible `fails E` functions return flat `{ bool ok; [OkT value;] ErrT error; }` structs without unions. Raw `CFn[...]` and `CPtr[...]` parameters pass through directly for C callbacks with `userdata`. `--emit-cpp-header <out.hpp>` emits a standalone C++23 wrapper with move-only RAII handle classes, `std::span`, `std::string_view` and `std::expected`. It also emits template overloads that wrap lambdas in `noexcept` C trampolines for callback and `userdata` pairs.

## 8. Anti-prior steering table

| If you reach for (Rust, C++ or Zig)... | Write in Stria instead |
| --- | --- |
| `&x`, `&mut x`, `'a` lifetime params | `x`, `inout x`, `view [T]`, `view(param) [T]` |
| `x.push(v)` or `gpu.begin()` dot-methods | `TempVec.push(inout x, v)` or `vk.begin(inout gpu)` |
| `foo(a) \|x\| { ... }` trailing lambda | `foo(a, \|x\| { ... })` |
| `Foo { a: 1 }` or `bitcast[u32](x)` | `Foo.{ a: 1 }` or `bitcast.[u32](x)` |
| `spawn(move \|\| ...)` | `Thread.spawn(own \|\| ...)` |
| `a.load()` or `Atomic.fetch_add(inout a, ...)` | `Atomic.load(a, .acquire)` or `Atomic.fetch_add(a, 1, .acq_rel)` |
| `a & b == c` or `x as u32` | `(a & b) == c`, `u32.try_from(x)` or `u32.trunc(x)` |
| `while c { ... }` or `a ? b : c` | `loop { if !c { break } ... }`, `for x in 0..n` or `if a { b } else { c }` |
| `async fn`, `Arc<Mutex<T>>` or `unsafe` | `scope \|s\|`, `Table.par_each`, `SpscRing` or an `ffi_modules` wrapper |
| Unsure of C/C++ types, shader layouts or error cause | `stria query c`, `stria query cpp`, `stria query shader --json`, `stria check --json`, `stria query cap-trace` |

## 9. Complete example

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

    // Disjoint columns mutate in parallel. Scope.spawn takes par fn once and pins borrows.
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

    // Inner block scopes errdefers so submit_and_present never double-consumes on '?'.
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
        }

        (move img, move cmd)
    }

    // errdefers are out of scope. submit_and_present owns and consumes cmd and img.
    vk.submit_and_present(inout gpu, move cmd, move img)?
    let _elapsed = Clock.now_ns() - t0
}
```
