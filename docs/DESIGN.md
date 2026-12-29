<!-- SPDX-FileCopyrightText: 2026 Phosphor Works Team -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Stria compiler design

This page explains the architecture, soundness invariants and compiler pipeline of Stria. Compiler contributors and
systems developers read it to understand how the language rules lower to native code. The unified self-hosted `stria`
compiler implements lexing, SoA AST construction, strict LL(2) parsing, semantic checking and ownership checking. It
also implements native code generation, C11 emission, formatting, linting, JSON diagnostics, compiler queries, LSP and
MCP.

## Design goals

Stria targets real-time systems workloads such as compositors, GPU renderers, terminal emulators and audio pipelines.

| Systems requirement | Stria primitive |
| --- | --- |
| Generational handles and hot/cold SoA tables | Built-in `table` with 64-byte aligned hot columns, `cold` slabs, 64-bit `Id[T]` and forest-verified `Table.walk_topology` |
| Per-frame bump arenas and single-allocation slabs | Lexical `with Scratch = inout arena` with static region IDs `R_k` and monotonic `BlockLayout` |
| Exact bit, GPU and cache-line layouts | `@flat`, `@zero_pad`, `BitValid`, `ZeroValid`, `@packed`, `@layout(std140 \| std430)`, `@align(cacheline)`, `u32_le`, `u32_be`, `@abi_hash` |
| Defined arithmetic and explicit atomics | `in a: Atomic[T]` with mandatory ordering, all-profile trapping scalar math, explicit `+%`/`+|` for integer SIMD and `@compute`, `FP_CONTRACT OFF` |
| Zero-allocation callbacks and C/C++ interop | 7-type closure lattice, `defer`/`errdefer`, opt-in `linear` tokens, manifest-gated `ffi_modules`, `overlay c` and `overlay cpp` |
| Portable SIMD and dual CPU/SPIR-V compute | First-class `vec[T, N]` and `@compute(fp = .exact \| .fast_gpu)` |
| Low build memory and layer firewalls | Acyclic file-as-module compilation, transitive `[[dep_rules]]` in `stria.toml`, `@opt(speed)` and `--no-tests=error` |

## Core soundness architecture

### Ownership without garbage collection or lifetime parameters

Stria uses three parameter modes with mandatory call-site visibility: `in` (default), `inout` and unary `move`. Value
dot-methods do not exist. A dot denotes field access, tuple indexing, qualification or `.Variant` inference.

The closure lattice forbids `linear` captures everywhere. It has seven exact function types: `fn`, `fn mut`, `par fn`,
`par fn once`, `own fn`, `own fn mut` and `own fn once`. Multi-call closures cannot move out of captures. Only `once`
closures may move out of captures.

Default generic type parameters (`Affine`) are escaping (`!view`) and droppable (`!linear`). Built-in `Option[T]` and
tuples inherit `view`-ness. Compiler intrinsics `core.swap` and `core.replace` enforce origin compatibility on `view`
values. Pattern bindings inside `match` guards are read-only (`in`).

Every `inout view` parameter is origin-invariant. Assigning to a `var` enforces lexical dominance. `fails` clauses
require `Affine` types. Borrow end-points follow CFG backward liveness so loop back-edges stay sound.

Each `needs Scratch` parameter and `with Scratch = inout arena` block receives a unique static region ID `R_k`. All
`TempVec` and `TempStr` constructors require `needs Scratch`. Every mutating `Scratch` operation requires the target's
region ID to match the active `Scratch` region.

Built-in capabilities split into `Share` (`Alloc`, `Tasks`, `Threads`, `Blocking`, `Clock`, `Ffi`) and `!Share`
(`Scratch`, `Rng`). Closures that use a `!Share` capability or a `mut fn` capability capture `inout Cap`. This forces
them to `fn mut` or `once` and prevents re-entrant use-after-free.

Linearity lives on `linear struct` and `linear enum` definitions. `Option[T]` and tuples inherit `linear`. Arrays,
affine containers, `Task[T]`, `fails` clauses and closures forbid `linear` types. `defer` and `errdefer` forbid
`return`, `fail`, `?` and escaping `break` or `continue`, and the checker validates them on every exit edge.

### Layouts, bounds and allocator lifecycle

`BitValid` requires all bit patterns to be valid and requires zero implicit padding. Open `extern(c) enum` types satisfy
`BitValid`. `@zero_pad` materializes explicit zeroed `_padN` fields in C codegen so struct copies preserve zero bytes.
`ZeroValid` closes structurally over `BitValid`, `bool`, `Id[T]`, `Option[T]`, C nullable pointers in `ffi_modules`,
arrays, tuples and structs. `Option[T].None` uses all-zero bytes by layout invariant. `ArenaSafe` requires `!NeedsDrop`,
`!linear` and non-`view`.

`Alloc` is sealed to owning `AllocHandle` values. `Vec`, `Table` and `String` store `alloc_id: u32` in the container
header. ID `0` is the immortal default allocator with zero atomic overhead. ID `u32.MAX` marks an empty container. On
first allocation under a custom `AllocHandle`, the container retains `live_allocs` in the allocator registry and
releases it on drop. `@no_drop_alloc` is signature-transitive across functions, `fn_type` and capability methods.

### Data-oriented tables, concurrency and error traces

`Table[T]` stores 64-byte aligned hot columns and a separate `cold` slab. `Table.each` and `Table.par_each` require all
column projections to share one root table binding. `Topology[T]` is opaque, carries `(table_uid, epoch)` and validates
strict forest invariants. `Table.walk_topology` verifies both identifiers once and traverses without exposing raw
indices.

`ScopeHandle` is lexically confined to its defining `scope |s|` block. `Scope.spawn` captures only bindings strictly
outer to that `scope` block, pins captured borrows until `scope` exit and joins on every exit edge. `independent for`
enforces `par fn` capture rules and forbids `break`, `return`, `fail` and `?`.

`WeakLock[T]` is `Send + Share` when `T` is `Send` and non-`view`, and is non-reentrant. `Atomic[T]` is affine,
`Send + Share`, scalar-only and takes `in a` with explicit memory ordering. `InteriorMut` types always pass `in` by
pointer in C codegen and never emit `const` or read-only `restrict`.

On `fail` and `?` error branches, debug and test builds push a per-TU `const StriaLoc*` pointer onto a stacked TLS
watermark buffer. Worker tasks copy up to 16 locations on error return. `ErrorTrace` stays a valid zero-sized `view`
type in release builds.

### C interop, C++ interop, external packages and GPU kernels

External Stria dependencies live in `stria.toml` and pin exact SHA-256 commits in `stria.lock`. Offline builds use
`--offline`, and local sibling checkouts use `--override`. External packages with `ffi_modules` require explicit root
`allow_ffi_deps`. Vendored C files compile directly through `[[c_sources]]`.

`overlay c` supports Vulkan `dispatch` tables, `two_call_slice` with `retry_on = VK_INCOMPLETE`, `vk.chain_in`
(shallow-copies all chained structs), `vk.chain_inout` and `vk.chain_scope`. Intrusive C nodes such as `wl_listener`
live in an RC-backed fixed-address `CNodePool[T]` paired with an owning affine `ListenerGuard`. Non-escaping `fn mut` C
callback trampolines include a 1-byte `in_call` flag that traps on recursive re-entry.

`cppimport` imports by value only when a C++ type is trivially copyable and standard layout with Stria-safe fields.
Other C++ classes box behind opaque `void*` handles with non-owning `view` types for references. `std::string_view`
maps to `view [u8]`. C++ methods default to `inout` and `@thread_confined`. Exceptions map to fixed-size `Plain`
`CppError`.

`@compute` shaders emit Vulkan 1.2 SPIR-V 1.5 with compute builtins, `@workgroup` shared memory, `gpu.barrier()`,
`gpu.memory_barrier()` and `i32`/`u32` storage or workgroup atomics. `@compute(fp = .exact)` emits `NoContraction`,
`SignedZeroInfNanPreserve 32`, `RoundingModeRTE 32` and `DenormFlushToZero 32`. `Shader.dispatch_cpu` executes
storage-and-push compute shaders deterministically on one thread. GPU buffer and push types must satisfy `ZeroValid`
and forbid `bool`, `usize` and closed Stria enums.

## Compiler pipeline

```mermaid
flowchart LR
    SRC[".stria + stria.toml<br/>+ cached .cidx"]
    FE["Strict LL(2) frontend<br/>Zero-malloc SoA pools<br/>Prior-aware error recovery"]
    CHK["Definition-hashed checker<br/>MVS, view, Scratch, linear"]
    ORACLE["Compiler tooling<br/>stria check --json<br/>stria query / lsp / mcp"]
    IR["Unified SoA RVSDG IR<br/>Hash-consed CSE, state edges"]
    BE1["C backend (--backend=c)<br/>ISO C11 + C++23 FFI bridges"]
    BE2["Native backend (default)<br/>ELF64, Wasm, PE, Mach-O"]
    GPU["@compute/@vertex/@fragment<br/>SPIR-V 1.5 + CPU runner"]

    SRC --> FE --> CHK
    CHK --> ORACLE
    CHK --> IR
    IR --> BE1
    IR --> BE2
    IR --> GPU
```

| Binary | Source | Role and backend | External tools |
| --- | --- | --- | --- |
| `stria-bootstrap` | C++23 (`src/`) with SoA pools | Bootstrap seed compiler that emits ISO C11 to build `compiler/` | Host C++23 and C11 compiler, optional `.cidx` helper on C/C++ cache miss |
| `stria` | Stria (`compiler/src/`) | Unified self-hosted compiler with direct ELF64, Wasm, PE and Mach-O emission by default and `--backend=c` for C11/C++23 interop | Zero for pure native builds, host C/C++ compiler with `--backend=c` |

During a build, CMake compiles `stria-bootstrap` and emits C11 for `compiler/src/` into a staging directory inside the
build tree. CMake then compiles a first-generation seed binary and emits the unified `stria` binary. On Linux x86-64,
`stria` is a standalone static ELF64 executable with no libc dependency. On other host platforms, the seed emits
second-generation C11 and compiles `stria` with the host C11 compiler. The installed `bin/stria` binary locates
`../share/stria/std` relative to its executable path.
