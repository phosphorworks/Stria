<!-- SPDX-FileCopyrightText: 2026 Phosphor Works Team -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Stria v0.3 — Unified Language & Compiler Blueprint

> [!NOTE]
> Grounded in direct codebase mining of **`ScarletNX/xspe` (`xcc`, `ctil`, `core:grv`, `cbc`/`cbcaot`)**, **`ScarletNX/ScarletNX`**, **`phosphor-works`** (`Phosphor`, `Afterglow`, `phosphor-libs`, `phosphor-engine-libs`, lessons index), peer languages (**Blood**, **Gleam**, **Zig**, **Odin**, **Hylo**, **Austral**), and hardened across three adversarial red-team audit passes.

---

## 1. Why Stria Exists (Grounded in Real Repo Pain)

| Real Pattern Hand-Built Across Your Repos | Current C/C++ Tax Observed on Disk | First-Class Stria Primitive |
| --- | --- | --- |
| Generational handles + Hot/Cold SoA (`Phosphor` `SlotMap`, `LuauWatchdog` 4 parallel vectors, `ScarletNX` `DsViewports`, `xspe`/`xcc` `defstore` pools) | Manual `FooTag`/`FooHot`/`FooCold`, parallel-vector drift, no static column-disjointness proof | Built-in `table` (64B-aligned hot columns + `cold` slab) + 64-bit `Id[T]` + same-table `Table.each`/`par_each` + forest-verified `Table.walk_topology` |
| Per-frame bump arenas (`Phosphor` 2 MiB `FrameArena`, `ScarletNX` `ar_layout`/`ar_carve`) | Threading `std::pmr::memory_resource*` everywhere; fragile manual `offsetof` slab carving | Lexical `with Scratch = inout frame_arena` (unique static region IDs `R_k`, region-match enforcement) + monotonic `BlockLayout` |
| Exact bit/GPU/cache-line layouts (`Afterglow` 8B `Cell`, `Phosphor` 328-line `BaseUniforms.h`, `phosphor-channel` `Ring.cpp`, `ScarletNX` 310-line `tests/hle_flat.c`) | Hand-shifted bitfields, 19 `offsetof` asserts, manual `char pad[64]`, silent padding corrupting hashes/UBOs | `@flat`, `@zero_pad` (explicit C `_padN` fields), `BitValid` (`NoPadding`), `ZeroValid` (for `..zeroed`), `@packed` (shift/mask—never `_BitInt`), `@layout(std140 \| std430)`, `@align(cacheline)`, `le32`/`be32`, `@abi_hash` |
| Defined math & explicit atomics (`ScarletNX` `-Werror=atomic-implicit-seq-cst`, `-DSNX_TRAPV`; `xspe` `cbc` UB removal & `-ffp-contract=off`) | C shift/overflow UB, silent `seq_cst`, silent FMA contraction, Clang 22 AVX-512 miscompiles | `in a: Atomic[T]` with mandatory ordering (`InteriorMut` codegen); scalar `+`/`-`/`*`/unary `-`/`/`/`%` trap in **all** profiles; integer SIMD & `@kernel` require `+%`/`+|`; `FP_CONTRACT OFF` |
| Zero-alloc callbacks, RAII guards & Vulkan/Wayland C interop (`Phosphor` 11 manual C vtable structs, `BufferCold` Rule-of-Five, `wl_listener` heap nodes, `PFN_vk*` loading) | `std::function` heap tax, manual `void* userData`, intrusive `wl_listener` UAF hazards, `CharsetBypass` RAII boilerplate | Complete closure lattice (`fn`/`fn mut`/`par fn`/`par fn once`/`own fn*`), `defer`/`errdefer`, opt-in `linear` frame tokens, `ffi_modules` + `overlay c` (`dispatch`, `vk.chain_in`/`chain_inout`/`chain_scope`, RC `CNodePool` + affine `ListenerGuard`) |
| Portable SIMD + CPU/GPU shaders (`Afterglow` SSE2 ASCII scanner, `ScarletNX` `PSHUFB`/GFNI + GLSL-as-C++ hack) | `#ifdef __SSE2__` duplication, brittle C++-parseable GLSL subset | First-class `vec[T, N]` (`vec.bitmask`, `vec.ctz`, `vec.shuffle`) + `@kernel(fp = .exact \| .fast_gpu)` dual CPU/SPIR-V lowering |
| Build RAM, unity/PCH gates & layer firewalls (`phosphor-works` 2.5 GB/job RAM, 343-line `PhosphorLinkFirewall.cmake`, `BUILD_TESTING=OFF` silent pass) | OOM kills without `run-slot`, unity drift, CMake option leakage, flaky `-O0` CPU-watchdog tests | Acyclic file-as-module (<200 MB/job), transitive `[[dep_rules]]` in `stria.toml`, `@opt(speed)` in debug, `--no-tests=error`, loud `SKIPPED`, truncated diffs |

---

## 2. Core Soundness & Systems Architecture (Pass-3 Hardened)

### 2.1 Airtight Ownership Without GC or `'a` Lifetimes
- **3 parameter modes (mandatory call-site visibility, zero dot-methods):** `in` (default, deep-immutable over `view mut`), `inout` (exclusive mutable, no moving out—use `core.swap`/`core.replace`), `move` (unary expression, valid in calls, tuples, struct literals, and returns). Dot `.` is strictly field access, tuple index (`.0`), qualification, or `.Variant` shorthand—so every mutation and move is visible on the call line.
- **Complete closure lattice (zero `linear` captures anywhere):** `fn` (immutable captures, `in`-callable, `Share` caps only), `fn mut` (`inout` captures & `!Share`/`mut fn` caps, affine, `inout`-callable), `par fn` (`Share` `in` captures & `Share` caps ONLY—zero `inout` captures, `Table.par_each`), `par fn once` (single-shot `move`-callable, `Share` `in` + `Send` disjoint `inout` pinned to `scope` exit + `Send` `move`, `Scope.spawn`), and escaping `own fn` / `own fn mut` / `own fn once` (`HeapDrop`; only `once` closures may `move` out of captures).
- **Airtight `view`, `Scratch` & `cap` rules:** Default generic `T` (`Affine`) is escaping (`!view`) and `!linear`; built-in `Option[T]` and tuples `(A, B)` inherit `view`-ness; `core.swap`/`core.replace` are compiler-checked intrinsics on `view`; `match` guards are `in`-only. `inout view` is origin-invariant; `var` assignment enforces lexical dominance; `fails` requires `Affine` (`!view + !linear`); `view mut` is affine; CFG backward liveness handles loop back-edges. Each `needs Scratch` and `with Scratch = inout arena` gets a unique static region ID `R_k`; all `TempVec`/`TempStr` constructors require `needs Scratch`; every `inout` op requiring `needs Scratch` requires `region(arg) == active_Scratch_region`. Built-in caps split `Share` (`Alloc`, `Tasks`, `Threads`, `Blocking`, `Clock`, `Ffi`) vs `!Share` (`Scratch`, `Rng`); closures using `!Share` or `mut fn` caps capture `inout Cap` (blocking re-entrant UAF).
- **Airtight `linear` types:** Linearity lives on `linear struct`/`linear enum` definitions (inherited by `Option[T]` and tuples; banned in `[T; N]`, affine containers/tasks, `fails`, and closures). `defer`/`errdefer` forbid `return`/`fail`/`?`/escaping `break`/`continue` and are checked on every exit edge where they fire.
- **Exact `BitValid` vs `ZeroValid` vs `Plain` vs `ArenaSafe`:** `BitValid` requires all bit patterns valid (including open `extern(c) enum`) AND `NoPadding` (`size_of == sum(field sizes)`); `@zero_pad` materializes explicit `uint8_t _padN[K]` fields in Stage 0/1 C codegen so struct copies/SROA never corrupt zeros. `ZeroValid` closes structurally over `BitValid`, `bool`, `Id[T]`, `Option[T]` (`None` == all-zero-bytes invariant), C nullable pointers in `ffi_modules`, arrays, tuples, and structs. `ArenaSafe = !NeedsDrop + !linear + non-view`.
- **Sound `AllocId` lifecycle:** `Alloc` is sealed to owning `AllocHandle`s. `Vec`/`Table`/`String` carry `alloc_id: u32` in the container header (`0` = immortal default allocator with zero atomics; `u32.MAX` = `UNBOUND` empty `cap == 0`). On first allocation (`cap: 0 -> N`) under a custom `AllocHandle`, the container atomically retains `live_allocs` in the allocator slot registry and releases it on drop (backend destroyed only when `handle_rc == 0 and live_allocs == 0`); `realloc` uses `container.alloc_id`. `@no_drop_alloc` is signature-transitive across fns, `fn_type`, and `cap` methods (`Clock`/`Rng` marked `@no_drop_alloc`; `own fn*` is `HeapDrop`).

### 2.2 First-Class DOD, Concurrency & Error Traces
- **`table` & Forest-Verified `Table.walk_topology`:** 64B-aligned dense columns + `cold` slab, same-table `Table.each`/`Table.par_each`, path-projected closure captures, opaque `Topology[T]` stamped with `(table_uid, epoch)` validating strict forest invariants (all `< len`, acyclic, `parent != child`, unique visit), traversed via unified `Table.walk_topology` (no unchecked raw `RowIdx`).
- **Concurrency & Interior Mutability:** `ScopeHandle` is lexically confined to its defining `scope |s|` block; `Scope.spawn` captures ONLY scopes strictly outer to *that* `scope`, pins captured borrows until `scope` exits, and waits unconditionally on **every exit edge**; `Share` on `in` captures/columns, `Send` on `inout`/`move`/returns; `independent for` enforces `par fn` capture rules (zero `inout`/`move` outer captures, no `break`/`return`/`fail`/`?`); `WeakLock[T]` is `Send + Share` iff `T: Send + !view` and non-reentrant; `Atomic[T]` is `Affine` (`!Plain`), `Send + Share`, scalar-only, ops take **`in a`** with mandatory explicit ordering; `InteriorMut` types (`Atomic`, `WeakLock`, `Channel`) always pass `in` by pointer and never emit C `const` or read-only `restrict`.
- **Zero-Happy-Path-Cost Error Return Traces:** `fail` and `?` error branches push per-TU **`const StriaLoc*`** pointers (incremental-build friendly, survives C23 & inlining, zero runtime DWARF) onto a stacked TLS watermark buffer (safe across nested `catch`, `errdefer`, and C trampolines), copy `[Loc; 16]` on `Task` error return, and keep `ErrorTrace` a valid zero-sized `view` in `release`.

### 2.3 C / C++ FFI, External Packages & `@kernel` GPU Reality
- **External Stria & C/C++ Libraries (`stria.toml` + `stria.lock`):** Pinned Git/tarball/local-path Stria deps resolved via MVS with exact SHA-256 `stria.lock`, `stria vendor` + `--offline` for Nix/CI sandboxes, and `--override dep=../path` / `stria.workspace.toml` for local change-set development. External packages containing `ffi_modules` require explicit root `allow_ffi_deps = [...]` (`stria query deps`, `stria query audit-ffi`). External C/C++ libraries support system `pkg_config`/explicit `include_dirs`+`link_libs`, vendored C source compilation (`[[c_sources]]`), and precompiled `.a`/`.so`/`.dll` linking—all quarantined inside `ffi_modules`.
- **Vulkan & Wayland (`overlay c`):** `vk.chain_in` shallow-copies **all** chained structs on stack; `vk.chain_inout` uses exclusive `inout` + typed `.pNext` writes + `defer` unlink; `vk.chain_scope` stores base slice + attached extensions inside scope-owned storage; `dispatch` fails load on NULL required symbols (`Option[ExtDispatch]` for optional); `two_call_slice` truncates to call-2 count and supports `retry_on = VK_INCOMPLETE`; cached C bridge TUs wrap Wayland `static inline` helpers & macros; intrusive `wl_listener` nodes live in an RC-backed fixed-address `CNodePool[T]` paired with an owning `Affine` `ListenerGuard` (storable in `Table`/`Vec`, unlinks & frees on `drop`); 64-bit `static_assert` on `Id -> void*` packing; `fn mut` C callback trampolines include a 1-byte `in_call` recursive re-entry trap guard.
- **C++20 Interop (`cppimport` / `[[cpp_headers]]`, Phase 1.5):** By-value import ONLY for `std::is_trivially_copyable_v && std::is_standard_layout_v` with Stria-safe fields (+ bridge `static_assert`); all other C++ classes heap-boxed behind opaque `void*` (`try { delete p; } catch (...) { trap }`) with non-owning `view CppType`/`view mut CppType` for `const T&`/`T&`; `std::string_view` -> `view [u8]` (`Str` only via explicit `utf8` check); `std::span` decomposed to `(ptr, len)`; methods default to `inout` + `@thread_confined`; explicit overload aliases in `overlay cpp`; fixed-size `Plain` `CppError` (zero `Alloc`).
- **`@kernel` Shaders:** Barrier-free in v0 with `@kernel(fp = .exact)` (emits `NoContraction`, `SignedZeroInfNanPreserve 32`, `RoundingModeRTE 32`, `DenormFlushToZero 32` with MXCSR/FPCR save/restore in `dispatch_cpu`; bit-exact `+ - * fma NMin NMax` + integer/bit ops on non-subnormal inputs; Vulkan-spec `<=2.5 ULP` `/` and `<=3 ULP` `sqrt` + optional `div_exact`/`sqrt_exact`) vs `fp = .fast_gpu` (ULP tests); bans trapping `/` `%` (`div_or`/`rem_or`); `ZeroValid` GPU-legal buffer/push types (`@layout(std430)` storage slices, bans `bool`, `usize`, closed Stria `enum`; `zeroed` OOB read, no-op OOB write); deterministic single-threaded `Kernel.dispatch_cpu`; compiler-generated `Kernel.Push[my_k]` (`<= 128B` default check); `Kernel.spirv(k)`, auto `set=0, binding=0..N`; workgroup-uniform `--gpu-guard` exits.

---

## 3. Compiler Architecture & Stage 0 → Stage 2 Self-Hosting Path

```mermaid
flowchart LR
    SRC[".stria + stria.toml<br/>+ cached .cidx (clang helper)"]
    FE["Strict LL(2) Frontend<br/>Zero-malloc SoA pools (xcc)<br/>Prior-aware error recovery"]
    CHK["Definition-Hashed Checker<br/>MVS · view · Scratch R_k · linear<br/>4x64-bit bitmask dataflow (<15ms)"]
    ORACLE["Compiler Oracle<br/>stria check --json<br/>stria mcp / query<br/>--cache-verify"]
    IR["Unified SoA RVSDG IR<br/>(xspe core:grv, ~26ns/node)<br/>Hash-consed CSE · State edges<br/>Known-bits & affine ranges"]
    BE1["Stage 0/1: Split C11/C23<br/>Cached FFI bridges + pure TUs<br/>restrict on inout (!InteriorMut) · #line"]
    BE2["Stage 2: Native Direct<br/>Single ABI table (xspe abi)<br/>cbcaot ELF64/PE/Mach-O + idiom SIMD"]
    GPU["@kernel Dual Target<br/>SPIR-V + CPU differential runner"]

    SRC --> FE --> CHK
    CHK --> ORACLE
    CHK --> IR
    IR --> BE1
    IR -.-> BE2
    IR --> GPU
```

| Stage | Compiler Source | Codegen & Link | External Dependencies | Milestone / Proof |
| --- | --- | --- | --- | --- |
| **Stage 0 (Bootstrap)** | C++20 (`phosphor-works` CMake/presets, `xcc`-style zero-alloc SoA pools) | Split C11+GNU/C23 (`clang`/`gcc` — never `tcc`; `@packed` lowered to shift/mask, never `_BitInt`; `@zero_pad` explicit `_padN` fields; `restrict` only on provably disjoint non-`InteriorMut` `inout`) | Host `clang`/`gcc`; isolated `dlopen`/helper `stria-cidx` on `.cidx` cache miss (no hard LLVM link in main binary) | `stria check --json`, `stria mcp`, `stria test`; compiles real `phosphor-works` workloads (VT parser / compositor damage + Vulkan quad pass) |
| **Stage 1 (Self-Hosted)** | **100% Stria** (LL(2) parser, checker, SoA RVSDG `grv` IR, oracle, Split C emitter) | Split C11+GNU/C23 | Host `clang`/`gcc` for final C -> machine code | 3-stage fixed-point verification (`stage0 -> stage1 -> stage2 == stage1` byte-identical, matching `xspe` `ctil`/`xcc_self`) |
| **Stage 2 (Standalone Native)** | **100% Stria** | Direct native **ELF64 / PE / Mach-O** (`cbcaot`-style single ABI table, idiom SIMD, `@kernel` SPIR-V; Mach-O arm64 emits `libSystem.B.dylib` chained fixups + ad-hoc SHA-256 `LC_CODE_SIGNATURE` or delegates link/sign to `ld`/`codesign`; delegates external `.so`/`.dylib`/`.dll` link when C/C++ libs are linked) | **Zero** for pure Linux/Windows Stria (`PATH=/nonexistent`); cached `.cidx` helper invoked only on C/C++ header cache miss | Self-compiles with `PATH=/nonexistent`; tiny frozen bootstrap seed archived only for clean-room from-source reproducibility |
