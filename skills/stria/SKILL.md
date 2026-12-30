---
name: stria
description: "Write, check, format, lint, test, and build Stria programs and libraries. Covers CLI commands, ownership and borrowing, capabilities, Table and Id, GPU shaders, C and C++ interop, and C library emission. Use when: stria, .stria, stria.toml, cimport, cppimport, overlay, @compute, @vertex, @fragment."
---

<!-- SPDX-FileCopyrightText: 2026 Phosphor Works Team -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Stria language and CLI guide

This skill summarizes the Stria CLI, language semantics, interop rules, and library emission workflow. Refer to
`docs/SPEC.llm.md` for the complete language grammar and edge cases.

## CLI commands

| Command | Purpose |
| --- | --- |
| `stria check [--incremental] [--offline] [--override <name>=<path>] [--cache-dir <dir>] [--json] <target>...` | Type-check and borrow-check files or projects. `--incremental` skips unchanged clean modules. |
| `stria build <target> [-o <out>] [--backend=native\|c] [--emit exe\|staticlib\|cdylib] [--emit-header <out.h>] [--emit-cpp-header <out.hpp>] [-g \| --debug-info] [--cc <cc>] [--cache-dir <dir>] [--keep-c] [--symbols] [--offline] [--override <name>=<path>]` | Compile a program or C-ABI library. Use `-g` or `--debug-info` for native x86-64 ELF64 DWARF v5 or C11 debug info (`--symbols` is C11-only). |
| `stria run <target> [--cc <cc>] [-g \| --debug-info] [--cache-dir <dir>] [--symbols] [--offline] [--override <name>=<path>] [-- <args>...]` | Compile and execute a program with optional runtime arguments. |
| `stria test <target> [--filter <substr>] [--list] [--failed] [--slowest <N>] [--seed <u64>] [--seeds <N>] [--fuzz <N>] [--replay <last\|seed\|path>] [--cache-dir <dir>] [--no-tests=error\|ok\|warn] [--cc <cc>] [--symbols] [--offline] [--override <name>=<path>] [--json]` | Discover and execute `test` blocks with deterministic seeds, timing summaries, and failure replay. |
| `stria emit-c <target> [-o <out.c>] [--lib] [--emit-header <out.h>] [--emit-cpp-header <out.hpp>] [--symbols] [--offline] [--override <name>=<path>]` | Emit standalone ISO C11 source with optional C11 and C++23 library headers. |
| `stria lock [project_dir] [--offline]` | Generate or update `stria.lock` with deterministic SHA-256 digests, or verify it offline with `--offline`. |
| `stria build-native <target> -o <out_exe> [-g \| --debug-info]` | Compile directly to a native x86-64 ELF64 executable. Use `-g` or `--debug-info` to emit DWARF v5 debug sections. |
| `stria new <dir> [--lib] [--name <pkg>]` | Create a new executable or library package with `stria.toml`, source entry, and `.gitignore`. |
| `stria fmt [--check] <file.stria \| dir>...` | Format Stria sources to 4-space LF style. `--check` exits 1 when any file differs. |
| `stria lint [--fix] [--dry-run] [--json] <file.stria \| dir>...` | Run static lint checks. `--dry-run` previews diagnostics without writing files, and `--fix` applies safe edits. |
| `stria query <symbols\|type\|layout\|cap-trace\|ir\|c\|cpp> ... [--json]` | Inspect compiled symbols, types, layouts, capability call graphs, IR, and C or C++ headers. |
| `stria lsp` | Start the JSON-RPC Language Server Protocol server on standard input and output. |
| `stria mcp` | Start the JSON-RPC MCP server on standard input and output. |

Cache files stay out of source trees. Stria stores caches in `$XDG_CACHE_HOME/stria/<project-hash>`, falls back to
`$HOME/.cache/stria/<project-hash>`, and accepts `--cache-dir` or `STRIA_CACHE_DIR` overrides. Use `std/testing/prop`
for seeded property testing and deterministic counterexample shrinking.

## Ownership and borrowing

Stria enforces memory safety at compile time with no garbage collector and no lifetime parameters.

- Use `in` (the default parameter mode) for shared read-only borrows.
- Use `inout` for exclusive mutable borrows on `var` or `inout` places. Write `inout x` at call sites.
- Use `move` to transfer ownership of an `Affine` or `linear` value. Write `move x` for named places.
- Use `view [T]` and `view mut [T]` for non-escaping slice borrows. Narrow returned views with `-> view(param) [T]`.
- Keep calls uniform. Stria has no value dot-methods, so call `Vec.push(inout xs, v)` instead of `xs.push(v)`.
- Use `Type.{ field: val }` for struct literals and `fn_name.[T](args)` for explicit generic arguments.

## Capabilities

Functions declare side effects in a `needs` clause and checked errors in a `fails` clause.

- `needs Alloc` grants heap allocation for `Vec`, `String`, and `Table`.
- `needs Scratch` grants scoped arena allocation for `TempVec` and `TempStr` inside `with Scratch = inout arena { ... }`.
- `needs Ffi` marks raw C and C++ calls. Discharge `Ffi` inside `trust("reason") { ... }` within modules listed in `ffi_modules`.
- `needs Tasks`, `Threads`, `Clock`, and `Rng` grant structured concurrency, OS threads, time queries, and random numbers.
- Bind custom or deterministic handlers lexically with `with Clock = ..., Rng = ... { ... }`.

## Tables and generational handles

Define Structure-of-Arrays storage with `table` and reference rows with 64-bit `Id[T]` handles.

- Hot columns stay 64-byte aligned, and `cold` fields live in a separate slab.
- Call `Table.insert`, `Table.remove`, `Table.get`, and `Table.is_alive` to manage rows safely.
- Stale `Id[T]` handles return `.None` after removal or slot reuse.
- Project disjoint columns (`in t.col.vel`, `inout t.col.pos`) inside `Table.each` and `Table.par_each` for alias-free iteration.

## GPU shaders

Mark data-parallel GPU and CPU compute functions with `@compute`, and graphics shaders with `@vertex` or `@fragment`.

- Annotate storage structs with `@flat @zero_pad @layout(std430)` and use GPU-legal `ZeroValid` types.
- Use wrapping or saturating integer operators (`+%`, `-%`, `*%`, `+|`, `-|`) inside shader bodies.
- Declare compute `@builtin(...)` parameters and `@workgroup var` shared memory inside `@compute` shaders.
- Bind `StorageImage2D` with `@format(...)`, `@readonly`, or `@writeonly`, and call `StorageImage2D.image_load`, `StorageImage2D.image_store`, or `StorageImage2D.image_size`.
- Bind `Texture2D`, `Sampler`, `Sampler3D`, `SamplerCube`, or `Sampler2DShadow`, and call `sample_grad`, `sample_bias`, `gather`, `query_levels`, or shadow compare methods.
- Declare descriptor arrays with `[T; N]` or read-only `view [T]`, and wrap divergent indices in `gpu.non_uniform(idx)`.
- Annotate `@fragment` functions with `@early_fragment_tests` or `@depth(greater | less | unchanged)`, and dual-source outputs with `@location(0) @index(0 | 1)`.
- Call `gpu.barrier()`, `gpu.memory_barrier()`, and `gpu.atomic_*` ops on `i32` or `u32` storage or workgroup targets.
- Run storage-and-push compute shaders deterministically on the CPU with `Shader.dispatch_cpu` for tests.
- Retrieve embedded Vulkan 1.2 SPIR-V 1.5 words with `Shader.spirv(shader_fn)` and push layouts with `Shader.Push[shader_fn]`.

## C and C++ interop

Confine foreign code to modules listed under `ffi_modules` in `stria.toml`.

1. Declare C or C++ headers and C sources in `[[c_headers]]`, `[[cpp_headers]]`, or `[[c_sources]]` in `stria.toml`.
2. Import headers inside an allowed module with `cimport "header.h" as c` or `cppimport "header.hpp" as cpp`.
3. Write safe wrappers with `overlay c "header.h" { ... }` or `overlay cpp "header.hpp" { ... }`.
4. Query indexed foreign declarations with `stria query c <path>` and `stria query cpp <path>`.

## Library emission

Export public C-ABI functions, inherent `impl` methods, types, and constants from a Stria library module for C and C++ callers.

- Build a static archive and headers with `stria build <target> --emit staticlib --emit-header <out.h> --emit-cpp-header <out.hpp> -o <libfoo.a>`.
- Build a shared library and headers with `stria build <target> --emit cdylib --emit-header <out.h> --emit-cpp-header <out.hpp> -o <libfoo.so>`.
- Emit C source and headers without linking with `stria emit-c <target> --lib --emit-header <out.h> --emit-cpp-header <out.hpp> -o <out.c>`.
- Non-`Plain` public structs export as opaque owning handles with `_destroy` functions in C11 and move-only RAII classes in C++23.
- `fails E` returns map to flat result structs in C11 and `std::expected` in C++23, and callback plus `userdata` pairs gain C++23 lambda overloads.
