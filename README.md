<!-- SPDX-FileCopyrightText: 2026 Phosphor Works Team -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Stria

Stria is a real-time systems programming language for data-oriented design, compile-time memory safety, structured
concurrency and direct C and C++ interop. This repository holds the Stage 0 bootstrap compiler in C++23 and the
language specification.

## Features

- The Stage 0 compiler lexes, parses, type-checks and compiles Stria programs to ISO C11 (`emit-c`, `build`, `run` and `test`). It supports multi-module projects with `stria.toml`, `import`, `pub` visibility, `[[dep_rules]]`, `std/` library modules, `ffi_modules` and `allow_ffi_deps`.
- The semantic checker enforces explicit casts, immutability, explicit `inout` borrows, aliasing checks, affine moves, exhaustive `match` and `linear` must-consume rules. It checks generics, structural bounds (`Plain`, `BitValid`, `ZeroValid`, `ArenaSafe`, `Flat`), `distinct`, `..zeroed`, endian and bit-width integers, `fails` errors, `needs`/`with` capabilities and non-escaping closures. It validates `@extern("C")`, `cimport`, `cppimport`, `overlay c`, `overlay cpp`, `CPtr` and open `extern(c) enum`. It checks layout attributes (`@flat`, `@zero_pad`, `@packed`, `@layout`, `@repr(C)`, `@align`, `@abi_hash`), `static_assert` and SIMD `vec[T, N]`. It also checks structured concurrency (`scope`, `Scope.spawn`, `Task.join`), `Send`/`Share` bounds, `@thread_confined`, `Table.each`, `Table.par_each`, `independent for`, `Atomic[T]` and `WeakLock[T]`.
- The compiler indexes C and C++ headers with a `.cidx` cache and emits ISO C11 plus C++23 bridges. It generates checked trapping arithmetic, wrapping and saturating operators, 64-byte aligned SoA `table` columns and LIFO `defer`/`errdefer`. It also emits lifted closures, `ErrorTrace` stacks, capability dispatch, bit-packed helpers, `_Static_assert` checks, SIMD helpers and isolated `stria test` runners. It lowers `Slice` and `vec` intrinsics, C11 `<stdatomic.h>` operations, `pthread` locks, `scope` cleanup, parallel `Table.par_each` workers and `CppError` exception bridges.
- The `stria check --json` command emits structured diagnostics with exact byte spans, hints and machine-applicable edits.
- The `stria query` subcommands inspect symbols, types, traits, byte layouts, capability traces and C or C++ headers in text or JSON.
- The `stria mcp` command runs a zero-dependency JSON-RPC 2.0 stdio MCP server that exposes checking and compiler queries as tools.
- The specification defines generational `Id[T]` handles, non-escaping `view` types, `Scratch` arenas, structured concurrency and quarantined C and C++ FFI.

## Install

Stria has no binary packages yet. Build from source to run `stria`.

## Build

You need a C++23 compiler, CMake 3.25 or later, Ninja and GoogleTest.

```sh
cmake --workflow --preset dev
```

Run the CLI from `build/`:

```sh
./build/stria check --json examples/particles.stria
./build/stria run examples/particles.stria
./build/stria run examples/generics.stria
./build/stria run examples/errors_caps_linear.stria
./build/stria run examples/closures_ffi_std.stria
./build/stria run examples/layouts_simd.stria
./build/stria run examples/concurrency.stria
./build/stria test examples/closures_ffi_std.stria
./build/stria test examples/layouts_simd.stria
./build/stria test examples/concurrency.stria
./build/stria test std/core.stria
./build/stria run examples/project
./build/stria run examples/cimport_overlay
./build/stria test examples/cimport_overlay
./build/stria query symbols --json examples/layouts_simd.stria
./build/stria query layout --json examples/layouts_simd.stria PaddedKey
./build/stria query cap-trace --json examples/concurrency.stria main
./build/stria query c --json examples/cimport_overlay
./build/stria query cpp --json examples/cimport_overlay
./build/stria mcp
./build/stria dump-ast examples/hello.stria
```

## Documentation

- [Documentation index](docs/README.md)
- [Language specification](docs/SPEC.llm.md)
- [Compiler and architecture design](docs/DESIGN.md)

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you open a pull request.

## License

The compiler, its tests, its tools and its documentation are licensed under GPL-3.0-or-later. Configuration files are
licensed under CC0-1.0. Full texts are in `LICENSES/`.
