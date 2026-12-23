<!-- SPDX-FileCopyrightText: 2026 Phosphor Works Team -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Stria

Stria is a real-time systems programming language for data-oriented design, compile-time memory safety, structured
concurrency, direct C and C++ interop, and agent-first compiler tooling.

## Main features

- First-class Structure-of-Arrays tables (`table`) with 64-byte aligned hot columns, cold slabs and 64-bit generational handles (`Id[T]`).
- Lexical ownership, non-escaping `view` types, single-active `Scratch` arenas and opt-in `linear` resource handles with zero garbage collection and zero lifetime annotations.
- Structured fork-join concurrency (`scope`, `Table.par_each`, `WeakLock[T]`, explicit-ordering `Atomic[T]`) with no `async`/`await` coloring.
- Zero-overhead closures (`fn`, `fn mut`, `par fn`, `par fn once`, `own fn*`) and direct C/C++ FFI quarantined to manifest-authorized `ffi_modules`.
- Machine-first compiler tooling (`stria check --json`, prior-aware diagnostics, deterministic builds and strict LL(2) grammar).

## Build and test

Requirements: a C++20 compiler, CMake 3.25 or later, Ninja and GoogleTest.

```sh
cmake --workflow --preset dev
```

Run the CLI directly from `build/`:

```sh
./build/stria check --json path/to/file.stria
./build/stria dump-ast path/to/file.stria
```

## Documentation

- [Language specification (`SPEC.llm.md`)](docs/SPEC.llm.md)
- [Compiler and architecture design](docs/DESIGN.md)
- [Contributing](CONTRIBUTING.md)
