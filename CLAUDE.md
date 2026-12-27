<!-- SPDX-FileCopyrightText: 2026 Phosphor Works Team -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

<!-- BEGIN shared: tools/sync writes this block from workspace/sync/claude-header.md. Change it there. -->
# Stria

This file has two parts. The rules that every phosphor-works repository follows come first, from the conventions of
the workspace repository, imported below. The sections after them belong to this repository only: what it is, its
layout, how to build and test it, and its own rules, code, skills and agents, and links to the other repositories.
A section here does not repeat a convention. When a section and the conventions disagree, change one of them so
that they agree.

The Claude Code tooling comes from the plugins that `.claude/settings.json` enables and `workspace/tools/setup`
installs. The `phosphor-works` plugin has the command guard, the shared skills (`phosphor-works:build`, `debug`,
`code-audit`, `record-lesson`, `new-repo`), the shared reviewers, and the lesson index, which adds the lessons that
fit each prompt.

@../workspace/claude/conventions.md
<!-- END shared -->

## Overview

Stria is a real-time systems programming language with no Qt dependency. It targets data-oriented design, compile-time
memory safety without garbage collection or lifetime annotations, structured concurrency and direct C and C++ interop.
This repository holds the self-hosted `stria` compiler in `compiler/` and the C++23 bootstrap seed `stria-bootstrap` in
`src/`. It also holds the standard library in `std/` and the canonical language specification in `docs/`.

## Layout

| Path | What |
| --- | --- |
| `compiler/` | Self-hosted `stria` compiler in Stria (`compiler/src/` and `compiler/stria.toml`) built into `build/stria` |
| `src/` | `stria_core` static library and the `stria-bootstrap` C++23 bootstrap seed compiler |
| `std/` | Stria standard library modules installed to `share/stria/std` |
| `tests/` | `stria_tests` GoogleTest suite covering the bootstrap seed, self-hosted compiler, native backends, CLI tooling, LSP, MCP and staged install |
| `examples/` | Runnable single-file and multi-module `.stria` programs checked and executed by the test suite |
| `docs/` | `SPEC.llm.md` (canonical Stria v0.3 specification), `DESIGN.md` (compiler architecture) and `README.md` (index) |
| `cmake/` | `StriaDependencies.cmake` for the shared CI pin check, `StriaConfig.cmake.in` and `StriaHelpers.cmake` (`stria_add_library`) |

## Build and test

```sh
cmake --workflow --preset dev
cmake --workflow --preset asan
```

- Needs a C++23 compiler (GCC or Clang), a C11 compiler, CMake 3.25, Ninja and GoogleTest.
- CMake compiles `stria-bootstrap`, emits C11 for `compiler/`, builds a first-generation seed and produces
  `build/stria`. On Linux x86-64, `build/stria` is a static zero-libc ELF64 binary. On other hosts, CMake compiles
  `build/stria` from second-generation C11.
- `cmake --install` installs `bin/stria`, `share/stria/std` and the CMake package files (`StriaConfig.cmake`,
  `StriaConfigVersion.cmake`, `StriaHelpers.cmake`) under `${CMAKE_INSTALL_LIBDIR}/cmake/Stria`. To install
  `bin/stria-bootstrap` alongside `stria`, pass `-DSTRIA_INSTALL_BOOTSTRAP=ON` during configure.
- Target warnings use `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion` on GCC and Clang.
- CI runs `cpp-ci.yml` on Arch with GCC and Clang, pin checks, `clang-format` lint and staged install.
- The compiler, tests and docs are GPL-3.0-or-later. Configuration files are CC0-1.0.

## Rules

- Keep compiler data structures flat and Structure-of-Arrays (`u32` handles with `0` as the invalid sentinel) with no per-node heap allocations.
- Keep `stria_core` and `stria-bootstrap` free of Qt and external runtime dependencies.
- Keep every implemented syntax and semantic rule aligned with `docs/SPEC.llm.md`.
