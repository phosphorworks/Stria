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

Stria is a real-time systems programming language in C++20 with no Qt. It targets data-oriented design, compile-time
memory safety without garbage collection or lifetime annotations, structured concurrency and direct C and C++ interop.
This repository holds the Stage 0 bootstrap compiler and the canonical language specification.

## Layout

| Path | What |
| --- | --- |
| `src/` | `stria_core` static library (source manager, structured diagnostics, SoA lexer and string interner, SoA AST, strict LL(2) parser, semantic/ownership checker and ISO C11 emitter) and the `stria` CLI |
| `tests/` | `stria_tests` GoogleTest suite covering sources, lexing, strict LL(2) parsing, semantic/ownership checking, end-to-end C11 execution and JSON output |
| `examples/` | Runnable `.stria` programs checked and executed by the test suite |
| `docs/` | `SPEC.llm.md` (canonical Stria v0.3 specification), `DESIGN.md` (compiler architecture) and `README.md` (index) |
| `cmake/` | `StriaDependencies.cmake` for the shared CI pin check |

## Build and test

```sh
cmake --workflow --preset dev
cmake --workflow --preset asan
```

- Needs a C++20 compiler (GCC or Clang), CMake 3.25, Ninja and GoogleTest.
- Target warnings use `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion` on GCC and Clang.
- CI runs `cpp-ci.yml` on Arch with GCC and Clang, pin checks, `clang-format` lint and staged install.
- The compiler, tests and docs are GPL-3.0-or-later. Configuration files are CC0-1.0.

## Rules

- Keep compiler data structures flat and Structure-of-Arrays (`u32` handles with `0` as the invalid sentinel) with no per-node heap allocations.
- Keep Stage 0 `stria_core` free of Qt and external runtime dependencies.
- Keep every implemented syntax and semantic rule aligned with `docs/SPEC.llm.md`.
