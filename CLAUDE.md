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

Stria is a real-time systems programming language designed for data-oriented design, strict compile-time memory safety
without garbage collection or explicit lifetime annotations, structured concurrency, zero-overhead lambdas, direct C
and C++ library interop, and LLM-first tooling. This repository holds the Stage 0 bootstrap compiler in C++20 (zero Qt)
and the canonical language specification.

## Layout

| Path | What |
| --- | --- |
| `src/` | `stria_core` static library (source manager, structured diagnostics, SoA lexer and string interner, SoA AST, strict LL(2) parser) and the `stria` CLI |
| `tests/` | `stria_tests` GoogleTest suite covering lexing, strict LL(2) parsing, flat precedence rules, prior-aware diagnostics and JSON output |
| `docs/SPEC.llm.md` | Canonical LLM-ready Stria v0.3 specification |
| `docs/DESIGN.md` | Architecture, soundness invariants and compiler design blueprint |

## Build and test

```sh
../workspace/tools/run-slot cmake --workflow --preset dev
../workspace/tools/run-slot cmake --workflow --preset asan
```

- Needs a C++20 compiler (GCC or Clang), CMake 3.25, Ninja and GoogleTest.
- Builds with `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion`. Zero warnings under both GCC and Clang is required.
- Every build and test run runs inside `../workspace/tools/run-slot`.

## Rules

- Keep compiler data structures flat and Structure-of-Arrays (`u32` handles with `0` as the invalid sentinel) with no per-node heap allocations.
- Keep `stria` free of Qt and external runtime dependencies in Stage 0 core.
- Every syntax or semantic rule implemented in `src/` must match `docs/SPEC.llm.md` exactly.
