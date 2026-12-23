<!-- SPDX-FileCopyrightText: 2026 Phosphor Works Team -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Stria

Stria is a real-time systems programming language for data-oriented design, compile-time memory safety, structured
concurrency and direct C and C++ interop. This repository holds the Stage 0 bootstrap compiler in C++20 and the
language specification.

## Features

- The Stage 0 frontend lexes and parses the Stria v0.3 grammar with flat Structure-of-Arrays token and AST pools.
- The `stria check --json` command emits structured diagnostics with exact byte spans, hints and machine-applicable edits.
- The parser enforces flat operator precedence families, newline statement termination and prior-aware error recovery.
- The specification defines SoA `table` types, generational `Id[T]` handles, non-escaping `view` types, `Scratch` arenas, `linear` handles, structured concurrency and quarantined C and C++ FFI.

## Install

Stria has no binary packages yet. Build from source to run `stria`.

## Build

You need a C++20 compiler, CMake 3.25 or later, Ninja and GoogleTest.

```sh
cmake --workflow --preset dev
```

Run the CLI from `build/`:

```sh
./build/stria check --json path/to/file.stria
./build/stria dump-ast path/to/file.stria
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
