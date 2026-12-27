<!-- SPDX-FileCopyrightText: 2026 Phosphor Works Team -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Stria

Stria is a real-time systems programming language for data-oriented design, compile-time memory safety, structured
concurrency and direct C and C++ interop. This repository holds the self-hosted `stria` compiler, the C++23 bootstrap
seed (`stria-bootstrap`), the standard library and the language specification.

## Features

- The unified self-hosted `stria` binary runs `check`, `build`, `build-native`, `emit-c`, `run`, `test`, `fmt`, `lint`,
  `new`, `query`, `lsp` and `mcp`. On Linux x86-64, `build`, `run` and `test` default to standalone zero-libc native
  code generation. To emit ISO C11 or use C and C++ interop, pass `--backend=c`.
- Multi-module projects use `stria.toml`, `import`, `pub` visibility, `[[dep_rules]]`, `std/` library modules,
  `ffi_modules` and `allow_ffi_deps`.
- The semantic checker enforces explicit casts, immutability, explicit `inout` borrows, aliasing checks, affine moves,
  exhaustive `match` and `linear` must-consume rules. It checks generics, structural bounds (`Plain`, `BitValid`,
  `ZeroValid`, `ArenaSafe`, `Flat`), `distinct`, `..zeroed`, endian and bit-width integers, `fails` errors,
  `needs`/`with` capabilities and non-escaping closures. It validates `@extern("C")`, `cimport`, `cppimport`,
  `overlay c`, `overlay cpp`, `CPtr` and open `extern(c) enum`. It also checks layout attributes (`@flat`, `@zero_pad`,
  `@packed`, `@layout`, `@repr(C)`, `@align`, `@abi_hash`), `static_assert` and SIMD `vec[T, N]`. It also checks
  structured concurrency (`scope`, `Scope.spawn`, `Task.join`), `Send`/`Share` bounds, `@thread_confined`,
  `Table.each`, `Table.par_each`, `independent for`, `Atomic[T]` and `WeakLock[T]`.
- The native backend emits standalone x86-64 and AArch64 ELF64 executables, Wasm32 and Wasm64 modules, Windows PE and
  COFF artifacts and macOS Mach-O binaries. The C backend indexes C and C++ headers with a `.cidx` cache and emits ISO
  C11 plus C++23 bridges.
- The `stria check --json` command emits structured diagnostics with exact byte spans, hints and machine-applicable
  edits.
- The `stria query` subcommands inspect symbols, types, byte layouts, capability traces, RVSDG IR and C or C++ headers
  in text or JSON.
- The `stria lsp` and `stria mcp` commands run zero-dependency JSON-RPC 2.0 stdio servers for editors and agents.
- The specification defines generational `Id[T]` handles, non-escaping `view` types, `Scratch` arenas, structured
  concurrency and quarantined C and C++ FFI.

## Install

Stria has no binary packages yet. Build from source and install `bin/stria`, `share/stria/std` and the CMake package
files (`StriaConfig.cmake` and `StriaHelpers.cmake`) under `lib/cmake/Stria` with CMake:

```sh
cmake --preset release
cmake --build build-release
cmake --install build-release --prefix ~/.local
```

The installed `stria` binary locates `../share/stria/std` automatically. To install `bin/stria-bootstrap` alongside
`stria`, pass `-DSTRIA_INSTALL_BOOTSTRAP=ON` during configure.

## Build

You need a C++23 compiler, a C11 compiler, CMake 3.25 or later, Ninja and GoogleTest.

```sh
cmake --workflow --preset dev
```

CMake builds the C++23 bootstrap seed (`build/stria-bootstrap`) and bootstraps `compiler/` into the unified self-hosted
binary at `build/stria`. Run the CLI from `build/`:

```sh
./build/stria --help
./build/stria check --json examples/particles.stria
./build/stria build examples/hello.stria -o /tmp/hello
./build/stria run examples/hello.stria
./build/stria run --backend=c examples/particles.stria
./build/stria test examples/hello.stria
./build/stria fmt --check examples/hello.stria
./build/stria lint examples/hello.stria
./build/stria new /tmp/hello_pkg
./build/stria query symbols --json examples/layouts_simd.stria
./build/stria query layout --json examples/layouts_simd.stria PaddedKey
./build/stria query cap-trace --json examples/concurrency.stria main
./build/stria lsp
./build/stria mcp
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
