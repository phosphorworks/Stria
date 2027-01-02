<!-- SPDX-FileCopyrightText: 2026 Phosphor Works Team -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Changelog

This page records the changes in each release of Stria.

## Unreleased

- Fix native x86-64 composite layout for structs containing `Table[T]`, `Option[T]`, and `TableRow` fields.
- Fix C11 codegen ordering so self-referential `Id[T]` columns inside `table T` compile cleanly.
- Fix C11 equality codegen for `@flat` structs without `@zero_pad`.
- Add struct field default values (`field: T = expr`) and functional struct update (`Type.{ field: val, ..base }`) across C11, native, and Wasm backends.
- Add declarative `[[codegen]]` hooks in `stria.toml` with incremental mtime caching and `--no-codegen`.
- Add the Stage 0 C++23 compiler frontend (lexer, interner, SoA AST, strict LL(2) parser, structured JSON diagnostics and CLI).
- Add the Stria v0.3 language specification and compiler design documentation.
