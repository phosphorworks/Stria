<!-- SPDX-FileCopyrightText: 2026 Phosphor Works Team -->
<!-- SPDX-License-Identifier: CC0-1.0 -->

# Contributing to Stria

This page tells you how to propose a change to Stria.
It also tells which licenses apply to your contribution, and how to record your agreement to them. Every
phosphor-works repository has this page. Only the table of licenses is different.

## Propose a change

1. Look for an issue about the change in the [workspace issues](https://github.com/phosphorworks/workspace/issues).
2. If there is no issue, open one from a [form](https://github.com/phosphorworks/workspace/issues/new/choose).
3. Before you start large work, wait for a maintainer to answer the issue.
4. Fork each repository that the change touches.
5. Make your commits on a branch of each fork.
6. Open a pull request to `main` of each repository.
7. In the text of each pull request, link the issue.

## Licenses

| Part of Stria | License |
| --- | --- |
| The compiler, its tests, its tools and its documentation | GPL-3.0-or-later |
| The configuration files, such as `.editorconfig` and `lefthook.yml` | CC0-1.0 |

The header of each file gives its license. A file that cannot hold a header, such as a JSON file, gets its license
from `REUSE.toml`. The license texts are in `LICENSES/`.

## Sign off your commits

Each commit must have a `Signed-off-by:` line certifying the
[Developer Certificate of Origin 1.1](https://developercertificate.org/) (`git commit -s`).
