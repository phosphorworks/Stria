<!-- SPDX-FileCopyrightText: 2026 Phosphor Works Team -->
<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Stria SoA Boids

This example implements a data-oriented boids flocking simulation in Stria. The portable simulation core compiles to browser WebAssembly with Wasm 2.0 SIMD and an RGBA8888 framebuffer. It also builds as a standalone Linux x86-64 binary and portable C11.

## Contents

| File | Purpose |
| --- | --- |
| `sim.stria` | Portable SoA boids simulation, uniform spatial grid, SIMD trail decay, RGBA8888 renderer, and FNV-1a checksum. |
| `native_main.stria` | Linux x86-64 native and C11 runner with headless benchmark mode and live `--term` terminal rendering. |
| `wasm_main.stria` | Portable WebAssembly entrypoint with persistent linear-memory state and `f32x4` SIMD integration. |
| `index.html` | Self-contained HTML5 `<canvas>` viewer that blits the Wasm RGBA8888 framebuffer directly. |
| `bench_c.c` | Portable C11 reference implementation for direct throughput and checksum comparison. |
| `bench.sh` | Reproducible Linux x86-64 benchmark script for Stria native x86-64, Stria C11, and reference C11. |
| `stria.toml` | Package manifest that sets `native_main.stria` as the default entry and allows `Sys.slice_ptr` in `wasm_main`. |

## Use

Build Stria first so `./build/stria` is available from the repository root.

### Linux x86-64

1. Build the standalone Linux x86-64 binary from the repository root.

   ```sh
   ./build/stria build-native examples/boids/native_main.stria -o /tmp/boids_native
   ```

2. Run the headless benchmark.

   ```sh
   /tmp/boids_native --count 4000 --steps 400 --seed 42
   ```

3. Add `--term` to render the simulation live in a terminal.

   ```sh
   /tmp/boids_native --term --count 1000 --steps 300 --fps 30
   ```

| Option | Behavior |
| --- | --- |
| `--term` | Selects `kitty` when `TERM_PROGRAM=afterglow`, `KITTY_WINDOW_ID` is non-empty, or `TERM` contains `kitty` or `afterglow`. Otherwise selects `halfblock`. |
| `--term=kitty` | Streams the trail framebuffer as zlib-compressed RGB24 with Kitty Graphics Protocol (`640x400` pixels default) and DEC 2026 synchronized output. |
| `--term=halfblock` | Renders the trail framebuffer with 24-bit true-color `▀` half-blocks sized to the terminal window (`100x30` cells when piped). |
| `--term=ascii` | Renders directional Unicode arrows on an `80x28` character grid. |
| `--fps <N>` | Caps terminal playback at `N` frames per second (`30` by default). Set `0` for uncapped playback. |

### Browser WebAssembly

1. Compile `wasm_main.stria` to `examples/boids/boids.wasm`.

   ```sh
   ./build/stria build-native examples/boids/wasm_main.stria --target wasm32 -o examples/boids/boids.wasm
   ```

2. Serve the `examples/boids` directory over HTTP.

   ```sh
   python3 -m http.server 8080 --directory examples/boids
   ```

3. Open `http://localhost:8080/index.html` in a browser with Wasm 2.0 SIMD support.

### Linux x86-64 C11 benchmark

Run `bench.sh` on Linux x86-64 to compile and compare Stria native x86-64, Stria C11, and `bench_c.c` at `-O3`.

```sh
./examples/boids/bench.sh
```

The script verifies that all three targets produce the exact same 64-bit checksum before it exits.

## License

This example uses the GNU General Public License v3.0 or later. See [`../../LICENSES/GPL-3.0-or-later.txt`](../../LICENSES/GPL-3.0-or-later.txt) for the full text.
