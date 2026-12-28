// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

// Reference C11 implementation of the spatial-grid SoA boids simulation.
// Matches examples/boids/sim.stria for head-to-head performance and checksum verification.

#define _POSIX_C_SOURCE 200809L
#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#endif

#include <inttypes.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum {
    DEFAULT_COUNT = 2000,
    DEFAULT_STEPS = 200,
    DEFAULT_SEED = 42,
    DEFAULT_WIDTH = 800,
    DEFAULT_HEIGHT = 600,
    MAX_BOID_COUNT = 1000000,
    MAX_DIM = 8192,
    MAX_NEIGHBORS = 24,
    EMPTY_CELL = -1,
};

static const float PERCEPTION_RADIUS = 24.0f;
static const float PERCEPTION_SQ = 576.0f;
static const float SEPARATION_SQ = 81.0f;
static const float MAX_SPEED = 165.0f;
static const float MIN_SPEED = 55.0f;
static const float ALIGN_WEIGHT = 1.15f;
static const float COHESION_WEIGHT = 0.85f;
static const float SEPARATION_WEIGHT = 1.95f;
static const float STEER_RATE = 3.2f;
static const float MIN_WORLD_EXTENT = 72.0f;
static const float MAX_WORLD_EXTENT = 8192.0f;
static const float MAX_STEP_DT = 0.05f;
static const float DEFAULT_DT = 0.016f;

typedef struct
{
    float* px;
    float* py;
    float* vx;
    float* vy;
    float* nvx;
    float* nvy;
    int32_t* cell_head;
    int32_t* cell_next;
    size_t count;
    float world_w;
    float world_h;
    size_t grid_cols;
    size_t grid_rows;
    float inv_cell_x;
    float inv_cell_y;
    uint32_t frame;
} BoidsSim;

static uint64_t rng_next(uint64_t* state)
{
    *state += UINT64_C(0x9E3779B97F4A7C15);
    uint64_t z = *state;
    z = (z ^ (z >> 30U)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27U)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31U);
}

static float rng_unit_f32(uint64_t* state)
{
    const uint32_t bits = (uint32_t)(rng_next(state) >> 40U);
    return (float)bits * (1.0f / 16777216.0f);
}

static float clamp_world(float v)
{
    if (!(v >= MIN_WORLD_EXTENT)) {
        return MIN_WORLD_EXTENT;
    }
    if (!(v <= MAX_WORLD_EXTENT)) {
        return MAX_WORLD_EXTENT;
    }
    return v;
}

static float clamp_dt(float dt)
{
    if (!(dt > 0.0f)) {
        return 0.0f;
    }
    if (!(dt <= MAX_STEP_DT)) {
        return MAX_STEP_DT;
    }
    return dt;
}

static size_t clamp_cell(float coord, size_t limit)
{
    if ((limit == 0U) || !(coord >= 0.0f)) {
        return 0U;
    }
    const float max_f = (float)limit;
    if (!(coord < max_f)) {
        return limit - 1U;
    }
    const int32_t ci = (int32_t)coord;
    const size_t u = (size_t)ci;
    return (u >= limit) ? (limit - 1U) : u;
}

static int init_flock(BoidsSim* sim, size_t count, float width, float height, uint64_t seed)
{
    memset(sim, 0, sizeof(*sim));
    if ((count > (size_t)MAX_BOID_COUNT) || (count > (size_t)INT32_MAX)) {
        return 0;
    }

    const float w = clamp_world(width);
    const float h = clamp_world(height);
    size_t cols = (size_t)((int32_t)(w / PERCEPTION_RADIUS));
    size_t rows = (size_t)((int32_t)(h / PERCEPTION_RADIUS));
    if (cols < 3U) {
        cols = 3U;
    }
    if (rows < 3U) {
        rows = 3U;
    }
    if (cols > (SIZE_MAX / rows)) {
        return 0;
    }
    const size_t cell_count = cols * rows;
    if (cell_count > (SIZE_MAX / sizeof(int32_t))) {
        return 0;
    }
    const size_t alloc_n = (count > 0U) ? count : 1U;
    if ((alloc_n > (SIZE_MAX / sizeof(float))) || (alloc_n > (SIZE_MAX / sizeof(int32_t)))) {
        return 0;
    }

    sim->px = (float*)malloc(alloc_n * sizeof(float));
    sim->py = (float*)malloc(alloc_n * sizeof(float));
    sim->vx = (float*)malloc(alloc_n * sizeof(float));
    sim->vy = (float*)malloc(alloc_n * sizeof(float));
    sim->nvx = (float*)malloc(alloc_n * sizeof(float));
    sim->nvy = (float*)malloc(alloc_n * sizeof(float));
    sim->cell_head = (int32_t*)malloc(cell_count * sizeof(int32_t));
    sim->cell_next = (int32_t*)malloc(alloc_n * sizeof(int32_t));

    if (!sim->px || !sim->py || !sim->vx || !sim->vy || !sim->nvx || !sim->nvy || !sim->cell_head || !sim->cell_next) {
        return 0;
    }

    sim->count = count;
    sim->world_w = w;
    sim->world_h = h;
    sim->grid_cols = cols;
    sim->grid_rows = rows;
    sim->inv_cell_x = (float)cols / w;
    sim->inv_cell_y = (float)rows / h;
    sim->frame = 0U;

    for (size_t c = 0U; c < cell_count; ++c) {
        sim->cell_head[c] = EMPTY_CELL;
    }

    uint64_t rng = seed;
    for (size_t i = 0U; i < count; ++i) {
        const float x = rng_unit_f32(&rng) * w;
        const float y = rng_unit_f32(&rng) * h;
        float dx = 1.0f;
        float dy = 0.0f;
        float d2 = 1.0f;
        for (uint32_t attempt = 0U; attempt < 16U; ++attempt) {
            const float cx = (rng_unit_f32(&rng) * 2.0f) - 1.0f;
            const float cy = (rng_unit_f32(&rng) * 2.0f) - 1.0f;
            const float cand_d2 = (cx * cx) + (cy * cy);
            if ((cand_d2 > 0.01f) && (cand_d2 <= 1.0f)) {
                dx = cx;
                dy = cy;
                d2 = cand_d2;
                break;
            }
        }
        const float inv_len = 1.0f / sqrtf(d2);
        const float speed = MIN_SPEED + (rng_unit_f32(&rng) * (MAX_SPEED - MIN_SPEED));
        const float bvx = (dx * inv_len) * speed;
        const float bvy = (dy * inv_len) * speed;

        sim->px[i] = x;
        sim->py[i] = y;
        sim->vx[i] = bvx;
        sim->vy[i] = bvy;
        sim->nvx[i] = bvx;
        sim->nvy[i] = bvy;
        sim->cell_next[i] = EMPTY_CELL;
    }
    return 1;
}

static void destroy_flock(BoidsSim* sim)
{
    free(sim->px);
    free(sim->py);
    free(sim->vx);
    free(sim->vy);
    free(sim->nvx);
    free(sim->nvy);
    free(sim->cell_head);
    free(sim->cell_next);
}

static void step_flock(BoidsSim* sim, float dt)
{
    const float eff_dt = clamp_dt(dt);
    if ((eff_dt == 0.0f) || (sim->count == 0U)) {
        return;
    }

    const size_t n = sim->count;
    const size_t cols = sim->grid_cols;
    const size_t rows = sim->grid_rows;
    const size_t cell_count = cols * rows;
    const float inv_x = sim->inv_cell_x;
    const float inv_y = sim->inv_cell_y;
    const float w = sim->world_w;
    const float h = sim->world_h;
    const float half_w = w * 0.5f;
    const float half_h = h * 0.5f;
    const float neg_half_w = -half_w;
    const float neg_half_h = -half_h;
    const float max_sp2 = MAX_SPEED * MAX_SPEED;
    const float min_sp2 = MIN_SPEED * MIN_SPEED;
    const float steer_dt = STEER_RATE * eff_dt;

    float* restrict px = sim->px;
    float* restrict py = sim->py;
    float* restrict vx = sim->vx;
    float* restrict vy = sim->vy;
    float* restrict nvx = sim->nvx;
    float* restrict nvy = sim->nvy;
    int32_t* restrict head = sim->cell_head;
    int32_t* restrict next = sim->cell_next;

    for (size_t c = 0U; c < cell_count; ++c) {
        head[c] = EMPTY_CELL;
    }
    for (size_t i = 0U; i < n; ++i) {
        const size_t cx = clamp_cell(px[i] * inv_x, cols);
        const size_t cy = clamp_cell(py[i] * inv_y, rows);
        const size_t cell = (cy * cols) + cx;
        next[i] = head[cell];
        head[cell] = (int32_t)i;
    }

    for (size_t i = 0U; i < n; ++i) {
        const float xi = px[i];
        const float yi = py[i];
        const float vxi = vx[i];
        const float vyi = vy[i];
        const size_t cx = clamp_cell(xi * inv_x, cols);
        const size_t cy = clamp_cell(yi * inv_y, rows);

        float align_x = 0.0f;
        float align_y = 0.0f;
        float coh_x = 0.0f;
        float coh_y = 0.0f;
        float sep_x = 0.0f;
        float sep_y = 0.0f;
        uint32_t seen = 0U;

        for (size_t ry = 0U; ry < 3U; ++ry) {
            const size_t ny = (ry == 0U) ? ((cy == 0U) ? (rows - 1U) : (cy - 1U))
                                         : ((ry == 1U) ? cy : (((cy + 1U) == rows) ? 0U : (cy + 1U)));
            const size_t row_base = ny * cols;
            for (size_t rx = 0U; rx < 3U; ++rx) {
                const size_t nx = (rx == 0U) ? ((cx == 0U) ? (cols - 1U) : (cx - 1U))
                                             : ((rx == 1U) ? cx : (((cx + 1U) == cols) ? 0U : (cx + 1U)));

                int32_t j_i32 = head[row_base + nx];
                while ((j_i32 >= 0) && (seen < MAX_NEIGHBORS)) {
                    const size_t j = (size_t)j_i32;
                    j_i32 = next[j];
                    if (j == i) {
                        continue;
                    }

                    float dx = px[j] - xi;
                    float dy = py[j] - yi;
                    if (dx > half_w) {
                        dx -= w;
                    } else if (dx < neg_half_w) {
                        dx += w;
                    }
                    if (dy > half_h) {
                        dy -= h;
                    } else if (dy < neg_half_h) {
                        dy += h;
                    }

                    const float d2 = (dx * dx) + (dy * dy);
                    if ((d2 > 0.0001f) && (d2 < PERCEPTION_SQ)) {
                        align_x += vx[j];
                        align_y += vy[j];
                        coh_x += dx;
                        coh_y += dy;
                        if (d2 < SEPARATION_SQ) {
                            const float inv_d2 = 1.0f / (d2 + 1.0f);
                            sep_x -= dx * inv_d2;
                            sep_y -= dy * inv_d2;
                        }
                        seen += 1U;
                    }
                }
            }
        }

        float out_vx = vxi;
        float out_vy = vyi;
        if (seen > 0U) {
            const float inv_n = 1.0f / (float)seen;
            float ax = ((align_x * inv_n) - vxi) * ALIGN_WEIGHT;
            float ay = ((align_y * inv_n) - vyi) * ALIGN_WEIGHT;
            ax += (coh_x * inv_n) * COHESION_WEIGHT;
            ay += (coh_y * inv_n) * COHESION_WEIGHT;
            ax += (sep_x * 36.0f) * SEPARATION_WEIGHT;
            ay += (sep_y * 36.0f) * SEPARATION_WEIGHT;
            out_vx = vxi + (ax * steer_dt);
            out_vy = vyi + (ay * steer_dt);
        }

        const float sp2 = (out_vx * out_vx) + (out_vy * out_vy);
        if (sp2 > max_sp2) {
            const float scale = MAX_SPEED / sqrtf(sp2);
            out_vx *= scale;
            out_vy *= scale;
        } else if (sp2 < min_sp2) {
            if (sp2 > 0.0001f) {
                const float scale = MIN_SPEED / sqrtf(sp2);
                out_vx *= scale;
                out_vy *= scale;
            } else {
                out_vx = MIN_SPEED;
                out_vy = 0.0f;
            }
        }

        nvx[i] = out_vx;
        nvy[i] = out_vy;
    }

    for (size_t i = 0U; i < n; ++i) {
        vx[i] = nvx[i];
    }
    for (size_t i = 0U; i < n; ++i) {
        vy[i] = nvy[i];
    }
    for (size_t i = 0U; i < n; ++i) {
        px[i] = (vx[i] * eff_dt) + px[i];
    }
    for (size_t i = 0U; i < n; ++i) {
        py[i] = (vy[i] * eff_dt) + py[i];
    }
    for (size_t i = 0U; i < n; ++i) {
        float x = px[i];
        if (x < 0.0f) {
            x += w;
            if (x >= w) {
                x = 0.0f;
            }
        } else if (x >= w) {
            x -= w;
            if (x >= w) {
                x = 0.0f;
            }
        }
        px[i] = x;
    }
    for (size_t i = 0U; i < n; ++i) {
        float y = py[i];
        if (y < 0.0f) {
            y += h;
            if (y >= h) {
                y = 0.0f;
            }
        } else if (y >= h) {
            y -= h;
            if (y >= h) {
                y = 0.0f;
            }
        }
        py[i] = y;
    }

    sim->frame += 1U;
}

static uint64_t fnv1a_mix_u32(uint64_t h, uint32_t word)
{
    return (h ^ (uint64_t)word) * UINT64_C(0x00000100000001B3);
}

static uint32_t f32_bits(float v)
{
    uint32_t bits = 0U;
    memcpy(&bits, &v, sizeof(bits));
    return bits;
}

static uint64_t flock_checksum(const BoidsSim* sim)
{
    if (sim->count == 0U) {
        return 0U;
    }
    uint64_t h = UINT64_C(0xCBF29CE484222325);
    for (size_t i = 0U; i < sim->count; ++i) {
        h = fnv1a_mix_u32(h, f32_bits(sim->px[i]));
        h = fnv1a_mix_u32(h, f32_bits(sim->py[i]));
        h = fnv1a_mix_u32(h, f32_bits(sim->vx[i]));
        h = fnv1a_mix_u32(h, f32_bits(sim->vy[i]));
    }
    return fnv1a_mix_u32(h, sim->frame);
}

static bool parse_u64_strict(const char* s, uint64_t* out)
{
    if (!s || (*s == '\0')) {
        return false;
    }
    uint64_t acc = 0U;
    for (const unsigned char* p = (const unsigned char*)s; *p != '\0'; ++p) {
        if ((*p < '0') || (*p > '9')) {
            return false;
        }
        const uint64_t digit = (uint64_t)(*p - '0');
        if (acc > ((UINT64_MAX - digit) / 10U)) {
            return false;
        }
        acc = (acc * 10U) + digit;
    }
    *out = acc;
    return true;
}

static uint64_t monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    return ((uint64_t)ts.tv_sec * UINT64_C(1000000000)) + (uint64_t)ts.tv_nsec;
}

int main(int argc, char** argv)
{
    size_t count = (size_t)DEFAULT_COUNT;
    uint32_t steps = (uint32_t)DEFAULT_STEPS;
    uint64_t seed = (uint64_t)DEFAULT_SEED;
    uint32_t width = (uint32_t)DEFAULT_WIDTH;
    uint32_t height = (uint32_t)DEFAULT_HEIGHT;

    for (int i = 1; i < argc; ++i) {
        const char* arg = argv[i];
        if ((strcmp(arg, "--count") == 0) || (strcmp(arg, "--steps") == 0) || (strcmp(arg, "--seed") == 0)
            || (strcmp(arg, "--width") == 0) || (strcmp(arg, "--height") == 0)) {
            if ((i + 1) >= argc) {
                fprintf(stderr, "error: missing value for '%s'\n", arg);
                return 1;
            }
            const char* val_str = argv[++i];
            uint64_t parsed = 0U;
            if (!parse_u64_strict(val_str, &parsed)) {
                fprintf(stderr, "error: invalid integer '%s' for '%s'\n", val_str, arg);
                return 1;
            }
            if (strcmp(arg, "--count") == 0) {
                if (parsed > (uint64_t)MAX_BOID_COUNT) {
                    fprintf(stderr, "error: --count exceeds maximum of %d\n", (int)MAX_BOID_COUNT);
                    return 1;
                }
                count = (size_t)parsed;
            } else if (strcmp(arg, "--steps") == 0) {
                if (parsed > (uint64_t)UINT32_MAX) {
                    fprintf(stderr, "error: --steps exceeds u32 maximum\n");
                    return 1;
                }
                steps = (uint32_t)parsed;
            } else if (strcmp(arg, "--seed") == 0) {
                seed = parsed;
            } else if (strcmp(arg, "--width") == 0) {
                if ((parsed == 0U) || (parsed > (uint64_t)MAX_DIM)) {
                    fprintf(stderr, "error: --width must be in 1..%d\n", (int)MAX_DIM);
                    return 1;
                }
                width = (uint32_t)parsed;
            } else {
                if ((parsed == 0U) || (parsed > (uint64_t)MAX_DIM)) {
                    fprintf(stderr, "error: --height must be in 1..%d\n", (int)MAX_DIM);
                    return 1;
                }
                height = (uint32_t)parsed;
            }
        } else {
            fprintf(stderr, "error: unknown argument '%s'\n", arg);
            return 1;
        }
    }

    BoidsSim flock;
    if (!init_flock(&flock, count, (float)width, (float)height, seed)) {
        fprintf(stderr, "error: allocation failed\n");
        destroy_flock(&flock);
        return 1;
    }

    const uint64_t t0 = monotonic_ns();
    for (uint32_t s = 0U; s < steps; ++s) {
        step_flock(&flock, DEFAULT_DT);
    }
    const uint64_t t1 = monotonic_ns();

    const uint64_t elapsed_ns = (t1 > t0) ? (t1 - t0) : 1U;
    const uint64_t elapsed_us = elapsed_ns / 1000U;
    const uint64_t ms_whole = elapsed_us / 1000U;
    const uint64_t ms_frac = elapsed_us % 1000U;
    const double total_updates = (double)count * (double)steps;
    const double ups_f = (total_updates * 1000000000.0) / (double)elapsed_ns;
    uint64_t updates_per_sec = 0U;
    if (ups_f >= 18446744073709551616.0) {
        updates_per_sec = UINT64_MAX;
    } else if (ups_f > 0.0) {
        updates_per_sec = (uint64_t)ups_f;
    }
    const uint64_t checksum = flock_checksum(&flock);

    printf("boids=%zu steps=%" PRIu32 " checksum=%" PRIu64 " elapsed_ms=%" PRIu64 ".%03" PRIu64
           " updates_per_sec=%" PRIu64 "\n",
           count, steps, checksum, ms_whole, ms_frac, updates_per_sec);

    destroy_flock(&flock);
    return 0;
}
