// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "EmitC.h"
#include "Formatter.h"
#include "Lexer.h"
#include "Linter.h"
#include "Parser.h"
#include "Rvsdg.h"
#include "SelfHostTestHelpers.h"
#include "Sema.h"
#include "Source.h"
#include "SpirvEmit.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <bit>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace SpirvControlFlowHelpersSpecConstDetail {

struct CheckedUnit
{
    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    Stria::AstPool ast;
    Stria::NodeId root = Stria::kInvalidNode;
    Stria::SemaResult sema;

    bool hasCode(std::string_view code) const
    {
        for (const auto& d : diags.diagnostics()) {
            if (d.code == code) {
                return true;
            }
        }
        return false;
    }
};

CheckedUnit checkSource(std::string_view code)
{
    CheckedUnit u;
    const auto fid = u.sources.addFile("<ctrl_helpers_spec_const_test>", std::string(code));
    const auto tokens = Stria::lexFile(fid, u.sources, u.strings, u.diags);
    u.root = Stria::parseFile(tokens, u.sources, u.strings, u.ast, u.diags);
    if (!u.diags.hasErrors()) {
        u.sema = Stria::checkModule(u.ast, u.root, u.strings, u.diags);
    }
    return u;
}

void validateSpirv15Vulkan12(const std::vector<uint32_t>& words, const std::string& label)
{
    ASSERT_GE(words.size(), 5U) << label;
    EXPECT_EQ(words[0], 0x07230203U) << label;
    EXPECT_EQ(words[1], 0x00010500U) << label;
    EXPECT_GT(words[3], 1U) << label;
    EXPECT_EQ(words[4], 0U) << label;

    if (!StriaTest::hasExecutableInPath("spirv-val")) {
        if (std::getenv("CI") != nullptr) {
            ADD_FAILURE() << "spirv-val must be available in CI (" << label << ")";
        }
        return;
    }
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_ctrl_spv");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto spvPath = tmpDir / "shader.spv";
    {
        std::ofstream out(spvPath, std::ios::binary);
        out.write(reinterpret_cast<const char*>(words.data()),
                  static_cast<std::streamsize>(words.size() * sizeof(uint32_t)));
        ASSERT_TRUE(out.good());
    }
    const auto valRes = StriaTest::runCommand({"spirv-val", "--target-env", "vulkan1.2", spvPath.string()});
    if (valRes.exitCode != 0 && StriaTest::hasExecutableInPath("spirv-dis")) {
        const auto disRes = StriaTest::runCommand({"spirv-dis", spvPath.string()});
        ADD_FAILURE() << "spirv-val failed for " << label << "\nstderr:\n"
                      << valRes.stderrText << "\ndisassembly:\n"
                      << disRes.stdoutText;
    } else {
        EXPECT_EQ(valRes.exitCode, 0) << label << "\nstderr:\n" << valRes.stderrText;
    }
}

bool spirvHasOpcode(const std::vector<uint32_t>& words, uint16_t targetOp)
{
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == targetOp) {
            return true;
        }
        pos += wc;
    }
    return false;
}

bool spirvHasDecorateVal(const std::vector<uint32_t>& words, uint32_t dec, uint32_t val)
{
    constexpr uint16_t kOpDecorate = 71U;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == kOpDecorate && wc >= 4U && words[pos + 2U] == dec && words[pos + 3U] == val) {
            return true;
        }
        pos += wc;
    }
    return false;
}

bool spirvHasExecutionMode(const std::vector<uint32_t>& words, uint32_t mode)
{
    constexpr uint16_t kOpExecutionMode = 16U;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == kOpExecutionMode && wc >= 3U && words[pos + 2U] == mode) {
            return true;
        }
        pos += wc;
    }
    return false;
}

bool spirvFindSpecConstWord(const std::vector<uint32_t>& words, uint32_t specId, uint32_t& outWord)
{
    constexpr uint16_t kOpSpecConstant = 50U;
    constexpr uint16_t kOpDecorate = 71U;
    constexpr uint32_t kDecSpecId = 1U;
    std::set<uint32_t> targetIds;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == kOpDecorate && wc >= 4U && words[pos + 2U] == kDecSpecId && words[pos + 3U] == specId) {
            targetIds.insert(words[pos + 1U]);
        }
        pos += wc;
    }
    pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == kOpSpecConstant && wc >= 4U && targetIds.contains(words[pos + 2U])) {
            outWord = words[pos + 3U];
            return true;
        }
        pos += wc;
    }
    return false;
}

bool spirvHasHelperParamNonUniformAndLoad(const std::vector<uint32_t>& words)
{
    constexpr uint16_t kOpFunctionParameter = 55U;
    constexpr uint16_t kOpLoad = 61U;
    constexpr uint16_t kOpDecorate = 71U;
    constexpr uint32_t kDecNonUniform = 5300U;
    std::set<uint32_t> nonUniformIds;
    std::set<uint32_t> paramIds;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == kOpDecorate && wc >= 3U && words[pos + 2U] == kDecNonUniform) {
            nonUniformIds.insert(words[pos + 1U]);
        } else if (op == kOpFunctionParameter && wc >= 3U) {
            paramIds.insert(words[pos + 2U]);
        }
        pos += wc;
    }
    bool sawParamNu = false;
    bool sawLoadFromNuParam = false;
    pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == kOpFunctionParameter && wc >= 3U && nonUniformIds.contains(words[pos + 2U])) {
            sawParamNu = true;
        } else if (op == kOpLoad && wc >= 4U && paramIds.contains(words[pos + 3U])
                   && nonUniformIds.contains(words[pos + 3U]) && nonUniformIds.contains(words[pos + 2U])) {
            sawLoadFromNuParam = true;
        }
        pos += wc;
    }
    return sawParamNu && sawLoadFromNuParam;
}

bool spirvHasHelperParamDirectStore(const std::vector<uint32_t>& words)
{
    constexpr uint16_t kOpFunction = 54U;
    constexpr uint16_t kOpFunctionParameter = 55U;
    constexpr uint16_t kOpFunctionEnd = 56U;
    constexpr uint16_t kOpStore = 62U;
    std::vector<uint32_t> curParams;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == kOpFunction) {
            curParams.clear();
        } else if (op == kOpFunctionParameter && wc >= 3U) {
            curParams.push_back(words[pos + 2U]);
        } else if (op == kOpStore && wc >= 3U && curParams.size() >= 2U) {
            if (words[pos + 1U] == curParams[0] && words[pos + 2U] == curParams[1]) {
                return true;
            }
        } else if (op == kOpFunctionEnd) {
            curParams.clear();
        }
        pos += wc;
    }
    return false;
}

std::map<std::string, std::vector<uint32_t>> parseDumpedSpirvStdout(const std::string& out)
{
    std::map<std::string, std::vector<uint32_t>> res;
    std::istringstream iss(out);
    std::string line;
    std::string curName;
    while (std::getline(iss, line)) {
        if (line.rfind("SHADER ", 0) == 0) {
            curName = line.substr(7);
            res[curName] = {};
        } else if (!curName.empty() && !line.empty()) {
            res[curName].push_back(static_cast<uint32_t>(std::stoul(line)));
        }
    }
    return res;
}

bool buildAndRunUbsanC11(const std::filesystem::path& cPath, const std::string& cc, const std::filesystem::path& outBin,
                         std::string& errOut)
{
    std::vector<std::string> args = {
        cc,
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Werror",
        "-Wno-psabi",
        "-O1",
        "-fsanitize=undefined",
        "-fno-sanitize-recover=all",
        cPath.string(),
        "-o",
        outBin.string(),
        "-lm",
    };
    const StriaTest::ProcResult buildRes = StriaTest::runCommand(args);
    if (buildRes.exitCode != 0 || !buildRes.stderrText.empty()) {
        errOut = "ubsan compile failed:\n" + buildRes.stderrText;
        return false;
    }
    const StriaTest::ProcResult runRes = StriaTest::runCommand({outBin.string()});
    if (runRes.exitCode != 0 || !runRes.stderrText.empty()) {
        errOut = "ubsan run failed (exit=" + std::to_string(runRes.exitCode) + "):\n" + runRes.stderrText;
        return false;
    }
    return true;
}

constexpr const char* kControlFlowHelpersSpecConstProgram = R"stria(module main

@spec_const(id = 0)
const ENABLE_FOG: bool = false

@spec_const(id = 1)
const MAX_STEPS: u32 = 4u32

@spec_const(id = 2)
const BIAS: f32 = 0.005f32

@spec_const(3)
const MODE_OFFSET: i32 = -2i32

@spec_const(id = 4)
const WG_X: u32 = 8u32

@spec_const(id = 5)
const ENABLE_TINT: bool = true

enum ShadeMode {
    Flat,
    Smooth,
    Fog,
    Rim,
}

@flat @layout(std140)
struct SceneUbo {
    color: f32x4,
    gain: f32,
}

@flat
struct MaterialState {
    tint: f32x4,
    weight: f32,
}

@flat
struct VertOut {
    @builtin(position) pos: f32x4,
    @location(0) uv: f32x2,
    @location(1) @interp(flat) mode_tag: u32,
}

@flat
struct FragOut {
    @location(0) color: f32x4,
}

fn inner_inout_step(inout acc: f32, inout v: f32x4, delta: f32) {
    acc = acc + delta
    v = v + f32x4.new(delta, delta, delta, 0.0f32)
}

fn nested_inout_step(inout acc: f32, inout v: f32x4, mode: ShadeMode) {
    let bonus = match mode {
        .Flat | .Smooth => 0.25f32,
        .Fog => BIAS,
        .Rim => 1.5f32,
    }
    inner_inout_step(inout acc, inout v, bonus)
}

fn accumulate_mat(inout m: mat4, inout s: MaterialState, scale: f32) {
    m = m * scale
    s.tint = s.tint * scale
    s.weight = s.weight + scale
}

fn mutate_arr_helper(inout arr: [f32; 4], idx: u32) -> f32 {
    let add_val = match idx {
        0u32 | 1u32 => 1.0f32,
        2u32 => 2.0f32,
        other => f32.from(other),
    }
    arr[0usize] = arr[0usize] + add_val
    arr[0usize]
}

fn sample_combined_helper(s: Sampler2D, uv: f32x2) -> f32x4 {
    Sampler2D.sample(s, uv)
}

fn sample_split_lod_helper(tex: Texture2D, samp: Sampler, uv: f32x2, lod: f32) -> f32x4 {
    Texture2D.sample_lod(tex, samp, uv, lod)
}

fn nested_desc_forward(s: Sampler2D, ubo: Uniform[SceneUbo], uv: f32x2) -> f32x4 {
    let base = sample_combined_helper(s, uv)
    let scene = Uniform.get(ubo)
    let fog_scale = if ENABLE_FOG { 0.5f32 } else { 1.0f32 }
    (base * scene.color) * (scene.gain * fog_scale + BIAS)
}

fn sample_from_array_helper(arr: [Sampler2D; 2], idx: u32, uv: f32x2) -> f32x4 {
    sample_combined_helper(arr[idx], uv)
}

fn copy_f32_img(img: StorageImage2D, coord: i32x2) -> f32x4 {
    StorageImage2D.image_load(img, coord)
}

fn image_rw_helper(@format(rgba32f) img: StorageImage2D, coord: i32x2, delta: f32x4) -> f32x4 {
    let cur = StorageImage2D.image_load(img, coord)
    let next = cur + delta
    StorageImage2D.image_store(img, coord, next)
    next
}

@vertex
fn vert_ctrl(
    @location(0) pos: f32x4,
    @location(1) uv: f32x2,
    @location(2) kind: i32,
    @binding(set = 0, binding = 0) ubo: Uniform[SceneUbo],
    @binding(set = 0, binding = 1) tex: Texture2D,
    @binding(set = 0, binding = 2) samp: Sampler,
) -> VertOut {
    let shifted = kind +% MODE_OFFSET
    let scale = match shifted {
        -2i32 => 0.5f32,
        0i32 | 1i32 => 1.0f32,
        n if n > 5i32 => 2.0f32,
        _ => 0.75f32,
    }
    let fog_boost = match ENABLE_FOG {
        true => 0.25f32,
        false => 0.0f32,
    }
    var m = mat4(1.0f32)
    var st = MaterialState.{ tint: Uniform.get(ubo).color, weight: scale + fog_boost }
    var extra = st.tint
    accumulate_mat(inout m, inout st, 1.25f32)
    inner_inout_step(inout st.weight, inout extra, BIAS)
    let sampled = sample_split_lod_helper(tex, samp, uv, 0.0f32)
    let out_pos = (m * pos) + (sampled * st.weight) + (extra * 0.0f32)
    let tag = if ENABLE_TINT { 1u32 } else { 0u32 }
    VertOut.{ pos: out_pos, uv: uv, mode_tag: tag }
}

@fragment
fn frag_ctrl(
    @location(0) uv: f32x2,
    @location(1) @interp(flat) mode_tag: u32,
    @binding(set = 0, binding = 0) ubo: Uniform[SceneUbo],
    @binding(set = 0, binding = 1) samp: Sampler2D,
    @binding(set = 0, binding = 2) samp_arr: [Sampler2D; 2],
    @binding(set = 0, binding = 3) @format(rgba8) @readonly img8: StorageImage2D,
    @binding(set = 0, binding = 4) @format(rgba32f) @readonly img32: StorageImage2D,
) -> FragOut {
    var acc = 0.0f32
    var col = nested_desc_forward(samp, ubo, uv)
    match mode_tag {
        0u32 => {
            acc = acc + 1.0f32
        },
        1u32 | 2u32 => {
            acc = acc + 2.0f32
        },
        99u32 => {
            gpu.discard()
        },
        _ => {
            acc = acc + 0.5f32
        },
    }
    let shade = match mode_tag {
        0u32 => ShadeMode.Flat,
        1u32 => ShadeMode.Smooth,
        2u32 => ShadeMode.Fog,
        _ => ShadeMode.Rim,
    }
    nested_inout_step(inout acc, inout col, shade)
    var weights: [f32; 4] = [0.5f32, 1.0f32, 1.5f32, 2.0f32]
    let w0 = mutate_arr_helper(inout weights, mode_tag)
    let from_arr = sample_from_array_helper(samp_arr, 1u32, uv)
    let c8 = copy_f32_img(img8, i32x2.new(0i32, 0i32))
    let c32 = copy_f32_img(img32, i32x2.new(0i32, 0i32))
    FragOut.{ color: (col + from_arr + c8 + c32) * (acc + w0) }
}

@compute(wg = (WG_X, 1, 1))
fn comp_ctrl(
    @builtin(global_invocation_id) gid: u32x3,
    @binding(set = 0, binding = 0) ubo: Uniform[SceneUbo],
    @binding(set = 0, binding = 1) @format(rgba32f) img: StorageImage2D,
    @binding(set = 0, binding = 2) out_buf: view mut [f32],
) {
    let idx = gid.x
    var acc = 0.0f32
    var vec = Uniform.get(ubo).color
    for step in 0u32..MAX_STEPS {
        match step {
            0u32 => {
                nested_inout_step(inout acc, inout vec, ShadeMode.Flat)
            },
            1u32 => {
                continue
            },
            2u32 => {
                nested_inout_step(inout acc, inout vec, ShadeMode.Fog)
            },
            _ => {
                break
            },
        }
    }
    let updated = image_rw_helper(img, i32x2.new(i32.trunc(idx), 0i32), vec)
    if idx < u32.trunc(Slice.len(out_buf)) {
        out_buf[idx] = updated.x + acc
    }
}

fn dump_shader(name: Str, spv: view [u32]) {
    io.print("SHADER ")
    io.println(name)
    let n = Slice.len(spv)
    for i in 0usize..n {
        io.println(spv[i])
    }
}

fn main() {
    assert(!ENABLE_FOG)
    assert(ENABLE_TINT)
    assert(MAX_STEPS == 4u32)
    assert(BIAS > 0.004f32)
    assert(MODE_OFFSET == -2i32)
    assert(WG_X == 8u32)
    dump_shader("vert_ctrl", Shader.spirv(vert_ctrl))
    dump_shader("frag_ctrl", Shader.spirv(frag_ctrl))
    dump_shader("comp_ctrl", Shader.spirv(comp_ctrl))
}
)stria";

constexpr const char* kHostCpuDispatchProgram = R"stria(module main

@spec_const(id = 0)
const USE_DOUBLE: bool = true

@spec_const(id = 1)
const ITER_LIMIT: u32 = 3u32

@spec_const(id = 2)
const STEP_BIAS: f32 = 0.5f32

@spec_const(id = 3)
const BASE_TAG: i32 = 1i32

enum OpKind {
    Add,
    Mul,
    Clamp,
}

@flat
struct Accum {
    sum: f32,
    tag: u32,
}

fn add_scaled(inout total: f32, delta: f32) {
    total = total + delta
}

fn apply_op(inout st: Accum, kind: OpKind, x: f32) {
    let contrib = match kind {
        .Add => x + STEP_BIAS,
        .Mul => x * 2.0f32,
        .Clamp => 1.0f32,
    }
    add_scaled(inout st.sum, contrib)
    st.tag = st.tag + 1u32
}

@compute(wg = (4, 1, 1))
fn cpu_match_kernel(
    gid: u32,
    src: view [f32],
    dst: view mut [f32],
) {
    let idx = usize.from(gid)
    if idx >= Slice.len(dst) {
        return
    }
    let v = src[idx]
    var acc = Accum.{ sum: 0.0f32, tag: 0u32 }
    for step in 0u32..ITER_LIMIT {
        let k = match step {
            0u32 => OpKind.Add,
            1u32 => OpKind.Mul,
            _ => OpKind.Clamp,
        }
        apply_op(inout acc, k, v)
    }
    let mult = match USE_DOUBLE {
        true => 2.0f32,
        false => 1.0f32,
    }
    let bonus = match BASE_TAG {
        1i32 => 10.0f32,
        _ => 0.0f32,
    }
    dst[idx] = (acc.sum * mult) + bonus
}

fn main() {
    var src: [f32; 4] = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
    var dst: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    Shader.dispatch_cpu(cpu_match_kernel, (1u32, 1u32, 1u32), Slice.as_view(src), Slice.as_mut(inout dst))
    // For each v, sum equals (v + 0.5) + (v * 2.0) + 1.0 = 3*v + 1.5.
    // The final output equals 2*sum + 10 = 6*v + 13.
    assert(dst[0usize] == 19.0f32)
    assert(dst[1usize] == 25.0f32)
    assert(dst[2usize] == 31.0f32)
    assert(dst[3usize] == 37.0f32)
    let spv = Shader.spirv(cpu_match_kernel)
    assert(Slice.len(spv) >= 5usize)
}
)stria";

constexpr const char* kRegressionParityProgram = R"stria(module main

type Gain = distinct f32
type StepCount = distinct u32

@flat
struct Pair {
    a: i32,
    b: i32,
}

@flat
struct FragOut {
    @location(0) color: f32x4,
}

fn set_val(inout dst: f32, val: f32) {
    dst = val
}

fn next_idx(inout c: u32) -> u32 {
    let cur = c
    c = c +% 1u32
    cur
}

fn add_ten(inout x: f32) {
    x = x + 10.0f32
}

fn sample_one(s: Sampler2D, uv: f32x2) -> f32x4 {
    Sampler2D.sample(s, uv)
}

fn sample_wrap(s: Sampler2D, uv: f32x2) -> f32x4 {
    sample_one(s, uv)
}

@compute(wg = (WG_LATER, 2u32 - 1u32, 1u32 * 1u32))
fn comp_regress(
    gid: u32,
    out_buf: view mut [f32],
) {
    let idx = usize.from(gid)
    if idx >= Slice.len(out_buf) {
        return
    }
    var assigned = 0.0f32
    set_val(inout assigned, Gain.raw(DISTINCT_GAIN))

    let p0 = Pair.{ a: 0i32, b: 11i32 }
    let p1 = Pair.{ a: 23i32, b: 0i32 }
    let p2 = Pair.{ a: 5i32, b: 6i32 }
    let m0 = match p0 {
        Pair { a: 0i32, b: x } | Pair { a: x, b: 0i32 } => x,
        _ => -1i32,
    }
    let m1 = match p1 {
        Pair { a: 0i32, b: x } | Pair { a: x, b: 0i32 } => x,
        _ => -1i32,
    }
    let m2 = match p2 {
        Pair { a: 0i32, b: x } | Pair { a: x, b: 0i32 } => x,
        _ => -1i32,
    }

    var arr: [f32; 4] = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
    var counter = 1u32
    add_ten(inout arr[next_idx(inout counter)])

    let steps = StepCount.raw(DISTINCT_STEPS)
    let res = assigned + f32.from(m0 +% m1 +% m2) + arr[1usize] + arr[2usize] + f32.from(counter) + f32.from(steps)
    out_buf[idx] = res
}

@fragment
fn frag_nonuniform(
    @location(0) uv: f32x2,
    @location(1) @interp(flat) tex_idx: u32,
    @binding(set = 0, binding = 0) arr: [Sampler2D; 4],
) -> FragOut {
    let c = sample_wrap(arr[gpu.non_uniform(tex_idx)], uv)
    FragOut.{ color: c }
}

@spec_const(id = 7)
const DISTINCT_GAIN: Gain = Gain.new(3.5f32)

@spec_const(id = 8)
const DISTINCT_STEPS: StepCount = StepCount.new(5u32)

@spec_const(id = 9)
const WG_LATER: u32 = 4u32 * 2u32

fn dump_shader(name: Str, spv: view [u32]) {
    io.print("SHADER ")
    io.println(name)
    let n = Slice.len(spv)
    for i in 0usize..n {
        io.println(spv[i])
    }
}

fn main() {
    var out_buf: [f32; 8] = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32]
    Shader.dispatch_cpu(comp_regress, (1u32, 1u32, 1u32), Slice.as_mut(inout out_buf))
    // assigned=3.5, m0=11, m1=23, m2=-1 (sum=33), arr[1]=12, arr[2]=3, counter=2, steps=5.
    // Total equals 3.5 + 33 + 12 + 3 + 2 + 5 = 58.5.
    assert(out_buf[0usize] == 58.5f32)
    dump_shader("comp_regress", Shader.spirv(comp_regress))
    dump_shader("frag_nonuniform", Shader.spirv(frag_nonuniform))
}
)stria";

struct NegativeCase
{
    const char* name;
    const char* expectedCode;
    const char* source;
};

constexpr NegativeCase kNegativeCases[] = {
    {
        "dup_spec_const_id",
        "E_SEMA_SHADER_ATTR",
        R"stria(module main
@spec_const(id = 2)
const A: u32 = 1u32
@spec_const(id = 2)
const B: f32 = 2.0f32
fn main() {}
)stria",
    },
    {
        "non_scalar_spec_const_vec",
        "E_SEMA_SHADER_TYPE",
        R"stria(module main
@spec_const(id = 0)
const BAD: f32x4 = f32x4.new(1.0f32, 2.0f32, 3.0f32, 4.0f32)
fn main() {}
)stria",
    },
    {
        "non_scalar_spec_const_struct",
        "E_SEMA_SHADER_TYPE",
        R"stria(module main
@flat
struct S { x: u32 }
@spec_const(id = 0)
const BAD: S = S.{ x: 1u32 }
fn main() {}
)stria",
    },
    {
        "spec_const_on_fn",
        "E_SEMA_SHADER_ATTR",
        R"stria(module main
@spec_const(id = 0)
fn bad() {}
fn main() {}
)stria",
    },
    {
        "spec_const_on_struct",
        "E_SEMA_SHADER_ATTR",
        R"stria(module main
@spec_const(id = 0)
struct S { x: u32 }
fn main() {}
)stria",
    },
    {
        "spec_const_on_var",
        "E_SEMA_SHADER_ATTR",
        R"stria(module main
fn main() {
    @spec_const(id = 0)
    var x: u32 = 1u32
    let _ = x
}
)stria",
    },
    {
        "spec_const_negative_id",
        "E_SEMA_SHADER_ATTR",
        R"stria(module main
@spec_const(id = -1)
const BAD: u32 = 1u32
fn main() {}
)stria",
    },
    {
        "spec_const_refs_spec_const",
        "E_SEMA_SHADER_ATTR",
        R"stria(module main
@spec_const(id = 0)
const A: u32 = 2u32
@spec_const(id = 1)
const B: u32 = A + 1u32
fn main() {}
)stria",
    },
    {
        "spec_const_non_const_init",
        "E_SEMA_CONST_EXPR",
        R"stria(module main
fn runtime_val() -> u32 { 7u32 }
@spec_const(id = 0)
const BAD: u32 = runtime_val()
fn main() {}
)stria",
    },
    {
        "wg_size_non_u32_spec_const",
        "E_SEMA_KERNEL_WORKGROUP",
        R"stria(module main
@spec_const(id = 0)
const BAD_WG: i32 = 8i32
@compute(wg = (BAD_WG, 1, 1))
fn k(gid: u32, out_buf: view mut [f32]) {
    if usize.from(gid) < Slice.len(out_buf) { out_buf[usize.from(gid)] = 1.0f32 }
}
fn main() {}
)stria",
    },
    {
        "wg_size_compound_spec_const",
        "E_SEMA_KERNEL_WORKGROUP",
        R"stria(module main
@spec_const(id = 0)
const WG_SPEC: u32 = 4u32
@compute(wg = (WG_SPEC + 1u32, 1, 1))
fn k(gid: u32, out_buf: view mut [f32]) {
    if usize.from(gid) < Slice.len(out_buf) { out_buf[usize.from(gid)] = 1.0f32 }
}
fn main() {}
)stria",
    },
    {
        "wg_size_zero_spec_const",
        "E_SEMA_KERNEL_WORKGROUP",
        R"stria(module main
@spec_const(id = 0)
const ZERO_WG: u32 = 0u32
@compute(wg = (ZERO_WG, 1, 1))
fn k(gid: u32, out_buf: view mut [f32]) {
    if usize.from(gid) < Slice.len(out_buf) { out_buf[usize.from(gid)] = 1.0f32 }
}
fn main() {}
)stria",
    },
    {
        "helper_handle_called_from_cpu",
        "E_SEMA_GPU_STAGE",
        R"stria(module main
@flat @layout(std140)
struct U { x: f32 }
@flat
struct VOut { @builtin(position) pos: f32x4 }
fn helper(u: Uniform[U]) -> f32 {
    Uniform.get(u).x
}
@vertex
fn v(@binding(set = 0, binding = 0) u: Uniform[U]) -> VOut {
    let x = helper(u)
    VOut.{ pos: f32x4.new(x, 0.0f32, 0.0f32, 1.0f32) }
}
fn bad_cpu(u: Uniform[U]) -> f32 {
    helper(u)
}
fn main() {}
)stria",
    },
    {
        "helper_handle_unused_standalone",
        "E_SEMA_GPU_STAGE",
        R"stria(module main
fn orphan_helper(s: Sampler2D, uv: f32x2) -> f32x4 {
    Sampler2D.sample_lod(s, uv, 0.0f32)
}
fn main() {}
)stria",
    },
    {
        "helper_frag_only_called_from_vertex",
        "E_SEMA_GPU_STAGE",
        R"stria(module main
@flat
struct VOut { @builtin(position) pos: f32x4 }
fn frag_sample(s: Sampler2D, uv: f32x2) -> f32x4 {
    Sampler2D.sample(s, uv)
}
@vertex
fn v(@location(0) uv: f32x2, @binding(set = 0, binding = 0) s: Sampler2D) -> VOut {
    VOut.{ pos: frag_sample(s, uv) }
}
fn main() {}
)stria",
    },
    {
        "helper_inout_descriptor_rejected",
        "E_SEMA_KERNEL_PARAM",
        R"stria(module main
@flat
struct VOut { @builtin(position) pos: f32x4 }
fn bad_helper(inout s: Sampler2D, uv: f32x2) -> f32x4 {
    Sampler2D.sample_lod(s, uv, 0.0f32)
}
@vertex
fn v(@location(0) uv: f32x2, @binding(set = 0, binding = 0) s: Sampler2D) -> VOut {
    VOut.{ pos: bad_helper(inout s, uv) }
}
fn main() {}
)stria",
    },
    {
        "helper_storage_image_access_mismatch",
        "E_SEMA_SHADER_ATTR",
        R"stria(module main
fn write_img(@writeonly img: StorageImage2D) {
    StorageImage2D.image_store(img, i32x2.new(0i32, 0i32), f32x4.new(1.0f32, 0.0f32, 0.0f32, 1.0f32))
}
@compute(wg = (1, 1, 1))
fn k(@binding(set = 0, binding = 0) @format(rgba8) @readonly img: StorageImage2D) {
    write_img(img)
}
fn main() {}
)stria",
    },
    {
        "helper_storage_image_format_mismatch",
        "E_SEMA_SHADER_TYPE",
        R"stria(module main
fn read_rgba8(@format(rgba8) img: StorageImage2D) -> f32x4 {
    StorageImage2D.image_load(img, i32x2.new(0i32, 0i32))
}
@compute(wg = (1, 1, 1))
fn k(@binding(set = 0, binding = 0) @format(rgba32f) img: StorageImage2D, @binding(set = 0, binding = 1) out_buf: view mut [f32]) {
    let c = read_rgba8(img)
    if Slice.len(out_buf) > 0usize { out_buf[0u32] = c.x }
}
fn main() {}
)stria",
    },
    {
        "helper_unannotated_write_on_readonly",
        "E_SEMA_SHADER_ATTR",
        R"stria(module main
fn write_unannot(img: StorageImage2D) {
    StorageImage2D.image_store(img, i32x2.new(0i32, 0i32), f32x4.new(1.0f32, 0.0f32, 0.0f32, 1.0f32))
}
@compute(wg = (1, 1, 1))
fn k(@binding(set = 0, binding = 0) @format(rgba8) @readonly img: StorageImage2D) {
    write_unannot(img)
}
fn main() {}
)stria",
    },
    {
        "helper_unannotated_read_on_writeonly",
        "E_SEMA_SHADER_ATTR",
        R"stria(module main
fn read_unannot(img: StorageImage2D) -> f32x4 {
    StorageImage2D.image_load(img, i32x2.new(0i32, 0i32))
}
@compute(wg = (1, 1, 1))
fn k(@binding(set = 0, binding = 0) @format(rgba8) @writeonly img: StorageImage2D, @binding(set = 0, binding = 1) out_buf: view mut [f32]) {
    let c = read_unannot(img)
    if Slice.len(out_buf) > 0usize { out_buf[0u32] = c.x }
}
fn main() {}
)stria",
    },
    {
        "helper_transitive_write_on_readonly",
        "E_SEMA_SHADER_ATTR",
        R"stria(module main
@compute(wg = (1, 1, 1))
fn k(@binding(set = 0, binding = 0) @format(rgba8) @readonly img: StorageImage2D) {
    wrap_write(img)
}
fn wrap_write(img: StorageImage2D) {
    inner_write(img)
}
fn inner_write(img: StorageImage2D) {
    StorageImage2D.image_store(img, i32x2.new(0i32, 0i32), f32x4.new(1.0f32, 0.0f32, 0.0f32, 1.0f32))
}
fn main() {}
)stria",
    },
    {
        "const_refs_spec_const",
        "E_SEMA_SHADER_ATTR",
        R"stria(module main
@spec_const(id = 0)
const BASE: u32 = 4u32
const DERIVED: u32 = BASE + 1u32
fn main() { let _ = DERIVED }
)stria",
    },
    {
        "spec_const_transitive_refs_spec_const",
        "E_SEMA_SHADER_ATTR",
        R"stria(module main
@spec_const(id = 0)
const BASE: u32 = 4u32
const MID: u32 = BASE
@spec_const(id = 1)
const BAD: u32 = MID
fn main() { let _ = BAD }
)stria",
    },
    {
        "helper_handle_as_fn_value",
        "E_SEMA_GPU_STAGE",
        R"stria(module main
@flat
struct VOut { @builtin(position) pos: f32x4 }
fn sample_h(s: Sampler2D, uv: f32x2) -> f32x4 {
    Sampler2D.sample_lod(s, uv, 0.0f32)
}
@vertex
fn v(@location(0) uv: f32x2, @binding(set = 0, binding = 0) s: Sampler2D) -> VOut {
    VOut.{ pos: sample_h(s, uv) }
}
fn main() {
    let f = CFn.from_fn(sample_h)
    let _ = f
}
)stria",
    },
};

} // namespace SpirvControlFlowHelpersSpecConstDetail

TEST(SpirvControlFlowHelpersSpecConstTest, BootstrapSpirv15ValidationStructureAndMetadata)
{
    constexpr uint16_t kOpSpecConstantTrue = 48U;
    constexpr uint16_t kOpSpecConstantFalse = 49U;
    constexpr uint16_t kOpSpecConstant = 50U;
    constexpr uint16_t kOpSpecConstantComposite = 51U;
    constexpr uint16_t kOpFunctionCall = 57U;
    constexpr uint16_t kOpSelectionMerge = 247U;
    constexpr uint16_t kOpSwitch = 251U;
    constexpr uint32_t kDecSpecId = 1U;
    constexpr uint32_t kDecBuiltIn = 11U;
    constexpr uint32_t kBuiltInWorkgroupSize = 25U;
    constexpr uint32_t kExecModeLocalSize = 17U;

    const auto u = SpirvControlFlowHelpersSpecConstDetail::checkSource(
        SpirvControlFlowHelpersSpecConstDetail::kControlFlowHelpersSpecConstProgram);
    ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);
    ASSERT_EQ(u.sema.kernels.size(), 3U);

    const Stria::RvsdgModule rmod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
    std::map<std::string, std::vector<uint32_t>> emitted;
    std::map<std::string, size_t> specConstCount;
    for (uint32_t ri = 0; ri < rmod.functions.size(); ++ri) {
        if (!rmod.functions[ri].isKernel) {
            continue;
        }
        const std::string name(u.strings.view(rmod.functions[ri].name));
        const auto sr = Stria::emitKernelSpirv(rmod, ri, u.sema, u.strings);
        ASSERT_TRUE(sr.ok) << name << ": " << sr.error;
        SpirvControlFlowHelpersSpecConstDetail::validateSpirv15Vulkan12(sr.words, "bootstrap:" + name);
        emitted[name] = sr.words;
        specConstCount[name] = u.sema.kernels[rmod.functions[ri].kernelIdx].specConsts.size();
    }

    ASSERT_TRUE(emitted.contains("vert_ctrl"));
    ASSERT_TRUE(emitted.contains("frag_ctrl"));
    ASSERT_TRUE(emitted.contains("comp_ctrl"));

    // Verify KernelInfo::specConsts metadata is collected per shader (including reachable helpers and wg size).
    EXPECT_EQ(specConstCount["vert_ctrl"], 4U);
    EXPECT_EQ(specConstCount["frag_ctrl"], 2U);
    EXPECT_EQ(specConstCount["comp_ctrl"], 3U);

    // Vertex shader: OpSwitch, OpSelectionMerge, OpFunctionCall, OpSpecConstantTrue/False/Scalar, SpecId decorations.
    const auto& vWords = emitted["vert_ctrl"];
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasOpcode(vWords, kOpSwitch));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasOpcode(vWords, kOpSelectionMerge));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasOpcode(vWords, kOpFunctionCall));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasOpcode(vWords, kOpSpecConstantFalse));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasOpcode(vWords, kOpSpecConstantTrue));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasOpcode(vWords, kOpSpecConstant));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(vWords, kDecSpecId, 0U));
    EXPECT_FALSE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(vWords, kDecSpecId, 1U));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(vWords, kDecSpecId, 2U));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(vWords, kDecSpecId, 3U));
    EXPECT_FALSE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(vWords, kDecSpecId, 4U));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(vWords, kDecSpecId, 5U));

    // Fragment shader: OpSwitch, OpFunctionCall (including descriptor & multi-format StorageImage2D specialization).
    const auto& fWords = emitted["frag_ctrl"];
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasOpcode(fWords, kOpSwitch));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasOpcode(fWords, kOpFunctionCall));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasOpcode(fWords, kOpSpecConstantFalse));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasOpcode(fWords, kOpSpecConstant));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(fWords, kDecSpecId, 0U));
    EXPECT_FALSE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(fWords, kDecSpecId, 1U));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(fWords, kDecSpecId, 2U));
    EXPECT_FALSE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(fWords, kDecSpecId, 3U));
    EXPECT_FALSE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(fWords, kDecSpecId, 4U));
    EXPECT_FALSE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(fWords, kDecSpecId, 5U));

    // Compute shader: OpSpecConstantComposite + BuiltIn WorkgroupSize instead of LocalSize, plus OpSwitch & helpers.
    const auto& cWords = emitted["comp_ctrl"];
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasOpcode(cWords, kOpSwitch));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasOpcode(cWords, kOpFunctionCall));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasOpcode(cWords, kOpSpecConstant));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasOpcode(cWords, kOpSpecConstantComposite));
    EXPECT_FALSE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(cWords, kDecSpecId, 0U));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(cWords, kDecSpecId, 1U));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(cWords, kDecSpecId, 2U));
    EXPECT_FALSE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(cWords, kDecSpecId, 3U));
    EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(cWords, kDecSpecId, 4U));
    EXPECT_FALSE(SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(cWords, kDecSpecId, 5U));
    EXPECT_TRUE(
        SpirvControlFlowHelpersSpecConstDetail::spirvHasDecorateVal(cWords, kDecBuiltIn, kBuiltInWorkgroupSize));
    EXPECT_FALSE(SpirvControlFlowHelpersSpecConstDetail::spirvHasExecutionMode(cWords, kExecModeLocalSize));
}

TEST(SpirvControlFlowHelpersSpecConstTest, BootstrapStrictC11HostDispatchAndFormatLint)
{
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_ctrl_c11");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());

    // 1. Format & lint checks on all positive programs via bootstrap library APIs.
    for (const auto& [fname, src] : std::vector<std::pair<std::string, std::string_view>>{
             {"ctrl_helpers_spec_const.stria",
              SpirvControlFlowHelpersSpecConstDetail::kControlFlowHelpersSpecConstProgram},
             {"host_cpu_dispatch.stria", SpirvControlFlowHelpersSpecConstDetail::kHostCpuDispatchProgram},
             {"regression_parity.stria", SpirvControlFlowHelpersSpecConstDetail::kRegressionParityProgram}}) {
        std::string formatted;
        std::string fmtErr;
        ASSERT_TRUE(Stria::formatStriaSource(src, formatted, fmtErr)) << fname << ": " << fmtErr;
        EXPECT_EQ(formatted, src) << fname;

        const auto lintRes = Stria::lintStriaSource(fname, src, false);
        EXPECT_FALSE(lintRes.hasSyntaxErrors) << fname;
        EXPECT_TRUE(lintRes.diagnostics.empty()) << fname << ":\n"
                                                 << Stria::renderLintHuman(lintRes.diagnostics, false);
    }

    // 2. Strict C11 (GCC + Clang) execution of kControlFlowHelpersSpecConstProgram (spec const CPU defaults + SPIR-V).
    {
        const auto u = SpirvControlFlowHelpersSpecConstDetail::checkSource(
            SpirvControlFlowHelpersSpecConstDetail::kControlFlowHelpersSpecConstProgram);
        ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);
        const Stria::RvsdgModule refMod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
        std::map<std::string, std::vector<uint32_t>> refWords;
        for (uint32_t ri = 0; ri < refMod.functions.size(); ++ri) {
            if (!refMod.functions[ri].isKernel) {
                continue;
            }
            const auto sr = Stria::emitKernelSpirv(refMod, ri, u.sema, u.strings);
            ASSERT_TRUE(sr.ok) << sr.error;
            refWords[std::string(u.strings.view(refMod.functions[ri].name))] = sr.words;
        }
        ASSERT_EQ(refWords.size(), 3U);

        Stria::DiagSink emitDiags;
        const std::string cCode = Stria::emitC11(u.ast, u.root, u.strings, u.sema, emitDiags, &u.sources);
        ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(u.sources);
        const auto cPath = tmpDir / "ctrl_boot.c";
        ASSERT_TRUE(StriaTest::writeTextFile(cPath, cCode));
        for (const auto& cc : compilers) {
            const auto outBin = tmpDir / ("ctrl_boot_" + std::filesystem::path(cc).filename().string());
            std::string buildErr;
            ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, cc, outBin, buildErr)) << cc << ": " << buildErr;
            const auto runRes = StriaTest::runCommand({outBin.string()});
            ASSERT_EQ(runRes.exitCode, 0) << cc << ":\n" << runRes.stderrText;
            EXPECT_TRUE(runRes.stderrText.empty()) << cc << ":\n" << runRes.stderrText;
            const auto dumped = SpirvControlFlowHelpersSpecConstDetail::parseDumpedSpirvStdout(runRes.stdoutText);
            ASSERT_EQ(dumped.size(), 3U) << cc;
            for (const auto& [name, words] : refWords) {
                ASSERT_TRUE(dumped.contains(name)) << cc << ": missing " << name;
                EXPECT_EQ(dumped.at(name), words) << cc << ": SPIR-V mismatch for " << name;
            }
        }
    }

    // 3. Strict C11 + UBSan execution of kHostCpuDispatchProgram (Shader.dispatch_cpu + @spec_const + match + inout).
    {
        const auto u = SpirvControlFlowHelpersSpecConstDetail::checkSource(
            SpirvControlFlowHelpersSpecConstDetail::kHostCpuDispatchProgram);
        ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);
        const Stria::RvsdgModule rmod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
        uint32_t kernelCount = 0U;
        for (uint32_t ri = 0; ri < rmod.functions.size(); ++ri) {
            if (!rmod.functions[ri].isKernel) {
                continue;
            }
            ++kernelCount;
            const auto sr = Stria::emitKernelSpirv(rmod, ri, u.sema, u.strings);
            ASSERT_TRUE(sr.ok) << sr.error;
            SpirvControlFlowHelpersSpecConstDetail::validateSpirv15Vulkan12(sr.words, "bootstrap:cpu_match_kernel");
        }
        ASSERT_EQ(kernelCount, 1U);
        Stria::DiagSink emitDiags;
        const std::string cCode = Stria::emitC11(u.ast, u.root, u.strings, u.sema, emitDiags, &u.sources);
        ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(u.sources);
        const auto cPath = tmpDir / "host_dispatch_boot.c";
        ASSERT_TRUE(StriaTest::writeTextFile(cPath, cCode));
        for (const auto& cc : compilers) {
            const auto outBin = tmpDir / ("host_dispatch_ubsan_" + std::filesystem::path(cc).filename().string());
            std::string ubsanErr;
            EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::buildAndRunUbsanC11(cPath, cc, outBin, ubsanErr))
                << cc << ": " << ubsanErr;
        }
    }

    // 4. Regression fixture: inout=in store, distinct spec consts, forward wg spec const, PatternOr, single-eval idx,
    // NonUniform helper.
    {
        const auto u = SpirvControlFlowHelpersSpecConstDetail::checkSource(
            SpirvControlFlowHelpersSpecConstDetail::kRegressionParityProgram);
        ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);
        ASSERT_EQ(u.sema.kernels.size(), 2U);
        const Stria::RvsdgModule rmod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
        std::map<std::string, std::vector<uint32_t>> regWords;
        for (uint32_t ri = 0; ri < rmod.functions.size(); ++ri) {
            if (!rmod.functions[ri].isKernel) {
                continue;
            }
            const std::string name(u.strings.view(rmod.functions[ri].name));
            const auto sr = Stria::emitKernelSpirv(rmod, ri, u.sema, u.strings);
            ASSERT_TRUE(sr.ok) << name << ": " << sr.error;
            SpirvControlFlowHelpersSpecConstDetail::validateSpirv15Vulkan12(sr.words, "bootstrap:" + name);
            regWords[name] = sr.words;
            if (name == "comp_regress") {
                EXPECT_EQ(u.sema.kernels[rmod.functions[ri].kernelIdx].wgX, 8U);
            }
        }
        ASSERT_TRUE(regWords.contains("comp_regress"));
        ASSERT_TRUE(regWords.contains("frag_nonuniform"));

        const auto& compW = regWords["comp_regress"];
        EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasHelperParamDirectStore(compW));
        uint32_t gainWord = 0U;
        ASSERT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvFindSpecConstWord(compW, 7U, gainWord));
        EXPECT_EQ(gainWord, std::bit_cast<uint32_t>(3.5f));
        uint32_t stepsWord = 0U;
        ASSERT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvFindSpecConstWord(compW, 8U, stepsWord));
        EXPECT_EQ(stepsWord, 5U);
        uint32_t wgWord = 0U;
        ASSERT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvFindSpecConstWord(compW, 9U, wgWord));
        EXPECT_EQ(wgWord, 8U);

        const auto& fragW = regWords["frag_nonuniform"];
        EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::spirvHasHelperParamNonUniformAndLoad(fragW));

        Stria::DiagSink emitDiags;
        const std::string cCode = Stria::emitC11(u.ast, u.root, u.strings, u.sema, emitDiags, &u.sources);
        ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(u.sources);
        const auto cPath = tmpDir / "regress_boot.c";
        ASSERT_TRUE(StriaTest::writeTextFile(cPath, cCode));
        for (const auto& cc : compilers) {
            const auto outBin = tmpDir / ("regress_boot_" + std::filesystem::path(cc).filename().string());
            std::string buildErr;
            ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, cc, outBin, buildErr)) << cc << ": " << buildErr;
            const auto runRes = StriaTest::runCommand({outBin.string()});
            ASSERT_EQ(runRes.exitCode, 0) << cc << ":\n" << runRes.stderrText;
            EXPECT_TRUE(runRes.stderrText.empty()) << cc << ":\n" << runRes.stderrText;
            const auto dumped = SpirvControlFlowHelpersSpecConstDetail::parseDumpedSpirvStdout(runRes.stdoutText);
            ASSERT_EQ(dumped.size(), 2U) << cc;
            for (const auto& [name, words] : regWords) {
                ASSERT_TRUE(dumped.contains(name)) << cc << ": missing " << name;
                EXPECT_EQ(dumped.at(name), words) << cc << ": SPIR-V mismatch for " << name;
            }
        }
    }
}

TEST(SpirvControlFlowHelpersSpecConstTest, BootstrapNegativeDiagnostics)
{
    for (const auto& tc : SpirvControlFlowHelpersSpecConstDetail::kNegativeCases) {
        const auto u = SpirvControlFlowHelpersSpecConstDetail::checkSource(tc.source);
        EXPECT_TRUE(u.diags.hasErrors()) << tc.name;
        EXPECT_TRUE(u.hasCode(tc.expectedCode)) << tc.name << " expected " << tc.expectedCode << ", got:\n"
                                                << u.diags.renderHuman(u.sources);
    }
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(SpirvControlFlowHelpersSpecConstTest, SelfHostByteParitySpirvValNativeElfAndNegatives)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_ctrl_selfhost");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto cacheDir = tmpDir / "xdg_cache";
    std::filesystem::create_directories(cacheDir);

    const StriaTest::ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
    const StriaTest::ScopedSetEnv cacheEnv("XDG_CACHE_HOME", cacheDir.string());
    const StriaTest::ScopedUnsetEnv unsetCacheDir("STRIA_CACHE_DIR");

    // Reference SPIR-V 1.5 words from bootstrap compiler.
    const auto uBoot = SpirvControlFlowHelpersSpecConstDetail::checkSource(
        SpirvControlFlowHelpersSpecConstDetail::kControlFlowHelpersSpecConstProgram);
    ASSERT_FALSE(uBoot.diags.hasErrors()) << uBoot.diags.renderHuman(uBoot.sources);
    const Stria::RvsdgModule bootMod = Stria::buildAndOptimizeRvsdg(uBoot.ast, uBoot.strings, uBoot.sema);
    std::map<std::string, std::vector<uint32_t>> bootWords;
    for (uint32_t ri = 0; ri < bootMod.functions.size(); ++ri) {
        if (!bootMod.functions[ri].isKernel) {
            continue;
        }
        const auto sr = Stria::emitKernelSpirv(bootMod, ri, uBoot.sema, uBoot.strings);
        ASSERT_TRUE(sr.ok) << sr.error;
        bootWords[std::string(uBoot.strings.view(bootMod.functions[ri].name))] = sr.words;
    }
    ASSERT_EQ(bootWords.size(), 3U);

    const auto srcPath = tmpDir / "ctrl_helpers_spec_const.stria";
    ASSERT_TRUE(
        StriaTest::writeTextFile(srcPath, SpirvControlFlowHelpersSpecConstDetail::kControlFlowHelpersSpecConstProgram));
    const auto hostSrcPath = tmpDir / "host_cpu_dispatch.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(hostSrcPath, SpirvControlFlowHelpersSpecConstDetail::kHostCpuDispatchProgram));

    // 1. Self-hosted emit-c + strict C11 build + byte-for-byte parity + spirv-val.
    const auto cPath = tmpDir / "ctrl_sh.c";
    const auto emitRes =
        StriaTest::runCommand({selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto cBin = tmpDir / "ctrl_sh_c11";
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers.front(), cBin, buildErr)) << buildErr;

    const auto cRun = StriaTest::runCommand({cBin.string()});
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << cRun.stderrText;
    const auto shCWords = SpirvControlFlowHelpersSpecConstDetail::parseDumpedSpirvStdout(cRun.stdoutText);
    ASSERT_EQ(shCWords.size(), 3U);
    for (const auto& [name, words] : bootWords) {
        ASSERT_TRUE(shCWords.contains(name)) << name;
        SpirvControlFlowHelpersSpecConstDetail::validateSpirv15Vulkan12(shCWords.at(name), "selfhost-c11:" + name);
        EXPECT_EQ(shCWords.at(name), words) << "bootstrap vs selfhost-c11 mismatch for " << name;
    }

    // 2. Self-hosted host C11 + UBSan execution of Shader.dispatch_cpu with @spec_const, match and inout helpers.
    const auto hostCPath = tmpDir / "host_cpu_dispatch_sh.c";
    const auto hostEmit =
        StriaTest::runCommand({selfHost->native.string(), "emit-c", hostSrcPath.string(), "-o", hostCPath.string()});
    ASSERT_EQ(hostEmit.exitCode, 0) << hostEmit.stderrText;
    EXPECT_TRUE(hostEmit.stderrText.empty()) << hostEmit.stderrText;
    {
        const auto hostUbsanBin = tmpDir / "host_cpu_dispatch_sh_ubsan";
        std::string ubsanErr;
        EXPECT_TRUE(SpirvControlFlowHelpersSpecConstDetail::buildAndRunUbsanC11(hostCPath, compilers.front(),
                                                                                hostUbsanBin, ubsanErr))
            << ubsanErr;
    }

    // 3. Self-hosted native x86-64 ELF64 build with PATH="" + byte-for-byte parity.
    const auto nativeBin = tmpDir / "ctrl_sh_native";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const auto natBuild = StriaTest::runCommand(
            {selfHost->native.string(), "build-native", srcPath.string(), "-o", nativeBin.string()});
        ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
        EXPECT_TRUE(natBuild.stderrText.empty()) << natBuild.stderrText;
    }
    const auto natRun = StriaTest::runCommand({nativeBin.string()});
    ASSERT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    EXPECT_TRUE(natRun.stderrText.empty()) << natRun.stderrText;
    const auto shNatWords = SpirvControlFlowHelpersSpecConstDetail::parseDumpedSpirvStdout(natRun.stdoutText);
    ASSERT_EQ(shNatWords.size(), 3U);
    for (const auto& [name, words] : bootWords) {
        ASSERT_TRUE(shNatWords.contains(name)) << name;
        EXPECT_EQ(shNatWords.at(name), words) << "bootstrap vs selfhost-native mismatch for " << name;
    }

    // 4. Self-hosted byte-for-byte parity on kRegressionParityProgram (emit-c + C11 + spirv-val).
    {
        const auto uReg = SpirvControlFlowHelpersSpecConstDetail::checkSource(
            SpirvControlFlowHelpersSpecConstDetail::kRegressionParityProgram);
        ASSERT_FALSE(uReg.diags.hasErrors()) << uReg.diags.renderHuman(uReg.sources);
        const Stria::RvsdgModule regMod = Stria::buildAndOptimizeRvsdg(uReg.ast, uReg.strings, uReg.sema);
        std::map<std::string, std::vector<uint32_t>> regBootWords;
        for (uint32_t ri = 0; ri < regMod.functions.size(); ++ri) {
            if (!regMod.functions[ri].isKernel) {
                continue;
            }
            const auto sr = Stria::emitKernelSpirv(regMod, ri, uReg.sema, uReg.strings);
            ASSERT_TRUE(sr.ok) << sr.error;
            regBootWords[std::string(uReg.strings.view(regMod.functions[ri].name))] = sr.words;
        }
        ASSERT_EQ(regBootWords.size(), 2U);

        const auto regSrcPath = tmpDir / "regression_parity.stria";
        ASSERT_TRUE(
            StriaTest::writeTextFile(regSrcPath, SpirvControlFlowHelpersSpecConstDetail::kRegressionParityProgram));
        const auto regCPath = tmpDir / "regress_sh.c";
        const auto regEmit =
            StriaTest::runCommand({selfHost->native.string(), "emit-c", regSrcPath.string(), "-o", regCPath.string()});
        ASSERT_EQ(regEmit.exitCode, 0) << regEmit.stderrText;
        EXPECT_TRUE(regEmit.stderrText.empty()) << regEmit.stderrText;
        const auto regCBin = tmpDir / "regress_sh_c11";
        std::string regBuildErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(regCPath, compilers.front(), regCBin, regBuildErr))
            << regBuildErr;
        const auto regRun = StriaTest::runCommand({regCBin.string()});
        ASSERT_EQ(regRun.exitCode, 0) << regRun.stderrText;
        EXPECT_TRUE(regRun.stderrText.empty()) << regRun.stderrText;
        const auto regShWords = SpirvControlFlowHelpersSpecConstDetail::parseDumpedSpirvStdout(regRun.stdoutText);
        ASSERT_EQ(regShWords.size(), 2U);
        for (const auto& [name, words] : regBootWords) {
            ASSERT_TRUE(regShWords.contains(name)) << name;
            SpirvControlFlowHelpersSpecConstDetail::validateSpirv15Vulkan12(regShWords.at(name),
                                                                            "selfhost-reg:" + name);
            EXPECT_EQ(regShWords.at(name), words) << "bootstrap vs selfhost mismatch for " << name;
        }
    }

    // 5. Self-hosted fmt --check and lint on both programs.
    for (const auto& p : {srcPath, hostSrcPath}) {
        const auto fmtRes = StriaTest::runCommand({selfHost->native.string(), "fmt", "--check", p.string()});
        EXPECT_EQ(fmtRes.exitCode, 0) << p.filename().string() << ":\n" << fmtRes.stderrText;
        EXPECT_TRUE(fmtRes.stderrText.empty()) << p.filename().string() << ":\n" << fmtRes.stderrText;

        const auto lintRes = StriaTest::runCommand({selfHost->native.string(), "lint", p.string()});
        EXPECT_EQ(lintRes.exitCode, 0) << p.filename().string() << ":\n"
                                       << lintRes.stdoutText << "\n"
                                       << lintRes.stderrText;
        EXPECT_TRUE(lintRes.stderrText.empty()) << p.filename().string() << ":\n" << lintRes.stderrText;
    }

    // 6. Self-hosted negative Sema diagnostic parity.
    for (const auto& tc : SpirvControlFlowHelpersSpecConstDetail::kNegativeCases) {
        const auto negPath = tmpDir / (std::string(tc.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(negPath, tc.source));
        const auto chk = StriaTest::runCommand({selfHost->native.string(), "check", negPath.string()});
        EXPECT_NE(chk.exitCode, 0) << tc.name;
        const std::string combined = chk.stdoutText + "\n" + chk.stderrText;
        EXPECT_NE(combined.find(tc.expectedCode), std::string::npos)
            << tc.name << " expected " << tc.expectedCode << ", got:\n"
            << combined;
    }
}
#endif
