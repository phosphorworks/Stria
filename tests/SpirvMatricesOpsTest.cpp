// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "EmitC.h"
#include "EmitNative.h"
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

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace SpirvMatricesOpsDetail {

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
    const auto fid = u.sources.addFile("<matrices_ops_test>", std::string(code));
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
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_mat_ops_spv");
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

bool spirvHasMatrixType(const std::vector<uint32_t>& words, uint32_t colCount)
{
    constexpr uint16_t kOpTypeMatrix = 24U;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == kOpTypeMatrix && wc == 4U && words[pos + 3U] == colCount) {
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

bool spirvHasMemberDecorate(const std::vector<uint32_t>& words, uint32_t dec)
{
    constexpr uint16_t kOpMemberDecorate = 72U;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == kOpMemberDecorate && wc >= 4U && words[pos + 3U] == dec) {
            return true;
        }
        pos += wc;
    }
    return false;
}

bool spirvHasMemberDecorateVal(const std::vector<uint32_t>& words, uint32_t dec, uint32_t val)
{
    constexpr uint16_t kOpMemberDecorate = 72U;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == kOpMemberDecorate && wc >= 5U && words[pos + 3U] == dec && words[pos + 4U] == val) {
            return true;
        }
        pos += wc;
    }
    return false;
}

bool spirvHasStructMemberDecorateVal(const std::vector<uint32_t>& words, uint32_t memberCount, uint32_t memberIdx,
                                     uint32_t dec, uint32_t val)
{
    constexpr uint16_t kOpTypeStruct = 30U;
    constexpr uint16_t kOpMemberDecorate = 72U;
    std::vector<uint32_t> matchingStructIds;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == kOpTypeStruct && wc == 2U + memberCount) {
            matchingStructIds.push_back(words[pos + 1U]);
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
        if (op == kOpMemberDecorate && wc >= 5U && words[pos + 2U] == memberIdx && words[pos + 3U] == dec
            && words[pos + 4U] == val) {
            for (uint32_t sid : matchingStructIds) {
                if (words[pos + 1U] == sid) {
                    return true;
                }
            }
        }
        pos += wc;
    }
    return false;
}

bool spirvHasGlslExtInst(const std::vector<uint32_t>& words, uint32_t glslOp)
{
    constexpr uint16_t kOpExtInst = 12U;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == kOpExtInst && wc >= 5U && words[pos + 4U] == glslOp) {
            return true;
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

constexpr const char* kMatricesOpsProgram = R"stria(module main

@flat @layout(std140)
struct CameraUbo {
    mvp: mat4,
    normal_mat: mat3,
    uv_xform: mat2,
    mats: [mat2; 2],
}

@flat @layout(std430)
struct PushMatrices {
    model: mat4,
    rot2: mat2,
}

@flat @layout(std430)
struct StorageMatrices {
    m2: mat2,
    m3: mat3,
    m4: mat4,
    arr2: [mat2; 2],
}

@flat
struct VertOut {
    @builtin(position) pos: f32x4,
    @location(0) world_pos: f32x4,
    @location(1) uv: f32x2,
}

fn transform_helper(m: mat4, n: mat3, v: f32x4) -> f32x4 {
    let diag4 = mat4(1.0f32)
    let c0 = m[0u32]
    let c1 = m[1u32]
    let c2 = m[2u32]
    let c3 = m[3u32]
    let rebuilt = mat4.new(c0, c1, c2, c3)
    let n_rebuilt = mat3(n[0u32], n[1u32], n[2u32])
    let n_new = mat3.new(n_rebuilt[0u32], n_rebuilt[1u32], n_rebuilt[2u32])
    let prod = rebuilt * diag4
    let scaled = (prod * 0.5f32) + (0.5f32 * prod)
    let diff = scaled - (-diag4)
    let mt = gpu.transpose(diff)
    let inv_n = gpu.inverse(n_new)
    let det_n = gpu.determinant(inv_n)
    let p0 = mt * v
    let p1 = v * mt
    (p0 + p1) * det_n
}

@vertex
fn vert_matrices(
    @location(0) pos: f32x4,
    @location(1) uv: f32x2,
    @binding(set = 0, binding = 0) ubo: Uniform[CameraUbo],
    in push: PushMatrices,
) -> VertOut {
    let cam = Uniform.get(ubo)
    let combined = cam.mvp * push.model
    let world = transform_helper(combined, cam.normal_mat, pos)
    let m2_id = mat2.diag(1.0f32)
    let m2_built = mat2.new(cam.uv_xform[0u32], cam.uv_xform[1u32])
    let uv2 = ((m2_built * push.rot2) * m2_id) * uv
    let uv3 = cam.mats[1u32] * uv2
    VertOut.{
        pos: combined * pos,
        world_pos: world,
        uv: uv3,
    }
}

@fragment
fn frag_pack_bool(
    @location(0) world_pos: f32x4,
    @location(1) uv: f32x2,
    @binding(set = 0, binding = 0) ubo: Uniform[CameraUbo],
) -> f32x4 {
    let cam = Uniform.get(ubo)
    let p_u4 = gpu.pack_unorm4x8(world_pos)
    let u_u4 = gpu.unpack_unorm4x8(p_u4)
    let p_s4 = gpu.pack_snorm4x8(u_u4)
    let u_s4 = gpu.unpack_snorm4x8(p_s4)
    let p_u2 = gpu.pack_unorm2x16(uv)
    let u_u2 = gpu.unpack_unorm2x16(p_u2)
    let p_s2 = gpu.pack_snorm2x16(u_u2)
    let u_s2 = gpu.unpack_snorm2x16(p_s2)
    let p_h2 = gpu.pack_half2x16(u_s2)
    let u_h2 = gpu.unpack_half2x16(p_h2)

    let zero4 = f32x4.splat(0.0f32)
    let one4 = f32x4.splat(1.0f32)
    let lt_m: boolx4 = u_s4 < one4
    let le_m: boolx4 = u_s4 <= one4
    let gt_m: boolx4 = u_s4 > zero4
    let ge_m: boolx4 = u_s4 >= zero4
    let eq_m: boolx4 = u_s4 == zero4
    let ne_m: boolx4 = u_s4 != one4
    let comb_a: boolx4 = (lt_m and le_m) or (gt_m & ge_m)
    let comb_b: boolx4 = (!eq_m) | ne_m
    let mask_eq: boolx4 = comb_a == comb_b
    let mask_ne: boolx4 = comb_a != comb_b
    let final_mask: boolx4 = mask_eq | mask_ne

    let zero2 = f32x2.splat(0.0f32)
    let one2 = f32x2.splat(1.0f32)
    let b2_a: boolx2 = (u_h2 >= zero2) and (u_h2 <= one2)
    let b2_b: boolx2 = (!(u_h2 == zero2)) | (u_h2 != one2)
    let b2_m: boolx2 = (b2_a == b2_b) | (b2_a != b2_b)
    let sel2 = gpu.select(b2_m, u_h2, zero2)
    let bad2 = gpu.any(gpu.isnan(u_h2) or gpu.isinf(u_h2))
    let ok2 = gpu.all(b2_m)

    let v3 = f32x3.new(world_pos.x, world_pos.y, world_pos.z)
    let zero3 = f32x3.splat(0.0f32)
    let one3 = f32x3.splat(1.0f32)
    let b3_a: boolx3 = (v3 > zero3) & (v3 < one3)
    let b3_b: boolx3 = (!b3_a) or (v3 != one3)
    let b3_m: boolx3 = (b3_a == b3_b) | (b3_a != b3_b)
    let sel3 = gpu.select(b3_m, v3, zero3)
    let bad3 = gpu.any(gpu.isnan(v3) or gpu.isinf(v3))
    let ok3 = gpu.all(b3_m)

    let nan_v: boolx4 = gpu.isnan(world_pos)
    let inf_v: boolx4 = gpu.isinf(world_pos)
    let bad_s = gpu.isnan(world_pos.x) or gpu.isinf(world_pos.y)
    let any_bad = gpu.any(nan_v or inf_v) or bad_s or bad2 or bad3
    let all_ok = gpu.all(final_mask) and ok2 and ok3

    let picked_vec = gpu.select(final_mask, u_s4, zero4)
    let picked_s = gpu.select(all_ok, sel2.x + sel3.x, sel2.y + sel3.z)
    let picked_mat = gpu.select(any_bad, mat4(1.0f32), cam.mvp)
    let picked_v2 = gpu.select(all_ok, picked_vec, picked_mat[0u32])
    picked_v2 + f32x4.splat(picked_s)
}

@compute(wg = (64, 1, 1), fp = .fast_gpu)
fn comp_bit_and_mat(
    @builtin(global_invocation_id) gid: u32x3,
    @binding(set = 0, binding = 0) src: view [StorageMatrices],
    @binding(set = 0, binding = 1) dst: view mut [StorageMatrices],
    @binding(set = 0, binding = 2) mats: view mut [mat2],
    @binding(set = 0, binding = 3) out_bits: view mut [u32],
) {
    @workgroup var wg_m: mat4
    let i = gid.x
    let s = src[i]
    let col_idx = i & 3u32
    wg_m[col_idx] = s.m4[col_idx]
    gpu.barrier()
    let dyn_col = wg_m[col_idx]
    let eq_m2 = (s.m2 == s.arr2[0u32]) and (s.m2 != s.arr2[1u32])

    let u = i +% 0x12345678u32
    let si = i32.trunc(u)
    let c0 = gpu.clz(u) +% gpu.ctz(u) +% gpu.popcnt(u) +% gpu.reverse_bits(u)
    let c1 = u32.clz(u) +% u32.ctz(u) +% u32.popcnt(u) +% u32.reverse_bits(u)
    let c2 = i32.clz(si) +% i32.ctz(si) +% i32.popcnt(si) +% u32.trunc(i32.reverse_bits(si))
    let bf_u = gpu.bitfield_extract(u, 4u32, 8u32)
    let bf_s = gpu.bitfield_extract(si, 4u32, 8u32)
    let bf_ins = gpu.bitfield_insert(u, bf_u, 12u32, 8u32)

    let uv4 = u32x4.new(u, u +% 1u32, u +% 2u32, u +% 3u32)
    let iv4 = i32x4.new(si, si +% 1i32, si +% 2i32, si +% 3i32)
    let vbits_u = gpu.clz(uv4) +% gpu.ctz(uv4) +% gpu.popcnt(uv4) +% gpu.reverse_bits(uv4)
    let vbf_u = gpu.bitfield_insert(vbits_u, gpu.bitfield_extract(uv4, 2u32, 6u32), 8u32, 6u32)
    let vbf_s = gpu.bitfield_extract(iv4, 2u32, 6u32)
    let cmp_u: boolx4 = uv4 < u32x4.splat(100u32)
    let cmp_i: boolx4 = iv4 >= i32x4.splat(0i32)
    let sel_u = gpu.select(cmp_u and cmp_i, vbf_u, uv4)
    let total = c0 +% c1 +% c2 +% bf_ins +% u32.trunc(bf_s) +% sel_u.x +% u32.trunc(vbf_s.y)

    let scale_f = if eq_m2 { 2.0f32 } else { 1.0f32 }
    let m3_inv = gpu.inverse(mat3.diag(scale_f))
    let m2_t = gpu.transpose(s.m2)
    mats[i] = m2_t
    dst[i] = StorageMatrices.{
        m2: m2_t,
        m3: m3_inv * s.m3,
        m4: mat4(dyn_col, s.m4[1u32], s.m4[2u32], s.m4[3u32]),
        arr2: s.arr2,
    }
    out_bits[i] = total
}

fn check_push_size(in p: PushMatrices) -> usize {
    let _ = p
    size_of.[PushMatrices]()
}

fn dump_words(name: Str, spv: view [u32]) {
    io.print("SHADER ")
    io.println(name)
    let n = Slice.len(spv)
    for i in 0usize..n {
        io.println(spv[i])
    }
}

fn main() -> i32 {
    assert(size_of.[mat2]() == 16usize)
    assert(align_of.[mat2]() == 8usize)
    assert(size_of.[mat3]() == 48usize)
    assert(align_of.[mat3]() == 16usize)
    assert(size_of.[mat4]() == 64usize)
    assert(align_of.[mat4]() == 16usize)

    assert(offset_of.[CameraUbo, mvp]() == 0usize)
    assert(offset_of.[CameraUbo, normal_mat]() == 64usize)
    assert(offset_of.[CameraUbo, uv_xform]() == 112usize)
    assert(offset_of.[CameraUbo, mats]() == 144usize)
    assert(size_of.[CameraUbo]() == 208usize)

    assert(offset_of.[PushMatrices, model]() == 0usize)
    assert(offset_of.[PushMatrices, rot2]() == 64usize)
    assert(size_of.[PushMatrices]() == 80usize)

    assert(offset_of.[StorageMatrices, m2]() == 0usize)
    assert(offset_of.[StorageMatrices, m3]() == 16usize)
    assert(offset_of.[StorageMatrices, m4]() == 64usize)
    assert(offset_of.[StorageMatrices, arr2]() == 128usize)
    assert(size_of.[StorageMatrices]() == 160usize)

    let pm = PushMatrices.{ ..zeroed }
    assert(check_push_size(pm) == 80usize)

    dump_words("vert_matrices", Shader.spirv(vert_matrices))
    dump_words("frag_pack_bool", Shader.spirv(frag_pack_bool))
    dump_words("comp_bit_and_mat", Shader.spirv(comp_bit_and_mat))
    0
}
)stria";

constexpr const char* kHostRuntimeC11Program = R"stria(module main

type DistinctMat2 = distinct mat2

@flat @layout(std140)
struct CameraUbo {
    mvp: mat4,
    uv_xform: mat2,
    mats: [mat2; 2],
    dmats: [DistinctMat2; 2],
}

const ZERO_UBO: CameraUbo = CameraUbo.{ ..zeroed }

fn near_f32(a: f32, b: f32) -> bool {
    let d = a - b
    (d > -0.002f32) and (d < 0.002f32)
}

fn check_mat_ops() {
    let id4 = mat4(1.0f32)
    let id4_d = mat4.diag(1.0f32)
    assert(id4 == id4_d)

    let m2 = mat2.new(f32x2.new(1.0f32, 2.0f32), f32x2.new(3.0f32, 4.0f32))
    let m2_t = gpu.transpose(m2)
    assert(near_f32(m2_t[0u32].x, 1.0f32))
    assert(near_f32(m2_t[0u32].y, 3.0f32))
    assert(near_f32(m2_t[1u32].x, 2.0f32))
    assert(near_f32(m2_t[1u32].y, 4.0f32))
    assert(near_f32(gpu.determinant(m2), -2.0f32))
    let m2_inv = gpu.inverse(m2)
    let prod2 = m2 * m2_inv
    assert(near_f32(prod2[0u32].x, 1.0f32))
    assert(near_f32(prod2[0u32].y, 0.0f32))
    assert(near_f32(prod2[1u32].x, 0.0f32))
    assert(near_f32(prod2[1u32].y, 1.0f32))

    let v2 = m2 * f32x2.new(1.0f32, 2.0f32)
    assert(near_f32(v2.x, 7.0f32))
    assert(near_f32(v2.y, 10.0f32))
    let rv2 = f32x2.new(1.0f32, 2.0f32) * m2
    assert(near_f32(rv2.x, 5.0f32))
    assert(near_f32(rv2.y, 11.0f32))

    // mat3 arithmetic, transpose, determinant, inverse, and dynamic indexing.
    let m3 = mat3.new(
        f32x3.new(2.0f32, 0.0f32, 0.0f32),
        f32x3.new(1.0f32, 3.0f32, 0.0f32),
        f32x3.new(0.0f32, 2.0f32, 4.0f32),
    )
    let m3_t = gpu.transpose(m3)
    assert(near_f32(m3_t[0u32].y, 1.0f32))
    assert(near_f32(m3_t[1u32].z, 2.0f32))
    assert(near_f32(gpu.determinant(m3), 24.0f32))
    let m3_inv = gpu.inverse(m3)
    let prod3 = m3 * m3_inv
    let dyn_c: u32 = 2u32
    assert(near_f32(prod3[0u32].x, 1.0f32))
    assert(near_f32(prod3[1u32].y, 1.0f32))
    assert(near_f32(prod3[dyn_c].z, 1.0f32))
    assert(near_f32(prod3[0u32].y, 0.0f32))
    let m3_scaled = (m3 * 2.0f32) - (2.0f32 * m3) + (-mat3.diag(-1.0f32))
    assert(m3_scaled == mat3.diag(1.0f32))
    let mv3 = m3 * f32x3.new(1.0f32, 2.0f32, 3.0f32)
    assert(near_f32(mv3.x, 4.0f32))
    assert(near_f32(mv3.y, 12.0f32))
    assert(near_f32(mv3.z, 12.0f32))
    let vm3 = f32x3.new(1.0f32, 2.0f32, 3.0f32) * m3
    assert(near_f32(vm3.x, 2.0f32))
    assert(near_f32(vm3.y, 7.0f32))
    assert(near_f32(vm3.z, 16.0f32))

    // mat4 arithmetic, transpose, determinant, inverse, and column/element mutations.
    var m4 = mat4.new(
        f32x4.new(2.0f32, 0.0f32, 0.0f32, 0.0f32),
        f32x4.new(0.0f32, 3.0f32, 0.0f32, 0.0f32),
        f32x4.new(0.0f32, 0.0f32, 4.0f32, 0.0f32),
        f32x4.new(5.0f32, 6.0f32, 7.0f32, 1.0f32),
    )
    assert(near_f32(gpu.determinant(m4), 24.0f32))
    let m4_inv = gpu.inverse(m4)
    let prod4 = m4 * m4_inv
    assert(near_f32(prod4[0u32].x, 1.0f32))
    assert(near_f32(prod4[3u32].x, 0.0f32))
    assert(near_f32(prod4[3u32].w, 1.0f32))
    let m4_t = gpu.transpose(m4)
    assert(near_f32(m4_t[0u32].w, 5.0f32))
    let mv4 = m4 * f32x4.new(1.0f32, 1.0f32, 1.0f32, 1.0f32)
    assert(near_f32(mv4.x, 7.0f32))
    assert(near_f32(mv4.y, 9.0f32))
    assert(near_f32(mv4.z, 11.0f32))
    assert(near_f32(mv4.w, 1.0f32))
    let vm4 = f32x4.new(1.0f32, 1.0f32, 1.0f32, 1.0f32) * m4
    assert(near_f32(vm4.x, 2.0f32))
    assert(near_f32(vm4.w, 19.0f32))

    // Column, element, and lane assignments on local mat4 and std140 CameraUbo.
    m4[1u32] = f32x4.new(10.0f32, 20.0f32, 30.0f32, 40.0f32)
    m4[1u32][2usize] = 33.0f32
    m4[1u32].x = 11.0f32
    assert(near_f32(m4[1u32].x, 11.0f32))
    assert(near_f32(m4[1u32].y, 20.0f32))
    assert(near_f32(m4[1u32].z, 33.0f32))
    assert(near_f32(m4[1u32].w, 40.0f32))

    // const std140 struct with mat2 and [mat2; 2] / [DistinctMat2; 2].
    assert(near_f32(ZERO_UBO.uv_xform[0u32].x, 0.0f32))
    assert(near_f32(ZERO_UBO.mats[1usize][1u32].y, 0.0f32))
    assert(offset_of.[CameraUbo, dmats]() == 160usize)
    assert(size_of.[CameraUbo]() == 224usize)

    var ubo = CameraUbo.{
        mvp: id4 * 2.0f32,
        uv_xform: m2,
        mats: [m2, m2_t],
        dmats: [DistinctMat2.new(m2), DistinctMat2.new(m2_t)],
    }
    assert(near_f32(ubo.uv_xform[1u32].y, 4.0f32))
    assert(near_f32(ubo.mats[1usize][0u32].y, 3.0f32))
    assert(near_f32(DistinctMat2.raw(ubo.dmats[1usize])[0u32].y, 3.0f32))
    ubo.uv_xform = m2_t
    assert(near_f32(ubo.uv_xform[0u32].y, 3.0f32))
    ubo.uv_xform[1u32] = f32x2.new(9.0f32, 8.0f32)
    ubo.uv_xform[0u32][1usize] = 7.0f32
    ubo.uv_xform[0u32].x = 6.0f32
    assert(near_f32(ubo.uv_xform[0u32].x, 6.0f32))
    assert(near_f32(ubo.uv_xform[0u32].y, 7.0f32))
    assert(near_f32(ubo.uv_xform[1u32].x, 9.0f32))
    assert(near_f32(ubo.uv_xform[1u32].y, 8.0f32))
    ubo.mats[0usize] = m2_t
    assert(near_f32(ubo.mats[0usize][0u32].y, 3.0f32))
    ubo.mats[0usize][1u32] = f32x2.new(12.0f32, 13.0f32)
    assert(near_f32(ubo.mats[0usize][1u32].x, 12.0f32))
    assert(near_f32(ubo.mats[0usize][1u32].y, 13.0f32))
    ubo.dmats[0usize] = DistinctMat2.new(m2_t)
    assert(near_f32(DistinctMat2.raw(ubo.dmats[0usize])[0u32].y, 3.0f32))
}

fn check_diverging_matrix_assigns(flag: bool) {
    var m = mat4(1.0f32)
    var ubo = CameraUbo.{ ..zeroed }
    if flag {
        m[{ return }] = f32x4.splat(1.0f32)
    }
    if flag {
        m[0u32] = { return }
    }
    if flag {
        m[0u32][{ return }] = 1.0f32
    }
    if flag {
        m[0u32][1usize] = { return }
    }
    if flag {
        m[0u32].x = { return }
    }
    if flag {
        ubo.uv_xform[{ return }] = f32x2.splat(1.0f32)
    }
    if flag {
        ubo.mats[0usize][{ return }] = f32x2.splat(1.0f32)
    }
    if flag {
        ubo.mats[0usize][0u32] = { return }
    }
    let _ = m
    let _ = ubo
}

fn check_bit_and_pack_ops() {
    assert(gpu.clz(0u32) == 32u32)
    assert(gpu.clz(1u32) == 31u32)
    assert(gpu.ctz(0u32) == 32u32)
    assert(gpu.ctz(8u32) == 3u32)
    assert(gpu.popcnt(0xF0F0u32) == 8u32)
    assert(gpu.reverse_bits(1u32) == 0x80000000u32)
    assert(gpu.bitfield_extract(0xABCDu32, 4u32, 8u32) == 0xBCu32)
    assert(gpu.bitfield_insert(0xFF00u32, 0x0Au32, 4u32, 4u32) == 0xFFA0u32)

    // Signed and edge-case bitfield operations (tested under UBSan).
    assert(gpu.bitfield_extract(-1i32, 0u32, 8u32) == -1i32)
    assert(gpu.bitfield_extract(0x80i32, 0u32, 8u32) == -128i32)
    assert(gpu.bitfield_extract(0x7Fi32, 0u32, 8u32) == 127i32)
    assert(gpu.bitfield_extract(0xABCDu32, 0u32, 0u32) == 0u32)
    assert(gpu.bitfield_extract(0xABCDu32, 32u32, 8u32) == 0u32)
    assert(gpu.bitfield_extract(0xABCD1234u32, 0u32, 32u32) == 0xABCD1234u32)
    assert(gpu.bitfield_extract(0x80000000u32, 31u32, 8u32) == 1u32)
    assert(gpu.bitfield_extract(-1i32, 31u32, 8u32) == -1i32)
    assert(gpu.bitfield_extract(-42i32, 0u32, 32u32) == -42i32)
    assert(gpu.bitfield_extract(-42i32, 32u32, 4u32) == 0i32)
    assert(gpu.bitfield_insert(0x12345678u32, 0xFFu32, 0u32, 0u32) == 0x12345678u32)
    assert(gpu.bitfield_insert(0x12345678u32, 0xFFu32, 32u32, 4u32) == 0x12345678u32)
    assert(gpu.bitfield_insert(0x12345678u32, 0xDEADBEEFu32, 0u32, 32u32) == 0xDEADBEEFu32)
    assert(gpu.bitfield_insert(0x00000000u32, 0xFFu32, 31u32, 8u32) == 0x80000000u32)

    // Vector bit ops on i32x2 and u32x4.
    let uv4 = u32x4.new(0u32, 1u32, 8u32, 0xF0F0u32)
    let clz4 = gpu.clz(uv4)
    assert((clz4.x == 32u32) and (clz4.y == 31u32) and (clz4.z == 28u32))
    let ctz4 = gpu.ctz(uv4)
    assert((ctz4.x == 32u32) and (ctz4.z == 3u32))
    let pop4 = gpu.popcnt(uv4)
    assert((pop4.x == 0u32) and (pop4.w == 8u32))
    let rev4 = gpu.reverse_bits(uv4)
    assert(rev4.y == 0x80000000u32)
    let iv2 = i32x2.new(0x80i32, 0x7Fi32)
    let sbf2 = gpu.bitfield_extract(iv2, 0u32, 8u32)
    assert((sbf2.x == -128i32) and (sbf2.y == 127i32))

    // All 10 pack / unpack intrinsics.
    let p_u4 = gpu.pack_unorm4x8(f32x4.new(1.0f32, 0.0f32, 0.5f32, 1.0f32))
    let u_u4 = gpu.unpack_unorm4x8(p_u4)
    assert(near_f32(u_u4.x, 1.0f32) and near_f32(u_u4.y, 0.0f32) and near_f32(u_u4.z, 0.502f32) and near_f32(u_u4.w, 1.0f32))

    let p_s4 = gpu.pack_snorm4x8(f32x4.new(-1.0f32, 0.0f32, 0.5f32, 1.0f32))
    let u_s4 = gpu.unpack_snorm4x8(p_s4)
    assert(near_f32(u_s4.x, -1.0f32) and near_f32(u_s4.y, 0.0f32) and near_f32(u_s4.w, 1.0f32))

    let p_u2 = gpu.pack_unorm2x16(f32x2.new(0.25f32, 0.75f32))
    let u_u2 = gpu.unpack_unorm2x16(p_u2)
    assert(near_f32(u_u2.x, 0.25f32) and near_f32(u_u2.y, 0.75f32))

    let p_s2 = gpu.pack_snorm2x16(f32x2.new(-0.5f32, 0.5f32))
    let u_s2 = gpu.unpack_snorm2x16(p_s2)
    assert(near_f32(u_s2.x, -0.5f32) and near_f32(u_s2.y, 0.5f32))

    let ph = gpu.pack_half2x16(f32x2.new(1.5f32, -2.0f32))
    let uh = gpu.unpack_half2x16(ph)
    assert(near_f32(uh.x, 1.5f32) and near_f32(uh.y, -2.0f32))

    // IEEE-754 half-float edge cases: rounding carry, finite overflow -> +Inf, -0.0, Inf, NaN, subnormals.
    let ph_round = gpu.pack_half2x16(f32x2.new(1.99999f32, 100000.0f32))
    assert((ph_round & 0xFFFFu32) == 0x4000u32)
    assert((ph_round >> 16u32) == 0x7C00u32)
    let uh_round = gpu.unpack_half2x16(ph_round)
    assert(near_f32(uh_round.x, 2.0f32))
    assert(gpu.isinf(uh_round.y) and (uh_round.y > 0.0f32))

    let neg_zero = -0.0f32
    let pos_inf = 1.0f32 / 0.0f32
    let neg_inf = -1.0f32 / 0.0f32
    let q_nan = 0.0f32 / 0.0f32
    let ph_z_inf = gpu.pack_half2x16(f32x2.new(neg_zero, pos_inf))
    assert((ph_z_inf & 0xFFFFu32) == 0x8000u32)
    assert((ph_z_inf >> 16u32) == 0x7C00u32)
    let ph_ninf_nan = gpu.pack_half2x16(f32x2.new(neg_inf, q_nan))
    assert((ph_ninf_nan & 0xFFFFu32) == 0xFC00u32)
    let uh_ninf_nan = gpu.unpack_half2x16(ph_ninf_nan)
    assert(gpu.isinf(uh_ninf_nan.x) and (uh_ninf_nan.x < 0.0f32))
    assert(gpu.isnan(uh_ninf_nan.y))

    let uh_sub = gpu.unpack_half2x16(0x0001u32 | (0x03FFu32 << 16u32))
    assert((uh_sub.x > 0.0f32) and (uh_sub.x < 1.0e-6f32))
    assert((uh_sub.y > 6.0e-5f32) and (uh_sub.y < 6.2e-5f32))
    let ph_sub = gpu.pack_half2x16(uh_sub)
    assert((ph_sub & 0xFFFFu32) == 0x0001u32)
    assert((ph_sub >> 16u32) == 0x03FFu32)
}

fn check_bool_vecs() {
    let a4 = f32x4.new(1.0f32, 5.0f32, 3.0f32, 7.0f32)
    let b4 = f32x4.new(2.0f32, 4.0f32, 3.0f32, 8.0f32)
    let lt4: boolx4 = a4 < b4
    let le4: boolx4 = a4 <= b4
    let eq_b4: boolx4 = lt4 == le4
    let ne_b4: boolx4 = lt4 != le4
    assert(gpu.any(lt4))
    assert(!gpu.all(lt4))
    assert(gpu.all(eq_b4 | ne_b4))
    assert(lt4 == lt4)
    assert(lt4 != le4)
    let picked4 = gpu.select(lt4, a4, b4)
    assert(near_f32(picked4.x, 1.0f32) and near_f32(picked4.y, 4.0f32) and near_f32(picked4.z, 3.0f32) and near_f32(picked4.w, 7.0f32))

    // boolx2 operations.
    let a2 = f32x2.new(1.0f32, 5.0f32)
    let b2 = f32x2.new(2.0f32, 4.0f32)
    let lt2: boolx2 = a2 < b2
    let gt2: boolx2 = a2 > b2
    assert(gpu.any(lt2) and (!gpu.all(lt2)))
    assert(gpu.all(lt2 or gt2))
    assert(!gpu.any(lt2 and gt2))
    assert((!lt2) == gt2)
    let sel2 = gpu.select(lt2, a2, b2)
    assert(near_f32(sel2.x, 1.0f32) and near_f32(sel2.y, 4.0f32))
    assert(!gpu.any(gpu.isnan(a2)) and !gpu.any(gpu.isinf(a2)))

    // boolx3 operations.
    let a3 = f32x3.new(1.0f32, 5.0f32, 3.0f32)
    let b3 = f32x3.new(2.0f32, 4.0f32, 3.0f32)
    let lt3: boolx3 = a3 < b3
    let ge3: boolx3 = a3 >= b3
    assert(gpu.any(lt3) and (!gpu.all(lt3)))
    assert(gpu.all(lt3 | ge3))
    assert(!gpu.any(lt3 & ge3))
    assert((!lt3) == ge3)
    let sel3 = gpu.select(lt3, a3, b3)
    assert(near_f32(sel3.x, 1.0f32) and near_f32(sel3.y, 4.0f32) and near_f32(sel3.z, 3.0f32))
    assert(!gpu.any(gpu.isnan(a3)) and !gpu.any(gpu.isinf(a3)))

    assert(!gpu.isnan(1.0f32))
    assert(!gpu.isinf(1.0f32))
}

fn main() -> i32 {
    check_mat_ops()
    check_diverging_matrix_assigns(false)
    check_bit_and_pack_ops()
    check_bool_vecs()
    0
}
)stria";

constexpr const char* kNativeMatProgram = R"stria(module main

@flat
struct WrapMat {
    m: mat4,
}

fn main() -> i32 {
    let w = WrapMat.{ ..zeroed }
    let c = w.m * w.m
    let _ = c
    0
}
)stria";

constexpr const char* kNativeUnsupportedGpuSinProgram = R"stria(module main

fn main() -> i32 {
    let x = gpu.sin(1.0f32)
    i32.trunc(x)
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
        "mat_mul_dim_mismatch",
        "E_SEMA_BINARY_OP",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let a = mat2(1.0f32)
    let b = mat3(1.0f32)
    let _ = a * b
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "mat_div_rejected",
        "E_SEMA_BINARY_OP",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let a = mat2(1.0f32)
    let b = mat2(2.0f32)
    let _ = a / b
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "mat_vec_mul_dim_mismatch",
        "E_SEMA_BINARY_OP",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let m = mat4(1.0f32)
    let v = f32x3.new(1.0f32, 2.0f32, 3.0f32)
    let _ = m * v
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "vec_mat_mul_dim_mismatch",
        "E_SEMA_BINARY_OP",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let m = mat4(1.0f32)
    let v = f32x2.new(1.0f32, 2.0f32)
    let _ = v * m
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "mat_ctor_wrong_arity",
        "E_SEMA_CALL_ARITY",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let _ = mat3(f32x3.splat(1.0f32), f32x3.splat(2.0f32))
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "gpu_transpose_non_matrix",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let _ = gpu.transpose(f32x4.splat(1.0f32))
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "gpu_pack_unorm4x8_wrong_lanes",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [u32]) {
    out[gid.x] = gpu.pack_unorm4x8(f32x2.splat(0.5f32))
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "gpu_unpack_wrong_type",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let _ = gpu.unpack_half2x16(1.0f32)
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "gpu_clz_float_rejected",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let _ = gpu.clz(1.0f32)
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "u64_clz_in_shader_rejected",
        "E_SEMA_KERNEL_UNSUPPORTED_CALL",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [u32]) {
    let x: u64 = 1u64
    out[gid.x] = u64.clz(x)
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "u32_bswap_in_shader_helper_rejected",
        "E_SEMA_KERNEL_UNSUPPORTED_CALL",
        R"stria(module main
fn bad_helper(x: u32) -> u32 {
    u32.bswap(x)
}
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [u32]) {
    out[gid.x] = bad_helper(gid.x)
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "gpu_bitfield_extract_bad_offset",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [u32]) {
    out[gid.x] = gpu.bitfield_extract(1u32, 1.0f32, 4u32)
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "boolx4_lt_rejected",
        "E_SEMA_BINARY_OP",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let a: boolx4 = f32x4.splat(1.0f32) < f32x4.splat(2.0f32)
    let b: boolx4 = f32x4.splat(2.0f32) < f32x4.splat(3.0f32)
    let _ = a < b
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "gpu_select_lane_mismatch",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let c: boolx2 = f32x2.splat(1.0f32) < f32x2.splat(2.0f32)
    let _ = gpu.select(c, f32x4.splat(1.0f32), f32x4.splat(2.0f32))
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "gpu_select_boolvec_on_scalar_rejected",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let c: boolx4 = f32x4.splat(1.0f32) < f32x4.splat(2.0f32)
    let _ = gpu.select(c, 1.0f32, 2.0f32)
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "gpu_select_boolvec_on_matrix_rejected",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let c: boolx4 = f32x4.splat(1.0f32) < f32x4.splat(2.0f32)
    let _ = gpu.select(c, mat4(1.0f32), mat4(2.0f32))
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "gpu_select_mismatched_ab_rejected",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let _ = gpu.select(true, 1.0f32, 2i32)
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "gpu_any_scalar_bool_rejected",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let _ = gpu.any(true)
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "gpu_isnan_int_rejected",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let _ = gpu.isnan(1u32)
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "boolx4_in_ubo_rejected",
        "E_SEMA_SHADER_TYPE",
        R"stria(module main
@flat @layout(std140)
struct BadUbo {
    mask: boolx4,
}
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) ubo: Uniform[BadUbo], @binding(set = 0, binding = 1) out: view mut [f32]) {
    let _ = Uniform.get(ubo)
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "boolx4_in_ssbo_rejected",
        "E_SEMA_KERNEL_BUFFER_TYPE",
        R"stria(module main
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) out: view mut [boolx4]) {
    out[gid.x] = f32x4.splat(1.0f32) < f32x4.splat(2.0f32)
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "boolx4_in_push_rejected",
        "E_SEMA_KERNEL_PUSH_TYPE",
        R"stria(module main
@flat @layout(std430)
struct BadPush {
    mask: boolx4,
}
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, in p: BadPush, @binding(set = 0, binding = 0) out: view mut [f32]) {
    let _ = p
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "nested_std140_mat2_array_rejected",
        "E_SEMA_SHADER_TYPE",
        R"stria(module main
@flat @layout(std140)
struct BadNestedUbo {
    grid: [[mat2; 2]; 2],
}
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) ubo: Uniform[BadNestedUbo], @binding(set = 0, binding = 1) out: view mut [f32]) {
    let _ = Uniform.get(ubo)
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "nested_non_std140_struct_with_mat2_in_std140_rejected",
        "E_SEMA_SHADER_TYPE",
        R"stria(module main
@flat
struct PlainMat2 {
    m: mat2,
}
@flat @layout(std140)
struct BadOuterUbo {
    inner: PlainMat2,
}
@compute(wg = (1, 1, 1), fp = .fast_gpu)
fn k(@builtin(global_invocation_id) gid: u32x3, @binding(set = 0, binding = 0) ubo: Uniform[BadOuterUbo], @binding(set = 0, binding = 1) out: view mut [f32]) {
    let _ = Uniform.get(ubo)
    out[gid.x] = 0.0f32
}
fn main() -> i32 { 0 }
)stria",
    },
    {
        "inout_matrix_column_rejected",
        "E_SEMA_LAYOUT_INVALID",
        R"stria(module main
fn bump(inout v: f32x4) {
    v.x = 1.0f32
}
fn main() -> i32 {
    var m = mat4(1.0f32)
    bump(inout m[0u32])
    0
}
)stria",
    },
    {
        "inout_matrix_elem_rejected",
        "E_SEMA_LAYOUT_INVALID",
        R"stria(module main
fn bump_f(inout x: f32) {
    x = 1.0f32
}
fn main() -> i32 {
    var m = mat4(1.0f32)
    bump_f(inout m[0u32][1usize])
    0
}
)stria",
    },
    {
        "inout_matrix_col_lane_rejected",
        "E_SEMA_LAYOUT_INVALID",
        R"stria(module main
fn bump_f(inout x: f32) {
    x = 1.0f32
}
fn main() -> i32 {
    var m = mat4(1.0f32)
    bump_f(inout m[0u32].x)
    0
}
)stria",
    },
    {
        "inout_std140_mat2_elem_lane_rejected",
        "E_SEMA_LAYOUT_INVALID",
        R"stria(module main
@flat @layout(std140)
struct U {
    mats: [mat2; 2],
}
fn bump_f(inout x: f32) {
    x = 1.0f32
}
fn main() -> i32 {
    var u = U.{ ..zeroed }
    bump_f(inout u.mats[0usize][1u32].x)
    0
}
)stria",
    },
    {
        "slice_as_view_std140_mats_rejected",
        "E_SEMA_LAYOUT_INVALID",
        R"stria(module main
@flat @layout(std140)
struct U {
    mats: [mat2; 2],
}
fn main() -> i32 {
    let u = U.{ ..zeroed }
    let _ = Slice.as_view(u.mats)
    0
}
)stria",
    },
    {
        "closure_inout_matrix_col_rejected",
        "E_SEMA_LAYOUT_INVALID",
        R"stria(module main
fn main() -> i32 {
    var m = mat4(1.0f32)
    let f = |inout v: f32x4| {
        v.x = 2.0f32
    }
    f(inout m[0u32])
    0
}
)stria",
    },
    {
        "for_inout_std140_mats_rejected",
        "E_SEMA_LAYOUT_INVALID",
        R"stria(module main
@flat @layout(std140)
struct U {
    mats: [mat2; 2],
}
fn main() -> i32 {
    var u = U.{ ..zeroed }
    for inout m in u.mats {
        m = mat2(1.0f32)
    }
    0
}
)stria",
    },
};

} // namespace SpirvMatricesOpsDetail

TEST(SpirvMatricesOpsTest, BootstrapSpirvStructuralAndVulkan12Validation)
{
    using namespace SpirvMatricesOpsDetail;
    const auto u = SpirvMatricesOpsDetail::checkSource(kMatricesOpsProgram);
    ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);

    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
    std::map<std::string, std::vector<uint32_t>> emitted;
    for (uint32_t ri = 0; ri < mod.functions.size(); ++ri) {
        if (!mod.functions[ri].isKernel) {
            continue;
        }
        const auto sr = Stria::emitKernelSpirv(mod, ri, u.sema, u.strings);
        ASSERT_TRUE(sr.ok) << sr.error;
        const std::string name(u.strings.view(mod.functions[ri].name));
        validateSpirv15Vulkan12(sr.words, "bootstrap:" + name);
        emitted[name] = sr.words;
    }
    ASSERT_EQ(emitted.size(), 3U);

    // Vertex shader: mat2/mat3/mat4 types, std140 stride 16 & std430 mat2 stride 8, helper call, matrix ops.
    const auto& vert = emitted.at("vert_matrices");
    EXPECT_TRUE(spirvHasMatrixType(vert, 2U));
    EXPECT_TRUE(spirvHasMatrixType(vert, 3U));
    EXPECT_TRUE(spirvHasMatrixType(vert, 4U));
    EXPECT_TRUE(spirvHasMemberDecorate(vert, 5U)); // ColMajor
    EXPECT_TRUE(spirvHasMemberDecorateVal(vert, 7U, 16U)); // MatrixStride 16 (std140)
    EXPECT_TRUE(spirvHasMemberDecorateVal(vert, 7U, 8U)); // MatrixStride 8 (std430 push mat2)
    EXPECT_TRUE(spirvHasStructMemberDecorateVal(vert, 4U, 2U, 7U, 16U)); // CameraUbo.uv_xform MatrixStride 16
    EXPECT_TRUE(spirvHasDecorateVal(vert, 6U, 32U)); // std140 [mat2; 2] ArrayStride 32
    EXPECT_TRUE(spirvHasOpcode(vert, 57U)); // OpFunctionCall (transform_helper)
    EXPECT_TRUE(spirvHasOpcode(vert, 84U)); // OpTranspose
    EXPECT_TRUE(spirvHasOpcode(vert, 143U)); // OpMatrixTimesScalar
    EXPECT_TRUE(spirvHasOpcode(vert, 144U)); // OpVectorTimesMatrix
    EXPECT_TRUE(spirvHasOpcode(vert, 145U)); // OpMatrixTimesVector
    EXPECT_TRUE(spirvHasOpcode(vert, 146U)); // OpMatrixTimesMatrix
    EXPECT_TRUE(spirvHasGlslExtInst(vert, 33U)); // Determinant
    EXPECT_TRUE(spirvHasGlslExtInst(vert, 34U)); // MatrixInverse

    // Fragment shader: all 10 pack/unpack GLSL.std.450 opcodes + boolx2/3/4 ops + select/any/all/isnan/isinf.
    const auto& frag = emitted.at("frag_pack_bool");
    EXPECT_TRUE(spirvHasGlslExtInst(frag, 54U)); // PackSnorm4x8
    EXPECT_TRUE(spirvHasGlslExtInst(frag, 55U)); // PackUnorm4x8
    EXPECT_TRUE(spirvHasGlslExtInst(frag, 56U)); // PackSnorm2x16
    EXPECT_TRUE(spirvHasGlslExtInst(frag, 57U)); // PackUnorm2x16
    EXPECT_TRUE(spirvHasGlslExtInst(frag, 58U)); // PackHalf2x16
    EXPECT_TRUE(spirvHasGlslExtInst(frag, 60U)); // UnpackSnorm2x16
    EXPECT_TRUE(spirvHasGlslExtInst(frag, 61U)); // UnpackUnorm2x16
    EXPECT_TRUE(spirvHasGlslExtInst(frag, 62U)); // UnpackHalf2x16
    EXPECT_TRUE(spirvHasGlslExtInst(frag, 63U)); // UnpackSnorm4x8
    EXPECT_TRUE(spirvHasGlslExtInst(frag, 64U)); // UnpackUnorm4x8
    EXPECT_TRUE(spirvHasOpcode(frag, 154U)); // OpAny
    EXPECT_TRUE(spirvHasOpcode(frag, 155U)); // OpAll
    EXPECT_TRUE(spirvHasOpcode(frag, 156U)); // OpIsNan
    EXPECT_TRUE(spirvHasOpcode(frag, 157U)); // OpIsInf
    EXPECT_TRUE(spirvHasOpcode(frag, 164U)); // OpLogicalEqual
    EXPECT_TRUE(spirvHasOpcode(frag, 165U)); // OpLogicalNotEqual
    EXPECT_TRUE(spirvHasOpcode(frag, 166U)); // OpLogicalOr
    EXPECT_TRUE(spirvHasOpcode(frag, 167U)); // OpLogicalAnd
    EXPECT_TRUE(spirvHasOpcode(frag, 168U)); // OpLogicalNot
    EXPECT_TRUE(spirvHasOpcode(frag, 169U)); // OpSelect

    // Compute shader: bit ops + SSBO std430 matrix strides + workgroup mat4 indexing.
    const auto& comp = emitted.at("comp_bit_and_mat");
    EXPECT_TRUE(spirvHasMemberDecorate(comp, 5U)); // ColMajor
    EXPECT_TRUE(spirvHasMemberDecorateVal(comp, 7U, 8U)); // std430 mat2 MatrixStride 8
    EXPECT_TRUE(spirvHasMemberDecorateVal(comp, 7U, 16U)); // std430 mat3/mat4 MatrixStride 16
    EXPECT_TRUE(spirvHasDecorateVal(comp, 6U, 16U)); // std430 [mat2; 2] ArrayStride 16
    EXPECT_TRUE(spirvHasGlslExtInst(comp, 73U)); // FindILsb
    EXPECT_TRUE(spirvHasGlslExtInst(comp, 75U)); // FindUMsb
    EXPECT_TRUE(spirvHasOpcode(comp, 201U)); // OpBitFieldInsert
    EXPECT_TRUE(spirvHasOpcode(comp, 202U)); // OpBitFieldSExtract
    EXPECT_TRUE(spirvHasOpcode(comp, 203U)); // OpBitFieldUExtract
    EXPECT_TRUE(spirvHasOpcode(comp, 204U)); // OpBitReverse
    EXPECT_TRUE(spirvHasOpcode(comp, 205U)); // OpBitCount

    // Bootstrap formatter and linter checks on both programs.
    for (const auto& [fname, src] :
         std::vector<std::pair<std::string, std::string_view>>{{"matrices_ops_demo.stria", kMatricesOpsProgram},
                                                               {"host_mat_ops.stria", kHostRuntimeC11Program}}) {
        std::string formatted;
        std::string fmtErr;
        ASSERT_TRUE(Stria::formatStriaSource(src, formatted, fmtErr)) << fname << ": " << fmtErr;
        EXPECT_EQ(formatted, src) << fname;
        const auto lintRes = Stria::lintStriaSource(fname, src, false);
        EXPECT_FALSE(lintRes.hasSyntaxErrors) << fname;
        EXPECT_TRUE(lintRes.diagnostics.empty()) << fname << ":\n"
                                                 << Stria::renderLintHuman(lintRes.diagnostics, false);
    }

    // Bootstrap C11 emission, strict C11 compilation, and embedded SPIR-V equality.
    Stria::DiagSink emitDiags;
    const std::string cSrc = Stria::emitC11(u.ast, u.root, u.strings, u.sema, emitDiags, &u.sources);
    ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(u.sources);

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_mat_ops_boot_c11");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto cPath = tmpDir / "matrices_ops.c";
    ASSERT_TRUE(StriaTest::writeTextFile(cPath, cSrc));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    for (const auto& cc : compilers) {
        const auto binPath = tmpDir / ("mat_ops_" + std::filesystem::path(cc).filename().string());
        std::string buildErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, cc, binPath, buildErr)) << "cc=" << cc << "\n"
                                                                                         << buildErr;
        const auto runRes = StriaTest::runCommand({binPath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << "cc=" << cc << "\nstderr:\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << "cc=" << cc << "\nstderr:\n" << runRes.stderrText;
        const auto dumped = parseDumpedSpirvStdout(runRes.stdoutText);
        ASSERT_EQ(dumped.size(), 3U);
        for (const auto& [name, words] : emitted) {
            ASSERT_TRUE(dumped.contains(name)) << name;
            EXPECT_EQ(dumped.at(name), words) << "embedded C11 mismatch for " << name;
        }
    }

    // Bootstrap host C11 execution of matrix, bit, pack/unpack, and boolxN runtime helpers (including UBSan).
    const auto uHost = SpirvMatricesOpsDetail::checkSource(kHostRuntimeC11Program);
    ASSERT_FALSE(uHost.diags.hasErrors()) << uHost.diags.renderHuman(uHost.sources);
    Stria::DiagSink hostEmitDiags;
    const std::string hostCSrc =
        Stria::emitC11(uHost.ast, uHost.root, uHost.strings, uHost.sema, hostEmitDiags, &uHost.sources);
    ASSERT_FALSE(hostEmitDiags.hasErrors()) << hostEmitDiags.renderHuman(uHost.sources);
    const auto hostCPath = tmpDir / "host_mat_ops.c";
    ASSERT_TRUE(StriaTest::writeTextFile(hostCPath, hostCSrc));
    for (const auto& cc : compilers) {
        const auto hostBin = tmpDir / ("host_mat_ops_" + std::filesystem::path(cc).filename().string());
        std::string buildErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(hostCPath, cc, hostBin, buildErr)) << "cc=" << cc << "\n"
                                                                                             << buildErr;
        const auto runRes = StriaTest::runCommand({hostBin.string()});
        ASSERT_EQ(runRes.exitCode, 0) << "cc=" << cc << "\nstderr:\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << "cc=" << cc << "\nstderr:\n" << runRes.stderrText;
    }
    {
        const auto ubsanBin = tmpDir / "host_mat_ops_ubsan";
        std::string ubsanErr;
        EXPECT_TRUE(buildAndRunUbsanC11(hostCPath, compilers.front(), ubsanBin, ubsanErr)) << ubsanErr;
    }

    // Bootstrap native x86-64 emitter compiles host matrix multiplication cleanly and rejects unsupported gpu.sin
    // explicitly.
    const auto uNatMat = SpirvMatricesOpsDetail::checkSource(kNativeMatProgram);
    ASSERT_FALSE(uNatMat.diags.hasErrors()) << uNatMat.diags.renderHuman(uNatMat.sources);
    Stria::DiagSink natMatDiags;
    const auto natMatRes = Stria::emitProgramNative(uNatMat.ast, uNatMat.strings, uNatMat.sema, natMatDiags);
    EXPECT_TRUE(natMatRes.has_value()) << natMatDiags.renderHuman(uNatMat.sources);
    EXPECT_FALSE(natMatDiags.hasErrors()) << natMatDiags.renderHuman(uNatMat.sources);

    const auto uNatUnsup = SpirvMatricesOpsDetail::checkSource(kNativeUnsupportedGpuSinProgram);
    ASSERT_FALSE(uNatUnsup.diags.hasErrors()) << uNatUnsup.diags.renderHuman(uNatUnsup.sources);
    Stria::DiagSink natDiags;
    const auto natRes = Stria::emitProgramNative(uNatUnsup.ast, uNatUnsup.strings, uNatUnsup.sema, natDiags);
    EXPECT_FALSE(natRes.has_value());
    EXPECT_TRUE(natDiags.hasErrors());
    bool hasEmitNativeCode = false;
    for (const auto& d : natDiags.diagnostics()) {
        if (d.code == "E_EMIT_X86_64" || d.code == "E_EMIT_NATIVE") {
            hasEmitNativeCode = true;
            break;
        }
    }
    EXPECT_TRUE(hasEmitNativeCode) << natDiags.renderHuman(uNatUnsup.sources);
}

TEST(SpirvMatricesOpsTest, BootstrapNegativeDiagnostics)
{
    for (const auto& tc : SpirvMatricesOpsDetail::kNegativeCases) {
        const auto u = SpirvMatricesOpsDetail::checkSource(tc.source);
        EXPECT_TRUE(u.diags.hasErrors()) << tc.name;
        EXPECT_TRUE(u.hasCode(tc.expectedCode)) << tc.name << " expected " << tc.expectedCode << ", got:\n"
                                                << u.diags.renderHuman(u.sources);
    }
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(SpirvMatricesOpsTest, SelfHostByteParitySpirvValNativeElfAndNegatives)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_mat_ops_selfhost");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto cacheDir = tmpDir / "xdg_cache";
    std::filesystem::create_directories(cacheDir);

    const StriaTest::ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
    const StriaTest::ScopedSetEnv cacheEnv("XDG_CACHE_HOME", cacheDir.string());
    const StriaTest::ScopedUnsetEnv unsetCacheDir("STRIA_CACHE_DIR");

    // Reference SPIR-V 1.5 words from bootstrap compiler.
    const auto uBoot = SpirvMatricesOpsDetail::checkSource(SpirvMatricesOpsDetail::kMatricesOpsProgram);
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

    const auto srcPath = tmpDir / "matrices_ops_demo.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, SpirvMatricesOpsDetail::kMatricesOpsProgram));

    // 1. Self-hosted emit-c + strict C11 build + byte-for-byte parity + spirv-val.
    const auto cPath = tmpDir / "matrices_ops_sh.c";
    const auto emitRes =
        StriaTest::runCommand({selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto cBin = tmpDir / "matrices_ops_sh_c11";
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers.front(), cBin, buildErr)) << buildErr;

    const auto cRun = StriaTest::runCommand({cBin.string()});
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << cRun.stderrText;
    const auto shCWords = SpirvMatricesOpsDetail::parseDumpedSpirvStdout(cRun.stdoutText);
    ASSERT_EQ(shCWords.size(), 3U);
    for (const auto& [name, words] : bootWords) {
        ASSERT_TRUE(shCWords.contains(name)) << name;
        SpirvMatricesOpsDetail::validateSpirv15Vulkan12(shCWords.at(name), "selfhost-c11:" + name);
        EXPECT_EQ(shCWords.at(name), words) << "bootstrap vs selfhost-c11 mismatch for " << name;
    }

    // 2. Self-hosted host C11 execution of matrix/bit/pack/boolxN helpers (including UBSan).
    const auto hostSrcPath = tmpDir / "host_mat_ops.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(hostSrcPath, SpirvMatricesOpsDetail::kHostRuntimeC11Program));
    const auto hostCPath = tmpDir / "host_mat_ops_sh.c";
    const auto hostEmit =
        StriaTest::runCommand({selfHost->native.string(), "emit-c", hostSrcPath.string(), "-o", hostCPath.string()});
    ASSERT_EQ(hostEmit.exitCode, 0) << hostEmit.stderrText;
    EXPECT_TRUE(hostEmit.stderrText.empty()) << hostEmit.stderrText;
    const auto hostBin = tmpDir / "host_mat_ops_sh_c11";
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(hostCPath, compilers.front(), hostBin, buildErr)) << buildErr;
    const auto hostRun = StriaTest::runCommand({hostBin.string()});
    ASSERT_EQ(hostRun.exitCode, 0) << hostRun.stderrText;
    EXPECT_TRUE(hostRun.stderrText.empty()) << hostRun.stderrText;
    {
        const auto hostUbsanBin = tmpDir / "host_mat_ops_sh_ubsan";
        std::string ubsanErr;
        EXPECT_TRUE(SpirvMatricesOpsDetail::buildAndRunUbsanC11(hostCPath, compilers.front(), hostUbsanBin, ubsanErr))
            << ubsanErr;
    }

    // 3. Self-hosted native x86-64 ELF64 build with PATH="" + byte-for-byte parity.
    const auto nativeBin = tmpDir / "matrices_ops_sh_native";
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
    const auto shNatWords = SpirvMatricesOpsDetail::parseDumpedSpirvStdout(natRun.stdoutText);
    ASSERT_EQ(shNatWords.size(), 3U);
    for (const auto& [name, words] : bootWords) {
        ASSERT_TRUE(shNatWords.contains(name)) << name;
        EXPECT_EQ(shNatWords.at(name), words) << "bootstrap vs selfhost-native mismatch for " << name;
    }

    // 4. Self-hosted build-native compiles host matrix multiplication and rejects unsupported gpu.sin explicitly.
    const auto natMatPath = tmpDir / "nat_mat_ok.stria";
    const auto natMatOut = tmpDir / "nat_mat_ok";
    ASSERT_TRUE(StriaTest::writeTextFile(natMatPath, SpirvMatricesOpsDetail::kNativeMatProgram));
    const auto natMatBuild = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", natMatPath.string(), "-o", natMatOut.string()},
        {{"PATH", std::string("")}});
    ASSERT_EQ(natMatBuild.exitCode, 0) << natMatBuild.stderrText;
    EXPECT_TRUE(natMatBuild.stderrText.empty()) << natMatBuild.stderrText;
    const auto natMatRun = StriaTest::runCommand({natMatOut.string()});
    EXPECT_EQ(natMatRun.exitCode, 0) << natMatRun.stderrText;
    EXPECT_TRUE(natMatRun.stderrText.empty()) << natMatRun.stderrText;

    const auto natUnsupPath = tmpDir / "nat_unsup_sin.stria";
    const auto natUnsupOut = tmpDir / "nat_unsup_sin";
    ASSERT_TRUE(StriaTest::writeTextFile(natUnsupPath, SpirvMatricesOpsDetail::kNativeUnsupportedGpuSinProgram));
    const auto natUnsupRes = StriaTest::runCommandWithEnv(
        {selfHost->native.string(), "build-native", natUnsupPath.string(), "-o", natUnsupOut.string()},
        {{"PATH", std::string("")}});
    EXPECT_NE(natUnsupRes.exitCode, 0);
    EXPECT_NE((natUnsupRes.stdoutText + "\n" + natUnsupRes.stderrText).find("E_EMIT_NATIVE"), std::string::npos)
        << natUnsupRes.stderrText;

    // 5. Self-hosted fmt --check and lint on both shader and host programs.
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
    for (const auto& tc : SpirvMatricesOpsDetail::kNegativeCases) {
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
