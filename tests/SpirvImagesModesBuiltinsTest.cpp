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

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace SpirvImagesModesDetail {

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
    const auto fid = u.sources.addFile("<images_modes_test>", std::string(code));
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
        return;
    }
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_img_modes_spv");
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

uint32_t spirvCountOpcode(const std::vector<uint32_t>& words, uint16_t targetOp)
{
    uint32_t count = 0U;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            break;
        }
        if (op == targetOp) {
            ++count;
        }
        pos += wc;
    }
    return count;
}

bool spirvHasCapability(const std::vector<uint32_t>& words, uint32_t capCode)
{
    constexpr uint16_t kOpCapability = 17U;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == kOpCapability && wc == 2U && words[pos + 1U] == capCode) {
            return true;
        }
        pos += wc;
    }
    return false;
}

bool spirvHasExecMode(const std::vector<uint32_t>& words, uint32_t modeCode)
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
        if (op == kOpExecutionMode && wc >= 3U && words[pos + 2U] == modeCode) {
            return true;
        }
        pos += wc;
    }
    return false;
}

bool spirvHasDecoration(const std::vector<uint32_t>& words, uint32_t decCode)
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
        if (op == kOpDecorate && wc >= 3U && words[pos + 2U] == decCode) {
            return true;
        }
        pos += wc;
    }
    return false;
}

bool spirvHasDecorationVal(const std::vector<uint32_t>& words, uint32_t decCode, uint32_t decVal)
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
        if (op == kOpDecorate && wc == 4U && words[pos + 2U] == decCode && words[pos + 3U] == decVal) {
            return true;
        }
        pos += wc;
    }
    return false;
}

bool spirvHasStorageImageTypeFormat(const std::vector<uint32_t>& words, uint32_t fmtCode)
{
    constexpr uint16_t kOpTypeImage = 25U;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        // OpTypeImage: [hdr, resultId, sampledType, dim(2D=1), depth=0, arrayed=0, ms=0, sampled=2, fmt]
        if (op == kOpTypeImage && wc == 9U && words[pos + 3U] == 1U && words[pos + 7U] == 2U
            && words[pos + 8U] == fmtCode) {
            return true;
        }
        pos += wc;
    }
    return false;
}

void verifyEntryPointListsAllGlobals(const std::vector<uint32_t>& words, const std::string& label)
{
    constexpr uint16_t kOpEntryPoint = 15U;
    constexpr uint16_t kOpFunction = 54U;
    constexpr uint16_t kOpVariable = 59U;

    std::set<uint32_t> epInterface;
    std::set<uint32_t> globalVars;
    bool inFunctions = false;

    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        ASSERT_GT(wc, 0U) << label;
        ASSERT_LE(pos + wc, words.size()) << label;

        if (op == kOpFunction) {
            inFunctions = true;
        } else if (op == kOpEntryPoint) {
            size_t idx = pos + 3U;
            while (idx < pos + wc) {
                const uint32_t w = words[idx++];
                if ((w & 0x000000FFU) == 0U || (w & 0x0000FF00U) == 0U || (w & 0x00FF0000U) == 0U
                    || (w & 0xFF000000U) == 0U) {
                    break;
                }
            }
            while (idx < pos + wc) {
                epInterface.insert(words[idx++]);
            }
        } else if (!inFunctions && op == kOpVariable && wc >= 4U) {
            globalVars.insert(words[pos + 2U]);
        }
        pos += wc;
    }
    for (uint32_t gid : globalVars) {
        EXPECT_TRUE(epInterface.contains(gid))
            << label << ": global OpVariable %" << gid << " missing from OpEntryPoint";
    }
}

std::map<std::string, std::vector<uint32_t>> parseDumpedSpirvStdout(const std::string& text)
{
    std::map<std::string, std::vector<uint32_t>> out;
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        if (line != "BEGIN") {
            continue;
        }
        std::string name;
        std::string countStr;
        if (!std::getline(iss, name) || !std::getline(iss, countStr)) {
            break;
        }
        const size_t expectedCount = static_cast<size_t>(std::stoul(countStr));
        std::vector<uint32_t> words;
        words.reserve(expectedCount);
        while (std::getline(iss, line)) {
            if (line == "END") {
                break;
            }
            if (!line.empty()) {
                words.push_back(static_cast<uint32_t>(std::stoul(line)));
            }
        }
        EXPECT_EQ(words.size(), expectedCount) << name;
        out[name] = std::move(words);
    }
    return out;
}

constexpr std::string_view kImagesModesBuiltinsProgram = R"stria(module images_modes_demo

struct DualOut {
    @location(0) @index(0)
    color: f32x4,
    @location(0) @index(1)
    blend: f32x4,
}

struct DepthOut {
    @location(0)
    color: f32x4,
    @builtin(frag_depth)
    depth: f32,
}

struct VertAllOut {
    @builtin(position)
    pos: f32x4,
    @builtin(point_size)
    psize: f32,
    @builtin(layer)
    lay: i32,
    @builtin(viewport_index)
    vp: i32,
}

struct FragMaskOut {
    @location(0)
    color: f32x4,
    @builtin(sample_mask)
    mask: u32,
}

@compute(wg = (8, 8, 1), fp = .fast_gpu)
fn img_compute(
    @builtin(global_invocation_id) gid: u32x3,
    @binding(set = 0, binding = 0) @format(rgba8) @readonly src_img: StorageImage2D,
    @binding(set = 0, binding = 1) @format(rgba16f) @writeonly dst_img: StorageImage2D,
    @binding(set = 0, binding = 2) @format(r32u) counter_img: StorageImage2D,
    @binding(set = 0, binding = 3) @format(r32i) signed_img: StorageImage2D,
) {
    let sz = StorageImage2D.image_size(src_img)
    if (gid.x < sz.x) and (gid.y < sz.y) {
        let coord = i32x2.new(bitcast.[i32](gid.x), bitcast.[i32](gid.y))
        let px = StorageImage2D.image_load(src_img, coord)
        StorageImage2D.image_store(dst_img, coord, px)
        let uval = StorageImage2D.image_load(counter_img, coord)
        StorageImage2D.image_store(counter_img, coord, u32x4.new(uval.x +% 1u32, 0u32, 0u32, 1u32))
        let ival = StorageImage2D.image_load(signed_img, coord)
        StorageImage2D.image_store(signed_img, coord, i32x4.new(ival.x +% 1i32, 0i32, 0i32, 1i32))
    }
}

@compute(wg = (4, 4, 1), fp = .fast_gpu)
fn img_rg32f_compute(
    @builtin(global_invocation_id) gid: u32x3,
    @binding(set = 0, binding = 0) @format(rg32f) flow_img: StorageImage2D,
) {
    let coord = i32x2.new(bitcast.[i32](gid.x), bitcast.[i32](gid.y))
    let v0 = StorageImage2D.image_load(flow_img, coord)
    StorageImage2D.image_store(flow_img, coord, f32x4.new(v0.x + 1.0f32, v0.y, 0.0f32, 1.0f32))
    gpu.barrier()
    let v1 = StorageImage2D.image_load(flow_img, coord)
    StorageImage2D.image_store(flow_img, coord, f32x4.new(v1.x + v0.x, v1.y, 0.0f32, 1.0f32))
}

@compute(wg = (4, 4, 1), fp = .fast_gpu)
fn img_all_formats_compute(
    @builtin(global_invocation_id) gid: u32x3,
    @binding(set = 0, binding = 0) @format(rgba8_snorm) snorm_img: StorageImage2D,
    @binding(set = 0, binding = 1) @format(r32f) r32f_img: StorageImage2D,
    @binding(set = 0, binding = 2) @format(rgba8u) u8_img: StorageImage2D,
    @binding(set = 0, binding = 3) @format(rgba16u) u16_img: StorageImage2D,
    @binding(set = 0, binding = 4) @format(rgba32u) u32_img: StorageImage2D,
    @binding(set = 0, binding = 5) @format(rgba8i) i8_img: StorageImage2D,
    @binding(set = 0, binding = 6) @format(rgba16i) i16_img: StorageImage2D,
    @binding(set = 0, binding = 7) @format(rgba32i) i32_img: StorageImage2D,
) {
    let coord = i32x2.new(bitcast.[i32](gid.x), bitcast.[i32](gid.y))
    let f0 = StorageImage2D.image_load(snorm_img, coord)
    StorageImage2D.image_store(snorm_img, coord, f0)
    let f1 = StorageImage2D.image_load(r32f_img, coord)
    StorageImage2D.image_store(r32f_img, coord, f1)
    let u0 = StorageImage2D.image_load(u8_img, coord)
    StorageImage2D.image_store(u8_img, coord, u0)
    let u1 = StorageImage2D.image_load(u16_img, coord)
    StorageImage2D.image_store(u16_img, coord, u1)
    let u2 = StorageImage2D.image_load(u32_img, coord)
    StorageImage2D.image_store(u32_img, coord, u2)
    let i0 = StorageImage2D.image_load(i8_img, coord)
    StorageImage2D.image_store(i8_img, coord, i0)
    let i1 = StorageImage2D.image_load(i16_img, coord)
    StorageImage2D.image_store(i16_img, coord, i1)
    let i2 = StorageImage2D.image_load(i32_img, coord)
    StorageImage2D.image_store(i32_img, coord, i2)
}

@fragment
fn img_frag(
    @builtin(frag_coord) fc: f32x4,
    @binding(set = 0, binding = 0) @readonly src_img: StorageImage2D,
    @binding(set = 0, binding = 1) @format(rgba16f) @writeonly out_img: StorageImage2D,
) -> f32x4 {
    let sz = StorageImage2D.image_size(src_img)
    let coord = i32x2.new(f32.to_i32_sat(fc.x), f32.to_i32_sat(fc.y))
    let px = StorageImage2D.image_load(src_img, coord)
    let scale = f32.from(sz.x) * 0.001f32
    let res = f32x4.new(px.x + scale, px.y, px.z, px.w)
    StorageImage2D.image_store(out_img, coord, res)
    return res
}

@fragment
fn dual_source_frag(@location(0) uv: f32x2) -> DualOut {
    let c0 = f32x4.new(uv.x, uv.y, 0.5f32, 1.0f32)
    let c1 = f32x4.new(1.0f32 - uv.x, 1.0f32 - uv.y, 0.5f32, 1.0f32)
    return DualOut.{ color: c0, blend: c1 }
}

@fragment
@early_fragment_tests
fn early_z_frag(@location(0) uv: f32x2) -> f32x4 {
    return f32x4.new(uv.x, uv.y, 0.0f32, 1.0f32)
}

@fragment
@depth(greater)
fn depth_greater_frag(@builtin(frag_coord) fc: f32x4) -> DepthOut {
    return DepthOut.{ color: f32x4.new(1.0f32, 0.0f32, 0.0f32, 1.0f32), depth: gpu.clamp(fc.z + 0.01f32, 0.0f32, 1.0f32) }
}

@fragment
@depth(less)
fn depth_less_frag(@builtin(frag_coord) fc: f32x4) -> DepthOut {
    return DepthOut.{ color: f32x4.new(0.0f32, 1.0f32, 0.0f32, 1.0f32), depth: gpu.clamp(fc.z - 0.01f32, 0.0f32, 1.0f32) }
}

@fragment
@depth(unchanged)
fn depth_unchanged_frag(@builtin(frag_coord) fc: f32x4) -> DepthOut {
    return DepthOut.{ color: f32x4.new(0.0f32, 0.0f32, 1.0f32, 1.0f32), depth: fc.z }
}

@vertex
fn vert_all_builtins(
    @builtin(base_vertex) bv: i32,
    @builtin(base_instance) bi: i32,
    @builtin(draw_index) di: i32,
    @binding(set = 0, binding = 0) @format(rgba32f) @readonly lut_img: StorageImage2D,
) -> VertAllOut {
    let sz = StorageImage2D.image_size(lut_img)
    let px = StorageImage2D.image_load(lut_img, i32x2.new(bv, bi))
    let psize = f32.from(sz.x) * 0.1f32
    return VertAllOut.{ pos: px, psize: psize, lay: bv +% bi, vp: di }
}

@fragment
fn frag_all_builtins(
    @builtin(point_coord) pc: f32x2,
    @builtin(sample_id) sid: i32,
    @builtin(sample_position) sp: f32x2,
    @builtin(sample_mask) sm: u32,
    @builtin(layer) lay: i32,
    @builtin(viewport_index) vp: i32,
    @builtin(helper_invocation) helper: bool,
) -> FragMaskOut {
    let gain = if helper { 0.0f32 } else { 1.0f32 }
    let r = (pc.x + sp.x) * gain
    let g = (pc.y + sp.y) * gain
    let b = f32.from(sid +% lay +% vp) * 0.01f32
    return FragMaskOut.{ color: f32x4.new(r, g, b, 1.0f32), mask: sm & 1u32 }
}

fn dump_words(tag: Str, words: view [u32]) {
    io.println("BEGIN")
    io.println(tag)
    io.println(Slice.len(words))
    for i in 0usize..Slice.len(words) {
        io.println(words[i])
    }
    io.println("END")
}

fn main() {
    dump_words("img_compute", Shader.spirv(img_compute))
    dump_words("img_rg32f_compute", Shader.spirv(img_rg32f_compute))
    dump_words("img_all_formats_compute", Shader.spirv(img_all_formats_compute))
    dump_words("img_frag", Shader.spirv(img_frag))
    dump_words("dual_source_frag", Shader.spirv(dual_source_frag))
    dump_words("early_z_frag", Shader.spirv(early_z_frag))
    dump_words("depth_greater_frag", Shader.spirv(depth_greater_frag))
    dump_words("depth_less_frag", Shader.spirv(depth_less_frag))
    dump_words("depth_unchanged_frag", Shader.spirv(depth_unchanged_frag))
    dump_words("vert_all_builtins", Shader.spirv(vert_all_builtins))
    dump_words("frag_all_builtins", Shader.spirv(frag_all_builtins))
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
        "storage_image_on_host_fn",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg_host_img
fn bad(img: StorageImage2D) {}
fn main() {}
)stria",
    },
    {
        "storage_image_inout_param",
        "E_SEMA_KERNEL_PARAM",
        R"stria(module neg_inout_img
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) inout img: StorageImage2D) {}
fn main() {}
)stria",
    },
    {
        "storage_image_let_local",
        "E_SEMA_KERNEL_ILLEGAL_TYPE",
        R"stria(module neg_let_img
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) img: StorageImage2D) {
    let alias = img
    let _ = StorageImage2D.image_size(alias)
}
fn main() {}
)stria",
    },
    {
        "storage_image_var_local",
        "E_SEMA_KERNEL_ILLEGAL_TYPE",
        R"stria(module neg_var_img
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) img: StorageImage2D) {
    var alias = img
    let _ = StorageImage2D.image_size(alias)
}
fn main() {}
)stria",
    },
    {
        "storage_image_readonly_and_writeonly",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_ro_wo
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) @readonly @writeonly img: StorageImage2D) {}
fn main() {}
)stria",
    },
    {
        "storage_image_store_on_readonly",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_store_ro
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) @readonly img: StorageImage2D) {
    StorageImage2D.image_store(img, i32x2.new(0, 0), f32x4.new(0.0, 0.0, 0.0, 1.0))
}
fn main() {}
)stria",
    },
    {
        "storage_image_load_on_writeonly",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_load_wo
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) @writeonly img: StorageImage2D) {
    let _ = StorageImage2D.image_load(img, i32x2.new(0, 0))
}
fn main() {}
)stria",
    },
    {
        "storage_image_texel_type_mismatch",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module neg_texel_ty
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) @format(rgba8) img: StorageImage2D) {
    StorageImage2D.image_store(img, i32x2.new(0, 0), u32x4.new(1u32, 0u32, 0u32, 1u32))
}
fn main() {}
)stria",
    },
    {
        "storage_image_unknown_format",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_bad_fmt
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) @format(bogus_fmt) img: StorageImage2D) {}
fn main() {}
)stria",
    },
    {
        "format_on_non_storage_image",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_fmt_on_sampler
@fragment
fn bad(@binding(set = 0, binding = 0) @format(rgba8) tex: Sampler2D) -> f32x4 {
    return Sampler2D.sample(tex, f32x2.new(0.0, 0.0))
}
fn main() {}
)stria",
    },
    {
        "dispatch_cpu_rejects_storage_image",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg_dispatch_img
@compute(wg = (1, 1, 1))
fn k(img: StorageImage2D) {
    let _ = StorageImage2D.image_size(img)
}
fn main() {
    Shader.dispatch_cpu(k, (1u32, 1u32, 1u32))
}
)stria",
    },
    {
        "index_out_of_range",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_idx_range
struct Out {
    @location(0) @index(2)
    c: f32x4,
}
@fragment
fn bad() -> Out {
    return Out.{ c: f32x4.new(0.0, 0.0, 0.0, 1.0) }
}
fn main() {}
)stria",
    },
    {
        "index_nonzero_location",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_idx_loc1
struct Out {
    @location(1) @index(0)
    c: f32x4,
}
@fragment
fn bad() -> Out {
    return Out.{ c: f32x4.new(0.0, 0.0, 0.0, 1.0) }
}
fn main() {}
)stria",
    },
    {
        "index_on_vertex_output",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_idx_vert
struct VOut {
    @builtin(position)
    p: f32x4,
    @location(0) @index(0)
    c: f32x4,
}
@vertex
fn bad() -> VOut {
    return VOut.{ p: f32x4.new(0.0, 0.0, 0.0, 1.0), c: f32x4.new(0.0, 0.0, 0.0, 1.0) }
}
fn main() {}
)stria",
    },
    {
        "index_on_fragment_input",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_idx_fin
@fragment
fn bad(@location(0) @index(0) c: f32x4) -> f32x4 {
    return c
}
fn main() {}
)stria",
    },
    {
        "duplicate_location_index_pair",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_dup_idx
struct Out {
    @location(0) @index(0)
    a: f32x4,
    @location(0) @index(0)
    b: f32x4,
}
@fragment
fn bad() -> Out {
    return Out.{ a: f32x4.new(0.0, 0.0, 0.0, 1.0), b: f32x4.new(0.0, 0.0, 0.0, 1.0) }
}
fn main() {}
)stria",
    },
    {
        "mix_indexed_and_plain_location",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_mix_idx
struct Out {
    @location(0) @index(0)
    a: f32x4,
    @location(0)
    b: f32x4,
}
@fragment
fn bad() -> Out {
    return Out.{ a: f32x4.new(0.0, 0.0, 0.0, 1.0), b: f32x4.new(0.0, 0.0, 0.0, 1.0) }
}
fn main() {}
)stria",
    },
    {
        "early_fragment_tests_on_vertex",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_eft_vert
struct VOut { @builtin(position) p: f32x4 }
@vertex
@early_fragment_tests
fn bad() -> VOut {
    return VOut.{ p: f32x4.new(0.0, 0.0, 0.0, 1.0) }
}
fn main() {}
)stria",
    },
    {
        "early_fragment_tests_on_host",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_eft_host
@early_fragment_tests
fn bad() {}
fn main() {}
)stria",
    },
    {
        "duplicate_early_fragment_tests",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_dup_eft
@fragment
@early_fragment_tests
@early_fragment_tests
fn bad() -> f32x4 {
    return f32x4.new(0.0, 0.0, 0.0, 1.0)
}
fn main() {}
)stria",
    },
    {
        "depth_hint_without_frag_depth_output",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_depth_no_out
@fragment
@depth(greater)
fn bad() -> f32x4 {
    return f32x4.new(0.0, 0.0, 0.0, 1.0)
}
fn main() {}
)stria",
    },
    {
        "depth_hint_on_compute",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_depth_compute
@compute(wg = (1, 1, 1))
@depth(less)
fn bad() {}
fn main() {}
)stria",
    },
    {
        "depth_hint_unknown_mode",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_depth_unknown
struct Out { @builtin(frag_depth) d: f32 }
@fragment
@depth(bogus)
fn bad() -> Out {
    return Out.{ d: 0.5f32 }
}
fn main() {}
)stria",
    },
    {
        "duplicate_depth_hint",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg_dup_depth
struct Out { @builtin(frag_depth) d: f32 }
@fragment
@depth(greater)
@depth(less)
fn bad() -> Out {
    return Out.{ d: 0.5f32 }
}
fn main() {}
)stria",
    },
    {
        "base_vertex_in_fragment",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg_bv_frag
@fragment
fn bad(@builtin(base_vertex) bv: i32) -> f32x4 {
    return f32x4.new(f32.from(bv), 0.0, 0.0, 1.0)
}
fn main() {}
)stria",
    },
    {
        "point_coord_in_vertex",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg_pc_vert
struct VOut { @builtin(position) p: f32x4 }
@vertex
fn bad(@builtin(point_coord) pc: f32x2) -> VOut {
    return VOut.{ p: f32x4.new(pc.x, pc.y, 0.0, 1.0) }
}
fn main() {}
)stria",
    },
    {
        "sample_mask_in_vertex",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg_sm_vert
struct VOut { @builtin(position) p: f32x4 }
@vertex
fn bad(@builtin(sample_mask) sm: u32) -> VOut {
    return VOut.{ p: f32x4.new(f32.from(sm), 0.0, 0.0, 1.0) }
}
fn main() {}
)stria",
    },
    {
        "base_vertex_wrong_type",
        "E_SEMA_SHADER_TYPE",
        R"stria(module neg_bv_ty
struct VOut { @builtin(position) p: f32x4 }
@vertex
fn bad(@builtin(base_vertex) bv: u32) -> VOut {
    return VOut.{ p: f32x4.new(f32.from(bv), 0.0, 0.0, 1.0) }
}
fn main() {}
)stria",
    },
    {
        "sample_mask_wrong_type",
        "E_SEMA_SHADER_TYPE",
        R"stria(module neg_sm_ty
@fragment
fn bad(@builtin(sample_mask) sm: i32) -> f32x4 {
    return f32x4.new(f32.from(sm), 0.0, 0.0, 1.0)
}
fn main() {}
)stria",
    },
    {
        "helper_invocation_wrong_type",
        "E_SEMA_SHADER_TYPE",
        R"stria(module neg_hi_ty
@fragment
fn bad(@builtin(helper_invocation) h: i32) -> f32x4 {
    return f32x4.new(f32.from(h), 0.0, 0.0, 1.0)
}
fn main() {}
)stria",
    },
};

} // namespace SpirvImagesModesDetail

TEST(SpirvImagesModesBuiltinsTest, BootstrapEmitSpirvValAndStructuralChecks)
{
    using namespace SpirvImagesModesDetail;

    const auto u = checkSource(kImagesModesBuiltinsProgram);
    ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);

    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
    std::map<std::string, std::vector<uint32_t>> emitted;
    for (uint32_t ri = 0; ri < mod.functions.size(); ++ri) {
        if (!mod.functions[ri].isKernel) {
            continue;
        }
        const std::string name(u.strings.view(mod.functions[ri].name));
        const auto sr = Stria::emitKernelSpirv(mod, ri, u.sema, u.strings);
        ASSERT_TRUE(sr.ok) << name << ": " << sr.error;
        validateSpirv15Vulkan12(sr.words, "bootstrap:" + name);
        verifyEntryPointListsAllGlobals(sr.words, "bootstrap:" + name);
        emitted[name] = sr.words;
    }
    ASSERT_EQ(emitted.size(), 11U);

    // 1. StorageImage2D compute shader checks.
    {
        const auto& w = emitted.at("img_compute");
        EXPECT_TRUE(spirvHasCapability(w, 50U)); // ImageQuery
        EXPECT_FALSE(spirvHasCapability(w, 49U)); // No StorageImageExtendedFormats for core formats
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 4U)); // Rgba8
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 2U)); // Rgba16f
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 33U)); // R32ui
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 24U)); // R32i
        EXPECT_TRUE(spirvHasDecoration(w, 24U)); // NonWritable
        EXPECT_TRUE(spirvHasDecoration(w, 25U)); // NonReadable
        EXPECT_TRUE(spirvHasOpcode(w, 98U)); // OpImageRead
        EXPECT_TRUE(spirvHasOpcode(w, 99U)); // OpImageWrite
        EXPECT_TRUE(spirvHasOpcode(w, 104U)); // OpImageQuerySize
    }
    // 2. Extended format rg32f requires StorageImageExtendedFormats capability and preserves loads across
    // write/barrier.
    {
        const auto& w = emitted.at("img_rg32f_compute");
        EXPECT_TRUE(spirvHasCapability(w, 49U)); // StorageImageExtendedFormats
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 6U)); // Rg32f
        EXPECT_FALSE(spirvHasCapability(w, 50U)); // No ImageQuery when image_size unused
        EXPECT_GE(spirvCountOpcode(w, 98U), 2U); // Both OpImageRead calls preserved across store + barrier
        EXPECT_GE(spirvCountOpcode(w, 99U), 2U); // Both OpImageWrite calls preserved
    }
    // 2b. Remaining 8 StorageImage2D formats (covering all 14 formats across the suite).
    {
        const auto& w = emitted.at("img_all_formats_compute");
        EXPECT_FALSE(spirvHasCapability(w, 49U)); // Core Vulkan 1.2 formats need no StorageImageExtendedFormats
        EXPECT_FALSE(spirvHasCapability(w, 50U)); // No ImageQuery when image_size unused
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 5U)); // Rgba8Snorm
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 3U)); // R32f
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 32U)); // Rgba8ui
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 31U)); // Rgba16ui
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 30U)); // Rgba32ui
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 23U)); // Rgba8i
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 22U)); // Rgba16i
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 21U)); // Rgba32i
        EXPECT_EQ(spirvCountOpcode(w, 98U), 8U); // OpImageRead
        EXPECT_EQ(spirvCountOpcode(w, 99U), 8U); // OpImageWrite
    }
    // 3. StorageImage2D fragment shader checks (including omitted default rgba8 format).
    {
        const auto& w = emitted.at("img_frag");
        EXPECT_TRUE(spirvHasCapability(w, 50U)); // ImageQuery
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 4U)); // Default Rgba8
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 2U)); // Rgba16f
        EXPECT_TRUE(spirvHasOpcode(w, 98U)); // OpImageRead
        EXPECT_TRUE(spirvHasOpcode(w, 99U)); // OpImageWrite
        EXPECT_TRUE(spirvHasOpcode(w, 104U)); // OpImageQuerySize
        EXPECT_TRUE(spirvHasDecoration(w, 24U)); // NonWritable
        EXPECT_TRUE(spirvHasDecoration(w, 25U)); // NonReadable
    }
    // 4. Dual-source blending checks.
    {
        const auto& w = emitted.at("dual_source_frag");
        EXPECT_TRUE(spirvHasDecorationVal(w, 30U, 0U)); // Location 0
        EXPECT_TRUE(spirvHasDecorationVal(w, 32U, 0U)); // Index 0
        EXPECT_TRUE(spirvHasDecorationVal(w, 32U, 1U)); // Index 1
        EXPECT_FALSE(spirvHasCapability(w, 50U));
        EXPECT_FALSE(spirvHasCapability(w, 35U));
        EXPECT_FALSE(spirvHasCapability(w, 69U));
        EXPECT_FALSE(spirvHasCapability(w, 70U));
        EXPECT_FALSE(spirvHasCapability(w, 4427U));
    }
    // 5. Fragment execution mode checks.
    {
        const auto& w = emitted.at("early_z_frag");
        EXPECT_TRUE(spirvHasExecMode(w, 7U)); // OriginUpperLeft
        EXPECT_TRUE(spirvHasExecMode(w, 9U)); // EarlyFragmentTests
        EXPECT_FALSE(spirvHasExecMode(w, 12U)); // No DepthReplacing
    }
    {
        const auto& w = emitted.at("depth_greater_frag");
        EXPECT_TRUE(spirvHasExecMode(w, 12U)); // DepthReplacing
        EXPECT_TRUE(spirvHasExecMode(w, 14U)); // DepthGreater
    }
    {
        const auto& w = emitted.at("depth_less_frag");
        EXPECT_TRUE(spirvHasExecMode(w, 12U)); // DepthReplacing
        EXPECT_TRUE(spirvHasExecMode(w, 15U)); // DepthLess
    }
    {
        const auto& w = emitted.at("depth_unchanged_frag");
        EXPECT_TRUE(spirvHasExecMode(w, 12U)); // DepthReplacing
        EXPECT_TRUE(spirvHasExecMode(w, 16U)); // DepthUnchanged
    }
    // 6. Vertex builtins checks (including rgba32f storage image format).
    {
        const auto& w = emitted.at("vert_all_builtins");
        EXPECT_TRUE(spirvHasCapability(w, 4427U)); // DrawParameters
        EXPECT_TRUE(spirvHasCapability(w, 69U)); // ShaderLayer
        EXPECT_TRUE(spirvHasCapability(w, 70U)); // ShaderViewportIndex
        EXPECT_TRUE(spirvHasCapability(w, 50U)); // ImageQuery
        EXPECT_TRUE(spirvHasStorageImageTypeFormat(w, 1U)); // Rgba32f
        EXPECT_TRUE(spirvHasDecorationVal(w, 11U, 4424U)); // BaseVertex
        EXPECT_TRUE(spirvHasDecorationVal(w, 11U, 4425U)); // BaseInstance
        EXPECT_TRUE(spirvHasDecorationVal(w, 11U, 4426U)); // DrawIndex
        EXPECT_TRUE(spirvHasDecorationVal(w, 11U, 0U)); // Position
        EXPECT_TRUE(spirvHasDecorationVal(w, 11U, 1U)); // PointSize
        EXPECT_TRUE(spirvHasDecorationVal(w, 11U, 9U)); // Layer
        EXPECT_TRUE(spirvHasDecorationVal(w, 11U, 10U)); // ViewportIndex
    }
    // 7. Fragment builtins checks.
    {
        const auto& w = emitted.at("frag_all_builtins");
        EXPECT_TRUE(spirvHasCapability(w, 35U)); // SampleRateShading
        EXPECT_TRUE(spirvHasCapability(w, 69U)); // ShaderLayer
        EXPECT_TRUE(spirvHasCapability(w, 70U)); // ShaderViewportIndex
        EXPECT_TRUE(spirvHasDecorationVal(w, 11U, 16U)); // PointCoord
        EXPECT_TRUE(spirvHasDecorationVal(w, 11U, 18U)); // SampleId
        EXPECT_TRUE(spirvHasDecorationVal(w, 11U, 19U)); // SamplePosition
        EXPECT_TRUE(spirvHasDecorationVal(w, 11U, 20U)); // SampleMask
        EXPECT_TRUE(spirvHasDecorationVal(w, 11U, 9U)); // Layer
        EXPECT_TRUE(spirvHasDecorationVal(w, 11U, 10U)); // ViewportIndex
        EXPECT_TRUE(spirvHasDecorationVal(w, 11U, 23U)); // HelperInvocation
        EXPECT_TRUE(spirvHasDecoration(w, 14U)); // Flat
    }

    // 8. Verify formatter and linter accept the program cleanly.
    std::string formatted;
    std::string fmtErr;
    ASSERT_TRUE(Stria::formatStriaSource(kImagesModesBuiltinsProgram, formatted, fmtErr)) << fmtErr;
    EXPECT_EQ(formatted, kImagesModesBuiltinsProgram);
    const auto lintRes = Stria::lintStriaSource("images_modes_demo.stria", kImagesModesBuiltinsProgram, false);
    EXPECT_FALSE(lintRes.hasSyntaxErrors);
    EXPECT_TRUE(lintRes.diagnostics.empty()) << Stria::renderLintHuman(lintRes.diagnostics, false);

    // 9. Emit C11 with bootstrap compiler, compile with every detected C11 compiler, run, and verify embedded SPIR-V.
    Stria::DiagSink emitDiags;
    const std::string cSrc = Stria::emitC11(u.ast, u.root, u.strings, u.sema, emitDiags, &u.sources);
    ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(u.sources);

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_img_modes_boot_c11");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto cPath = tmpDir / "images_modes.c";
    ASSERT_TRUE(StriaTest::writeTextFile(cPath, cSrc));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    for (const auto& cc : compilers) {
        const auto binPath = tmpDir / ("img_modes_" + std::filesystem::path(cc).filename().string());
        std::string buildErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, cc, binPath, buildErr)) << "cc=" << cc << "\n"
                                                                                         << buildErr;
        const auto runRes = StriaTest::runCommand({binPath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << "cc=" << cc << "\nstderr:\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << "cc=" << cc << "\nstderr:\n" << runRes.stderrText;
        const auto dumped = parseDumpedSpirvStdout(runRes.stdoutText);
        ASSERT_EQ(dumped.size(), 11U);
        for (const auto& [name, words] : emitted) {
            ASSERT_TRUE(dumped.contains(name)) << name;
            EXPECT_EQ(dumped.at(name), words) << "embedded C11 mismatch for " << name;
        }
    }
}

TEST(SpirvImagesModesBuiltinsTest, BootstrapNegativeDiagnostics)
{
    for (const auto& tc : SpirvImagesModesDetail::kNegativeCases) {
        const auto u = SpirvImagesModesDetail::checkSource(tc.source);
        EXPECT_TRUE(u.diags.hasErrors()) << tc.name;
        EXPECT_TRUE(u.hasCode(tc.expectedCode)) << tc.name << " expected " << tc.expectedCode << ", got:\n"
                                                << u.diags.renderHuman(u.sources);
    }
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(SpirvImagesModesBuiltinsTest, SelfHostByteParitySpirvValNativeElfAndNegatives)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_img_modes_selfhost");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto cacheDir = tmpDir / "xdg_cache";
    std::filesystem::create_directories(cacheDir);

    const StriaTest::ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
    const StriaTest::ScopedSetEnv cacheEnv("XDG_CACHE_HOME", cacheDir.string());

    // Reference SPIR-V 1.5 words from bootstrap compiler.
    const auto uBoot = SpirvImagesModesDetail::checkSource(SpirvImagesModesDetail::kImagesModesBuiltinsProgram);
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
    ASSERT_EQ(bootWords.size(), 11U);

    const auto srcPath = tmpDir / "images_modes_demo.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, SpirvImagesModesDetail::kImagesModesBuiltinsProgram));

    // 1. Self-hosted emit-c + strict C11 build + byte-for-byte parity + spirv-val.
    const auto cPath = tmpDir / "images_modes_sh.c";
    const auto emitRes =
        StriaTest::runCommand({selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto cBin = tmpDir / "images_modes_sh_c11";
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers.front(), cBin, buildErr)) << buildErr;

    const auto cRun = StriaTest::runCommand({cBin.string()});
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << cRun.stderrText;
    const auto shCWords = SpirvImagesModesDetail::parseDumpedSpirvStdout(cRun.stdoutText);
    ASSERT_EQ(shCWords.size(), 11U);
    for (const auto& [name, words] : bootWords) {
        ASSERT_TRUE(shCWords.contains(name)) << name;
        SpirvImagesModesDetail::validateSpirv15Vulkan12(shCWords.at(name), "selfhost-c11:" + name);
        EXPECT_EQ(shCWords.at(name), words) << "bootstrap vs selfhost-c11 mismatch for " << name;
    }

    // 2. Self-hosted native x86-64 ELF64 build with PATH="" + byte-for-byte parity.
    const auto nativeBin = tmpDir / "images_modes_sh_native";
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
    const auto shNatWords = SpirvImagesModesDetail::parseDumpedSpirvStdout(natRun.stdoutText);
    ASSERT_EQ(shNatWords.size(), 11U);
    for (const auto& [name, words] : bootWords) {
        ASSERT_TRUE(shNatWords.contains(name)) << name;
        EXPECT_EQ(shNatWords.at(name), words) << "bootstrap vs selfhost-native mismatch for " << name;
    }

    // 3. Self-hosted fmt --check and lint.
    const auto fmtRes = StriaTest::runCommand({selfHost->native.string(), "fmt", "--check", srcPath.string()});
    EXPECT_EQ(fmtRes.exitCode, 0) << fmtRes.stderrText;
    EXPECT_TRUE(fmtRes.stderrText.empty()) << fmtRes.stderrText;

    const auto lintRes = StriaTest::runCommand({selfHost->native.string(), "lint", srcPath.string()});
    EXPECT_EQ(lintRes.exitCode, 0) << lintRes.stdoutText << "\n" << lintRes.stderrText;
    EXPECT_TRUE(lintRes.stderrText.empty()) << lintRes.stderrText;

    // 4. Self-hosted negative Sema diagnostic parity.
    for (const auto& tc : SpirvImagesModesDetail::kNegativeCases) {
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
