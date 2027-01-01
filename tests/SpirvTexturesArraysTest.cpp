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
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace SpirvTexturesArraysDetail {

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
    const auto fid = u.sources.addFile("<textures_arrays_test>", std::string(code));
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
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_tex_arr_spv");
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

bool spirvHasImageType(const std::vector<uint32_t>& words, uint32_t dim, uint32_t depth, uint32_t arrayed,
                       uint32_t sampled)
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
        if (op == kOpTypeImage && wc >= 9U && words[pos + 3U] == dim && words[pos + 4U] == depth
            && words[pos + 5U] == arrayed && words[pos + 7U] == sampled) {
            return true;
        }
        pos += wc;
    }
    return false;
}

bool spirvHasImageOperandMask(const std::vector<uint32_t>& words, uint16_t targetOp, uint32_t maskWordIdx,
                              uint32_t maskBit)
{
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == targetOp && wc > maskWordIdx && (words[pos + maskWordIdx] & maskBit) != 0U) {
            return true;
        }
        pos += wc;
    }
    return false;
}

uint32_t spirvEntryPointInterfaceCount(const std::vector<uint32_t>& words)
{
    constexpr uint16_t kOpEntryPoint = 15U;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return 0U;
        }
        if (op == kOpEntryPoint && wc >= 5U) {
            // Entry name is "main\0" -> 2 words (words[pos+3], words[pos+4]), interface IDs start at pos+5.
            return wc - 5U;
        }
        pos += wc;
    }
    return 0U;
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
        std::string tag;
        std::string countLine;
        if (!std::getline(iss, tag) || !std::getline(iss, countLine)) {
            break;
        }
        const size_t n = std::stoull(countLine);
        std::vector<uint32_t> words;
        words.reserve(n);
        for (size_t i = 0; i < n; ++i) {
            std::string wline;
            if (!std::getline(iss, wline)) {
                break;
            }
            words.push_back(static_cast<uint32_t>(std::stoul(wline)));
        }
        std::string endLine;
        (void)std::getline(iss, endLine);
        out[tag] = std::move(words);
    }
    return out;
}

constexpr std::string_view kTexturesArraysProgram = R"(module textures_arrays_demo

@flat
struct FragOut {
    @location(0) color: f32x4,
}

@flat
struct VertOut {
    @builtin(position) pos: f32x4,
    @location(0) color: f32x4,
}

@fragment
fn minimal_frag(@location(0) c: f32x4) -> FragOut {
    FragOut.{ color: c }
}

@fragment
fn separate_tex_samp_frag(
    @location(0) uv: f32x2,
    @binding(set = 0, binding = 0) tex: Texture2D,
    @binding(set = 0, binding = 1) samp: Sampler,
) -> FragOut {
    let a = Texture2D.sample(tex, samp, uv)
    let b = Texture2D.sample_lod(tex, samp, uv, 1.0f32)
    let ddx = f32x2.new(0.01f32, 0.0f32)
    let ddy = f32x2.new(0.0f32, 0.01f32)
    let c = Texture2D.sample_grad(tex, samp, uv, ddx, ddy)
    let d = Texture2D.sample_bias(tex, samp, uv, 0.5f32)
    let g = Texture2D.gather(tex, samp, uv, 0i32)
    let f = Texture2D.texel_fetch(tex, i32x2.new(1i32, 2i32), 0i32)
    let sz = Texture2D.size(tex, 0i32)
    let lv = Texture2D.query_levels(tex)
    let scale = f32.from(sz.x +% lv)
    FragOut.{ color: f32x4.new(a.x + b.x + c.x, d.y + g.y, f.z, scale) }
}

@fragment
fn extended_2d_and_array_frag(
    @location(0) uv: f32x2,
    @location(1) uv3: f32x3,
    @binding(set = 0, binding = 0) s2d: Sampler2D,
    @binding(set = 0, binding = 1) s2da: Sampler2DArray,
) -> FragOut {
    let ddx = f32x2.new(0.01f32, 0.0f32)
    let ddy = f32x2.new(0.0f32, 0.01f32)
    let a = Sampler2D.sample_grad(s2d, uv, ddx, ddy)
    let b = Sampler2D.sample_bias(s2d, uv, -0.25f32)
    let c = Sampler2D.gather(s2d, uv, 1i32)
    let c2 = Sampler2D.gather(s2d, uv, 1i32 +% 1i32)
    let lv0 = Sampler2D.query_levels(s2d)
    let d = Sampler2DArray.sample_grad(s2da, uv3, ddx, ddy)
    let e = Sampler2DArray.sample_bias(s2da, uv3, 0.25f32)
    let g = Sampler2DArray.gather(s2da, uv3, 2i32)
    let lv1 = Sampler2DArray.query_levels(s2da)
    let total = f32.from(lv0 +% lv1)
    FragOut.{ color: f32x4.new(a.x + d.x, b.y + e.y, c.z + c2.w + g.z, total) }
}

@fragment
fn sampler_3d_frag(
    @location(0) uvw: f32x3,
    @binding(set = 0, binding = 0) vol: Sampler3D,
) -> FragOut {
    let a = Sampler3D.sample(vol, uvw)
    let b = Sampler3D.sample_lod(vol, uvw, 0.0f32)
    let ddx = f32x3.new(0.01f32, 0.0f32, 0.0f32)
    let ddy = f32x3.new(0.0f32, 0.01f32, 0.0f32)
    let c = Sampler3D.sample_grad(vol, uvw, ddx, ddy)
    let d = Sampler3D.sample_bias(vol, uvw, 0.5f32)
    let f = Sampler3D.texel_fetch(vol, i32x3.new(0i32, 1i32, 2i32), 0i32)
    let sz = Sampler3D.size(vol, 0i32)
    let lv = Sampler3D.query_levels(vol)
    let w = f32.from(sz.x +% sz.y +% sz.z +% lv)
    FragOut.{ color: f32x4.new(a.x + b.x, c.y + d.y, f.z, w) }
}

@fragment
fn sampler_cube_frag(
    @location(0) dir: f32x3,
    @binding(set = 0, binding = 0) env: SamplerCube,
) -> FragOut {
    let a = SamplerCube.sample(env, dir)
    let b = SamplerCube.sample_lod(env, dir, 2.0f32)
    let ddx = f32x3.new(0.01f32, 0.0f32, 0.0f32)
    let ddy = f32x3.new(0.0f32, 0.01f32, 0.0f32)
    let c = SamplerCube.sample_grad(env, dir, ddx, ddy)
    let d = SamplerCube.sample_bias(env, dir, -0.5f32)
    let g = SamplerCube.gather(env, dir, 0i32)
    let sz = SamplerCube.size(env, 0i32)
    let lv = SamplerCube.query_levels(env)
    let w = f32.from(sz.x +% sz.y +% lv)
    FragOut.{ color: f32x4.new(a.x + b.x, c.y + d.y, g.z, w) }
}

@fragment
fn sampler_shadow_frag(
    @location(0) uv: f32x2,
    @binding(set = 0, binding = 0) smap: Sampler2DShadow,
) -> FragOut {
    let s0 = Sampler2DShadow.sample_compare(smap, uv, 0.5f32)
    let s1 = Sampler2DShadow.sample_compare_lod(smap, uv, 0.5f32, 0.0f32)
    let gc = Sampler2DShadow.gather_compare(smap, uv, 0.5f32)
    let sz = Sampler2DShadow.size(smap, 0i32)
    let lv = Sampler2DShadow.query_levels(smap)
    let w = f32.from(sz.x +% lv)
    FragOut.{ color: f32x4.new(s0 + s1, gc.x + gc.y, gc.z + gc.w, w) }
}

@vertex
fn vertex_explicit_ops(
    @builtin(vertex_index) vid: i32,
    @binding(set = 0, binding = 0) tex: Texture2D,
    @binding(set = 0, binding = 1) samp: Sampler,
    @binding(set = 0, binding = 2) vol: Sampler3D,
    @binding(set = 0, binding = 3) env: SamplerCube,
    @binding(set = 0, binding = 4) smap: Sampler2DShadow,
    @binding(set = 0, binding = 5) s2d: Sampler2D,
) -> VertOut {
    let uv = f32x2.new(f32.from(vid), 0.5f32)
    let uvw = f32x3.new(0.25f32, 0.5f32, 0.75f32)
    let a = Texture2D.sample_lod(tex, samp, uv, 0.0f32)
    let b = Texture2D.sample_grad(tex, samp, uv, f32x2.new(0.01f32, 0.0f32), f32x2.new(0.0f32, 0.01f32))
    let c = Sampler3D.sample_lod(vol, uvw, 0.0f32)
    let d = SamplerCube.sample_lod(env, uvw, 0.0f32)
    let sh = Sampler2DShadow.sample_compare_lod(smap, uv, 0.5f32, 0.0f32)
    let g = Sampler2D.gather(s2d, uv, 0i32)
    let lv = Texture2D.query_levels(tex)
    VertOut.{
        pos: f32x4.new(a.x + b.x, c.y + d.y, sh, 1.0f32),
        color: f32x4.new(g.x, g.y, g.z, f32.from(lv)),
    }
}

@fragment
fn fixed_desc_arrays_frag(
    @location(0) uv: f32x2,
    @location(1) @interp(flat) uidx: u32,
    @location(2) @interp(flat) iidx: i32,
    @binding(set = 0, binding = 0) samps2d: [Sampler2D; 4],
    @binding(set = 0, binding = 1) texs: [Texture2D; 4],
    @binding(set = 0, binding = 2) samps: [Sampler; 2],
    @binding(set = 0, binding = 3) vols: [Sampler3D; 2],
    @binding(set = 0, binding = 4) cubes: [SamplerCube; 2],
    @binding(set = 0, binding = 5) shadows: [Sampler2DShadow; 2],
    @binding(set = 0, binding = 6) arrs: [Sampler2DArray; 2],
) -> FragOut {
    let a = Sampler2D.sample(samps2d[uidx], uv)
    let b = Texture2D.sample(texs[iidx], samps[0u32], uv)
    let uvw = f32x3.new(uv.x, uv.y, 0.5f32)
    let c = Sampler3D.sample(vols[uidx], uvw)
    let d = SamplerCube.sample(cubes[iidx], uvw)
    let sh = Sampler2DShadow.sample_compare(shadows[uidx], uv, 0.5f32)
    let e = Sampler2DArray.sample(arrs[iidx], uv, 1.0f32)
    FragOut.{ color: f32x4.new(a.x + b.x, c.y + d.y, e.z, sh) }
}

@fragment
fn runtime_desc_arrays_nonuniform_frag(
    @location(0) uv: f32x2,
    @location(1) @interp(flat) uidx: u32,
    @location(2) @interp(flat) iidx: i32,
    @binding(set = 0, binding = 0) samps2d: view [Sampler2D],
    @binding(set = 0, binding = 1) texs: view [Texture2D],
    @binding(set = 0, binding = 2) samps: view [Sampler],
    @binding(set = 0, binding = 3) shadows: view [Sampler2DShadow],
) -> FragOut {
    let nu_u = gpu.non_uniform(uidx)
    let a = Sampler2D.sample(samps2d[nu_u], uv)
    let ql = Sampler2D.query_levels(samps2d[gpu.non_uniform(uidx)])
    let b = Texture2D.sample(texs[gpu.non_uniform(iidx)], samps[gpu.non_uniform(uidx)], uv)
    let sh = Sampler2DShadow.sample_compare(shadows[gpu.non_uniform(iidx)], uv, 0.5f32)
    FragOut.{ color: f32x4.new(a.x + b.x, b.y, sh, f32.from(ql)) }
}

@fragment
fn nonuniform_var_phi_frag(
    @location(0) uv: f32x2,
    @location(1) @interp(flat) a: u32,
    @location(2) @interp(flat) b: u32,
    @binding(set = 0, binding = 0) samps2d: view [Sampler2D],
) -> FragOut {
    var nu: u32 = gpu.non_uniform(a)
    let c0 = Sampler2D.sample(samps2d[nu], uv)
    nu = gpu.non_uniform(b)
    let c1 = Sampler2D.sample(samps2d[nu], uv)
    let nu2 = if a > 0u32 { gpu.non_uniform(a) } else { gpu.non_uniform(b) }
    let c2 = Sampler2D.sample(samps2d[nu2], uv)
    FragOut.{ color: f32x4.new(c0.x + c1.x, c2.y, c2.z, 1.0f32) }
}

@compute(wg = (8, 8, 1))
fn storage_image_arrays_compute(
    @builtin(global_invocation_id) gid: u32x3,
    @binding(set = 0, binding = 0) @format(rgba16f) @readonly src_imgs: [StorageImage2D; 4],
    @binding(set = 0, binding = 1) @format(rgba32f) @writeonly dst_imgs: view [StorageImage2D],
) {
    let coord = i32x2.new(i32.trunc(gid.x), i32.trunc(gid.y))
    let nu = gpu.non_uniform(gid.z)
    let sz = StorageImage2D.image_size(src_imgs[nu])
    if (gid.x < sz.x) and (gid.y < sz.y) {
        let px = StorageImage2D.image_load(src_imgs[nu], coord)
        StorageImage2D.image_store(dst_imgs[gpu.non_uniform(gid.z)], coord, px)
    }
}

fn dump_shader(name: Str, words: view [u32]) {
    io.println("BEGIN")
    io.println(name)
    io.println(Slice.len(words))
    for i in 0usize..Slice.len(words) {
        io.println(words[i])
    }
    io.println("END")
}

fn main() {
    dump_shader("minimal_frag", Shader.spirv(minimal_frag))
    dump_shader("separate_tex_samp_frag", Shader.spirv(separate_tex_samp_frag))
    dump_shader("extended_2d_and_array_frag", Shader.spirv(extended_2d_and_array_frag))
    dump_shader("sampler_3d_frag", Shader.spirv(sampler_3d_frag))
    dump_shader("sampler_cube_frag", Shader.spirv(sampler_cube_frag))
    dump_shader("sampler_shadow_frag", Shader.spirv(sampler_shadow_frag))
    dump_shader("vertex_explicit_ops", Shader.spirv(vertex_explicit_ops))
    dump_shader("fixed_desc_arrays_frag", Shader.spirv(fixed_desc_arrays_frag))
    dump_shader("runtime_desc_arrays_nonuniform_frag", Shader.spirv(runtime_desc_arrays_nonuniform_frag))
    dump_shader("nonuniform_var_phi_frag", Shader.spirv(nonuniform_var_phi_frag))
    dump_shader("storage_image_arrays_compute", Shader.spirv(storage_image_arrays_compute))
}
)";

struct NegativeCase
{
    const char* name;
    const char* expectedCode;
    const char* source;
};

constexpr NegativeCase kNegativeCases[] = {
    {
        "host_param_texture2d",
        "E_SEMA_GPU_STAGE",
        R"(module neg
fn bad(t: Texture2D) {}
fn main() {}
)",
    },
    {
        "host_param_sampler",
        "E_SEMA_GPU_STAGE",
        R"(module neg
fn bad(s: Sampler) {}
fn main() {}
)",
    },
    {
        "host_param_sampler3d",
        "E_SEMA_GPU_STAGE",
        R"(module neg
fn bad(s: Sampler3D) {}
fn main() {}
)",
    },
    {
        "host_param_samplercube",
        "E_SEMA_GPU_STAGE",
        R"(module neg
fn bad(s: SamplerCube) {}
fn main() {}
)",
    },
    {
        "host_param_sampler2dshadow",
        "E_SEMA_GPU_STAGE",
        R"(module neg
fn bad(s: Sampler2DShadow) {}
fn main() {}
)",
    },
    {
        "struct_field_texture2d",
        "E_SEMA_GPU_STAGE",
        R"(module neg
struct Bad { t: Texture2D }
fn main() {}
)",
    },
    {
        "kernel_local_texture2d",
        "E_SEMA_KERNEL_ILLEGAL_TYPE",
        R"(module neg
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) tex: Texture2D) {
    let copy: Texture2D = tex
}
fn main() {}
)",
    },
    {
        "kernel_local_indexed_sampler",
        "E_SEMA_KERNEL_ILLEGAL_TYPE",
        R"(module neg
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) texs: [Texture2D; 4]) {
    let t = texs[0u32]
}
fn main() {}
)",
    },
    {
        "implicit_lod_texture2d_in_compute",
        "E_SEMA_GPU_STAGE",
        R"(module neg
@compute(wg = (1, 1, 1))
fn bad(
    @binding(set = 0, binding = 0) tex: Texture2D,
    @binding(set = 0, binding = 1) samp: Sampler,
) {
    let _ = Texture2D.sample(tex, samp, f32x2.new(0.5f32, 0.5f32))
}
fn main() {}
)",
    },
    {
        "sample_bias_in_vertex",
        "E_SEMA_GPU_STAGE",
        R"(module neg
@flat
struct VOut { @builtin(position) pos: f32x4 }
@vertex
fn bad(@binding(set = 0, binding = 0) s: Sampler2D) -> VOut {
    let c = Sampler2D.sample_bias(s, f32x2.new(0.5f32, 0.5f32), 0.5f32)
    VOut.{ pos: c }
}
fn main() {}
)",
    },
    {
        "sample_compare_in_compute",
        "E_SEMA_GPU_STAGE",
        R"(module neg
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) smap: Sampler2DShadow) {
    let _ = Sampler2DShadow.sample_compare(smap, f32x2.new(0.5f32, 0.5f32), 0.5f32)
}
fn main() {}
)",
    },
    {
        "view_mut_runtime_desc_array_sampler2d",
        "E_SEMA_SHADER_TYPE",
        R"(module neg
@flat
struct FOut { @location(0) c: f32x4 }
@fragment
fn bad(@binding(set = 0, binding = 0) samps: view mut [Sampler2D]) -> FOut {
    FOut.{ c: f32x4.splat(0.0f32) }
}
fn main() {}
)",
    },
    {
        "view_mut_runtime_desc_array_storage_image",
        "E_SEMA_SHADER_TYPE",
        R"(module neg
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) imgs: view mut [StorageImage2D]) {}
fn main() {}
)",
    },
    {
        "wrong_coord_type_sampler2darray_grad",
        "E_SEMA_TYPE_MISMATCH",
        R"(module neg
@flat
struct FOut { @location(0) c: f32x4 }
@fragment
fn bad(@binding(set = 0, binding = 0) s: Sampler2DArray) -> FOut {
    let uv = f32x2.new(0.5f32, 0.5f32)
    let c = Sampler2DArray.sample_grad(s, uv, uv, uv)
    FOut.{ c: c }
}
fn main() {}
)",
    },
    {
        "wrong_coord_type_sampler3d",
        "E_SEMA_TYPE_MISMATCH",
        R"(module neg
@flat
struct FOut { @location(0) c: f32x4 }
@fragment
fn bad(@binding(set = 0, binding = 0) vol: Sampler3D) -> FOut {
    let c = Sampler3D.sample(vol, f32x2.new(0.5f32, 0.5f32))
    FOut.{ c: c }
}
fn main() {}
)",
    },
    {
        "non_uniform_outside_shader",
        "E_SEMA_GPU_STAGE",
        R"(module neg
fn bad(x: u32) -> u32 {
    gpu.non_uniform(x)
}
fn main() {}
)",
    },
    {
        "non_uniform_non_int_arg",
        "E_SEMA_TYPE_MISMATCH",
        R"(module neg
@compute(wg = (1, 1, 1))
fn bad() {
    let _ = gpu.non_uniform(1.0f32)
}
fn main() {}
)",
    },
    {
        "non_uniform_wrong_arity",
        "E_SEMA_CALL_ARITY",
        R"(module neg
@compute(wg = (1, 1, 1))
fn bad() {
    let _ = gpu.non_uniform(0u32, 1u32)
}
fn main() {}
)",
    },
    {
        "unknown_method_sampler3d_gather",
        "E_SEMA_UNKNOWN_METHOD",
        R"(module neg
@flat
struct FOut { @location(0) c: f32x4 }
@fragment
fn bad(@binding(set = 0, binding = 0) vol: Sampler3D) -> FOut {
    let c = Sampler3D.gather(vol, f32x3.new(0.5f32, 0.5f32, 0.5f32), 0i32)
    FOut.{ c: c }
}
fn main() {}
)",
    },
    {
        "unknown_method_samplercube_texel_fetch",
        "E_SEMA_UNKNOWN_METHOD",
        R"(module neg
@flat
struct FOut { @location(0) c: f32x4 }
@fragment
fn bad(@binding(set = 0, binding = 0) env: SamplerCube) -> FOut {
    let c = SamplerCube.texel_fetch(env, i32x3.new(0i32, 0i32, 0i32), 0i32)
    FOut.{ c: c }
}
fn main() {}
)",
    },
    {
        "unknown_method_sampler_handle",
        "E_SEMA_UNKNOWN_METHOD",
        R"(module neg
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) samp: Sampler) {
    let _ = Sampler.sample(samp)
}
fn main() {}
)",
    },
    {
        "format_attr_on_sampler2d_array_desc",
        "E_SEMA_SHADER_ATTR",
        R"(module neg
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) @format(rgba8) samps: [Sampler2D; 4]) {}
fn main() {}
)",
    },
    {
        "readonly_storage_image_array_store",
        "E_SEMA_SHADER_ATTR",
        R"(module neg
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) @readonly imgs: [StorageImage2D; 4]) {
    StorageImage2D.image_store(imgs[0u32], i32x2.new(0i32, 0i32), f32x4.splat(1.0f32))
}
fn main() {}
)",
    },
    {
        "slice_len_on_runtime_descriptor_array",
        "E_SEMA_SHADER_TYPE",
        R"(module neg
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) samps: view [Sampler2D]) {
    let _ = Slice.len(samps)
}
fn main() {}
)",
    },
    {
        "dispatch_cpu_rejects_texture2d",
        "E_SEMA_GPU_STAGE",
        R"(module neg
@compute(wg = (1, 1, 1))
fn k(@binding(set = 0, binding = 0) tex: Texture2D) {
    let _ = Texture2D.query_levels(tex)
}
fn main() {
    Shader.dispatch_cpu(k, (1u32, 1u32, 1u32))
}
)",
    },
    {
        "gather_runtime_comp",
        "E_SEMA_SHADER_TYPE",
        R"(module neg
@flat struct Out { @location(0) color: f32x4 }
@fragment
fn bad(
    @location(0) uv: f32x2,
    @location(1) @interp(flat) c: i32,
    @binding(set = 0, binding = 0) s: Sampler2D,
) -> Out {
    Out.{ color: Sampler2D.gather(s, uv, c) }
}
fn main() {}
)",
    },
    {
        "gather_comp_out_of_range_high",
        "E_SEMA_SHADER_TYPE",
        R"(module neg
@flat struct Out { @location(0) color: f32x4 }
@fragment
fn bad(@location(0) uv: f32x2, @binding(set = 0, binding = 0) s: Sampler2D) -> Out {
    Out.{ color: Sampler2D.gather(s, uv, 4i32) }
}
fn main() {}
)",
    },
    {
        "gather_comp_out_of_range_neg",
        "E_SEMA_SHADER_TYPE",
        R"(module neg
@flat struct Out { @location(0) color: f32x4 }
@fragment
fn bad(@location(0) uv: f32x2, @binding(set = 0, binding = 0) s: Sampler2D) -> Out {
    Out.{ color: Sampler2D.gather(s, uv, -1i32) }
}
fn main() {}
)",
    },
    {
        "kernel_local_sampler2d_copy",
        "E_SEMA_KERNEL_ILLEGAL_TYPE",
        R"(module neg
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) s2d: Sampler2D) {
    let copy: Sampler2D = s2d
}
fn main() {}
)",
    },
    {
        "kernel_local_indexed_sampler2d",
        "E_SEMA_KERNEL_ILLEGAL_TYPE",
        R"(module neg
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) samps2d: [Sampler2D; 4]) {
    let s = samps2d[0u32]
}
fn main() {}
)",
    },
    {
        "slice_len_on_fixed_descriptor_array",
        "E_SEMA_SHADER_TYPE",
        R"(module neg
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) samps: [Sampler2D; 4]) {
    let _ = Slice.len(samps)
}
fn main() {}
)",
    },
    {
        "zero_len_fixed_descriptor_array",
        "E_SEMA_SHADER_TYPE",
        R"(module neg
@compute(wg = (1, 1, 1))
fn bad(@binding(set = 0, binding = 0) samps: [Sampler2D; 0]) {}
fn main() {}
)",
    },
    {
        "descriptor_array_index_usize",
        "E_SEMA_TYPE_MISMATCH",
        R"(module neg
@flat struct Out { @location(0) color: f32x4 }
@fragment
fn bad(@location(0) uv: f32x2, @binding(set = 0, binding = 0) samps: [Sampler2D; 4]) -> Out {
    Out.{ color: Sampler2D.sample(samps[0usize], uv) }
}
fn main() {}
)",
    },
    {
        "shader_helper_forbids_gpu_non_uniform",
        "E_SEMA_KERNEL_UNSUPPORTED_CALL",
        R"(module neg
fn helper(x: u32) -> u32 {
    gpu.non_uniform(x)
}
@compute(wg = (1, 1, 1))
fn bad(@builtin(global_invocation_id) gid: u32x3) {
    let _ = helper(gid.x)
}
fn main() {}
)",
    },
};

} // namespace SpirvTexturesArraysDetail

TEST(SpirvTexturesArraysTest, BootstrapSpirvValStructureFormatLintAndC11)
{
    using namespace SpirvTexturesArraysDetail;

    const auto u = checkSource(kTexturesArraysProgram);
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
    ASSERT_EQ(emitted.size(), 11U);

    // 1. Minimal shader emits zero optional capabilities.
    {
        const auto& w = emitted.at("minimal_frag");
        EXPECT_TRUE(spirvHasCapability(w, 1U)); // Shader
        EXPECT_FALSE(spirvHasCapability(w, 50U)); // ImageQuery
        EXPECT_FALSE(spirvHasCapability(w, 5301U)); // ShaderNonUniform
        EXPECT_FALSE(spirvHasCapability(w, 5302U)); // RuntimeDescriptorArray
        EXPECT_FALSE(spirvHasCapability(w, 5307U)); // SampledImageArrayNonUniformIndexing
        EXPECT_FALSE(spirvHasCapability(w, 5309U)); // StorageImageArrayNonUniformIndexing
    }
    // 2. Separate Texture2D + Sampler checks.
    {
        const auto& w = emitted.at("separate_tex_samp_frag");
        EXPECT_TRUE(spirvHasImageType(w, 1U, 0U, 0U, 1U)); // Dim=2D Depth=0 Arrayed=0 Sampled=1
        EXPECT_TRUE(spirvHasOpcode(w, 26U)); // OpTypeSampler
        EXPECT_TRUE(spirvHasOpcode(w, 86U)); // OpSampledImage
        EXPECT_TRUE(spirvHasOpcode(w, 87U)); // OpImageSampleImplicitLod
        EXPECT_TRUE(spirvHasImageOperandMask(w, 87U, 5U, 1U)); // Bias
        EXPECT_TRUE(spirvHasOpcode(w, 88U)); // OpImageSampleExplicitLod
        EXPECT_TRUE(spirvHasImageOperandMask(w, 88U, 5U, 2U)); // Lod
        EXPECT_TRUE(spirvHasImageOperandMask(w, 88U, 5U, 4U)); // Grad
        EXPECT_TRUE(spirvHasOpcode(w, 96U)); // OpImageGather
        EXPECT_TRUE(spirvHasOpcode(w, 95U)); // OpImageFetch
        EXPECT_TRUE(spirvHasOpcode(w, 103U)); // OpImageQuerySizeLod
        EXPECT_TRUE(spirvHasOpcode(w, 106U)); // OpImageQueryLevels
        EXPECT_TRUE(spirvHasCapability(w, 50U)); // ImageQuery
        EXPECT_FALSE(spirvHasCapability(w, 5301U));
        EXPECT_FALSE(spirvHasCapability(w, 5302U));
        EXPECT_EQ(spirvEntryPointInterfaceCount(w), 4U); // uv, tex, samp, out
    }
    // 3. Extended Sampler2D + Sampler2DArray ops.
    {
        const auto& w = emitted.at("extended_2d_and_array_frag");
        EXPECT_TRUE(spirvHasImageType(w, 1U, 0U, 0U, 1U)); // 2D
        EXPECT_TRUE(spirvHasImageType(w, 1U, 0U, 1U, 1U)); // 2DArray
        EXPECT_TRUE(spirvHasImageOperandMask(w, 88U, 5U, 4U)); // Grad
        EXPECT_TRUE(spirvHasImageOperandMask(w, 87U, 5U, 1U)); // Bias
        EXPECT_TRUE(spirvHasOpcode(w, 96U)); // OpImageGather
        EXPECT_TRUE(spirvHasOpcode(w, 106U)); // OpImageQueryLevels
        EXPECT_TRUE(spirvHasCapability(w, 50U)); // ImageQuery
    }
    // 4. Sampler3D checks.
    {
        const auto& w = emitted.at("sampler_3d_frag");
        EXPECT_TRUE(spirvHasImageType(w, 2U, 0U, 0U, 1U)); // Dim=3D
        EXPECT_TRUE(spirvHasOpcode(w, 87U)); // ImplicitLod
        EXPECT_TRUE(spirvHasImageOperandMask(w, 87U, 5U, 1U)); // Bias
        EXPECT_TRUE(spirvHasImageOperandMask(w, 88U, 5U, 2U)); // Lod
        EXPECT_TRUE(spirvHasImageOperandMask(w, 88U, 5U, 4U)); // Grad
        EXPECT_TRUE(spirvHasOpcode(w, 95U)); // OpImageFetch
        EXPECT_TRUE(spirvHasOpcode(w, 103U)); // OpImageQuerySizeLod
        EXPECT_TRUE(spirvHasOpcode(w, 106U)); // OpImageQueryLevels
        EXPECT_TRUE(spirvHasCapability(w, 50U)); // ImageQuery
    }
    // 5. SamplerCube checks.
    {
        const auto& w = emitted.at("sampler_cube_frag");
        EXPECT_TRUE(spirvHasImageType(w, 3U, 0U, 0U, 1U)); // Dim=Cube
        EXPECT_TRUE(spirvHasOpcode(w, 87U)); // ImplicitLod
        EXPECT_TRUE(spirvHasImageOperandMask(w, 87U, 5U, 1U)); // Bias
        EXPECT_TRUE(spirvHasImageOperandMask(w, 88U, 5U, 2U)); // Lod
        EXPECT_TRUE(spirvHasImageOperandMask(w, 88U, 5U, 4U)); // Grad
        EXPECT_TRUE(spirvHasOpcode(w, 96U)); // OpImageGather
        EXPECT_TRUE(spirvHasOpcode(w, 103U)); // OpImageQuerySizeLod
        EXPECT_TRUE(spirvHasOpcode(w, 106U)); // OpImageQueryLevels
        EXPECT_TRUE(spirvHasCapability(w, 50U)); // ImageQuery
    }
    // 6. Sampler2DShadow checks.
    {
        const auto& w = emitted.at("sampler_shadow_frag");
        EXPECT_TRUE(spirvHasImageType(w, 1U, 1U, 0U, 1U)); // Dim=2D Depth=1
        EXPECT_TRUE(spirvHasOpcode(w, 89U)); // OpImageSampleDrefImplicitLod
        EXPECT_TRUE(spirvHasOpcode(w, 90U)); // OpImageSampleDrefExplicitLod
        EXPECT_TRUE(spirvHasOpcode(w, 97U)); // OpImageDrefGather
        EXPECT_TRUE(spirvHasOpcode(w, 103U)); // OpImageQuerySizeLod
        EXPECT_TRUE(spirvHasOpcode(w, 106U)); // OpImageQueryLevels
        EXPECT_TRUE(spirvHasCapability(w, 50U)); // ImageQuery
    }
    // 7. Fixed descriptor arrays (uniform indexing: no RuntimeDescriptorArray / ShaderNonUniform).
    {
        const auto& w = emitted.at("fixed_desc_arrays_frag");
        EXPECT_TRUE(spirvHasOpcode(w, 28U)); // OpTypeArray
        EXPECT_FALSE(spirvHasOpcode(w, 29U)); // OpTypeRuntimeArray
        EXPECT_FALSE(spirvHasCapability(w, 5301U)); // ShaderNonUniform
        EXPECT_FALSE(spirvHasCapability(w, 5302U)); // RuntimeDescriptorArray
        EXPECT_FALSE(spirvHasCapability(w, 5307U)); // SampledImageArrayNonUniformIndexing
        EXPECT_FALSE(spirvHasDecoration(w, 5300U)); // NonUniform
        EXPECT_EQ(spirvEntryPointInterfaceCount(w), 11U); // 3 inputs + 7 desc arrays + 1 output
    }
    // 8. Runtime descriptor arrays + NonUniform indexing.
    {
        const auto& w = emitted.at("runtime_desc_arrays_nonuniform_frag");
        EXPECT_TRUE(spirvHasOpcode(w, 29U)); // OpTypeRuntimeArray
        EXPECT_TRUE(spirvHasOpcode(w, 83U)); // OpCopyObject
        EXPECT_TRUE(spirvHasOpcode(w, 86U)); // OpSampledImage
        EXPECT_TRUE(spirvHasOpcode(w, 100U)); // OpImage
        EXPECT_TRUE(spirvHasCapability(w, 50U)); // ImageQuery
        EXPECT_TRUE(spirvHasCapability(w, 5301U)); // ShaderNonUniform
        EXPECT_TRUE(spirvHasCapability(w, 5302U)); // RuntimeDescriptorArray
        EXPECT_TRUE(spirvHasCapability(w, 5307U)); // SampledImageArrayNonUniformIndexing
        EXPECT_FALSE(spirvHasCapability(w, 5309U)); // StorageImageArrayNonUniformIndexing
        EXPECT_TRUE(spirvHasDecoration(w, 5300U)); // NonUniform
    }
    // 8b. NonUniform propagation across var locals and if/else OpPhi.
    {
        const auto& w = emitted.at("nonuniform_var_phi_frag");
        EXPECT_TRUE(spirvHasOpcode(w, 29U)); // OpTypeRuntimeArray
        EXPECT_TRUE(spirvHasOpcode(w, 245U)); // OpPhi
        EXPECT_TRUE(spirvHasCapability(w, 5301U)); // ShaderNonUniform
        EXPECT_TRUE(spirvHasCapability(w, 5302U)); // RuntimeDescriptorArray
        EXPECT_TRUE(spirvHasCapability(w, 5307U)); // SampledImageArrayNonUniformIndexing
        EXPECT_FALSE(spirvHasCapability(w, 5309U)); // StorageImageArrayNonUniformIndexing
        EXPECT_TRUE(spirvHasDecoration(w, 5300U)); // NonUniform
    }
    // 9. StorageImage2D fixed + runtime arrays with NonUniform indexing + access qualifiers.
    {
        const auto& w = emitted.at("storage_image_arrays_compute");
        EXPECT_TRUE(spirvHasOpcode(w, 28U)); // OpTypeArray
        EXPECT_TRUE(spirvHasOpcode(w, 29U)); // OpTypeRuntimeArray
        EXPECT_TRUE(spirvHasOpcode(w, 98U)); // OpImageRead
        EXPECT_TRUE(spirvHasOpcode(w, 99U)); // OpImageWrite
        EXPECT_TRUE(spirvHasOpcode(w, 104U)); // OpImageQuerySize
        EXPECT_TRUE(spirvHasCapability(w, 50U)); // ImageQuery
        EXPECT_TRUE(spirvHasCapability(w, 5301U)); // ShaderNonUniform
        EXPECT_TRUE(spirvHasCapability(w, 5302U)); // RuntimeDescriptorArray
        EXPECT_FALSE(spirvHasCapability(w, 5307U)); // SampledImageArrayNonUniformIndexing
        EXPECT_TRUE(spirvHasCapability(w, 5309U)); // StorageImageArrayNonUniformIndexing
        EXPECT_TRUE(spirvHasDecoration(w, 24U)); // NonWritable
        EXPECT_TRUE(spirvHasDecoration(w, 25U)); // NonReadable
        EXPECT_TRUE(spirvHasDecoration(w, 5300U)); // NonUniform
    }

    // 10. Formatter and linter accept the program cleanly.
    std::string formatted;
    std::string fmtErr;
    ASSERT_TRUE(Stria::formatStriaSource(kTexturesArraysProgram, formatted, fmtErr)) << fmtErr;
    EXPECT_EQ(formatted, kTexturesArraysProgram);
    const auto lintRes = Stria::lintStriaSource("textures_arrays_demo.stria", kTexturesArraysProgram, false);
    EXPECT_FALSE(lintRes.hasSyntaxErrors);
    EXPECT_TRUE(lintRes.diagnostics.empty()) << Stria::renderLintHuman(lintRes.diagnostics, false);

    // 11. Bootstrap emitC11 + strict C11 build + run + embedded word parity.
    Stria::DiagSink emitDiags;
    const std::string cSrc = Stria::emitC11(u.ast, u.root, u.strings, u.sema, emitDiags, &u.sources);
    ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(u.sources);

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_tex_arr_boot_c11");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto cPath = tmpDir / "textures_arrays.c";
    ASSERT_TRUE(StriaTest::writeTextFile(cPath, cSrc));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    for (const auto& cc : compilers) {
        const auto binPath = tmpDir / ("tex_arr_" + std::filesystem::path(cc).filename().string());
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

TEST(SpirvTexturesArraysTest, BootstrapNegativeDiagnostics)
{
    for (const auto& tc : SpirvTexturesArraysDetail::kNegativeCases) {
        const auto u = SpirvTexturesArraysDetail::checkSource(tc.source);
        EXPECT_TRUE(u.diags.hasErrors()) << tc.name;
        EXPECT_TRUE(u.hasCode(tc.expectedCode)) << tc.name << " expected " << tc.expectedCode << ", got:\n"
                                                << u.diags.renderHuman(u.sources);
    }
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(SpirvTexturesArraysTest, SelfHostByteParitySpirvValNativeElfAndNegatives)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_tex_arr_selfhost");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto cacheDir = tmpDir / "xdg_cache";
    std::filesystem::create_directories(cacheDir);

    const StriaTest::ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
    const StriaTest::ScopedSetEnv cacheEnv("XDG_CACHE_HOME", cacheDir.string());

    // Reference SPIR-V 1.5 words from bootstrap compiler.
    const auto uBoot = SpirvTexturesArraysDetail::checkSource(SpirvTexturesArraysDetail::kTexturesArraysProgram);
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

    const auto srcPath = tmpDir / "textures_arrays_demo.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, SpirvTexturesArraysDetail::kTexturesArraysProgram));

    // 1. Self-hosted emit-c + strict C11 build + byte-for-byte parity + spirv-val.
    const auto cPath = tmpDir / "textures_arrays_sh.c";
    const auto emitRes =
        StriaTest::runCommand({selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto cBin = tmpDir / "textures_arrays_sh_c11";
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers.front(), cBin, buildErr)) << buildErr;

    const auto cRun = StriaTest::runCommand({cBin.string()});
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << cRun.stderrText;
    const auto shCWords = SpirvTexturesArraysDetail::parseDumpedSpirvStdout(cRun.stdoutText);
    ASSERT_EQ(shCWords.size(), 11U);
    for (const auto& [name, words] : bootWords) {
        ASSERT_TRUE(shCWords.contains(name)) << name;
        SpirvTexturesArraysDetail::validateSpirv15Vulkan12(shCWords.at(name), "selfhost-c11:" + name);
        EXPECT_EQ(shCWords.at(name), words) << "bootstrap vs selfhost-c11 mismatch for " << name;
    }

    // 2. Self-hosted native x86-64 ELF64 build with PATH="" + byte-for-byte parity.
    const auto nativeBin = tmpDir / "textures_arrays_sh_native";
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
    const auto shNatWords = SpirvTexturesArraysDetail::parseDumpedSpirvStdout(natRun.stdoutText);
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
    for (const auto& tc : SpirvTexturesArraysDetail::kNegativeCases) {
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
