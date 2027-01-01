// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "EmitC.h"
#include "Formatter.h"
#include "Lexer.h"
#include "Linter.h"
#include "Parser.h"
#include "Query.h"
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

namespace SpirvGraphicsDetail {

struct CheckedShaderUnit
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

CheckedShaderUnit checkShaderSource(std::string_view code)
{
    CheckedShaderUnit u;
    const auto fid = u.sources.addFile("<shader_test>", std::string(code));
    const auto tokens = Stria::lexFile(fid, u.sources, u.strings, u.diags);
    u.root = Stria::parseFile(tokens, u.sources, u.strings, u.ast, u.diags);
    if (!u.diags.hasErrors()) {
        u.sema = Stria::checkModule(u.ast, u.root, u.strings, u.diags);
    }
    return u;
}

void validateGraphicsSpirvWords(const std::vector<uint32_t>& words, const std::string& label)
{
    ASSERT_GE(words.size(), 5U) << label;
    EXPECT_EQ(words[0], 0x07230203U) << label;
    EXPECT_EQ(words[1], 0x00010500U) << label;
    EXPECT_GT(words[3], 1U) << label;
    EXPECT_EQ(words[4], 0U) << label;

    if (!StriaTest::hasExecutableInPath("spirv-val")) {
        return;
    }
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_gfx_spv");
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

constexpr std::string_view kGraphicsShaderProgram = R"stria(module gfx_demo

@flat @layout(std430)
struct VertPush {
    tint: f32x4,
    scale: f32,
    frame_idx: u32,
    pad0: u32,
    pad1: u32,
}

@flat @layout(std140)
struct CameraUbo {
    view_offset: f32x2,
    view_scale: f32x2,
    time_sec: f32,
    pad0: f32,
    pad1: f32,
    pad2: f32,
}

struct VertOut {
    @builtin(position)
    clip_pos: f32x4,
    @location(0)
    uv: f32x2,
    @location(1) @interp(flat)
    sprite_id: u32,
}

@vertex
fn sprite_vert(
    @builtin(vertex_index) vid: u32,
    @builtin(instance_index) iid: u32,
    @location(0) pos: f32x2,
    @location(1) uv: f32x2,
    in push: VertPush,
    @binding(set = 0, binding = 0) in camera: Uniform[CameraUbo],
    @binding(set = 0, binding = 1) in height_tex: Sampler2D,
) -> VertOut {
    let tex_sz = Sampler2D.size(height_tex, 0i32)
    let h_sample = Sampler2D.sample_lod(height_tex, uv, 0.0f32)
    let cam_val = Uniform.get(camera)
    let world = (pos * camera.view_scale) + cam_val.view_offset
    let z = (h_sample.x * push.scale) + (f32.from(tex_sz.x) * 0.0001f32)
    let clip = f32x4.new(world.x, world.y, z, 1.0f32)
    let sid = (vid +% iid) +% push.frame_idx
    return VertOut.{ clip_pos: clip, uv: uv, sprite_id: sid }
}

@vertex(fp = .exact)
fn exact_vert(
    @builtin(vertex_index) vid: u32,
    @location(0) pos: f32x2,
) -> VertOut {
    let clip = f32x4.new(pos.x, pos.y, 0.0f32, 1.0f32)
    return VertOut.{ clip_pos: clip, uv: pos, sprite_id: vid }
}

@flat @layout(std430)
struct FragPush {
    alpha_cutoff: f32,
    time_sec: f32,
    sun_dir: f32x2,
    palette_mix: f32,
    exposure: f32,
    pad0: u32,
    pad1: u32,
}

@flat @layout(std430)
struct PaletteTriplet {
    samples: [f32x3; 2],
}

@flat @layout(std140)
struct NestedCurveUbo {
    weights: [f32; 4],
    bias: f32,
    pad0: f32,
    pad1: f32,
    pad2: f32,
}

@flat @layout(std140)
struct PaletteUbo {
    fog_color: f32x4,
    curve: NestedCurveUbo,
    fog_density: f32,
    gamma: f32,
    pad0: f32,
    pad1: f32,
}

struct FragOut {
    @location(0)
    color: f32x4,
    @builtin(frag_depth)
    depth: f32,
}

@fragment
fn palette_frag(
    @location(0) uv: f32x2,
    @location(1) @interp(flat) palette_id: u32,
    @builtin(frag_coord) fc: f32x4,
    @builtin(front_facing) is_front: bool,
    in push: FragPush,
    @binding(set = 0, binding = 0) in ubo: Uniform[PaletteUbo],
    @binding(set = 0, binding = 1) in lut: view [f32],
    @binding(set = 0, binding = 2) accum: view mut [f32],
    @binding(set = 0, binding = 3) in level_tex: Sampler2D,
    @binding(set = 0, binding = 4) in palette_tex: Sampler2DArray,
    @binding(set = 0, binding = 5) in normals: view [f32x3],
    @binding(set = 0, binding = 6) in triplets: view [PaletteTriplet],
) -> FragOut {
    let level_col = Sampler2D.sample(level_tex, uv)
    if level_col.a < push.alpha_cutoff {
        gpu.discard()
    }
    let tex_sz = Sampler2D.size(level_tex, 0i32)
    let wave = gpu.sin((uv.x * 6.283185f32) + push.time_sec) + gpu.cos(uv.y * 3.141592f32)
    let angle = gpu.atan2(push.sun_dir.y, push.sun_dir.x)
    let frac_u = gpu.fract(uv.x + (wave * 0.01f32) + (angle * 0.001f32))
    let pal_uv = f32x2.new(gpu.clamp(frac_u, 0.0f32, 1.0f32), level_col.r)
    let layer = f32.from(palette_id)
    let pal_a = Sampler2DArray.sample(palette_tex, pal_uv, layer)
    let pal_b = Sampler2DArray.sample_lod(palette_tex, pal_uv, layer + 1.0f32, 0.0f32)
    let blended = gpu.mix(pal_a.rgb, pal_b.rgb, push.palette_mix)

    let norm_sun = gpu.normalize(push.sun_dir)
    let uv_len = gpu.length(uv)
    let lit = gpu.smoothstep(0.1f32, 0.9f32, gpu.dot(uv, norm_sun))
    let fog_t = gpu.clamp(1.0f32 - gpu.exp(-(uv_len * ubo.fog_density)), 0.0f32, 1.0f32)
    let fogged = gpu.mix(blended, ubo.fog_color.rgb, fog_t)

    let gamma_v = f32x3.new(ubo.gamma, ubo.gamma, ubo.gamma)
    let curve_w = ubo.curve.weights[0] + ubo.curve.weights[3] + ubo.curve.bias
    let n_sample = normals[palette_id]
    let t_sample = triplets[palette_id].samples[1]
    let n_dot = gpu.dot(gpu.normalize(n_sample + t_sample), f32x3.new(0.0, 0.0, 1.0))
    let tone = gpu.pow(gpu.max(gpu.abs(fogged), f32x3.new(0.0001f32, 0.0001f32, 0.0001f32)), gamma_v)
    let boost = gpu.fma(lit, push.exposure, gpu.sqrt(gpu.min(gpu.floor(fc.x) + gpu.ceil(fc.y), 1024.0f32)) * 0.001f32)
    let lut_val = lut[palette_id]
    let face_gain = if is_front { 1.0f32 } else { 0.5f32 }
    let scale_f = (boost + lut_val + curve_w + n_dot + (f32.from(tex_sz.y) * 0.0001f32)) * face_gain
    accum[palette_id] = scale_f
    let rgb = gpu.clamp(tone * f32x3.new(scale_f, scale_f, scale_f), 0.0, 1.0)
    let out_col = f32x4.new(rgb.x, rgb.y, rgb.z, level_col.a)
    let out_depth = gpu.clamp(fc.z, 0.0f32, 1.0f32)
    return FragOut.{ color: out_col, depth: out_depth }
}

@fragment
fn simple_frag(
    @location(0) uv: f32x2,
    @builtin(position) fc: f32x4,
) -> f32x4 {
    return f32x4.new(uv.x, uv.y, gpu.fract(fc.z), 1.0f32)
}

static_assert(size_of.[Shader.Push[sprite_vert]]() == size_of.[VertPush]())
static_assert(size_of.[Shader.Push[palette_frag]]() == size_of.[FragPush]())

fn dump_words(tag: Str, words: view [u32]) {
    io.println("BEGIN")
    io.println(tag)
    io.println(Slice.len(words))
    for i in 0usize..Slice.len(words) {
        io.println(words[i])
    }
    io.println("END")
}

fn check_cpu_vec3_and_swizzles() {
    let a = f32x3.new(1.0f32, 2.0f32, 3.0f32)
    let b = f32x3.new(4.0f32, 5.0f32, 6.0f32)
    let sum = a + b
    assert(sum.x == 5.0f32)
    assert(sum.y == 7.0f32)
    assert(sum.z == 9.0f32)
    let diff = b - a
    assert(diff == f32x3.splat(3.0f32))
    assert(diff != a)
    let scaled = (a * 2.0f32) + (2.0f32 * a)
    assert(scaled == f32x3.new(4.0f32, 8.0f32, 12.0f32))
    let neg = -a
    assert(neg.x == -1.0f32)
    assert(neg.z == -3.0f32)
    let ab = vec.abs(neg)
    assert(ab == a)
    assert(vec.dot(a, b) == 32.0f32)
    assert(vec.sum(a) == 6.0f32)
    let v4 = f32x4.new(10.0f32, 20.0f32, 30.0f32, 40.0f32)
    let v3 = v4.rgb
    assert(v3.x == 10.0f32)
    assert(v3.y == 20.0f32)
    assert(v3.z == 30.0f32)
    let v2 = v3.zy
    assert(v2.x == 30.0f32)
    assert(v2.y == 20.0f32)
    let v4_swiz = v4.wzyx
    assert(v4_swiz.x == 40.0f32)
    assert(v4_swiz.w == 10.0f32)
    assert(v3.zyx.x == 30.0f32)
    assert(v3.xy.y == 20.0f32)
    assert(v4.wzyx.z == 20.0f32)
    let d2 = f64x2.new(1.5, 2.5)
    let d4 = d2.xyxy
    assert(d4.x == 1.5)
    assert(d4.y == 2.5)
    assert(d4.z == 1.5)
    assert(d4.w == 2.5)
    assert(d4.zw.y == 2.5)
}

fn main() {
    check_cpu_vec3_and_swizzles()
    let sv = Shader.spirv(sprite_vert)
    assert(sv[0] == 0x07230203u32)
    assert(sv[1] == 0x00010500u32)

    dump_words("sprite_vert", sv)
    dump_words("exact_vert", Shader.spirv(exact_vert))
    dump_words("palette_frag", Shader.spirv(palette_frag))
    dump_words("simple_frag", Shader.spirv(simple_frag))
}
)stria";

struct NegativeShaderCase
{
    const char* name;
    const char* expectedCode;
    const char* source;
    const char* selfHostExpectedCode = nullptr;
};

constexpr NegativeShaderCase kNegativeCases[] = {
    {
        "VertexImplicitSampleLod",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg1
struct VOut { @builtin(position) p: f32x4 }
@vertex
fn bad_vert(@location(0) uv: f32x2, @binding(set = 0, binding = 0) in tex: Sampler2D) -> VOut {
    let c = Sampler2D.sample(tex, uv)
    return VOut.{ p: c }
}
)stria",
    },
    {
        "VertexImplicitSampleArrayLod",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg2
struct VOut { @builtin(position) p: f32x4 }
@vertex
fn bad_vert(@location(0) uv: f32x2, @binding(set = 0, binding = 0) in tex: Sampler2DArray) -> VOut {
    let c = Sampler2DArray.sample(tex, uv, 0.0f32)
    return VOut.{ p: c }
}
)stria",
    },
    {
        "DiscardInVertex",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg3
struct VOut { @builtin(position) p: f32x4 }
@vertex
fn bad_vert(@location(0) uv: f32x2) -> VOut {
    gpu.discard()
    return VOut.{ p: f32x4.new(uv.x, uv.y, 0.0f32, 1.0f32) }
}
)stria",
    },
    {
        "DiscardInComputeShader",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg4
@compute(wg = (64, 1, 1), fp = .exact)
fn bad_kern(dst: view mut [f32]) {
    gpu.discard()
    dst[0] = 1.0f32
}
)stria",
    },
    {
        "DiscardInCpuFn",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg5
fn bad_cpu() {
    gpu.discard()
}
)stria",
    },
    {
        "DuplicateInputLocation",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg6
@fragment
fn bad_frag(@location(0) a: f32x2, @location(0) b: f32x2) -> f32x4 {
    return f32x4.new(a.x, b.y, 0.0f32, 1.0f32)
}
)stria",
    },
    {
        "DuplicateOutputLocation",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg7
struct BadOut {
    @location(0) a: f32x4,
    @location(0) b: f32x4,
}
@fragment
fn bad_frag(@location(0) uv: f32x2) -> BadOut {
    let c = f32x4.new(uv.x, uv.y, 0.0f32, 1.0f32)
    return BadOut.{ a: c, b: c }
}
)stria",
    },
    {
        "DuplicateDescriptorBinding",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg8
@fragment
fn bad_frag(
    @location(0) uv: f32x2,
    @binding(set = 0, binding = 1) in t0: Sampler2D,
    @binding(set = 0, binding = 1) in t1: Sampler2D,
) -> f32x4 {
    return Sampler2D.sample(t0, uv) + Sampler2D.sample(t1, uv)
}
)stria",
    },
    {
        "FragmentIntInputMissingFlat",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg9
@fragment
fn bad_frag(@location(0) id: u32) -> f32x4 {
    let v = f32.from(id)
    return f32x4.new(v, v, v, 1.0f32)
}
)stria",
    },
    {
        "VertexIntOutputMissingFlat",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg10
struct BadVOut {
    @builtin(position) p: f32x4,
    @location(0) id: u32,
}
@vertex
fn bad_vert(@builtin(vertex_index) vid: u32) -> BadVOut {
    return BadVOut.{ p: f32x4.new(0.0f32, 0.0f32, 0.0f32, 1.0f32), id: vid }
}
)stria",
    },
    {
        "CpuFnWithSamplerParam",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg11
fn bad_cpu(in tex: Sampler2D) -> f32x4 {
    return Sampler2D.sample_lod(tex, f32x2.new(0.0f32, 0.0f32), 0.0f32)
}
)stria",
    },
    {
        "CpuFnWithUniformParam",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg12
@flat @layout(std140)
struct U { x: f32, p0: f32, p1: f32, p2: f32 }
fn bad_cpu(in u: Uniform[U]) -> f32 {
    return u.x
}
)stria",
    },
    {
        "DispatchCpuOnVertex",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg13
struct VOut { @builtin(position) p: f32x4 }
@vertex
fn v(@location(0) pos: f32x2) -> VOut {
    return VOut.{ p: f32x4.new(pos.x, pos.y, 0.0f32, 1.0f32) }
}
fn main() {
    Shader.dispatch_cpu(v, (1u32, 1u32, 1u32), f32x2.new(0.0f32, 0.0f32))
}
)stria",
    },
    {
        "VertexMissingBuiltinPosition",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg14
struct BadVOut {
    @location(0) uv: f32x2,
}
@vertex
fn bad_vert(@location(0) uv: f32x2) -> BadVOut {
    return BadVOut.{ uv: uv }
}
)stria",
    },
    {
        "GpuDotOnScalar",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module neg15
@fragment
fn bad_frag(@location(0) uv: f32x2) -> f32x4 {
    let d = gpu.dot(uv.x, uv.y)
    return f32x4.new(d, d, d, 1.0f32)
}
)stria",
    },
    {
        "GpuSinOnI32",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module neg16
@fragment
fn bad_frag(@location(0) @interp(flat) v: i32) -> f32x4 {
    let s = gpu.sin(v)
    return f32x4.new(f32.from(s), 0.0f32, 0.0f32, 1.0f32)
}
)stria",
    },
    {
        "GpuAbsOnU32",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module neg17
@fragment
fn bad_frag(@location(0) @interp(flat) v: u32) -> f32x4 {
    let a = gpu.abs(v)
    return f32x4.new(f32.from(a), 0.0f32, 0.0f32, 1.0f32)
}
)stria",
    },
    {
        "GpuClampMismatchedVec",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module neg18
@fragment
fn bad_frag(@location(0) uv: f32x2) -> f32x4 {
    let c = gpu.clamp(f32x3.new(uv.x, uv.y, 0.0f32), uv, 1.0f32)
    return f32x4.new(c.x, c.y, c.z, 1.0f32)
}
)stria",
    },
    {
        "FlatInterpOnVertexInput",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg19
struct VOut { @builtin(position) p: f32x4 }
@vertex
fn bad_vert(@location(0) @interp(flat) pos: f32x2) -> VOut {
    return VOut.{ p: f32x4.new(pos.x, pos.y, 0.0f32, 1.0f32) }
}
)stria",
    },
    {
        "FlatInterpOnFragmentOutput",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg20
struct FOut { @location(0) @interp(flat) c: f32x4 }
@fragment
fn bad_frag(@location(0) uv: f32x2) -> FOut {
    return FOut.{ c: f32x4.new(uv.x, uv.y, 0.0f32, 1.0f32) }
}
)stria",
    },
    {
        "FlatInterpOnBuiltin",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg21
struct VOut { @builtin(position) p: f32x4 }
@vertex
fn bad_vert(@builtin(vertex_index) @interp(flat) vid: u32) -> VOut {
    let f = f32.from(vid)
    return VOut.{ p: f32x4.new(f, 0.0f32, 0.0f32, 1.0f32) }
}
)stria",
    },
    {
        "DuplicateFragCoordBuiltin",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg22
@fragment
fn bad_frag(@builtin(position) a: f32x4, @builtin(frag_coord) b: f32x4) -> f32x4 {
    return a + b
}
)stria",
    },
    {
        "AssignToVectorSwizzle",
        "E_SEMA_INVALID_PLACE",
        R"stria(module neg23
fn bad_swizzle() {
    var v = f32x4.new(1.0f32, 2.0f32, 3.0f32, 4.0f32)
    v.xy = f32x2.new(5.0f32, 6.0f32)
}
)stria",
    },
    {
        "OptionOfSampler2D",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg24
fn bad_opt() {
    let _x: Option[Sampler2D] = .None
}
)stria",
    },
    {
        "EnumPayloadSampler2D",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg25
enum BadEnum {
    Empty,
    Tex(Sampler2D),
}
)stria",
    },
    {
        "ImplMethodWithSampler2D",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg26
struct Holder { x: i32 }
impl Holder {
    fn bad(in _t: Sampler2D) {}
}
)stria",
    },
    {
        "GenericStructWithSampler2D",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg27
struct Wrap[T] { val: T }
fn bad(in _w: Wrap[Sampler2D]) {}
)stria",
    },
    {
        "UboNestedSub16Array",
        "E_SEMA_SHADER_TYPE",
        R"stria(module neg28
@flat @layout(std140)
struct BadUbo {
    grid: [[f32; 4]; 2],
}
@fragment
fn bad_frag(@location(0) uv: f32x2, @binding(set = 0, binding = 0) in u: Uniform[BadUbo]) -> f32x4 {
    return f32x4.new(uv.x, uv.y, u.grid[0][0], 1.0f32)
}
)stria",
    },
    {
        "Std430NestedVec3ArrayStruct",
        "E_SEMA_KERNEL_BUFFER_TYPE",
        R"stria(module neg29
@flat @layout(std430)
struct BadGrid {
    m: [[f32x3; 2]; 2],
}
@fragment
fn bad_frag(@location(0) uv: f32x2, @binding(set = 0, binding = 0) in buf: view [BadGrid]) -> f32x4 {
    let v = buf[0].m[0][0]
    return f32x4.new(uv.x + v.x, uv.y, v.z, 1.0f32)
}
)stria",
    },
    {
        "SsboNestedVec3Array",
        "E_SEMA_KERNEL_BUFFER_TYPE",
        R"stria(module neg30
@fragment
fn bad_frag(@location(0) uv: f32x2, @binding(set = 0, binding = 0) in buf: view [[f32x3; 2]]) -> f32x4 {
    let v = buf[0][0]
    return f32x4.new(uv.x + v.x, uv.y, v.z, 1.0f32)
}
)stria",
    },
    {
        "Invalid3LaneSwizzleF64",
        "E_SEMA_UNKNOWN_FIELD",
        R"stria(module neg31
fn bad_swizzle() {
    let v = f64x2.new(1.0, 2.0)
    let _x = v.xyx
}
)stria",
        "E_SEMA_NO_FIELD",
    },
    {
        "LegacyKernelAttrRejected",
        "E_SEMA_UNKNOWN_ATTR",
        R"stria(module neg32
@kernel(wg = (4, 1, 1), fp = .exact)
fn old_k(gid: u32, dst: view mut [u32]) {
    dst[gid] = gid
}
)stria",
    },
    {
        "LegacyKernelSpirvRejected",
        "E_SEMA_UNKNOWN_IDENT",
        R"stria(module neg33
@compute(wg = (4, 1, 1), fp = .exact)
fn comp_ok(gid: u32, dst: view mut [u32]) {
    dst[gid] = gid
}
fn main() {
    let _w = Kernel.spirv(comp_ok)
}
)stria",
    },
    {
        "ImplicitLodSampleInCompute",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg34
@compute(wg = (8, 1, 1), fp = .exact)
fn bad_sample(
    gid: u32,
    @binding(set = 0, binding = 0) in tex: Sampler2D,
    @binding(set = 0, binding = 1) dst: view mut [f32],
) {
    let c = Sampler2D.sample(tex, f32x2.new(0.5f32, 0.5f32))
    dst[gid] = c.x
}
)stria",
    },
    {
        "ImplicitLodSampleArrayInCompute",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg35
@compute(wg = (8, 1, 1), fp = .exact)
fn bad_sample_arr(
    gid: u32,
    @binding(set = 0, binding = 0) in tex: Sampler2DArray,
    @binding(set = 0, binding = 1) dst: view mut [f32],
) {
    let c = Sampler2DArray.sample(tex, f32x2.new(0.5f32, 0.5f32), 0.0f32)
    dst[gid] = c.x
}
)stria",
    },
    {
        "DuplicateBindingInCompute",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg36
@compute(wg = (8, 1, 1), fp = .exact)
fn dup_bind(
    gid: u32,
    @binding(set = 1, binding = 2) src: view [f32],
    @binding(set = 1, binding = 2) dst: view mut [f32],
) {
    dst[gid] = src[gid]
}
)stria",
    },
    {
        "MixedExplicitImplicitBindingInCompute",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg37
@compute(wg = (8, 1, 1), fp = .exact)
fn mix_bind(
    gid: u32,
    @binding(set = 0, binding = 0) src: view [f32],
    dst: view mut [f32],
) {
    dst[gid] = src[gid]
}
)stria",
    },
    {
        "DispatchCpuOnUniformCompute",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg38
@flat @layout(std140)
struct UboCfg {
    scale: f32,
    p0: f32,
    p1: f32,
    p2: f32,
}
@compute(wg = (4, 1, 1), fp = .exact)
fn with_ubo(
    gid: u32,
    @binding(set = 0, binding = 0) in cfg: Uniform[UboCfg],
    @binding(set = 0, binding = 1) dst: view mut [f32],
) {
    dst[gid] = Uniform.get(cfg).scale
}
fn main() {
    var out: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    Shader.dispatch_cpu(with_ubo, (1u32, 1u32, 1u32), Slice.as_mut(inout out))
}
)stria",
    },
    {
        "DispatchCpuTooFewArgs",
        "E_SEMA_CALL_ARITY",
        R"stria(module neg39
@compute(wg = (4, 1, 1), fp = .exact)
fn one_buf(gid: u32, dst: view mut [f32]) {
    dst[gid] = f32.from(gid)
}
fn main() {
    Shader.dispatch_cpu(one_buf, (1u32, 1u32, 1u32))
}
)stria",
    },
    {
        "ImplMethodLegacyKernelAttrRejected",
        "E_SEMA_UNKNOWN_ATTR",
        R"stria(module neg40
struct Item { x: i32 }
impl Item {
    @kernel
    fn bad(in self: Item) -> i32 {
        return self.x
    }
}
)stria",
    },
};

constexpr std::string_view kComputeSpirv15Program = R"stria(module compute_spv15

import std/io as io

@flat @layout(std140)
struct ComputeUbo {
    tint: f32x4,
    gain: f32,
    pad0: f32,
    pad1: f32,
    pad2: f32,
}

@flat @layout(std430)
struct ComputePush {
    bias: f32,
    count: u32,
}

fn compute_helper(v: f32x4, bias: f32) -> f32 {
    return gpu.dot(v, f32x4.new(0.25f32, 0.25f32, 0.25f32, 0.25f32)) + bias
}

@compute(wg = (8, 1, 1), fp = .exact)
fn sample_and_reduce(
    gid: u32,
    push: ComputePush,
    @binding(set = 0, binding = 0) in ubo: Uniform[ComputeUbo],
    @binding(set = 0, binding = 1) in tex: Sampler2D,
    @binding(set = 0, binding = 2) in tex_arr: Sampler2DArray,
    @binding(set = 1, binding = 0) src: view [f32],
    @binding(set = 1, binding = 1) dst: view mut [f32],
) {
    let cfg = Uniform.get(ubo)
    let sz2 = Sampler2D.size(tex, 0i32)
    let sz3 = Sampler2DArray.size(tex_arr, 0i32)
    let c0 = Sampler2D.sample_lod(tex, f32x2.new(0.5f32, 0.5f32), 0.0f32)
    let c1 = Sampler2D.texel_fetch(tex, i32x2.new(0i32, 0i32), 0i32)
    let c2 = Sampler2DArray.texel_fetch(tex_arr, i32x3.new(0i32, 0i32, 0i32), 0i32)
    if gid < push.count {
        let sum = (c0 + c1 + c2) * cfg.tint
        let dims = f32.from(sz2.x +% sz3.z)
        dst[gid] = compute_helper(sum, push.bias) * cfg.gain + src[gid] + dims
    }
}

@compute(wg = (4, 1, 1), fp = .exact)
fn cpu_parity_compute(
    gid: u32,
    push: ComputePush,
    src: view [f32],
    dst: view mut [f32],
) {
    if gid < push.count {
        let v = f32x4.splat(src[gid])
        dst[gid] = compute_helper(v, push.bias)
    }
}

@compute(wg = (4, 1, 1), fp = .fast_gpu)
fn push_only_compute(gid: u32, push: ComputePush) {
    let _acc = f32.from(gid) + push.bias
}

static_assert(size_of.[Shader.Push[sample_and_reduce]]() == size_of.[ComputePush]())
static_assert(size_of.[Shader.Push[cpu_parity_compute]]() == size_of.[ComputePush]())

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
    let push: Shader.Push[cpu_parity_compute] = Shader.Push.[cpu_parity_compute].{ bias: 2.5f32, count: 4u32 }
    let src: [f32; 4] = [1.0f32, 2.0f32, 3.0f32, 4.0f32]
    var dst: [f32; 4] = [0.0f32, 0.0f32, 0.0f32, 0.0f32]
    Shader.dispatch_cpu(cpu_parity_compute, (1u32, 1u32, 1u32), push, Slice.as_view(src), Slice.as_mut(inout dst))
    assert(dst[0] == 3.5f32)
    assert(dst[1] == 4.5f32)
    assert(dst[2] == 5.5f32)
    assert(dst[3] == 6.5f32)

    let spv0 = Shader.spirv(sample_and_reduce)
    assert(spv0[0] == 0x07230203u32)
    assert(spv0[1] == 0x00010500u32)
    dump_words("sample_and_reduce", spv0)
    dump_words("cpu_parity_compute", Shader.spirv(cpu_parity_compute))
    dump_words("push_only_compute", Shader.spirv(push_only_compute))
}
)stria";

} // namespace SpirvGraphicsDetail

TEST(SpirvGraphicsShaderTest, BootstrapVertexAndFragmentSpirvValAndStrictC11)
{
    const auto u = SpirvGraphicsDetail::checkShaderSource(SpirvGraphicsDetail::kGraphicsShaderProgram);
    ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);

    // Emit and validate every shader module directly through spirv-val --target-env vulkan1.2.
    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
    std::map<std::string, std::vector<uint32_t>> directWords;
    for (uint32_t ri = 0; ri < mod.functions.size(); ++ri) {
        if (!mod.functions[ri].isKernel) {
            continue;
        }
        const auto sr = Stria::emitKernelSpirv(mod, ri, u.sema, u.strings);
        ASSERT_TRUE(sr.ok) << sr.error;
        const std::string name(u.strings.view(mod.functions[ri].name));
        SpirvGraphicsDetail::validateGraphicsSpirvWords(sr.words, "bootstrap-direct:" + name);
        directWords[name] = sr.words;
    }
    ASSERT_EQ(directWords.size(), 4U);
    EXPECT_TRUE(directWords.contains("sprite_vert"));
    EXPECT_TRUE(directWords.contains("exact_vert"));
    EXPECT_TRUE(directWords.contains("palette_frag"));
    EXPECT_TRUE(directWords.contains("simple_frag"));

    // Emit C11, compile with strict C11, run, and confirm embedded Shader.spirv words match.
    Stria::DiagSink emitDiags;
    const std::string cSrc = Stria::emitC11(u.ast, u.root, u.strings, u.sema, emitDiags, &u.sources);
    ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(u.sources);

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_gfx_boot_c11");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto cPath = tmpDir / "gfx_demo.c";
    ASSERT_TRUE(StriaTest::writeTextFile(cPath, cSrc));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    for (const auto& cc : compilers) {
        const auto binPath = tmpDir / ("gfx_demo_" + std::filesystem::path(cc).filename().string());
        std::string buildErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, cc, binPath, buildErr)) << "cc=" << cc << "\n"
                                                                                         << buildErr;
        const auto runRes = StriaTest::runCommand({binPath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << "cc=" << cc << "\nstderr:\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << "cc=" << cc << "\nstderr:\n" << runRes.stderrText;
        const auto dumped = SpirvGraphicsDetail::parseDumpedSpirvStdout(runRes.stdoutText);
        ASSERT_EQ(dumped.size(), 4U);
        for (const auto& [name, words] : directWords) {
            ASSERT_TRUE(dumped.contains(name)) << name;
            EXPECT_EQ(dumped.at(name), words) << "mismatch for " << name;
        }
    }
}

TEST(SpirvGraphicsShaderTest, BootstrapNegativeDiagnostics)
{
    for (const auto& tc : SpirvGraphicsDetail::kNegativeCases) {
        const auto u = SpirvGraphicsDetail::checkShaderSource(tc.source);
        EXPECT_TRUE(u.diags.hasErrors()) << tc.name;
        EXPECT_TRUE(u.hasCode(tc.expectedCode)) << tc.name << " expected " << tc.expectedCode << ", got:\n"
                                                << u.diags.renderHuman(u.sources);
    }
}

TEST(SpirvGraphicsShaderTest, BootstrapFormatLintAndQueryPreserveGraphicsShaders)
{
    std::string formatted;
    std::string fmtErr;
    ASSERT_TRUE(Stria::formatStriaSource(SpirvGraphicsDetail::kGraphicsShaderProgram, formatted, fmtErr)) << fmtErr;
    EXPECT_EQ(formatted, SpirvGraphicsDetail::kGraphicsShaderProgram);

    const auto lintRes = Stria::lintStriaSource("gfx_demo.stria", SpirvGraphicsDetail::kGraphicsShaderProgram, false);
    EXPECT_FALSE(lintRes.hasSyntaxErrors);
    EXPECT_TRUE(lintRes.diagnostics.empty()) << Stria::renderLintHuman(lintRes.diagnostics, false);

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_gfx_query");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto srcPath = tmpDir / "gfx_demo.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, SpirvGraphicsDetail::kGraphicsShaderProgram));

    Stria::IrQueryOptions opts;
    opts.path = srcPath.string();
    const auto qr = Stria::queryIr(opts);
    ASSERT_TRUE(qr.ok) << qr.human;
    EXPECT_NE(qr.json.find("\"stage\":\"vertex\""), std::string::npos);
    EXPECT_NE(qr.json.find("\"stage\":\"fragment\""), std::string::npos);
    EXPECT_NE(qr.human.find("@vertex gfx_demo.sprite_vert"), std::string::npos);
    EXPECT_NE(qr.human.find("@fragment gfx_demo.palette_frag"), std::string::npos);
}

TEST(SpirvGraphicsShaderTest, ComputeSpirv15UnifiedBindingsSpirvValAndCpuDispatch)
{
    const auto u = SpirvGraphicsDetail::checkShaderSource(SpirvGraphicsDetail::kComputeSpirv15Program);
    ASSERT_FALSE(u.diags.hasErrors()) << u.diags.renderHuman(u.sources);

    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(u.ast, u.strings, u.sema);
    std::map<std::string, std::vector<uint32_t>> directWords;
    for (uint32_t ri = 0; ri < mod.functions.size(); ++ri) {
        if (!mod.functions[ri].isKernel) {
            continue;
        }
        const auto sr = Stria::emitKernelSpirv(mod, ri, u.sema, u.strings);
        ASSERT_TRUE(sr.ok) << sr.error;
        const std::string name(u.strings.view(mod.functions[ri].name));
        SpirvGraphicsDetail::validateGraphicsSpirvWords(sr.words, "bootstrap-compute:" + name);
        directWords[name] = sr.words;
    }
    ASSERT_EQ(directWords.size(), 3U);
    EXPECT_TRUE(directWords.contains("sample_and_reduce"));
    EXPECT_TRUE(directWords.contains("cpu_parity_compute"));
    EXPECT_TRUE(directWords.contains("push_only_compute"));

    Stria::DiagSink emitDiags;
    const std::string cSrc = Stria::emitC11(u.ast, u.root, u.strings, u.sema, emitDiags, &u.sources);
    ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(u.sources);

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_compute_spv15");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto cPath = tmpDir / "compute_spv15.c";
    ASSERT_TRUE(StriaTest::writeTextFile(cPath, cSrc));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    for (const auto& cc : compilers) {
        const auto binPath = tmpDir / ("compute_spv15_" + std::filesystem::path(cc).filename().string());
        std::string buildErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, cc, binPath, buildErr)) << "cc=" << cc << "\n"
                                                                                         << buildErr;
        const auto runRes = StriaTest::runCommand({binPath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << "cc=" << cc << "\nstderr:\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << "cc=" << cc << "\nstderr:\n" << runRes.stderrText;
        const auto dumped = SpirvGraphicsDetail::parseDumpedSpirvStdout(runRes.stdoutText);
        ASSERT_EQ(dumped.size(), 3U);
        for (const auto& [name, words] : directWords) {
            ASSERT_TRUE(dumped.contains(name)) << name;
            EXPECT_EQ(dumped.at(name), words) << "mismatch for " << name;
        }
    }

    const auto srcPath = tmpDir / "compute_spv15.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, SpirvGraphicsDetail::kComputeSpirv15Program));
    Stria::IrQueryOptions opts;
    opts.path = srcPath.string();
    const auto qr = Stria::queryIr(opts);
    ASSERT_TRUE(qr.ok) << qr.human;
    EXPECT_NE(qr.json.find("\"stage\":\"compute\""), std::string::npos);
    EXPECT_NE(qr.human.find("@compute compute_spv15.sample_and_reduce"), std::string::npos);
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(SpirvGraphicsShaderTest, SelfHostC11NativeParitySpirvValToolingAndNegatives)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_gfx_selfhost");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto srcPath = tmpDir / "gfx_demo.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, SpirvGraphicsDetail::kGraphicsShaderProgram));

    // 1. Self-hosted C11 emission, strict C11 build, run, and spirv-val validation.
    const auto cPath = tmpDir / "gfx_selfhost.c";
    const auto emitRes =
        StriaTest::runCommand({selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto cBin = tmpDir / "gfx_selfhost_c11";
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers.front(), cBin, buildErr)) << buildErr;

    const auto cRun = StriaTest::runCommand({cBin.string()});
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << cRun.stderrText;
    const auto selfHostCWords = SpirvGraphicsDetail::parseDumpedSpirvStdout(cRun.stdoutText);
    ASSERT_EQ(selfHostCWords.size(), 4U);
    for (const auto& [name, words] : selfHostCWords) {
        SpirvGraphicsDetail::validateGraphicsSpirvWords(words, "selfhost-c11:" + name);
    }

    // 2. Self-hosted native x86-64 ELF64 build with PATH="" and exact byte parity with self-hosted C11.
    const auto nativeBin = tmpDir / "gfx_selfhost_native";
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
    const auto selfHostNatWords = SpirvGraphicsDetail::parseDumpedSpirvStdout(natRun.stdoutText);
    ASSERT_EQ(selfHostNatWords.size(), 4U);
    for (const auto& [name, words] : selfHostCWords) {
        ASSERT_TRUE(selfHostNatWords.contains(name)) << name;
        EXPECT_EQ(selfHostNatWords.at(name), words) << "native vs C11 SPIR-V mismatch for " << name;
    }

    // 3. Self-hosted fmt --check, lint, and query ir --json.
    const auto fmtRes = StriaTest::runCommand({selfHost->native.string(), "fmt", "--check", srcPath.string()});
    EXPECT_EQ(fmtRes.exitCode, 0) << fmtRes.stderrText;
    EXPECT_TRUE(fmtRes.stderrText.empty()) << fmtRes.stderrText;

    const auto lintRes = StriaTest::runCommand({selfHost->native.string(), "lint", srcPath.string()});
    EXPECT_EQ(lintRes.exitCode, 0) << lintRes.stdoutText << "\n" << lintRes.stderrText;
    EXPECT_TRUE(lintRes.stderrText.empty()) << lintRes.stderrText;

    const auto qRes = StriaTest::runCommand({selfHost->native.string(), "query", "ir", srcPath.string(), "--json"});
    ASSERT_EQ(qRes.exitCode, 0) << qRes.stderrText;
    EXPECT_TRUE(qRes.stderrText.empty()) << qRes.stderrText;
    EXPECT_NE(qRes.stdoutText.find("\"stage\":\"vertex\""), std::string::npos);
    EXPECT_NE(qRes.stdoutText.find("\"stage\":\"fragment\""), std::string::npos);

    // 4. Self-hosted negative Sema diagnostics parity.
    for (const auto& tc : SpirvGraphicsDetail::kNegativeCases) {
        const auto negPath = tmpDir / (std::string(tc.name) + ".stria");
        ASSERT_TRUE(StriaTest::writeTextFile(negPath, tc.source));
        const auto chk = StriaTest::runCommand({selfHost->native.string(), "check", negPath.string()});
        EXPECT_NE(chk.exitCode, 0) << tc.name;
        const std::string combined = chk.stdoutText + "\n" + chk.stderrText;
        const char* wantCode = tc.selfHostExpectedCode != nullptr ? tc.selfHostExpectedCode : tc.expectedCode;
        EXPECT_NE(combined.find(wantCode), std::string::npos) << tc.name << " expected " << wantCode << ", got:\n"
                                                              << combined;
    }

    // 5. Self-hosted @compute SPIR-V 1.5 byte-for-byte parity with bootstrap and spirv-val --target-env vulkan1.2.
    {
        const auto uBoot = SpirvGraphicsDetail::checkShaderSource(SpirvGraphicsDetail::kComputeSpirv15Program);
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

        const auto compPath = tmpDir / "compute_spv15.stria";
        ASSERT_TRUE(StriaTest::writeTextFile(compPath, SpirvGraphicsDetail::kComputeSpirv15Program));
        const auto compCPath = tmpDir / "compute_spv15_sh.c";
        const auto compEmit =
            StriaTest::runCommand({selfHost->native.string(), "emit-c", compPath.string(), "-o", compCPath.string()});
        ASSERT_EQ(compEmit.exitCode, 0) << compEmit.stderrText;
        EXPECT_TRUE(compEmit.stderrText.empty()) << compEmit.stderrText;

        const auto compBin = tmpDir / "compute_spv15_sh";
        std::string compBuildErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(compCPath, compilers.front(), compBin, compBuildErr))
            << compBuildErr;
        const auto compRun = StriaTest::runCommand({compBin.string()});
        ASSERT_EQ(compRun.exitCode, 0) << compRun.stderrText;
        EXPECT_TRUE(compRun.stderrText.empty()) << compRun.stderrText;
        const auto shWords = SpirvGraphicsDetail::parseDumpedSpirvStdout(compRun.stdoutText);
        ASSERT_EQ(shWords.size(), 3U);
        for (const auto& [name, words] : bootWords) {
            ASSERT_TRUE(shWords.contains(name)) << name;
            SpirvGraphicsDetail::validateGraphicsSpirvWords(shWords.at(name), "selfhost-compute:" + name);
            EXPECT_EQ(shWords.at(name), words) << "bootstrap vs selfhost SPIR-V 1.5 mismatch for " << name;
        }

        const auto compQ = StriaTest::runCommand({selfHost->native.string(), "query", "ir", compPath.string()});
        ASSERT_EQ(compQ.exitCode, 0) << compQ.stderrText;
        EXPECT_TRUE(compQ.stderrText.empty()) << compQ.stderrText;
        EXPECT_NE(compQ.stdoutText.find("@compute compute_spv15.sample_and_reduce"), std::string::npos);
    }
}
#endif
