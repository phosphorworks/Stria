// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "BuildCache.h"
#include "Diag.h"
#include "EmitAarch64.h"
#include "EmitC.h"
#include "EmitNative.h"
#include "EmitWasm32.h"
#include "Lexer.h"
#include "ModuleGraph.h"
#include "Parser.h"
#include "Rvsdg.h"
#include "SelfHostTestHelpers.h"
#include "Sema.h"
#include "Source.h"
#include "SpirvEmit.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace EmbedSpirvConformanceDetail {

using StriaTest::makeUniqueTempDir;
using StriaTest::ProcResult;
using StriaTest::runCommand;
using StriaTest::ScopedSetEnv;
using StriaTest::ScopedUnsetEnv;
using StriaTest::TempDirGuard;
using StriaTest::writeTextFile;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

bool writeBinaryFile(const std::filesystem::path& filePath, const std::vector<uint8_t>& data)
{
    std::error_code ec;
    std::filesystem::create_directories(filePath.parent_path(), ec);
    if (ec) {
        return false;
    }
    std::ofstream out(filePath, std::ios::binary);
    if (!data.empty()) {
        out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }
    return out.good();
}

std::string readTextFile(const std::filesystem::path& filePath)
{
    std::ifstream in(filePath, std::ios::binary);
    std::ostringstream oss;
    oss << in.rdbuf();
    return oss.str();
}

std::vector<uint8_t> readBinaryFile(const std::filesystem::path& filePath)
{
    std::ifstream in(filePath, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

bool containsBytes(const std::vector<uint8_t>& hay, const std::vector<uint8_t>& needle)
{
    if (needle.empty() || needle.size() > hay.size()) {
        return false;
    }
    return std::search(hay.begin(), hay.end(), needle.begin(), needle.end()) != hay.end();
}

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
    const auto fid = u.sources.addFile("<conformance_shader>", std::string(code));
    const auto tokens = Stria::lexFile(fid, u.sources, u.strings, u.diags);
    u.root = Stria::parseFile(tokens, u.sources, u.strings, u.ast, u.diags);
    if (!u.diags.hasErrors()) {
        u.sema = Stria::checkModule(u.ast, u.root, u.strings, u.diags);
    }
    return u;
}

bool spirvHasOpcode(const std::vector<uint32_t>& words, uint16_t opcode)
{
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t wc = words[pos] >> 16U;
        const uint16_t op = static_cast<uint16_t>(words[pos] & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            break;
        }
        if (op == opcode) {
            return true;
        }
        pos += wc;
    }
    return false;
}

bool spirvHasGlslExtInst(const std::vector<uint32_t>& words, uint32_t glslOp)
{
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t wc = words[pos] >> 16U;
        const uint16_t op = static_cast<uint16_t>(words[pos] & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            break;
        }
        if (op == 12U && wc >= 5U && words[pos + 4U] == glslOp) {
            return true;
        }
        pos += wc;
    }
    return false;
}

bool spirvHasDecoration(const std::vector<uint32_t>& words, uint32_t dec)
{
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t wc = words[pos] >> 16U;
        const uint16_t op = static_cast<uint16_t>(words[pos] & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            break;
        }
        if (op == 71U && wc >= 3U && words[pos + 2U] == dec) {
            return true;
        }
        pos += wc;
    }
    return false;
}

bool spirvHasCapability(const std::vector<uint32_t>& words, uint32_t cap)
{
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t wc = words[pos] >> 16U;
        const uint16_t op = static_cast<uint16_t>(words[pos] & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            break;
        }
        if (op == 17U && wc >= 2U && words[pos + 1U] == cap) {
            return true;
        }
        pos += wc;
    }
    return false;
}

void validateSpirvWords(const std::vector<uint32_t>& words, uint32_t expectedVersion, const std::string& label)
{
    ASSERT_GE(words.size(), 5U) << label;
    EXPECT_EQ(words[0], 0x07230203U) << label;
    EXPECT_EQ(words[1], expectedVersion) << label;
    EXPECT_GT(words[3], 1U) << label;
    EXPECT_EQ(words[4], 0U) << label;

    if (!StriaTest::hasExecutableInPath("spirv-val")) {
        return;
    }
    const auto tmpDir = makeUniqueTempDir("stria_conf_spv");
    ASSERT_FALSE(tmpDir.empty());
    const TempDirGuard guard(tmpDir);
    const auto spvPath = tmpDir / "shader.spv";
    {
        std::ofstream out(spvPath, std::ios::binary);
        out.write(reinterpret_cast<const char*>(words.data()),
                  static_cast<std::streamsize>(words.size() * sizeof(uint32_t)));
        ASSERT_TRUE(out.good());
    }
    const auto valRes = runCommand({"spirv-val", "--target-env", "vulkan1.2", spvPath.string()});
    if (valRes.exitCode != 0 && StriaTest::hasExecutableInPath("spirv-dis")) {
        const auto disRes = runCommand({"spirv-dis", spvPath.string()});
        ADD_FAILURE() << "spirv-val failed for " << label << "\nstderr:\n"
                      << valRes.stderrText << "\ndisassembly:\n"
                      << disRes.stdoutText;
    } else {
        EXPECT_EQ(valRes.exitCode, 0) << label << "\nstderr:\n" << valRes.stderrText;
    }
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
bool compileStrictC11(const std::filesystem::path& cPath, const std::string& cc, const std::filesystem::path& outBin,
                      std::string& errOut)
{
    std::vector<std::string> args = {
        cc,
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Wpedantic",
        "-Werror",
        StriaSelfHost::kSanitizerAwareOptFlag,
        cPath.string(),
        "-o",
        outBin.string(),
        "-lm",
        "-pthread",
    };
    StriaSelfHost::addActiveSanitizerFlags(args);
    const ProcResult r = runCommand(args);
    if (r.exitCode != 0 || !r.stderrText.empty()) {
        errOut = "cc=" + cc + " exit=" + std::to_string(r.exitCode) + " stderr=" + r.stderrText;
        return false;
    }
    return true;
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
        out[name] = std::move(words);
    }
    return out;
}
#endif

constexpr const char* kFullGraphicsShaderSource = R"STRIA(
module gfx_conformance

import std/io as io

@flat @layout(std140)
struct UniformData {
    tint: f32x4,
    normal_dir: f32x3,
    eta: f32,
}

@flat @layout(std430)
struct PushData {
    alpha_cutoff: f32,
    lod: i32,
}

@flat
struct VertOut {
    @builtin(position) pos: f32x4,
    @location(0) @interp(noperspective) uv: f32x2,
    @location(1) @interp(centroid) world_n: f32x3,
    @location(2) @interp(sample) sample_w: f32,
    @location(3) @interp(flat) mat_id: i32,
}

fn remap_unit(x: f32) -> f32 {
    static_assert(1u32 + 1u32 == 2u32)
    gpu.clamp(gpu.radians(gpu.degrees(x)), -1.0f32, 1.0f32)
}

fn shade_helper(v: f32x3, n: f32x3, eta: f32) -> f32x3 {
    let vn = gpu.normalize(v)
    let nn = gpu.normalize(n)
    let r = gpu.reflect(vn, nn)
    let rf = gpu.refract(vn, nn, eta)
    let ff = gpu.face_forward(nn, vn, r)
    let cr = gpu.cross(ff, rf)
    let d = gpu.distance(r, cr)
    let s = gpu.step(0.25f32, cr)
    let w = remap_unit(d)
    f32x3.new(s.x + w, s.y + gpu.inverse_sqrt(gpu.max(d, 1.0f32)), s.z)
}

@vertex(fp = .exact)
fn vs_main(
    @location(0) pos: f32x3,
    @location(1) uv: f32x2,
    @builtin(vertex_index) vid: i32,
    @binding(set = 0, binding = 0) ubo: Uniform[UniformData],
) -> VertOut {
    let u = Uniform.get(ubo)
    let h = shade_helper(pos, u.normal_dir, u.eta)
    let clamped_vid = gpu.clamp(vid, 0i32, 64i32)
    let abs_vid = gpu.abs(clamped_vid)
    let sign_vid = gpu.sign(abs_vid)
    let clamped_u = gpu.clamp(u32.trunc(abs_vid), 0u32, 16u32)
    let lit_clamp: u32 = gpu.clamp(5, 0, 10)
    let lit_min: u32 = gpu.min(1, 2)
    let lit_abs: i32 = gpu.abs(-5)
    let w = f32.from(clamped_u +% lit_clamp +% lit_min) * 0.01f32 + f32.from(sign_vid +% lit_abs)
    VertOut.{
        pos: f32x4.new(h.x, h.y, h.z, 1.0f32),
        uv: uv,
        world_n: h,
        sample_w: w,
        mat_id: clamped_vid,
    }
}

@fragment(fp = .exact)
fn fs_main(
    @location(0) @interp(noperspective) uv: f32x2,
    @location(1) @interp(centroid) world_n: f32x3,
    @location(2) @interp(sample) sample_w: f32,
    @location(3) @interp(flat) mat_id: i32,
    push: PushData,
    @binding(set = 0, binding = 1) tex2d: Sampler2D,
    @binding(set = 0, binding = 2) texarr: Sampler2DArray,
) -> f32x4 {
    let dx = gpu.dpdx(uv)
    let dy = gpu.dpdy(uv)
    let fw = gpu.fwidth(sample_w)
    let sz_arr = Sampler2DArray.size(texarr, push.lod)
    let f2d = Sampler2D.texel_fetch(tex2d, i32x2.new(mat_id, 0i32), push.lod)
    let farr = Sampler2DArray.texel_fetch(texarr, i32x3.new(0i32, 0i32, gpu.clamp(mat_id, 0i32, sz_arr.z -% 1i32)), push.lod)
    let base_c: f32x4 = if f2d.w < push.alpha_cutoff {
        gpu.discard()
    } else {
        f2d + farr
    }
    let m0 = gpu.tan(gpu.atan(gpu.asin(gpu.clamp(dx.x, -0.5f32, 0.5f32))))
    let m1 = gpu.acos(gpu.clamp(dy.y, -0.5f32, 0.5f32))
    let m2 = gpu.log2(gpu.exp2(gpu.log(gpu.max(fw + 1.0f32, 1.0f32))))
    let m3 = gpu.round(world_n.x) + gpu.trunc(world_n.y) + gpu.sign(world_n.z)
    let svec = gpu.step(f32x2.new(0.1f32, 0.2f32), uv)
    let lo = gpu.min(m0, m1)
    let hi = gpu.max(m2, m3)
    f32x4.new(base_c.x + lo, base_c.y + hi, base_c.z + svec.x, base_c.w + svec.y)
}

fn dump_words(name: Str, spv: view [u32]) {
    io.println("BEGIN")
    io.println(name)
    io.println(Slice.len(spv))
    for i in 0usize..Slice.len(spv) {
        io.println(spv[i])
    }
    io.println("END")
}

fn main() {
    dump_words("vs_main", Shader.spirv(vs_main))
    dump_words("fs_main", Shader.spirv(fs_main))
}
)STRIA";

} // namespace EmbedSpirvConformanceDetail

TEST(EmbedSpirvConformanceTest, BootstrapIncrementalCheckInvalidatesOnEmbeddedAssetEdit)
{
    using namespace EmbedSpirvConformanceDetail;
    const auto tmpDir = makeUniqueTempDir("stria_inc_embed");
    ASSERT_FALSE(tmpDir.empty());
    const TempDirGuard guard(tmpDir);

    ASSERT_TRUE(writeTextFile(tmpDir / "stria.toml", "[package]\nname = \"inc_embed\"\nentry = \"src/main.stria\"\n"));
    ASSERT_TRUE(writeTextFile(tmpDir / "assets" / "msg.txt", "valid utf8\n"));
    ASSERT_TRUE(writeTextFile(tmpDir / "src" / "main.stria",
                              "module main\n"
                              "const MSG: Str = @embed_str(\"assets/msg.txt\")\n"
                              "fn main() { assert(Slice.len(MSG) > 0usize) }\n"));

    ScopedSetEnv stdGuard("STRIA_STD_DIR", stdDirStr());
    ScopedUnsetEnv unsetNoCache("STRIA_NO_CACHE");

    const ProcResult r1 = runCommand({STRIA_BIN_PATH, "check", "--incremental", tmpDir.string()});
    ASSERT_EQ(r1.exitCode, 0) << r1.stderrText;
    EXPECT_TRUE(r1.stderrText.empty()) << r1.stderrText;
    EXPECT_NE(r1.stdoutText.find("0 cached, 1 checked"), std::string::npos) << r1.stdoutText;

    const ProcResult r2 = runCommand({STRIA_BIN_PATH, "check", "--incremental", tmpDir.string()});
    ASSERT_EQ(r2.exitCode, 0) << r2.stderrText;
    EXPECT_TRUE(r2.stderrText.empty()) << r2.stderrText;
    EXPECT_NE(r2.stdoutText.find("1 cached, 0 checked"), std::string::npos) << r2.stdoutText;

    // Overwrite the embedded file with invalid UTF-8 so incremental check invalidates and reports an error.
    ASSERT_TRUE(writeBinaryFile(tmpDir / "assets" / "msg.txt", {0xFFU, 0xFEU, 0x80U}));
    const ProcResult r3 = runCommand({STRIA_BIN_PATH, "check", "--incremental", tmpDir.string()});
    EXPECT_NE(r3.exitCode, 0) << "incremental check failed to invalidate after editing embedded asset";
    EXPECT_NE(r3.stderrText.find("E_SEMA_EMBED_UTF8"), std::string::npos) << r3.stderrText;

    // Restore valid UTF-8 and confirm that incremental check re-runs cleanly.
    ASSERT_TRUE(writeTextFile(tmpDir / "assets" / "msg.txt", "restored\n"));
    const ProcResult r4 = runCommand({STRIA_BIN_PATH, "check", "--incremental", tmpDir.string()});
    EXPECT_EQ(r4.exitCode, 0) << r4.stderrText;
    EXPECT_TRUE(r4.stderrText.empty()) << r4.stderrText;
    EXPECT_NE(r4.stdoutText.find("0 cached, 1 checked"), std::string::npos) << r4.stdoutText;
}

TEST(EmbedSpirvConformanceTest, InactiveTargetImplMethodEmbedAndSymlinkDepfile)
{
    using namespace EmbedSpirvConformanceDetail;
    const auto tmpDir = makeUniqueTempDir("stria_embed_symlink");
    ASSERT_FALSE(tmpDir.empty());
    const TempDirGuard guard(tmpDir);

    ASSERT_TRUE(writeTextFile(tmpDir / "stria.toml", "[package]\nname = \"sym_embed\"\nentry = \"src/main.stria\"\n"));
    ASSERT_TRUE(writeBinaryFile(tmpDir / "assets" / "real.bin", {0x11U, 0x22U, 0x33U, 0x44U}));

    std::error_code symEc;
    std::filesystem::create_symlink("real.bin", tmpDir / "assets" / "link.bin", symEc);
    ASSERT_FALSE(symEc) << symEc.message();

    ASSERT_TRUE(writeTextFile(tmpDir / "src" / "main.stria",
                              "module main\n"
                              "struct Holder { x: u32 }\n"
                              "impl Holder {\n"
                              "    @target(os = .Wasi)\n"
                              "    fn wasi_only() -> view [u8] {\n"
                              "        @embed_bytes(\"assets/does_not_exist_on_host.bin\")\n"
                              "    }\n"
                              "    fn host_data() -> view [u8] {\n"
                              "        @embed_bytes(\"assets/link.bin\")\n"
                              "    }\n"
                              "}\n"
                              "fn main() {\n"
                              "    let b = Holder.host_data()\n"
                              "    assert(Slice.len(b) == 4usize)\n"
                              "    assert(b[0usize] == 0x11u8)\n"
                              "}\n"));

    ScopedSetEnv stdGuard("STRIA_STD_DIR", stdDirStr());
    ScopedUnsetEnv unsetNoCache("STRIA_NO_CACHE");

    const auto depPath = tmpDir / "out.d";
    const auto cPath = tmpDir / "out.c";
    const ProcResult r1 =
        runCommand({STRIA_BIN_PATH, "emit-c", tmpDir.string(), "-o", cPath.string(), "--depfile", depPath.string()});
    ASSERT_EQ(r1.exitCode, 0) << r1.stderrText;
    EXPECT_TRUE(r1.stderrText.empty()) << r1.stderrText;

    const std::string depText = readTextFile(depPath);
    EXPECT_NE(depText.find("assets/link.bin"), std::string::npos) << depText;
    EXPECT_NE(depText.find("assets/real.bin"), std::string::npos) << depText;
    EXPECT_EQ(depText.find("does_not_exist_on_host.bin"), std::string::npos) << depText;

    // Verify BuildCache computes a valid cache key despite inactive @target impl method referencing a missing file.
    Stria::SourceManager sm;
    Stria::StringPool strings;
    Stria::AstPool ast;
    Stria::DiagSink diags;
    Stria::Program prog;
    ASSERT_TRUE(Stria::loadProgram(tmpDir, sm, strings, ast, diags, prog));
    ASSERT_FALSE(diags.hasErrors());
    Stria::BuildCacheRequest req;
    req.command = "check";
    req.backend = "native";
    const auto keyRes = Stria::computeBuildCacheKey(prog, ast, sm, strings, req, false);
    EXPECT_TRUE(keyRes.has_value());
}

TEST(EmbedSpirvConformanceTest, EmbedConstFoldingLenIndexAndBoundsRejection)
{
    using namespace EmbedSpirvConformanceDetail;
    const auto tmpDir = makeUniqueTempDir("stria_embed_const");
    ASSERT_FALSE(tmpDir.empty());
    const TempDirGuard guard(tmpDir);

    ASSERT_TRUE(
        writeTextFile(tmpDir / "stria.toml", "[package]\nname = \"embed_const\"\nentry = \"src/main.stria\"\n"));
    ASSERT_TRUE(writeBinaryFile(tmpDir / "assets" / "hdr.bin", {0x7FU, 0x45U, 0x4CU, 0x46U}));
    ASSERT_TRUE(writeBinaryFile(tmpDir / "assets" / "small.bin", {0x03U, 0x05U}));
    ASSERT_TRUE(writeTextFile(tmpDir / "assets" / "msg.txt", "Hi!"));

    ASSERT_TRUE(writeTextFile(tmpDir / "src" / "main.stria",
                              "module main\n"
                              "const HDR: view [u8] = @embed_bytes(\"assets/hdr.bin\")\n"
                              "const MSG: Str = @embed_str(\"assets/msg.txt\")\n"
                              "const HDR_LEN: usize = Slice.len(HDR)\n"
                              "const MSG_LEN: usize = Slice.len(MSG)\n"
                              "const DIRECT_LEN: usize = Slice.len(@embed_bytes(\"assets/hdr.bin\"))\n"
                              "const B0: u8 = HDR[0usize]\n"
                              "const B3: u8 = @embed_bytes(\"assets/hdr.bin\")[3usize]\n"
                              "const M1: u8 = MSG[1usize]\n"
                              "struct FixedHdr {\n"
                              "    data: [u8; HDR_LEN],\n"
                              "    direct_len: [u8; Slice.len(@embed_bytes(\"assets/hdr.bin\"))],\n"
                              "    direct_idx: [u8; @embed_bytes(\"assets/small.bin\")[0usize]],\n"
                              "}\n"
                              "fn make_hdr() -> [u8; HDR_LEN] {\n"
                              "    [B0, 1u8, 2u8, B3]\n"
                              "}\n"
                              "static_assert(HDR_LEN == 4usize)\n"
                              "static_assert(DIRECT_LEN == 4usize)\n"
                              "static_assert(MSG_LEN == 3usize)\n"
                              "static_assert(B0 == 0x7Fu8)\n"
                              "static_assert(B3 == 0x46u8)\n"
                              "static_assert(M1 == 0x69u8)\n"
                              "static_assert(@embed_str(\"assets/msg.txt\")[2usize] == 0x21u8)\n"
                              "fn main() {\n"
                              "    let fh = FixedHdr.{\n"
                              "        data: make_hdr(),\n"
                              "        direct_len: [B0, 1u8, 2u8, B3],\n"
                              "        direct_idx: [1u8, 2u8, 3u8],\n"
                              "    }\n"
                              "    assert(fh.data[0usize] == 0x7Fu8)\n"
                              "    assert(fh.direct_len[3usize] == 0x46u8)\n"
                              "    assert(fh.direct_idx[2usize] == 3u8)\n"
                              "}\n"));

    ScopedSetEnv stdGuard("STRIA_STD_DIR", stdDirStr());
    const ProcResult okRes = runCommand({STRIA_BIN_PATH, "check", tmpDir.string()});
    ASSERT_EQ(okRes.exitCode, 0) << okRes.stderrText;
    EXPECT_TRUE(okRes.stderrText.empty()) << okRes.stderrText;

    // Out-of-bounds constant index must fail at compile time.
    const auto badDir = tmpDir / "bad";
    ASSERT_TRUE(writeTextFile(badDir / "stria.toml", "[package]\nname = \"bad_oob\"\nentry = \"src/main.stria\"\n"));
    ASSERT_TRUE(writeBinaryFile(badDir / "assets" / "hdr.bin", {0x7FU, 0x45U, 0x4CU, 0x46U}));
    ASSERT_TRUE(writeTextFile(badDir / "src" / "main.stria",
                              "module main\n"
                              "const OOB: u8 = @embed_bytes(\"assets/hdr.bin\")[4usize]\n"
                              "fn main() { let _ = OOB }\n"));
    const ProcResult badRes = runCommand({STRIA_BIN_PATH, "check", badDir.string()});
    EXPECT_NE(badRes.exitCode, 0);
    EXPECT_NE(badRes.stderrText.find("E_SEMA_INDEX_OUT_OF_BOUNDS"), std::string::npos) << badRes.stderrText;
}

TEST(EmbedSpirvConformanceTest, Wasm32EmbedBytesAndStrEmit)
{
    using namespace EmbedSpirvConformanceDetail;
    const auto tmpDir = makeUniqueTempDir("stria_wasm_embed");
    ASSERT_FALSE(tmpDir.empty());
    const TempDirGuard guard(tmpDir);

    ASSERT_TRUE(writeTextFile(tmpDir / "stria.toml", "[package]\nname = \"wasm_embed\"\nentry = \"src/main.stria\"\n"));
    ASSERT_TRUE(writeBinaryFile(tmpDir / "assets" / "blob.bin", {0xDEU, 0xADU, 0xBEU, 0xEFU}));
    ASSERT_TRUE(writeTextFile(tmpDir / "assets" / "hello.txt", "WASM_EMBED_OK"));
    ASSERT_TRUE(writeTextFile(tmpDir / "src" / "assets_mod.stria",
                              "module assets_mod\n"
                              "pub const BLOB: view [u8] = @embed_bytes(\"assets/blob.bin\")\n"));
    ASSERT_TRUE(writeTextFile(tmpDir / "src" / "main.stria",
                              "module main\n"
                              "import assets_mod as am\n"
                              "const LOCAL_BLOB: view [u8] = @embed_bytes(\"assets/blob.bin\")\n"
                              "fn inspect(data: view [u8]) -> usize {\n"
                              "    Slice.len(data)\n"
                              "}\n"
                              "fn main() -> i32 {\n"
                              "    let s = @embed_str(\"assets/hello.txt\")\n"
                              "    let b = @embed_bytes(\"assets/blob.bin\")\n"
                              "    let n0 = inspect(am.BLOB)\n"
                              "    let n1 = inspect(LOCAL_BLOB)\n"
                              "    let _ = s\n"
                              "    let _ = b\n"
                              "    if (n0 == 4usize) and (n1 == 4usize) { 0i32 } else { 1i32 }\n"
                              "}\n"));

    Stria::SourceManager sm;
    Stria::StringPool strings;
    Stria::AstPool ast;
    Stria::DiagSink diags;
    Stria::Program prog;
    ASSERT_TRUE(Stria::loadProgram(tmpDir / "src" / "main.stria", sm, strings, ast, diags, prog));
    ASSERT_FALSE(diags.hasErrors());
    const Stria::SemaResult sema = Stria::checkProgram(ast, prog, strings, diags);
    ASSERT_FALSE(diags.hasErrors());

    const auto wasmRes = Stria::emitProgramWasm32(ast, strings, sema, diags);
    ASSERT_TRUE(wasmRes.has_value()) << wasmRes.error();
    ASSERT_GE(wasmRes->size(), 8U);
    EXPECT_EQ((*wasmRes)[0], 0x00U);
    EXPECT_EQ((*wasmRes)[1], 0x61U);
    EXPECT_EQ((*wasmRes)[2], 0x73U);
    EXPECT_EQ((*wasmRes)[3], 0x6DU);
    EXPECT_TRUE(containsBytes(*wasmRes, {0xDEU, 0xADU, 0xBEU, 0xEFU}));
    const std::string tag = "WASM_EMBED_OK";
    EXPECT_TRUE(containsBytes(*wasmRes, std::vector<uint8_t>(tag.begin(), tag.end())));
}

TEST(EmbedSpirvConformanceTest, Vulkan12GraphicsShadersHelpersDerivativesTexturesInterpAndMath)
{
    using namespace EmbedSpirvConformanceDetail;
    const auto tmpDir = makeUniqueTempDir("stria_v12_gfx");
    ASSERT_FALSE(tmpDir.empty());
    const TempDirGuard guard(tmpDir);
    ScopedSetEnv stdGuard("STRIA_STD_DIR", stdDirStr());
    const auto srcPath = tmpDir / "gfx.stria";
    ASSERT_TRUE(writeTextFile(srcPath, kFullGraphicsShaderSource));

    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::AstPool ast;
    Stria::DiagSink diags;
    Stria::Program prog;
    ASSERT_TRUE(Stria::loadProgram(srcPath, sources, strings, ast, diags, prog));
    ASSERT_FALSE(diags.hasErrors());
    const Stria::SemaResult sema = Stria::checkProgram(ast, prog, strings, diags);
    ASSERT_FALSE(diags.hasErrors()) << [&]() {
        std::string s;
        for (const auto& d : diags.diagnostics()) {
            s += d.code + ": " + d.message + "\n";
        }
        return s;
    }();

    const Stria::RvsdgModule mod = Stria::buildAndOptimizeRvsdg(ast, strings, sema);
    bool checkedVs = false;
    bool checkedFs = false;
    for (uint32_t fi = 0; fi < mod.functions.size(); ++fi) {
        const auto& rf = mod.functions[fi];
        if (!rf.isKernel) {
            continue;
        }
        const std::string_view fname = strings.view(sema.fns[rf.fnIdx].name);
        const Stria::SpirvEmitResult spv = Stria::emitKernelSpirv(mod, fi, sema, strings);
        ASSERT_TRUE(spv.ok) << fname << ": " << spv.error;
        validateSpirvWords(spv.words, 0x00010500U, std::string("bootstrap:") + std::string(fname));

        if (fname == "vs_main") {
            checkedVs = true;
            EXPECT_TRUE(spirvHasOpcode(spv.words, 57U)); // OpFunctionCall
            EXPECT_TRUE(spirvHasDecoration(spv.words, 13U)); // NoPerspective
            EXPECT_TRUE(spirvHasDecoration(spv.words, 14U)); // Flat
            EXPECT_TRUE(spirvHasDecoration(spv.words, 16U)); // Centroid
            EXPECT_TRUE(spirvHasDecoration(spv.words, 17U)); // Sample
            EXPECT_TRUE(spirvHasCapability(spv.words, 35U)); // SampleRateShading
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 45U)); // SClamp
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 44U)); // UClamp
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 68U)); // Cross
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 71U)); // Reflect
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 72U)); // Refract
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 70U)); // FaceForward
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 67U)); // Distance
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 48U)); // Step
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 11U)); // Radians
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 12U)); // Degrees
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 32U)); // InverseSqrt
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 7U)); // SSign
        } else if (fname == "fs_main") {
            checkedFs = true;
            EXPECT_TRUE(spirvHasOpcode(spv.words, 207U)); // OpDPdx
            EXPECT_TRUE(spirvHasOpcode(spv.words, 208U)); // OpDPdy
            EXPECT_TRUE(spirvHasOpcode(spv.words, 209U)); // OpFwidth
            EXPECT_TRUE(spirvHasOpcode(spv.words, 95U)); // OpImageFetch
            EXPECT_TRUE(spirvHasOpcode(spv.words, 103U)); // OpImageQuerySizeLod
            EXPECT_TRUE(spirvHasOpcode(spv.words, 252U)); // OpKill
            EXPECT_TRUE(spirvHasCapability(spv.words, 35U)); // SampleRateShading
            EXPECT_TRUE(spirvHasCapability(spv.words, 50U)); // ImageQuery
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 79U)); // NMin
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 80U)); // NMax
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 15U)); // Tan
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 16U)); // Asin
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 17U)); // Acos
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 18U)); // Atan
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 28U)); // Log
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 29U)); // Exp2
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 30U)); // Log2
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 1U)); // Round
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 3U)); // Trunc
            EXPECT_TRUE(spirvHasGlslExtInst(spv.words, 6U)); // FSign
        }
    }
    EXPECT_TRUE(checkedVs);
    EXPECT_TRUE(checkedFs);
}

TEST(EmbedSpirvConformanceTest, ShaderNegativeRejections)
{
    using namespace EmbedSpirvConformanceDetail;

    // 1. Reject direct recursive shader helpers.
    {
        const auto u = checkShaderSource(R"STRIA(
module bad_rec
@flat struct VOut { @builtin(position) pos: f32x4 }
fn rec(x: f32) -> f32 {
    if x > 0.0f32 { rec(x - 1.0f32) } else { 0.0f32 }
}
@vertex
fn vs(@location(0) p: f32x3) -> VOut {
    VOut.{ pos: f32x4.new(rec(p.x), p.y, p.z, 1.0f32) }
}
)STRIA");
        EXPECT_TRUE(u.diags.hasErrors());
        EXPECT_TRUE(u.hasCode("E_SEMA_KERNEL_RECURSION"));
    }

    // 2. Reject mutually recursive shader helpers.
    {
        const auto u = checkShaderSource(R"STRIA(
module bad_mrec
fn fa(x: f32) -> f32 { if x > 0.0f32 { fb(x - 1.0f32) } else { 0.0f32 } }
fn fb(x: f32) -> f32 { fa(x) }
@fragment
fn fs(@location(0) x: f32) -> f32x4 {
    let v = fa(x)
    f32x4.new(v, v, v, 1.0f32)
}
)STRIA");
        EXPECT_TRUE(u.diags.hasErrors());
        EXPECT_TRUE(u.hasCode("E_SEMA_KERNEL_RECURSION"));
    }

    // 3. Reject shader helpers that require capabilities.
    {
        const auto u = checkShaderSource(R"STRIA(
module bad_cap
cap Dummy {}
@flat struct VOut { @builtin(position) pos: f32x4 }
fn h(x: f32) -> f32 needs Dummy { x }
@vertex
fn vs(@location(0) p: f32x3) -> VOut {
    VOut.{ pos: f32x4.new(h(p.x), p.y, p.z, 1.0f32) }
}
)STRIA");
        EXPECT_TRUE(u.diags.hasErrors());
        EXPECT_TRUE(u.hasCode("E_SEMA_KERNEL_CAP"));
    }

    // 4. Reject gpu.dpdx in @vertex and gpu.dpdy in @compute.
    {
        const auto uv = checkShaderSource(R"STRIA(
module bad_v_deriv
@flat struct VOut { @builtin(position) pos: f32x4 }
@vertex
fn vs(@location(0) p: f32x3) -> VOut {
    let d = gpu.dpdx(p.x)
    VOut.{ pos: f32x4.new(d, p.y, p.z, 1.0f32) }
}
)STRIA");
        EXPECT_TRUE(uv.diags.hasErrors());
        EXPECT_TRUE(uv.hasCode("E_SEMA_GPU_STAGE"));

        const auto uk = checkShaderSource(R"STRIA(
module bad_k_deriv
@compute(wg = (4, 1, 1), fp = .exact)
fn ks(gid: u32, dst: view mut [f32]) {
    if gid < Slice.len(dst) {
        dst[gid] = gpu.dpdy(f32.from(gid))
    }
}
)STRIA");
        EXPECT_TRUE(uk.diags.hasErrors());
        EXPECT_TRUE(uk.hasCode("E_SEMA_GPU_STAGE"));
    }

    // 5. Require f32x3 operands for gpu.cross.
    {
        const auto u = checkShaderSource(R"STRIA(
module bad_cross
@fragment
fn fs(@location(0) a: f32x4, @location(1) b: f32x4) -> f32x4 {
    gpu.cross(a, b)
}
)STRIA");
        EXPECT_TRUE(u.diags.hasErrors());
        EXPECT_TRUE(u.hasCode("E_SEMA_TYPE_MISMATCH"));
    }

    // 6. Reject @interp on @vertex inputs, @fragment outputs, and conflicting @interp qualifiers.
    {
        const auto u1 = checkShaderSource(R"STRIA(
module bad_vi
@flat struct VOut { @builtin(position) pos: f32x4 }
@vertex
fn vs(@location(0) @interp(flat) p: f32x3) -> VOut {
    VOut.{ pos: f32x4.new(p.x, p.y, p.z, 1.0f32) }
}
)STRIA");
        EXPECT_TRUE(u1.diags.hasErrors());
        EXPECT_TRUE(u1.hasCode("E_SEMA_SHADER_ATTR"));

        const auto u2 = checkShaderSource(R"STRIA(
module bad_fo
@flat struct FOut { @location(0) @interp(centroid) col: f32x4 }
@fragment
fn fs(@location(0) uv: f32x2) -> FOut {
    FOut.{ col: f32x4.new(uv.x, uv.y, 0.0f32, 1.0f32) }
}
)STRIA");
        EXPECT_TRUE(u2.diags.hasErrors());
        EXPECT_TRUE(u2.hasCode("E_SEMA_SHADER_ATTR"));

        const auto u3 = checkShaderSource(R"STRIA(
module bad_combo
@fragment
fn fs(@location(0) @interp(flat, centroid) uv: f32x2) -> f32x4 {
    f32x4.new(uv.x, uv.y, 0.0f32, 1.0f32)
}
)STRIA");
        EXPECT_TRUE(u3.diags.hasErrors());
        EXPECT_TRUE(u3.hasCode("E_SEMA_SHADER_ATTR"));
    }

    // 7. Reject unit parameters, structs with unit fields, and checked integer division in shader helpers.
    {
        const auto uUnit = checkShaderSource(R"STRIA(
module bad_unit_param
@flat struct VOut { @builtin(position) pos: f32x4 }
fn h(u: ()) -> f32 { 1.0f32 }
@vertex
fn vs(@location(0) p: f32x3) -> VOut {
    VOut.{ pos: f32x4.new(h(()), p.y, p.z, 1.0f32) }
}
)STRIA");
        EXPECT_TRUE(uUnit.diags.hasErrors());
        EXPECT_TRUE(uUnit.hasCode("E_SEMA_KERNEL_ILLEGAL_TYPE"));

        const auto uBadStruct = checkShaderSource(R"STRIA(
module bad_struct_unit
@flat struct Bad { u: () }
@flat struct VOut { @builtin(position) pos: f32x4 }
fn h(b: Bad) -> f32 { 1.0f32 }
@vertex
fn vs(@location(0) p: f32x3) -> VOut {
    VOut.{ pos: f32x4.new(h(Bad.{ u: () }), p.y, p.z, 1.0f32) }
}
)STRIA");
        EXPECT_TRUE(uBadStruct.diags.hasErrors());
        EXPECT_TRUE(uBadStruct.hasCode("E_SEMA_KERNEL_ILLEGAL_TYPE"));

        const auto uDiv = checkShaderSource(R"STRIA(
module bad_helper_div
@flat struct VOut { @builtin(position) pos: f32x4 }
fn h(a: i32, b: i32) -> i32 { a / b }
@vertex
fn vs(@location(0) p: f32x3, @builtin(vertex_index) vid: i32) -> VOut {
    let q = h(vid, 2i32)
    VOut.{ pos: f32x4.new(f32.from(q), p.y, p.z, 1.0f32) }
}
)STRIA");
        EXPECT_TRUE(uDiv.diags.hasErrors());
        EXPECT_TRUE(uDiv.hasCode("E_SEMA_KERNEL_UNSUPPORTED"));

        const auto uRem = checkShaderSource(R"STRIA(
module bad_helper_rem
@flat struct VOut { @builtin(position) pos: f32x4 }
fn h(a: i32, b: i32) -> i32 { a % b }
@vertex
fn vs(@location(0) p: f32x3, @builtin(vertex_index) vid: i32) -> VOut {
    let q = h(vid, 2i32)
    VOut.{ pos: f32x4.new(f32.from(q), p.y, p.z, 1.0f32) }
}
)STRIA");
        EXPECT_TRUE(uRem.diags.hasErrors());
        EXPECT_TRUE(uRem.hasCode("E_SEMA_KERNEL_UNSUPPORTED"));
    }
}

TEST(EmbedSpirvConformanceTest, BootstrapAarch64ShaderSpirvEmit)
{
    using namespace EmbedSpirvConformanceDetail;
    const CheckedShaderUnit u = checkShaderSource(R"STRIA(
module a64_spv
@flat struct VOut { @builtin(position) pos: f32x4 }
fn shared_offset(x: i32) -> i32 {
    x +% 7i32
}
fn scale_v(p: f32x3) -> f32x3 {
    gpu.normalize(p)
}
@vertex(fp = .exact)
fn vs(@location(0) p: f32x3, @builtin(vertex_index) vid: i32) -> VOut {
    let n = if vid == 0i32 { scale_v(p) } else { p }
    let off = shared_offset(vid)
    VOut.{ pos: f32x4.new(n.x + f32.from(off), n.y, n.z, 1.0f32) }
}
fn main() {
    let spv = Shader.spirv(vs)
    assert(Slice.len(spv) >= 20usize)
    assert(spv[0usize] == 0x07230203u32)
    let mode = 1i32
    let v = if mode == 1i32 { shared_offset(5i32) } else { 0i32 }
    assert(v == 12i32)
}
)STRIA");
    ASSERT_FALSE(u.diags.hasErrors());

    Stria::DiagSink emitDiags;
    const auto elf = Stria::emitProgramAarch64Elf64(u.ast, u.strings, u.sema, emitDiags);
    ASSERT_TRUE(elf.has_value()) << elf.error();
    ASSERT_GE(elf->size(), 64U);
    EXPECT_EQ((*elf)[0], 0x7FU);
    EXPECT_EQ((*elf)[1], 'E');
    EXPECT_EQ((*elf)[2], 'L');
    EXPECT_EQ((*elf)[3], 'F');
    // Verify the little-endian SPIR-V magic word (0x07230203) in .rodata.
    EXPECT_TRUE(containsBytes(*elf, {0x03U, 0x02U, 0x23U, 0x07U}));
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

TEST(EmbedSpirvConformanceTest, DualCompilerSpirvByteParityAndC11DispatchCpu)
{
    using namespace EmbedSpirvConformanceDetail;
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = makeUniqueTempDir("stria_dual_spv");
    ASSERT_FALSE(tmpDir.empty());
    const TempDirGuard guard(tmpDir);
    ScopedSetEnv stdGuard("STRIA_STD_DIR", stdDirStr());

    // 1. Verify graphics shader SPIR-V byte parity between bootstrap and self-hosted compilers.
    const auto gfxSrc = tmpDir / "gfx.stria";
    ASSERT_TRUE(writeTextFile(gfxSrc, kFullGraphicsShaderSource));

    const auto bootC = tmpDir / "boot_gfx.c";
    const auto shC = tmpDir / "sh_gfx.c";
    const ProcResult rBoot = runCommand({STRIA_BIN_PATH, "emit-c", gfxSrc.string(), "-o", bootC.string()});
    ASSERT_EQ(rBoot.exitCode, 0) << rBoot.stderrText;
    EXPECT_TRUE(rBoot.stderrText.empty()) << rBoot.stderrText;

    const ProcResult rSh = runCommand({selfHost->native.string(), "emit-c", gfxSrc.string(), "-o", shC.string()});
    ASSERT_EQ(rSh.exitCode, 0) << rSh.stderrText;
    EXPECT_TRUE(rSh.stderrText.empty()) << rSh.stderrText;

    const std::string cc = compilers[0];
    const std::string ccTag = std::filesystem::path(cc).filename().string();
    const auto bootBin = tmpDir / ("boot_gfx_" + ccTag);
    const auto shBin = tmpDir / ("sh_gfx_" + ccTag);
    std::string cErr;
    ASSERT_TRUE(compileStrictC11(bootC, cc, bootBin, cErr)) << cErr;
    ASSERT_TRUE(compileStrictC11(shC, cc, shBin, cErr)) << cErr;

    const ProcResult runBoot = runCommand({bootBin.string()});
    ASSERT_EQ(runBoot.exitCode, 0) << runBoot.stderrText;
    EXPECT_TRUE(runBoot.stderrText.empty()) << runBoot.stderrText;

    const ProcResult runSh = runCommand({shBin.string()});
    ASSERT_EQ(runSh.exitCode, 0) << runSh.stderrText;
    EXPECT_TRUE(runSh.stderrText.empty()) << runSh.stderrText;

    const auto wordsBoot = parseDumpedSpirvStdout(runBoot.stdoutText);
    const auto wordsSh = parseDumpedSpirvStdout(runSh.stdoutText);
    ASSERT_EQ(wordsBoot.size(), 2U);
    ASSERT_EQ(wordsSh.size(), 2U);
    ASSERT_TRUE(wordsBoot.contains("vs_main"));
    ASSERT_TRUE(wordsSh.contains("vs_main"));
    ASSERT_TRUE(wordsBoot.contains("fs_main"));
    ASSERT_TRUE(wordsSh.contains("fs_main"));
    EXPECT_EQ(wordsBoot.at("vs_main"), wordsSh.at("vs_main")) << "bootstrap vs self-hosted vs_main SPIR-V mismatch";
    EXPECT_EQ(wordsBoot.at("fs_main"), wordsSh.at("fs_main")) << "bootstrap vs self-hosted fs_main SPIR-V mismatch";
    validateSpirvWords(wordsSh.at("vs_main"), 0x00010500U, "selfhost:vs_main");
    validateSpirvWords(wordsSh.at("fs_main"), 0x00010500U, "selfhost:fs_main");

    // 2. Verify self-hosted shader helper rejections match bootstrap diagnostics.
    const auto badUnitPath = tmpDir / "bad_unit_helper.stria";
    ASSERT_TRUE(writeTextFile(badUnitPath,
                              "module bad_unit_helper\n"
                              "@flat struct VOut { @builtin(position) pos: f32x4 }\n"
                              "fn h(u: ()) -> f32 { 1.0f32 }\n"
                              "@vertex\n"
                              "fn vs(@location(0) p: f32x3) -> VOut {\n"
                              "    VOut.{ pos: f32x4.new(h(()), p.y, p.z, 1.0f32) }\n"
                              "}\n"));
    const ProcResult rBadUnit = runCommand({selfHost->native.string(), "check", badUnitPath.string()});
    EXPECT_NE(rBadUnit.exitCode, 0);
    EXPECT_NE(rBadUnit.stderrText.find("E_SEMA_KERNEL_ILLEGAL_TYPE"), std::string::npos) << rBadUnit.stderrText;

    const auto badStructPath = tmpDir / "bad_struct_helper.stria";
    ASSERT_TRUE(writeTextFile(badStructPath,
                              "module bad_struct_helper\n"
                              "@flat struct Bad { u: () }\n"
                              "@flat struct VOut { @builtin(position) pos: f32x4 }\n"
                              "fn h(b: Bad) -> f32 { 1.0f32 }\n"
                              "@vertex\n"
                              "fn vs(@location(0) p: f32x3) -> VOut {\n"
                              "    VOut.{ pos: f32x4.new(h(Bad.{ u: () }), p.y, p.z, 1.0f32) }\n"
                              "}\n"));
    const ProcResult rBadStruct = runCommand({selfHost->native.string(), "check", badStructPath.string()});
    EXPECT_NE(rBadStruct.exitCode, 0);
    EXPECT_NE(rBadStruct.stderrText.find("E_SEMA_KERNEL_ILLEGAL_TYPE"), std::string::npos) << rBadStruct.stderrText;

    const auto badDivPath = tmpDir / "bad_div_helper.stria";
    ASSERT_TRUE(writeTextFile(badDivPath,
                              "module bad_div_helper\n"
                              "@flat struct VOut { @builtin(position) pos: f32x4 }\n"
                              "fn h(a: i32, b: i32) -> i32 { a / b }\n"
                              "@vertex\n"
                              "fn vs(@location(0) p: f32x3, @builtin(vertex_index) vid: i32) -> VOut {\n"
                              "    VOut.{ pos: f32x4.new(f32.from(h(vid, 2i32)), p.y, p.z, 1.0f32) }\n"
                              "}\n"));
    const ProcResult rBadDiv = runCommand({selfHost->native.string(), "check", badDivPath.string()});
    EXPECT_NE(rBadDiv.exitCode, 0);
    EXPECT_NE(rBadDiv.stderrText.find("E_SEMA_KERNEL_UNSUPPORTED"), std::string::npos) << rBadDiv.stderrText;

    // 3. Verify Shader.dispatch_cpu C11 execution of gpu.* math intrinsics.
    const auto kSrc = tmpDir / "gpu_math_cpu.stria";
    ASSERT_TRUE(writeTextFile(kSrc, R"STRIA(
module gpu_math_cpu

import std/io as io

@compute(wg = (1, 1, 1), fp = .exact)
fn math_kernel(gid: u32, out_f: view mut [f32], out_i: view mut [i32]) {
    if gid == 0u32 {
        out_f[0usize] = gpu.abs(-3.5f32)
        out_f[1usize] = gpu.min(5.0f32, 2.0f32)
        out_f[2usize] = gpu.max(5.0f32, 2.0f32)
        out_f[3usize] = gpu.clamp(7.0f32, 0.0f32, 4.0f32)
        out_f[4usize] = gpu.floor(2.75f32)
        out_f[5usize] = gpu.ceil(2.25f32)
        out_f[6usize] = gpu.round(2.6f32)
        out_f[7usize] = gpu.trunc(-2.9f32)
        out_f[8usize] = gpu.fract(3.25f32)
        out_f[9usize] = gpu.sign(-9.0f32)
        out_f[10usize] = gpu.step(1.0f32, 2.0f32)
        out_f[11usize] = gpu.smoothstep(0.0f32, 2.0f32, 1.0f32)
        out_f[12usize] = gpu.mix(10.0f32, 20.0f32, 0.25f32)
        out_f[13usize] = gpu.fma(2.0f32, 3.0f32, 4.0f32)
        out_f[14usize] = gpu.sqrt(16.0f32)
        out_f[15usize] = gpu.inverse_sqrt(4.0f32)
        out_f[16usize] = gpu.exp2(3.0f32)
        out_f[17usize] = gpu.log2(8.0f32)
        out_f[18usize] = gpu.pow(2.0f32, 5.0f32)
        out_f[19usize] = gpu.radians(180.0f32)
        out_f[20usize] = gpu.degrees(gpu.radians(90.0f32))

        let a = f32x3.new(1.0f32, 0.0f32, 0.0f32)
        let b = f32x3.new(0.0f32, 1.0f32, 0.0f32)
        let c = gpu.cross(a, b)
        out_f[21usize] = c.z
        out_f[22usize] = gpu.dot(f32x3.new(1.0f32, 2.0f32, 3.0f32), f32x3.new(4.0f32, 5.0f32, 6.0f32))
        out_f[23usize] = gpu.length(f32x2.new(3.0f32, 4.0f32))
        out_f[24usize] = gpu.distance(f32x2.new(1.0f32, 1.0f32), f32x2.new(4.0f32, 5.0f32))
        let n = gpu.normalize(f32x2.new(3.0f32, 4.0f32))
        out_f[25usize] = n.x
        let r = gpu.reflect(f32x2.new(1.0f32, -1.0f32), f32x2.new(0.0f32, 1.0f32))
        out_f[26usize] = r.y
        let rf = gpu.refract(f32x2.new(0.0f32, -1.0f32), f32x2.new(0.0f32, 1.0f32), 0.5f32)
        out_f[27usize] = rf.y
        let ff = gpu.face_forward(f32x2.new(0.0f32, 1.0f32), f32x2.new(0.0f32, 1.0f32), f32x2.new(0.0f32, 1.0f32))
        out_f[28usize] = ff.y
        out_f[29usize] = gpu.sin(0.0f32) + gpu.cos(0.0f32) + gpu.tan(0.0f32) + gpu.asin(0.0f32) + gpu.atan(0.0f32) + gpu.atan2(0.0f32, 1.0f32) + gpu.log(gpu.exp(1.0f32)) + gpu.acos(1.0f32)

        out_i[0usize] = gpu.abs(-2147483648i32)
        out_i[1usize] = gpu.clamp(-10i32, -3i32, 5i32)
        out_i[2usize] = gpu.sign(-42i32)
        out_i[3usize] = gpu.min(-5i32, 7i32)
        out_i[4usize] = gpu.max(-5i32, 7i32)
        let iv = gpu.clamp(i32x4.new(-5i32, 2i32, 9i32, 0i32), 0i32, 4i32)
        out_i[5usize] = iv.x +% iv.y +% iv.z +% iv.w
        let uc: u32 = gpu.clamp(5, 0, 10)
        let um: u32 = gpu.min(1, 2)
        let ia: i32 = gpu.abs(-5)
        out_i[6usize] = i32.trunc(uc +% um) +% ia
    }
}

fn near(a: f32, b: f32) -> bool {
    let d = if a > b { a - b } else { b - a }
    d < 0.001f32
}

fn main() {
    var fbuf: [f32; 30] = [
        0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
        0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
        0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32,
    ]
    var ibuf: [i32; 7] = [0i32, 0i32, 0i32, 0i32, 0i32, 0i32, 0i32]
    Shader.dispatch_cpu(math_kernel, (1u32, 1u32, 1u32), Slice.as_mut(inout fbuf), Slice.as_mut(inout ibuf))
    assert(near(fbuf[0usize], 3.5f32))
    assert(near(fbuf[1usize], 2.0f32))
    assert(near(fbuf[2usize], 5.0f32))
    assert(near(fbuf[3usize], 4.0f32))
    assert(near(fbuf[4usize], 2.0f32))
    assert(near(fbuf[5usize], 3.0f32))
    assert(near(fbuf[6usize], 3.0f32))
    assert(near(fbuf[7usize], -2.0f32))
    assert(near(fbuf[8usize], 0.25f32))
    assert(near(fbuf[9usize], -1.0f32))
    assert(near(fbuf[10usize], 1.0f32))
    assert(near(fbuf[11usize], 0.5f32))
    assert(near(fbuf[12usize], 12.5f32))
    assert(near(fbuf[13usize], 10.0f32))
    assert(near(fbuf[14usize], 4.0f32))
    assert(near(fbuf[15usize], 0.5f32))
    assert(near(fbuf[16usize], 8.0f32))
    assert(near(fbuf[17usize], 3.0f32))
    assert(near(fbuf[18usize], 32.0f32))
    assert(near(fbuf[19usize], 3.14159f32))
    assert(near(fbuf[20usize], 90.0f32))
    assert(near(fbuf[21usize], 1.0f32))
    assert(near(fbuf[22usize], 32.0f32))
    assert(near(fbuf[23usize], 5.0f32))
    assert(near(fbuf[24usize], 5.0f32))
    assert(near(fbuf[25usize], 0.6f32))
    assert(near(fbuf[26usize], 1.0f32))
    assert(near(fbuf[27usize], -1.0f32))
    assert(near(fbuf[28usize], -1.0f32))
    assert(near(fbuf[29usize], 2.0f32))

    assert(ibuf[0usize] == 2147483647i32)
    assert(ibuf[1usize] == -3i32)
    assert(ibuf[2usize] == -1i32)
    assert(ibuf[3usize] == -5i32)
    assert(ibuf[4usize] == 7i32)
    assert(ibuf[5usize] == 6i32)
    assert(ibuf[6usize] == 11i32)
    io.println("CPU_GPU_MATH_OK")
}
)STRIA"));

    const auto kBootC = tmpDir / "k_boot.c";
    const auto kShC = tmpDir / "k_sh.c";
    const ProcResult rkBoot = runCommand({STRIA_BIN_PATH, "emit-c", kSrc.string(), "-o", kBootC.string()});
    ASSERT_EQ(rkBoot.exitCode, 0) << rkBoot.stderrText;
    EXPECT_TRUE(rkBoot.stderrText.empty()) << rkBoot.stderrText;

    const ProcResult rkSh = runCommand({selfHost->native.string(), "emit-c", kSrc.string(), "-o", kShC.string()});
    ASSERT_EQ(rkSh.exitCode, 0) << rkSh.stderrText;
    EXPECT_TRUE(rkSh.stderrText.empty()) << rkSh.stderrText;

    const auto kBootBin = tmpDir / ("k_boot_" + ccTag);
    const auto kShBin = tmpDir / ("k_sh_" + ccTag);
    ASSERT_TRUE(compileStrictC11(kBootC, cc, kBootBin, cErr)) << cErr;
    ASSERT_TRUE(compileStrictC11(kShC, cc, kShBin, cErr)) << cErr;

    const ProcResult kRunBoot = runCommand({kBootBin.string()});
    ASSERT_EQ(kRunBoot.exitCode, 0) << kRunBoot.stderrText;
    EXPECT_EQ(kRunBoot.stdoutText, "CPU_GPU_MATH_OK\n");
    EXPECT_TRUE(kRunBoot.stderrText.empty()) << kRunBoot.stderrText;

    const ProcResult kRunSh = runCommand({kShBin.string()});
    ASSERT_EQ(kRunSh.exitCode, 0) << kRunSh.stderrText;
    EXPECT_EQ(kRunSh.stdoutText, "CPU_GPU_MATH_OK\n");
    EXPECT_TRUE(kRunSh.stderrText.empty()) << kRunSh.stderrText;
}

TEST(EmbedSpirvConformanceTest, DualCompilerEmbedParityWasm32AndNativeSpirv)
{
    using namespace EmbedSpirvConformanceDetail;
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = makeUniqueTempDir("stria_dual_embed_native");
    ASSERT_FALSE(tmpDir.empty());
    const TempDirGuard guard(tmpDir);
    ScopedSetEnv stdGuard("STRIA_STD_DIR", stdDirStr());

    // 1. Verify symlink depfile, inactive @target impl methods, and const-folded @embed_* in self-hosted mode.
    const auto pkgDir = tmpDir / "pkg";
    ASSERT_TRUE(writeTextFile(pkgDir / "stria.toml", "[package]\nname = \"dual_pkg\"\nentry = \"src/main.stria\"\n"));
    ASSERT_TRUE(writeBinaryFile(pkgDir / "assets" / "target.bin", {0x7FU, 0x45U, 0x4CU, 0x46U}));
    ASSERT_TRUE(writeBinaryFile(pkgDir / "assets" / "small.bin", {0x03U, 0x05U}));
    ASSERT_TRUE(writeTextFile(pkgDir / "assets" / "note.txt", "OK!"));
    std::error_code symEc;
    std::filesystem::create_symlink("target.bin", pkgDir / "assets" / "sym.bin", symEc);
    ASSERT_FALSE(symEc) << symEc.message();

    ASSERT_TRUE(writeTextFile(pkgDir / "src" / "assets_mod.stria",
                              "module assets_mod\n"
                              "pub const BLOB: view [u8] = @embed_bytes(\"assets/sym.bin\")\n"));
    ASSERT_TRUE(writeTextFile(pkgDir / "src" / "main.stria",
                              "module main\n"
                              "import assets_mod as am\n"
                              "const HDR: view [u8] = @embed_bytes(\"assets/sym.bin\")\n"
                              "const N: usize = Slice.len(HDR)\n"
                              "struct FixedHdr {\n"
                              "    data: [u8; N],\n"
                              "    direct_len: [u8; Slice.len(@embed_bytes(\"assets/sym.bin\"))],\n"
                              "    direct_idx: [u8; @embed_bytes(\"assets/small.bin\")[0usize]],\n"
                              "}\n"
                              "fn make_hdr() -> [u8; N] {\n"
                              "    [HDR[0usize], 1u8, 2u8, HDR[3usize]]\n"
                              "}\n"
                              "fn inspect_blob(data: view [u8]) -> usize {\n"
                              "    Slice.len(data)\n"
                              "}\n"
                              "static_assert(N == 4usize)\n"
                              "static_assert(HDR[0usize] == 0x7Fu8)\n"
                              "static_assert(@embed_str(\"assets/note.txt\")[1usize] == 0x4Bu8)\n"
                              "struct Bag { x: u32 }\n"
                              "impl Bag {\n"
                              "    @target(os = .Windows)\n"
                              "    fn absent() -> view [u8] { @embed_bytes(\"assets/nope.bin\") }\n"
                              "}\n"
                              "fn main() {\n"
                              "    let fh = FixedHdr.{\n"
                              "        data: make_hdr(),\n"
                              "        direct_len: [HDR[0usize], 1u8, 2u8, HDR[3usize]],\n"
                              "        direct_idx: [1u8, 2u8, 3u8],\n"
                              "    }\n"
                              "    assert(fh.data[0usize] == 0x7Fu8)\n"
                              "    assert(fh.direct_len[3usize] == 0x46u8)\n"
                              "    assert(fh.direct_idx[2usize] == 3u8)\n"
                              "    assert(inspect_blob(am.BLOB) == 4usize)\n"
                              "    assert(Slice.len(HDR) == 4usize)\n"
                              "    assert(HDR[3usize] == 0x46u8)\n"
                              "}\n"));

    const auto shDep = tmpDir / "sh.d";
    const auto shOutC = tmpDir / "sh_pkg.c";
    const ProcResult shEmit = runCommand(
        {selfHost->native.string(), "emit-c", pkgDir.string(), "-o", shOutC.string(), "--depfile", shDep.string()});
    ASSERT_EQ(shEmit.exitCode, 0) << shEmit.stderrText;
    EXPECT_TRUE(shEmit.stderrText.empty()) << shEmit.stderrText;
    const std::string shDepText = readTextFile(shDep);
    EXPECT_NE(shDepText.find("assets/sym.bin"), std::string::npos) << shDepText;
    EXPECT_NE(shDepText.find("assets/target.bin"), std::string::npos) << shDepText;

    // 2. Verify self-hosted Wasm32 @embed_bytes and cross-module const passing.
    const auto wasmOut = tmpDir / "pkg.wasm";
    {
        ScopedSetEnv emptyPath("PATH", "");
        const ProcResult shWasm = runCommand(
            {selfHost->native.string(), "build-native", "--target", "wasm32", pkgDir.string(), "-o", wasmOut.string()});
        ASSERT_EQ(shWasm.exitCode, 0) << shWasm.stderrText;
        EXPECT_TRUE(shWasm.stderrText.empty()) << shWasm.stderrText;
    }
    const auto wasmBytes = readBinaryFile(wasmOut);
    ASSERT_GE(wasmBytes.size(), 8U);
    EXPECT_EQ(wasmBytes[0], 0x00U);
    EXPECT_EQ(wasmBytes[1], 0x61U);
    EXPECT_EQ(wasmBytes[2], 0x73U);
    EXPECT_EQ(wasmBytes[3], 0x6DU);
    EXPECT_TRUE(containsBytes(wasmBytes, {0x7FU, 0x45U, 0x4CU, 0x46U}));

    // 3. Verify bootstrap and self-hosted native Shader.spirv emission on x86-64 and AArch64.
    const auto spvProg = tmpDir / "native_spv.stria";
    ASSERT_TRUE(writeTextFile(spvProg, R"STRIA(
module native_spv
@flat struct VOut { @builtin(position) pos: f32x4 }
fn shared_offset(x: i32) -> i32 {
    x +% 7i32
}
fn helper_norm(v: f32x3) -> f32x3 {
    gpu.normalize(v)
}
@vertex(fp = .exact)
fn vs(@location(0) p: f32x3, @builtin(vertex_index) vid: i32) -> VOut {
    let n = if vid == 0i32 { helper_norm(p) } else { p }
    let off = shared_offset(vid)
    VOut.{ pos: f32x4.new(n.x + f32.from(off), n.y, n.z, 1.0f32) }
}
fn main() {
    let spv = Shader.spirv(vs)
    assert(Slice.len(spv) >= 20usize)
    assert(spv[0usize] == 0x07230203u32)
    assert(spv[1usize] == 0x00010500u32)
    let mode = 1i32
    let v = if mode == 1i32 { shared_offset(5i32) } else { 0i32 }
    assert(v == 12i32)
}
)STRIA"));

    const auto spvMatchMainProg = tmpDir / "native_spv_match_main.stria";
    ASSERT_TRUE(writeTextFile(spvMatchMainProg, R"STRIA(
module native_spv_match_main
@flat struct VOut { @builtin(position) pos: f32x4 }
fn shared_offset(x: i32) -> i32 {
    x +% 7i32
}
fn helper_norm(v: f32x3) -> f32x3 {
    gpu.normalize(v)
}
@vertex(fp = .exact)
fn vs(@location(0) p: f32x3, @builtin(vertex_index) vid: i32) -> VOut {
    let n = helper_norm(p)
    let off = shared_offset(vid)
    VOut.{ pos: f32x4.new(n.x + f32.from(off), n.y, n.z, 1.0f32) }
}
fn main() {
    let spv = Shader.spirv(vs)
    assert(Slice.len(spv) >= 20usize)
    assert(spv[0usize] == 0x07230203u32)
    let mode = 1i32
    let v = match mode {
        1i32 => shared_offset(5i32),
        _ => 0i32,
    }
    assert(v == 12i32)
}
)STRIA"));

    const auto bootNativeBin = tmpDir / "boot_native_spv";
    const auto shNativeBin = tmpDir / "sh_native_spv";
    const auto shMatchMainBin = tmpDir / "sh_match_main_spv";
    const auto shA64Bin = tmpDir / "sh_a64_spv";
    {
        ScopedSetEnv emptyPath("PATH", "");
        const ProcResult bBoot =
            runCommand({STRIA_BIN_PATH, "build-native", spvProg.string(), "-o", bootNativeBin.string()});
        ASSERT_EQ(bBoot.exitCode, 0) << bBoot.stderrText;
        EXPECT_TRUE(bBoot.stderrText.empty()) << bBoot.stderrText;

        const ProcResult bSh =
            runCommand({selfHost->native.string(), "build-native", spvProg.string(), "-o", shNativeBin.string()});
        ASSERT_EQ(bSh.exitCode, 0) << bSh.stderrText;
        EXPECT_TRUE(bSh.stderrText.empty()) << bSh.stderrText;

        const ProcResult bShMatch = runCommand(
            {selfHost->native.string(), "build-native", spvMatchMainProg.string(), "-o", shMatchMainBin.string()});
        ASSERT_EQ(bShMatch.exitCode, 0) << bShMatch.stderrText;
        EXPECT_TRUE(bShMatch.stderrText.empty()) << bShMatch.stderrText;

        const ProcResult bA64 = runCommand({selfHost->native.string(), "build-native", "--target", "aarch64-linux-elf",
                                            spvProg.string(), "-o", shA64Bin.string()});
        ASSERT_EQ(bA64.exitCode, 0) << bA64.stderrText;
        EXPECT_TRUE(bA64.stderrText.empty()) << bA64.stderrText;
    }

    const ProcResult rNativeBoot = runCommand({bootNativeBin.string()});
    EXPECT_EQ(rNativeBoot.exitCode, 0) << rNativeBoot.stderrText;
    EXPECT_TRUE(rNativeBoot.stderrText.empty()) << rNativeBoot.stderrText;

    const ProcResult rNativeSh = runCommand({shNativeBin.string()});
    EXPECT_EQ(rNativeSh.exitCode, 0) << rNativeSh.stderrText;
    EXPECT_TRUE(rNativeSh.stderrText.empty()) << rNativeSh.stderrText;

    const ProcResult rMatchSh = runCommand({shMatchMainBin.string()});
    EXPECT_EQ(rMatchSh.exitCode, 0) << rMatchSh.stderrText;
    EXPECT_TRUE(rMatchSh.stderrText.empty()) << rMatchSh.stderrText;

    const auto a64Bytes = readBinaryFile(shA64Bin);
    ASSERT_GE(a64Bytes.size(), 64U);
    EXPECT_EQ(a64Bytes[0], 0x7FU);
    EXPECT_EQ(a64Bytes[1], 'E');
    EXPECT_EQ(a64Bytes[2], 'L');
    EXPECT_EQ(a64Bytes[3], 'F');
    EXPECT_TRUE(containsBytes(a64Bytes, {0x03U, 0x02U, 0x23U, 0x07U}));

    // 4. Verify the self-hosted cli/build_cache.stria inline test, including NODE_RACE_EXPR embed collection.
    const auto buildCacheMod =
        std::filesystem::path(STRIA_SOURCE_DIR) / "compiler" / "src" / "cli" / "build_cache.stria";
    ASSERT_TRUE(std::filesystem::exists(buildCacheMod));
    const ProcResult bcTest = StriaSelfHost::runStdModuleInlineTests(
        selfHost->native, buildCacheMod, "build cache stamp roundtrip validation and file hashing");
    ASSERT_EQ(bcTest.exitCode, 0) << "stdout:\n" << bcTest.stdoutText << "\nstderr:\n" << bcTest.stderrText;
    EXPECT_TRUE(bcTest.stderrText.empty()) << bcTest.stderrText;
}

#endif
