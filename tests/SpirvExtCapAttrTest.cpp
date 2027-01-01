// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "McpServer.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace SpirvExtCapAttrTestDetail {

using Stria::JsonValue;
using Stria::parseJson;
using StriaTest::EnvOverride;
using StriaTest::makeUniqueTempDir;
using StriaTest::runCommand;
using StriaTest::runCommandWithEnv;
using StriaTest::ScopedSetEnv;
using StriaTest::TempDirGuard;
using StriaTest::writeTextFile;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

std::vector<uint8_t> readBinaryFile(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return {};
    }
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

std::vector<uint32_t> bytesToWordsLe(const std::vector<uint8_t>& bytes)
{
    std::vector<uint32_t> words;
    if ((bytes.size() % 4U) != 0U) {
        return words;
    }
    words.reserve(bytes.size() / 4U);
    for (size_t i = 0U; i < bytes.size(); i += 4U) {
        const uint32_t w = static_cast<uint32_t>(bytes[i]) | (static_cast<uint32_t>(bytes[i + 1U]) << 8U)
            | (static_cast<uint32_t>(bytes[i + 2U]) << 16U) | (static_cast<uint32_t>(bytes[i + 3U]) << 24U);
        words.push_back(w);
    }
    return words;
}

struct SpirvHeaderSections
{
    std::vector<uint32_t> caps;
    std::vector<std::string> exts;
    bool sectionOrderOk = true;
    bool hasDuplicateCap = false;
    bool hasDuplicateExt = false;
};

SpirvHeaderSections parseSpirvHeaderSections(const std::vector<uint32_t>& words)
{
    SpirvHeaderSections info;
    std::set<uint32_t> seenCaps;
    std::set<std::string> seenExts;
    int maxSection = 0; // 1 = OpCapability, 2 = OpExtension, 3 = later instructions.

    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        const uint16_t wc = static_cast<uint16_t>(hdr >> 16U);
        if (wc == 0U || pos + wc > words.size()) {
            info.sectionOrderOk = false;
            break;
        }
        if (op == 17U) { // OpCapability
            if (maxSection > 1) {
                info.sectionOrderOk = false;
            }
            maxSection = 1;
            if (wc >= 2U) {
                const uint32_t cap = words[pos + 1U];
                if (!seenCaps.insert(cap).second) {
                    info.hasDuplicateCap = true;
                }
                info.caps.push_back(cap);
            }
        } else if (op == 10U) { // OpExtension
            if (maxSection > 2) {
                info.sectionOrderOk = false;
            }
            maxSection = 2;
            std::string ext;
            for (size_t i = 1U; i < wc; ++i) {
                const uint32_t w = words[pos + i];
                for (unsigned b = 0U; b < 4U; ++b) {
                    const char ch = static_cast<char>((w >> (b * 8U)) & 0xFFU);
                    if (ch == '\0') {
                        i = wc;
                        break;
                    }
                    ext.push_back(ch);
                }
            }
            if (!seenExts.insert(ext).second) {
                info.hasDuplicateExt = true;
            }
            info.exts.push_back(std::move(ext));
        } else {
            maxSection = 3;
        }
        pos += wc;
    }
    return info;
}

void validateSpirv15Vulkan12(const std::vector<uint8_t>& bytes, const std::string& label)
{
    const auto words = bytesToWordsLe(bytes);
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
    const auto tmpDir = makeUniqueTempDir("stria_spv_ext_val");
    ASSERT_FALSE(tmpDir.empty()) << label;
    const TempDirGuard guard(tmpDir);
    const auto spvPath = guard.path() / "shader.spv";
    {
        std::ofstream out(spvPath, std::ios::binary);
        ASSERT_TRUE(out.good()) << label;
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    const auto res = runCommand({"spirv-val", "--target-env", "vulkan1.2", spvPath.string()});
    EXPECT_EQ(res.exitCode, 0) << label << "\nstdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
}

void collectCompilerBinaries(std::vector<std::string>& outBins)
{
    outBins.clear();
    outBins.emplace_back(STRIA_BOOTSTRAP_BIN_PATH);
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    outBins.push_back(selfHost->native.string());
#else
    if (std::filesystem::exists(STRIA_SELFHOST_BIN_PATH)) {
        outBins.emplace_back(STRIA_SELFHOST_BIN_PATH);
    }
#endif
}

uint64_t fnv1a64Words(const std::vector<uint32_t>& words)
{
    uint64_t h = 14695981039346656037ULL;
    for (const uint32_t w : words) {
        h = (h ^ static_cast<uint64_t>(w)) * 1099511628211ULL;
    }
    return h;
}

const JsonValue* findShaderByName(const JsonValue& arr, std::string_view name)
{
    if (arr.kind != JsonValue::Kind::Array) {
        return nullptr;
    }
    for (const auto& item : arr.arrVal) {
        if (item.kind != JsonValue::Kind::Object) {
            continue;
        }
        const JsonValue* nm = item.find("name");
        if (nm != nullptr && nm->kind == JsonValue::Kind::String && nm->strVal == name) {
            return &item;
        }
    }
    return nullptr;
}

std::vector<std::string> readStringArrayField(const JsonValue& obj, std::string_view key)
{
    std::vector<std::string> out;
    const JsonValue* v = obj.find(key);
    if (v == nullptr || v->kind != JsonValue::Kind::Array) {
        return out;
    }
    for (const auto& elem : v->arrVal) {
        EXPECT_EQ(elem.kind, JsonValue::Kind::String) << "key='" << key << "'";
        if (elem.kind == JsonValue::Kind::String) {
            out.push_back(elem.strVal);
        }
    }
    return out;
}

bool jsonDiagsHaveCode(const std::string& jsonText, std::string_view expectedCode,
                       std::string_view expectedMsgSubstr = {}, std::string_view expectedHintSubstr = {})
{
    JsonValue root;
    std::string err;
    if (!parseJson(jsonText, root, err) || root.kind != JsonValue::Kind::Object) {
        return false;
    }
    const JsonValue* diags = root.find("diagnostics");
    if (diags == nullptr || diags->kind != JsonValue::Kind::Array) {
        return false;
    }
    for (const auto& d : diags->arrVal) {
        if (d.kind != JsonValue::Kind::Object) {
            continue;
        }
        const JsonValue* c = d.find("code");
        const JsonValue* m = d.find("message");
        const JsonValue* h = d.find("hint");
        if (c == nullptr || c->kind != JsonValue::Kind::String || c->strVal != expectedCode) {
            continue;
        }
        const bool msgOk = expectedMsgSubstr.empty()
            || (m != nullptr && m->kind == JsonValue::Kind::String
                && m->strVal.find(expectedMsgSubstr) != std::string::npos);
        const bool hintOk = expectedHintSubstr.empty()
            || (h != nullptr && h->kind == JsonValue::Kind::String
                && h->strVal.find(expectedHintSubstr) != std::string::npos);
        if (msgOk && hintOk) {
            return true;
        }
    }
    return false;
}

const char* kValidShadersSource = R"stria(module spirv_ext_cap_valid

const EXT_NONSEM: Str = "SPV_KHR_non_semantic_info"

struct VOut {
    @builtin(position) pos: f32x4,
}

struct FOut {
    @location(0) color: f32x4,
}

@compute(wg = (4, 1, 1), fp = .exact)
@spirv_ext("SPV_KHR_storage_buffer_storage_class", EXT_NONSEM)
@spirv_ext("SPV_KHR_storage_buffer_storage_class")
@spirv_cap(Shader, Float64, DenormFlushToZero)
@spirv_cap(ShaderClockKHR)
fn cs_ext(gid: u32, dst: view mut [f32]) {
    dst[gid] = f32.from(gid)
}

@vertex
@spirv_ext("SPV_KHR_multiview")
@spirv_cap(MultiView, ClipDistance, DrawParameters)
@spirv_cap(MultiView)
fn vs_ext(@location(0) pos: f32x3, @builtin(draw_index) draw_id: i32) -> VOut {
    VOut.{ pos: f32x4.new(pos.x + f32.from(draw_id), pos.y, pos.z, 1.0f32) }
}

@fragment
@spirv_cap(DemoteToHelperInvocation)
@spirv_ext("SPV_EXT_demote_to_helper_invocation")
@spirv_cap(DotProduct, DotProductInput4x8Bit)
fn fs_ext(@location(0) col: f32x4) -> FOut {
    FOut.{ color: col }
}

@compute(wg = (1, 1, 1))
fn cs_plain(gid: u32, dst: view mut [u32]) {
    dst[gid] = gid
}

fn hash_words(words: view [u32]) -> u64 {
    var h: u64 = 14695981039346656037u64
    for i in 0usize..Slice.len(words) {
        h = (h ^ u64.from(words[i])) *% 1099511628211u64
    }
    h
}

fn main() -> i32 needs Alloc {
    let cs_words = Shader.spirv(cs_ext)
    let vs_words = Shader.spirv(vs_ext)
    let fs_words = Shader.spirv(fs_ext)
    let line = String.fmt(
        "cs={}:{} vs={}:{} fs={}:{}",
        Slice.len(cs_words),
        hash_words(cs_words),
        Slice.len(vs_words),
        hash_words(vs_words),
        Slice.len(fs_words),
        hash_words(fs_words),
    )
    io.println(String.as_str(line))
    if (Slice.len(cs_words) > 5usize) and (Slice.len(vs_words) > 5usize) and (Slice.len(fs_words) > 5usize) {
        0
    } else {
        1
    }
}
)stria";

} // namespace SpirvExtCapAttrTestDetail

TEST(SpirvExtCapAttrTest, ComputeVertexFragmentEmitSpirvParityAndSpirvVal)
{
    const SpirvExtCapAttrTestDetail::ScopedSetEnv setStd("STRIA_STD_DIR", SpirvExtCapAttrTestDetail::stdDirStr());
    std::vector<std::string> compilers;
    ASSERT_NO_FATAL_FAILURE(SpirvExtCapAttrTestDetail::collectCompilerBinaries(compilers));
    ASSERT_FALSE(compilers.empty());

    const auto tmpDir = SpirvExtCapAttrTestDetail::makeUniqueTempDir("stria_spirv_ext_cap");
    ASSERT_FALSE(tmpDir.empty());
    const SpirvExtCapAttrTestDetail::TempDirGuard guard(tmpDir);

    const auto srcPath = guard.path() / "shaders.stria";
    ASSERT_TRUE(SpirvExtCapAttrTestDetail::writeTextFile(srcPath, SpirvExtCapAttrTestDetail::kValidShadersSource));

    const std::vector<std::string> shaderNames = {"cs_ext", "vs_ext", "fs_ext", "cs_plain"};
    std::vector<std::vector<uint8_t>> baselineSpv(shaderNames.size());

    for (size_t ci = 0U; ci < compilers.size(); ++ci) {
        const auto outDir = guard.path() / ("spv_" + std::to_string(ci));
        const auto res = SpirvExtCapAttrTestDetail::runCommand(
            {compilers[ci], "emit-spirv", srcPath.string(), "-o", outDir.string()});
        ASSERT_EQ(res.exitCode, 0) << "compiler=" << compilers[ci] << "\nstderr:\n" << res.stderrText;
        EXPECT_TRUE(res.stderrText.empty()) << "compiler=" << compilers[ci] << "\nstderr:\n" << res.stderrText;

        for (size_t si = 0U; si < shaderNames.size(); ++si) {
            const auto spvPath = outDir / (shaderNames[si] + ".spv");
            ASSERT_TRUE(std::filesystem::exists(spvPath)) << spvPath;
            const auto bytes = SpirvExtCapAttrTestDetail::readBinaryFile(spvPath);
            ASSERT_FALSE(bytes.empty()) << spvPath;

            if (ci == 0U) {
                baselineSpv[si] = bytes;
                SpirvExtCapAttrTestDetail::validateSpirv15Vulkan12(bytes, shaderNames[si] + " bootstrap");

                const auto words = SpirvExtCapAttrTestDetail::bytesToWordsLe(bytes);
                const auto hdr = SpirvExtCapAttrTestDetail::parseSpirvHeaderSections(words);
                EXPECT_TRUE(hdr.sectionOrderOk) << shaderNames[si];
                EXPECT_FALSE(hdr.hasDuplicateCap) << shaderNames[si];
                EXPECT_FALSE(hdr.hasDuplicateExt) << shaderNames[si];

                if (shaderNames[si] == "cs_ext") {
                    // Expect Shader (1), DenormFlushToZero (4465), SignedZeroInfNanPreserve (4466),
                    // RoundingModeRTE (4467), Float64 (10), and ShaderClockKHR (5055).
                    const std::vector<uint32_t> wantCaps = {1U, 4465U, 4466U, 4467U, 10U, 5055U};
                    EXPECT_EQ(hdr.caps, wantCaps);
                    const std::vector<std::string> wantExts = {
                        "SPV_KHR_storage_buffer_storage_class",
                        "SPV_KHR_non_semantic_info",
                        "SPV_KHR_shader_clock",
                    };
                    EXPECT_EQ(hdr.exts, wantExts);
                } else if (shaderNames[si] == "vs_ext") {
                    // Expect Shader (1), MultiView (4439), ClipDistance (32), and DrawParameters (4427).
                    const std::vector<uint32_t> wantCaps = {1U, 4439U, 32U, 4427U};
                    EXPECT_EQ(hdr.caps, wantCaps);
                    const std::vector<std::string> wantExts = {"SPV_KHR_multiview"};
                    EXPECT_EQ(hdr.exts, wantExts);
                } else if (shaderNames[si] == "fs_ext") {
                    // Expect Shader (1), DemoteToHelperInvocation (5379), DotProduct (6019), and DotProductInput4x8Bit
                    // (6017).
                    const std::vector<uint32_t> wantCaps = {1U, 5379U, 6019U, 6017U};
                    EXPECT_EQ(hdr.caps, wantCaps);
                    const std::vector<std::string> wantExts = {
                        "SPV_EXT_demote_to_helper_invocation",
                        "SPV_KHR_integer_dot_product",
                    };
                    EXPECT_EQ(hdr.exts, wantExts);
                } else if (shaderNames[si] == "cs_plain") {
                    const std::vector<uint32_t> wantPlainCaps = {1U, 4465U, 4466U, 4467U};
                    EXPECT_EQ(hdr.caps, wantPlainCaps);
                    EXPECT_TRUE(hdr.exts.empty());
                }
            } else {
                EXPECT_EQ(bytes, baselineSpv[si])
                    << "byte-for-byte SPIR-V mismatch for " << shaderNames[si] << " on compiler=" << compilers[ci];
            }
        }
    }

    const auto csBaselineWords = SpirvExtCapAttrTestDetail::bytesToWordsLe(baselineSpv[0]);
    const auto vsBaselineWords = SpirvExtCapAttrTestDetail::bytesToWordsLe(baselineSpv[1]);
    const auto fsBaselineWords = SpirvExtCapAttrTestDetail::bytesToWordsLe(baselineSpv[2]);
    const std::string expectedRuntimeLine = "cs=" + std::to_string(csBaselineWords.size()) + ":"
        + std::to_string(SpirvExtCapAttrTestDetail::fnv1a64Words(csBaselineWords))
        + " vs=" + std::to_string(vsBaselineWords.size()) + ":"
        + std::to_string(SpirvExtCapAttrTestDetail::fnv1a64Words(vsBaselineWords))
        + " fs=" + std::to_string(fsBaselineWords.size()) + ":"
        + std::to_string(SpirvExtCapAttrTestDetail::fnv1a64Words(fsBaselineWords)) + "\n";

    // Verify Shader.spirv embeds the exact same SPIR-V words across all compilers and backends.
    const auto ccs = StriaTest::detectCCompilers();
    ASSERT_FALSE(ccs.empty());
    for (size_t ci = 0U; ci < compilers.size(); ++ci) {
        const auto cPath = guard.path() / ("shaders_c11_" + std::to_string(ci) + ".c");
        const auto emitRes =
            SpirvExtCapAttrTestDetail::runCommand({compilers[ci], "emit-c", srcPath.string(), "-o", cPath.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << "compiler=" << compilers[ci] << "\nstderr:\n" << emitRes.stderrText;
        for (size_t k = 0U; k < ccs.size(); ++k) {
            const auto exePath = guard.path() / ("shaders_c11_bin_" + std::to_string(ci) + "_" + std::to_string(k));
            const auto ccRes =
                SpirvExtCapAttrTestDetail::runCommand({ccs[k], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                                                       "-O2", cPath.string(), "-o", exePath.string(), "-lm"});
            ASSERT_EQ(ccRes.exitCode, 0) << "compiler=" << compilers[ci] << " cc=" << ccs[k] << "\nstderr:\n"
                                         << ccRes.stderrText;
            const auto runRes = SpirvExtCapAttrTestDetail::runCommand({exePath.string()});
            EXPECT_EQ(runRes.exitCode, 0) << "compiler=" << compilers[ci] << " cc=" << ccs[k];
            EXPECT_EQ(runRes.stdoutText, expectedRuntimeLine) << "compiler=" << compilers[ci] << " cc=" << ccs[k];
        }
    }

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto natExe = guard.path() / "shaders_native_bin";
    const auto natRes = SpirvExtCapAttrTestDetail::runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", srcPath.string(), "-o", natExe.string()},
        {{"PATH", std::string("")}, {"STRIA_STD_DIR", SpirvExtCapAttrTestDetail::stdDirStr()}});
    ASSERT_EQ(natRes.exitCode, 0) << natRes.stderrText;
    const auto natRun = SpirvExtCapAttrTestDetail::runCommand({natExe.string()});
    EXPECT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, expectedRuntimeLine);
#endif
}

TEST(SpirvExtCapAttrTest, EmbedBytesPrecompiledSpirvRuntimeParity)
{
    const SpirvExtCapAttrTestDetail::ScopedSetEnv setStd("STRIA_STD_DIR", SpirvExtCapAttrTestDetail::stdDirStr());
    std::vector<std::string> compilers;
    ASSERT_NO_FATAL_FAILURE(SpirvExtCapAttrTestDetail::collectCompilerBinaries(compilers));
    ASSERT_FALSE(compilers.empty());

    const auto tmpDir = SpirvExtCapAttrTestDetail::makeUniqueTempDir("stria_spirv_embed_bytes");
    ASSERT_FALSE(tmpDir.empty());
    const SpirvExtCapAttrTestDetail::TempDirGuard guard(tmpDir);

    const auto shaderSrc = guard.path() / "shader_src.stria";
    ASSERT_TRUE(SpirvExtCapAttrTestDetail::writeTextFile(shaderSrc, SpirvExtCapAttrTestDetail::kValidShadersSource));

    // Emit and validate a precompiled .spv artifact to load through @embed_bytes.
    const auto spvFile = guard.path() / "precompiled.spv";
    const auto emitSpv = SpirvExtCapAttrTestDetail::runCommand(
        {compilers[0], "emit-spirv", shaderSrc.string(), "--shader", "cs_ext", "-o", spvFile.string()});
    ASSERT_EQ(emitSpv.exitCode, 0) << emitSpv.stderrText;
    const auto spvBytes = SpirvExtCapAttrTestDetail::readBinaryFile(spvFile);
    ASSERT_GE(spvBytes.size(), 20U);
    SpirvExtCapAttrTestDetail::validateSpirv15Vulkan12(spvBytes, "precompiled @embed_bytes artifact");

    // Compute expected FNV-1a 64-bit checksum of the .spv binary.
    uint64_t expectedHash = 14695981039346656037ULL;
    for (const uint8_t b : spvBytes) {
        expectedHash ^= static_cast<uint64_t>(b);
        expectedHash *= 1099511628211ULL;
    }
    const std::string expectedStdout =
        "magic_ok=1 len=" + std::to_string(spvBytes.size()) + " hash=" + std::to_string(expectedHash) + "\n";

    const auto hostSrc = guard.path() / "embed_main.stria";
    ASSERT_TRUE(SpirvExtCapAttrTestDetail::writeTextFile(hostSrc, R"stria(module embed_spirv_host

const PRECOMPILED_SPV: view [u8] = @embed_bytes("precompiled.spv")

fn main() -> i32 needs Alloc {
    let n = Slice.len(PRECOMPILED_SPV)
    var magic_ok: u32 = 0u32
    if (n >= 4usize) and (PRECOMPILED_SPV[0usize] == 0x03u8) and (PRECOMPILED_SPV[1usize] == 0x02u8) and (PRECOMPILED_SPV[2usize] == 0x23u8) and (PRECOMPILED_SPV[3usize] == 0x07u8) {
        magic_ok = 1u32
    }
    var h: u64 = 14695981039346656037u64
    for i in 0usize..n {
        h = (h ^ u64.from(PRECOMPILED_SPV[i])) *% 1099511628211u64
    }
    let line = String.fmt("magic_ok={} len={} hash={}", magic_ok, n, h)
    io.println(String.as_str(line))
    if magic_ok == 1u32 { 0 } else { 1 }
}
)stria"));

    // Verify C11 runtime output across all available compilers.
    const auto ccs = StriaTest::detectCCompilers();
    ASSERT_FALSE(ccs.empty());
    for (size_t ci = 0U; ci < compilers.size(); ++ci) {
        const auto cPath = guard.path() / ("embed_" + std::to_string(ci) + ".c");
        const auto emitC =
            SpirvExtCapAttrTestDetail::runCommand({compilers[ci], "emit-c", hostSrc.string(), "-o", cPath.string()});
        ASSERT_EQ(emitC.exitCode, 0) << "compiler=" << compilers[ci] << "\nstderr:\n" << emitC.stderrText;
        for (size_t k = 0U; k < ccs.size(); ++k) {
            const auto exePath = guard.path() / ("embed_" + std::to_string(ci) + "_" + std::to_string(k) + "_c11");
            const auto ccRes =
                SpirvExtCapAttrTestDetail::runCommand({ccs[k], "-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                                                       "-O2", cPath.string(), "-o", exePath.string(), "-lm"});
            ASSERT_EQ(ccRes.exitCode, 0) << ccRes.stderrText;
            const auto runRes = SpirvExtCapAttrTestDetail::runCommand({exePath.string()});
            EXPECT_EQ(runRes.exitCode, 0) << "compiler=" << compilers[ci] << " cc=" << ccs[k];
            EXPECT_EQ(runRes.stdoutText, expectedStdout) << "compiler=" << compilers[ci] << " cc=" << ccs[k];
        }
    }

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    // Verify native x86-64 static execution with an empty PATH.
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto natExe = guard.path() / "embed_native";
    const auto natBuild = SpirvExtCapAttrTestDetail::runCommandWithEnv(
        {selfHost->native.string(), "build-native", "--no-cache", hostSrc.string(), "-o", natExe.string()},
        {{"PATH", std::string("")}, {"STRIA_STD_DIR", SpirvExtCapAttrTestDetail::stdDirStr()}});
    ASSERT_EQ(natBuild.exitCode, 0) << natBuild.stderrText;
    const auto natRun = SpirvExtCapAttrTestDetail::runCommand({natExe.string()});
    EXPECT_EQ(natRun.exitCode, 0) << natRun.stderrText;
    EXPECT_EQ(natRun.stdoutText, expectedStdout);
#endif
}

TEST(SpirvExtCapAttrTest, QueryShaderJsonFmtLintAndModuleCacheParity)
{
    const SpirvExtCapAttrTestDetail::ScopedSetEnv setStd("STRIA_STD_DIR", SpirvExtCapAttrTestDetail::stdDirStr());
    std::vector<std::string> compilers;
    ASSERT_NO_FATAL_FAILURE(SpirvExtCapAttrTestDetail::collectCompilerBinaries(compilers));
    ASSERT_FALSE(compilers.empty());

    const auto tmpDir = SpirvExtCapAttrTestDetail::makeUniqueTempDir("stria_spirv_ext_query");
    ASSERT_FALSE(tmpDir.empty());
    const SpirvExtCapAttrTestDetail::TempDirGuard guard(tmpDir);

    const auto srcPath = guard.path() / "shaders.stria";
    ASSERT_TRUE(SpirvExtCapAttrTestDetail::writeTextFile(srcPath, SpirvExtCapAttrTestDetail::kValidShadersSource));

    // Verify query shader JSON and human output match byte-for-byte across all compilers.
    std::string baselineJson;
    std::string baselineHuman;
    for (size_t ci = 0U; ci < compilers.size(); ++ci) {
        const auto jsonRes =
            SpirvExtCapAttrTestDetail::runCommand({compilers[ci], "query", "shader", srcPath.string(), "--json"});
        ASSERT_EQ(jsonRes.exitCode, 0) << "compiler=" << compilers[ci] << "\nstderr:\n" << jsonRes.stderrText;
        EXPECT_TRUE(jsonRes.stderrText.empty()) << jsonRes.stderrText;

        const auto humanRes =
            SpirvExtCapAttrTestDetail::runCommand({compilers[ci], "query", "shader", srcPath.string()});
        ASSERT_EQ(humanRes.exitCode, 0) << "compiler=" << compilers[ci] << "\nstderr:\n" << humanRes.stderrText;
        EXPECT_TRUE(humanRes.stderrText.empty()) << humanRes.stderrText;

        if (ci == 0U) {
            baselineJson = jsonRes.stdoutText;
            baselineHuman = humanRes.stdoutText;

            Stria::JsonValue root;
            std::string parseErr;
            ASSERT_TRUE(Stria::parseJson(baselineJson, root, parseErr)) << parseErr << "\nJSON:\n" << baselineJson;
            const auto* shaders = root.find("shaders");
            ASSERT_NE(shaders, nullptr);
            ASSERT_EQ(shaders->kind, Stria::JsonValue::Kind::Array);
            ASSERT_EQ(shaders->arrVal.size(), 4U);

            const auto* csExt = SpirvExtCapAttrTestDetail::findShaderByName(*shaders, "cs_ext");
            ASSERT_NE(csExt, nullptr);
            EXPECT_EQ(SpirvExtCapAttrTestDetail::readStringArrayField(*csExt, "spirv_extensions"),
                      (std::vector<std::string>{"SPV_KHR_storage_buffer_storage_class", "SPV_KHR_non_semantic_info",
                                                "SPV_KHR_shader_clock"}));
            EXPECT_EQ(SpirvExtCapAttrTestDetail::readStringArrayField(*csExt, "spirv_capabilities"),
                      (std::vector<std::string>{"Shader", "Float64", "DenormFlushToZero", "ShaderClockKHR"}));

            const auto* vsExt = SpirvExtCapAttrTestDetail::findShaderByName(*shaders, "vs_ext");
            ASSERT_NE(vsExt, nullptr);
            EXPECT_EQ(SpirvExtCapAttrTestDetail::readStringArrayField(*vsExt, "spirv_extensions"),
                      (std::vector<std::string>{"SPV_KHR_multiview"}));
            EXPECT_EQ(SpirvExtCapAttrTestDetail::readStringArrayField(*vsExt, "spirv_capabilities"),
                      (std::vector<std::string>{"MultiView", "ClipDistance", "DrawParameters"}));

            const auto* fsExt = SpirvExtCapAttrTestDetail::findShaderByName(*shaders, "fs_ext");
            ASSERT_NE(fsExt, nullptr);
            EXPECT_EQ(SpirvExtCapAttrTestDetail::readStringArrayField(*fsExt, "spirv_extensions"),
                      (std::vector<std::string>{"SPV_EXT_demote_to_helper_invocation", "SPV_KHR_integer_dot_product"}));
            EXPECT_EQ(SpirvExtCapAttrTestDetail::readStringArrayField(*fsExt, "spirv_capabilities"),
                      (std::vector<std::string>{"DemoteToHelperInvocation", "DotProduct", "DotProductInput4x8Bit"}));

            const auto* csPlain = SpirvExtCapAttrTestDetail::findShaderByName(*shaders, "cs_plain");
            ASSERT_NE(csPlain, nullptr);
            EXPECT_EQ(csPlain->find("spirv_extensions"), nullptr);
            EXPECT_EQ(csPlain->find("spirv_capabilities"), nullptr);

            EXPECT_NE(baselineHuman.find("  spirv_extension SPV_KHR_shader_clock\n"), std::string::npos);
            EXPECT_NE(baselineHuman.find("  spirv_capability ShaderClockKHR\n"), std::string::npos);
        } else {
            EXPECT_EQ(jsonRes.stdoutText, baselineJson) << "JSON parity mismatch on compiler=" << compilers[ci];
            EXPECT_EQ(humanRes.stdoutText, baselineHuman) << "human parity mismatch on compiler=" << compilers[ci];
        }
    }

    // Verify fmt idempotence and lint cleanliness across all available compilers.
    const auto fmtPath = guard.path() / "fmt_shaders.stria";
    ASSERT_TRUE(SpirvExtCapAttrTestDetail::writeTextFile(fmtPath, SpirvExtCapAttrTestDetail::kValidShadersSource));
    const auto fmtInit = SpirvExtCapAttrTestDetail::runCommand({compilers[0], "fmt", fmtPath.string()});
    ASSERT_EQ(fmtInit.exitCode, 0) << fmtInit.stderrText;
    for (const auto& bin : compilers) {
        const auto fmtCheck = SpirvExtCapAttrTestDetail::runCommand({bin, "fmt", "--check", fmtPath.string()});
        EXPECT_EQ(fmtCheck.exitCode, 0) << "fmt --check failed on " << bin << "\nstderr:\n" << fmtCheck.stderrText;
        const auto lintRes = SpirvExtCapAttrTestDetail::runCommand({bin, "lint", fmtPath.string()});
        EXPECT_EQ(lintRes.exitCode, 0) << "lint failed on " << bin << "\nstdout:\n"
                                       << lintRes.stdoutText << "\nstderr:\n"
                                       << lintRes.stderrText;
    }

    // Verify ModuleCache and BuildCache invalidation when @spirv_ext or @spirv_cap changes.
    for (size_t ci = 0U; ci < compilers.size(); ++ci) {
        for (const bool useIncremental : {true, false}) {
            const std::string modeTag = useIncremental ? "inc" : "build";
            const auto cacheDir = guard.path() / ("cache_" + modeTag + "_" + std::to_string(ci));
            const auto xdgCache = guard.path() / ("xdg_" + modeTag + "_" + std::to_string(ci));
            const auto cacheSrc = guard.path() / ("cached_" + modeTag + "_" + std::to_string(ci) + ".stria");

            const auto writeVariant = [&](const std::string& attrs) {
                const std::string code = "module cache_spirv_test\n"
                                         "@compute(wg = (1, 1, 1))\n"
                    + attrs
                    + "fn cs_cached(gid: u32, dst: view mut [u32]) {\n"
                      "    dst[gid] = gid\n"
                      "}\n"
                      "fn main() -> i32 { 0 }\n";
                return SpirvExtCapAttrTestDetail::writeTextFile(cacheSrc, code);
            };

            const std::vector<SpirvExtCapAttrTestDetail::EnvOverride> env = {
                {"STRIA_STD_DIR", SpirvExtCapAttrTestDetail::stdDirStr()},
                {"XDG_CACHE_HOME", xdgCache.string()},
                {"STRIA_CACHE_DIR", std::nullopt},
                {"STRIA_NO_CACHE", std::nullopt},
            };

            const auto makeCheckArgs = [&](bool jsonOut) {
                std::vector<std::string> args = {compilers[ci], "check"};
                if (jsonOut) {
                    args.emplace_back("--json");
                }
                if (useIncremental) {
                    args.emplace_back("--incremental");
                }
                args.emplace_back("--cache-dir");
                args.push_back(cacheDir.string());
                args.push_back(cacheSrc.string());
                return args;
            };

            ASSERT_TRUE(writeVariant("@spirv_ext(\"SPV_KHR_multiview\")\n@spirv_cap(Float64)\n"));
            const auto cold = SpirvExtCapAttrTestDetail::runCommandWithEnv(makeCheckArgs(false), env);
            ASSERT_EQ(cold.exitCode, 0) << "mode=" << modeTag << " compiler=" << compilers[ci] << "\nstderr:\n"
                                        << cold.stderrText;

            const auto warm = SpirvExtCapAttrTestDetail::runCommandWithEnv(makeCheckArgs(false), env);
            ASSERT_EQ(warm.exitCode, 0) << "mode=" << modeTag << " compiler=" << compilers[ci] << "\nstderr:\n"
                                        << warm.stderrText;

            ASSERT_TRUE(writeVariant("@spirv_ext(\"SPV_FAKE_not_curated\")\n@spirv_cap(Float64)\n"));
            const auto badExt = SpirvExtCapAttrTestDetail::runCommandWithEnv(makeCheckArgs(true), env);
            EXPECT_NE(badExt.exitCode, 0) << "mode=" << modeTag << " compiler=" << compilers[ci];
            EXPECT_TRUE(SpirvExtCapAttrTestDetail::jsonDiagsHaveCode(badExt.stdoutText, "E_SEMA_SHADER_ATTR"))
                << "mode=" << modeTag << " compiler=" << compilers[ci] << "\nstdout:\n"
                << badExt.stdoutText;

            ASSERT_TRUE(writeVariant("@spirv_ext(\"SPV_KHR_multiview\")\n@spirv_cap(NotACapability)\n"));
            const auto badCap = SpirvExtCapAttrTestDetail::runCommandWithEnv(makeCheckArgs(true), env);
            EXPECT_NE(badCap.exitCode, 0) << "mode=" << modeTag << " compiler=" << compilers[ci];
            EXPECT_TRUE(SpirvExtCapAttrTestDetail::jsonDiagsHaveCode(badCap.stdoutText, "E_SEMA_SHADER_ATTR"))
                << "mode=" << modeTag << " compiler=" << compilers[ci] << "\nstdout:\n"
                << badCap.stdoutText;
        }
    }
}

TEST(SpirvExtCapAttrTest, ConstExprImportStructAndEmbedStrParity)
{
    const SpirvExtCapAttrTestDetail::ScopedSetEnv setStd("STRIA_STD_DIR", SpirvExtCapAttrTestDetail::stdDirStr());
    std::vector<std::string> compilers;
    ASSERT_NO_FATAL_FAILURE(SpirvExtCapAttrTestDetail::collectCompilerBinaries(compilers));
    ASSERT_FALSE(compilers.empty());

    const auto tmpDir = SpirvExtCapAttrTestDetail::makeUniqueTempDir("stria_spirv_ext_const");
    ASSERT_FALSE(tmpDir.empty());
    const SpirvExtCapAttrTestDetail::TempDirGuard guard(tmpDir);

    ASSERT_TRUE(SpirvExtCapAttrTestDetail::writeTextFile(guard.path() / "ext_name.txt", "SPV_KHR_non_semantic_info"));
    ASSERT_TRUE(SpirvExtCapAttrTestDetail::writeTextFile(guard.path() / "cfg.stria", R"stria(module cfg

pub view struct ExtCfg {
    ext: Str,
}

pub const CFG: ExtCfg = ExtCfg.{ ext: "SPV_KHR_multiview" }
)stria"));

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(SpirvExtCapAttrTestDetail::writeTextFile(mainPath, R"stria(module main

import cfg

@compute(wg = (1, 1, 1))
@spirv_ext(cfg.CFG.ext, @embed_str("ext_name.txt"))
fn cs_const_ext(gid: u32, dst: view mut [u32]) {
    dst[gid] = gid
}

fn main() -> i32 { 0 }
)stria"));

    std::vector<uint8_t> baselineSpv;
    std::string baselineJson;
    for (size_t ci = 0U; ci < compilers.size(); ++ci) {
        const auto spvPath = guard.path() / ("cs_const_" + std::to_string(ci) + ".spv");
        const auto emitRes = SpirvExtCapAttrTestDetail::runCommand(
            {compilers[ci], "emit-spirv", mainPath.string(), "--shader", "cs_const_ext", "-o", spvPath.string()});
        ASSERT_EQ(emitRes.exitCode, 0) << "compiler=" << compilers[ci] << "\nstderr:\n" << emitRes.stderrText;
        const auto bytes = SpirvExtCapAttrTestDetail::readBinaryFile(spvPath);
        ASSERT_FALSE(bytes.empty());

        const auto jsonRes =
            SpirvExtCapAttrTestDetail::runCommand({compilers[ci], "query", "shader", mainPath.string(), "--json"});
        ASSERT_EQ(jsonRes.exitCode, 0) << "compiler=" << compilers[ci] << "\nstderr:\n" << jsonRes.stderrText;

        if (ci == 0U) {
            baselineSpv = bytes;
            baselineJson = jsonRes.stdoutText;
            SpirvExtCapAttrTestDetail::validateSpirv15Vulkan12(bytes, "cs_const_ext");
            const auto hdr =
                SpirvExtCapAttrTestDetail::parseSpirvHeaderSections(SpirvExtCapAttrTestDetail::bytesToWordsLe(bytes));
            EXPECT_TRUE(hdr.sectionOrderOk);
            EXPECT_FALSE(hdr.hasDuplicateCap);
            EXPECT_FALSE(hdr.hasDuplicateExt);
            const std::vector<std::string> wantExts = {"SPV_KHR_multiview", "SPV_KHR_non_semantic_info"};
            EXPECT_EQ(hdr.exts, wantExts);
        } else {
            EXPECT_EQ(bytes, baselineSpv) << "compiler=" << compilers[ci];
            EXPECT_EQ(jsonRes.stdoutText, baselineJson) << "compiler=" << compilers[ci];
        }
    }
}

TEST(SpirvExtCapAttrTest, NegativeDiagnosticsParity)
{
    const SpirvExtCapAttrTestDetail::ScopedSetEnv setStd("STRIA_STD_DIR", SpirvExtCapAttrTestDetail::stdDirStr());
    std::vector<std::string> compilers;
    ASSERT_NO_FATAL_FAILURE(SpirvExtCapAttrTestDetail::collectCompilerBinaries(compilers));
    ASSERT_FALSE(compilers.empty());

    const auto tmpDir = SpirvExtCapAttrTestDetail::makeUniqueTempDir("stria_spirv_ext_neg");
    ASSERT_FALSE(tmpDir.empty());
    const SpirvExtCapAttrTestDetail::TempDirGuard guard(tmpDir);

    struct NegCase
    {
        const char* name;
        const char* code;
        const char* expectedCode;
        const char* expectedMsgSubstr;
        const char* expectedHintSubstr;
    };

    const std::vector<NegCase> cases = {
        {
            "unknown_ext",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_ext(\"SPV_FAKE_custom\")\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "unsupported SPIR-V extension",
            "@embed_bytes",
        },
        {
            "unknown_cap",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_cap(FakeCapability)\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "unsupported SPIR-V capability",
            "@embed_bytes",
        },
        {
            "forbidden_cap_kernel",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_cap(Kernel)\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "unsupported SPIR-V capability",
            "@embed_bytes",
        },
        {
            "forbidden_cap_addresses",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_cap(Addresses)\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "unsupported SPIR-V capability",
            "@embed_bytes",
        },
        {
            "forbidden_cap_vulkan_memory_model",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_cap(VulkanMemoryModel)\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "unsupported SPIR-V capability",
            "@embed_bytes",
        },
        {
            "non_shader_fn_ext",
            "module neg_case\n"
            "@spirv_ext(\"SPV_KHR_multiview\")\n"
            "fn helper() -> i32 { 0 }\n"
            "fn main() -> i32 { helper() }\n",
            "E_SEMA_SHADER_ATTR",
            "shader entry points",
            "",
        },
        {
            "non_shader_fn_cap",
            "module neg_case\n"
            "@spirv_cap(Float64)\n"
            "fn helper(x: u32) -> u32 { x }\n"
            "@compute(wg = (1, 1, 1))\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = helper(gid) }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "shader entry points",
            "",
        },
        {
            "generic_fn_cap",
            "module neg_case\n"
            "@spirv_cap(Float64)\n"
            "fn id[T](x: T) -> T { x }\n"
            "fn main() -> i32 { id(0) }\n",
            "E_SEMA_SHADER_ATTR",
            "shader entry points",
            "",
        },
        {
            "impl_method_ext",
            "module neg_case\n"
            "struct Foo { x: i32 }\n"
            "impl Foo {\n"
            "    @spirv_ext(\"SPV_KHR_multiview\")\n"
            "    fn get(in self: Foo) -> i32 { self.x }\n"
            "}\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_IMPL_ATTR_UNSUPPORTED",
            "impl",
            "",
        },
        {
            "impl_method_cap",
            "module neg_case\n"
            "struct Foo { x: i32 }\n"
            "impl Foo {\n"
            "    @spirv_cap(Float64)\n"
            "    fn get(in self: Foo) -> i32 { self.x }\n"
            "}\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_IMPL_ATTR_UNSUPPORTED",
            "impl",
            "",
        },
        {
            "struct_target_ext",
            "module neg_case\n"
            "@spirv_ext(\"SPV_KHR_multiview\")\n"
            "struct Bad { x: i32 }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_UNKNOWN_ATTR",
            "spirv_ext",
            "",
        },
        {
            "enum_target_cap",
            "module neg_case\n"
            "@spirv_cap(Float64)\n"
            "enum Bad { A }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_UNKNOWN_ATTR",
            "spirv_cap",
            "",
        },
        {
            "table_target_ext",
            "module neg_case\n"
            "@spirv_ext(\"SPV_KHR_multiview\")\n"
            "table Bad { x: i32 }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_UNKNOWN_ATTR",
            "spirv_ext",
            "",
        },
        {
            "impl_target_cap",
            "module neg_case\n"
            "struct Foo { x: i32 }\n"
            "@spirv_cap(Float64)\n"
            "impl Foo {\n"
            "    fn get(in self: Foo) -> i32 { self.x }\n"
            "}\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_UNKNOWN_ATTR",
            "spirv_cap",
            "",
        },
        {
            "field_target_ext",
            "module neg_case\n"
            "struct Bad {\n"
            "    @spirv_ext(\"SPV_KHR_multiview\")\n"
            "    x: i32,\n"
            "}\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_UNKNOWN_ATTR",
            "spirv_ext",
            "",
        },
        {
            "variant_target_cap",
            "module neg_case\n"
            "enum Bad {\n"
            "    @spirv_cap(Float64)\n"
            "    A,\n"
            "}\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_UNKNOWN_ATTR",
            "spirv_cap",
            "",
        },
        {
            "const_target_ext",
            "module neg_case\n"
            "@spirv_ext(\"SPV_KHR_multiview\")\n"
            "const X: i32 = 1\n"
            "fn main() -> i32 { X }\n",
            "E_SEMA_UNKNOWN_ATTR",
            "spirv_ext",
            "",
        },
        {
            "type_alias_target_cap",
            "module neg_case\n"
            "@spirv_cap(Float64)\n"
            "type Num = i32\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "spirv_cap",
            "",
        },
        {
            "empty_spirv_ext",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_ext()\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "at least 1",
            "",
        },
        {
            "empty_spirv_cap",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_cap()\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "at least 1",
            "",
        },
        {
            "named_arg_spirv_ext",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_ext(name = \"SPV_KHR_multiview\")\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "positional",
            "",
        },
        {
            "named_arg_spirv_cap",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_cap(name = Float64)\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "curated SPIR-V capability identifiers",
            "",
        },
        {
            "non_string_spirv_ext",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_ext(123)\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "compile-time constant 'Str'",
            "",
        },
        {
            "empty_string_spirv_ext",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_ext(\"\")\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "non-empty",
            "",
        },
        {
            "runtime_expr_spirv_ext",
            "module neg_case\n"
            "fn get_ext() -> Str { \"SPV_KHR_multiview\" }\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_ext(get_ext())\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "compile-time constant 'Str'",
            "",
        },
        {
            "string_arg_spirv_cap",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_cap(\"Float64\")\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "curated SPIR-V capability identifiers",
            "",
        },
        {
            "int_arg_spirv_cap",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_cap(123)\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "curated SPIR-V capability identifiers",
            "",
        },
        {
            "reserved_attr_struct_spirv_ext",
            "module neg_case\n"
            "@attr struct spirv_ext { name: Str }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_ATTR_RESERVED",
            "spirv_ext",
            "",
        },
        {
            "reserved_attr_struct_spirv_cap",
            "module neg_case\n"
            "@attr struct spirv_cap { name: Str }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_ATTR_RESERVED",
            "spirv_cap",
            "",
        },
        {
            "distinct_str_spirv_ext",
            "module neg_case\n"
            "type ExtStr = distinct Str\n"
            "const EXT: ExtStr = ExtStr.new(\"SPV_KHR_multiview\")\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_ext(EXT)\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "compile-time constant 'Str'",
            "",
        },
        {
            "ill_typed_untaken_branch_spirv_ext",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_ext(if true { \"SPV_KHR_multiview\" } else { 123 })\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_TYPE_MISMATCH",
            "",
            "",
        },
        {
            "undefined_ident_spirv_ext",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_ext(MISSING_EXT)\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_UNKNOWN_IDENT",
            "MISSING_EXT",
            "",
        },
        {
            "trait_method_spirv_cap",
            "module neg_case\n"
            "trait T {\n"
            "    @spirv_cap(Float64)\n"
            "    fn f(in self: Self)\n"
            "}\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "spirv_cap",
            "",
        },
        {
            "cap_method_spirv_ext",
            "module neg_case\n"
            "cap C {\n"
            "    @spirv_ext(\"SPV_KHR_multiview\")\n"
            "    fn g()\n"
            "}\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "spirv_ext",
            "",
        },
        {
            "table_col_spirv_ext",
            "module neg_case\n"
            "table Items {\n"
            "    @spirv_ext(\"SPV_KHR_multiview\")\n"
            "    x: i32,\n"
            "}\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_UNKNOWN_ATTR",
            "spirv_ext",
            "",
        },
        {
            "table_col_spirv_cap",
            "module neg_case\n"
            "table Items {\n"
            "    @spirv_cap(Float64)\n"
            "    x: i32,\n"
            "}\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_UNKNOWN_ATTR",
            "spirv_cap",
            "",
        },
        {
            "generic_fn_ext",
            "module neg_case\n"
            "@spirv_ext(\"SPV_KHR_multiview\")\n"
            "fn id[T](x: T) -> T { x }\n"
            "fn main() -> i32 { id(0) }\n",
            "E_SEMA_SHADER_ATTR",
            "shader entry points",
            "",
        },
        {
            "trust_attr_arg_rejected",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "@spirv_ext(trust(\"raw\") { \"SPV_FAKE_raw\" })\n"
            "fn cs(gid: u32, dst: view mut [u32]) { dst[gid] = gid }\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_SHADER_ATTR",
            "compile-time constant 'Str'",
            "",
        },
        {
            "trust_block_in_shader_rejected",
            "module neg_case\n"
            "@compute(wg = (1, 1, 1))\n"
            "fn cs(gid: u32, dst: view mut [u32]) {\n"
            "    trust(\"raw\") { dst[gid] = gid }\n"
            "}\n"
            "fn main() -> i32 { 0 }\n",
            "E_SEMA_KERNEL_UNSUPPORTED",
            "",
            "",
        },
    };

    for (const auto& tc : cases) {
        const auto srcPath = guard.path() / (std::string(tc.name) + ".stria");
        ASSERT_TRUE(SpirvExtCapAttrTestDetail::writeTextFile(srcPath, tc.code)) << tc.name;

        for (const auto& bin : compilers) {
            const auto res = SpirvExtCapAttrTestDetail::runCommand({bin, "check", "--json", srcPath.string()});
            EXPECT_NE(res.exitCode, 0) << "case=" << tc.name << " compiler=" << bin;
            EXPECT_TRUE(SpirvExtCapAttrTestDetail::jsonDiagsHaveCode(res.stdoutText, tc.expectedCode,
                                                                     tc.expectedMsgSubstr, tc.expectedHintSubstr))
                << "case=" << tc.name << " compiler=" << bin << " expected=" << tc.expectedCode
                << " substr=" << tc.expectedMsgSubstr << " hint=" << tc.expectedHintSubstr << "\nstdout:\n"
                << res.stdoutText;
        }
    }
}
