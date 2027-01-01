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

namespace SpirvComputeSyncDetail {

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
    const auto fid = u.sources.addFile("<compute_sync_test>", std::string(code));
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
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_csync_spv");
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

bool spirvHasBuiltIn(const std::vector<uint32_t>& words, uint32_t builtInCode)
{
    constexpr uint16_t kOpDecorate = 71U;
    constexpr uint32_t kDecBuiltIn = 11U;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            return false;
        }
        if (op == kOpDecorate && wc == 4U && words[pos + 2U] == kDecBuiltIn && words[pos + 3U] == builtInCode) {
            return true;
        }
        pos += wc;
    }
    return false;
}

std::map<uint32_t, uint32_t> collectSpirvU32Constants(const std::vector<uint32_t>& words)
{
    constexpr uint16_t kOpConstant = 43U;
    std::map<uint32_t, uint32_t> out;
    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        if (wc == 0U || pos + wc > words.size()) {
            break;
        }
        if (op == kOpConstant && wc == 4U) {
            out[words[pos + 2U]] = words[pos + 3U];
        }
        pos += wc;
    }
    return out;
}

void verifyAtomicAndBarrierSemantics(const std::vector<uint32_t>& words, const std::string& label, bool isCompute,
                                     bool expectMemoryBarrier, uint32_t expectedCasDesired,
                                     uint32_t expectedCasComparator)
{
    constexpr uint16_t kOpControlBarrier = 224U;
    constexpr uint16_t kOpMemoryBarrier = 225U;
    constexpr uint16_t kOpAtomicLoad = 227U;
    constexpr uint16_t kOpAtomicStore = 228U;
    constexpr uint16_t kOpAtomicCompareExchange = 230U;

    constexpr uint32_t kScopeDevice = 1U;
    constexpr uint32_t kScopeWorkgroup = 2U;
    constexpr uint32_t kSemAcquire = 0x2U;
    constexpr uint32_t kSemRelease = 0x4U;
    constexpr uint32_t kSemAcquireRelease = 0x8U;
    constexpr uint32_t kSemUniformMemory = 0x40U;
    constexpr uint32_t kSemWorkgroupMemory = 0x100U;
    constexpr uint32_t kSemImageMemory = 0x800U;

    const auto consts = collectSpirvU32Constants(words);
    size_t memBarrierCount = 0U;
    bool foundExpectedCas = false;

    size_t pos = 5U;
    while (pos < words.size()) {
        const uint32_t hdr = words[pos];
        const uint32_t wc = hdr >> 16U;
        const uint16_t op = static_cast<uint16_t>(hdr & 0xFFFFU);
        ASSERT_GT(wc, 0U) << label;
        ASSERT_LE(pos + wc, words.size()) << label;

        if (op == kOpControlBarrier) {
            ASSERT_EQ(wc, 4U) << label;
            ASSERT_TRUE(consts.contains(words[pos + 1U])) << label;
            ASSERT_TRUE(consts.contains(words[pos + 2U])) << label;
            ASSERT_TRUE(consts.contains(words[pos + 3U])) << label;
            EXPECT_EQ(consts.at(words[pos + 1U]), kScopeWorkgroup) << label;
            EXPECT_EQ(consts.at(words[pos + 2U]), kScopeWorkgroup) << label;
            EXPECT_EQ(consts.at(words[pos + 3U]), kSemAcquireRelease | kSemWorkgroupMemory) << label;
        } else if (op == kOpMemoryBarrier) {
            ASSERT_EQ(wc, 3U) << label;
            ++memBarrierCount;
            ASSERT_TRUE(consts.contains(words[pos + 1U])) << label;
            ASSERT_TRUE(consts.contains(words[pos + 2U])) << label;
            EXPECT_EQ(consts.at(words[pos + 1U]), kScopeDevice) << label;
            const uint32_t sem = consts.at(words[pos + 2U]);
            EXPECT_EQ(sem & (kSemAcquireRelease | kSemUniformMemory | kSemImageMemory),
                      kSemAcquireRelease | kSemUniformMemory | kSemImageMemory)
                << label;
            if (isCompute) {
                EXPECT_NE(sem & kSemWorkgroupMemory, 0U) << label;
            } else {
                EXPECT_EQ(sem & kSemWorkgroupMemory, 0U) << label;
            }
        } else if (op == kOpAtomicLoad) {
            ASSERT_EQ(wc, 6U) << label;
            ASSERT_TRUE(consts.contains(words[pos + 5U])) << label;
            const uint32_t sem = consts.at(words[pos + 5U]);
            EXPECT_NE(sem & kSemAcquire, 0U) << label;
            EXPECT_EQ(sem & (kSemRelease | kSemAcquireRelease), 0U) << label;
        } else if (op == kOpAtomicStore) {
            ASSERT_EQ(wc, 5U) << label;
            ASSERT_TRUE(consts.contains(words[pos + 3U])) << label;
            const uint32_t sem = consts.at(words[pos + 3U]);
            EXPECT_NE(sem & kSemRelease, 0U) << label;
            EXPECT_EQ(sem & (kSemAcquire | kSemAcquireRelease), 0U) << label;
        } else if (op == kOpAtomicCompareExchange) {
            ASSERT_EQ(wc, 9U) << label;
            ASSERT_TRUE(consts.contains(words[pos + 5U])) << label;
            ASSERT_TRUE(consts.contains(words[pos + 6U])) << label;
            const uint32_t eqSem = consts.at(words[pos + 5U]);
            const uint32_t neqSem = consts.at(words[pos + 6U]);
            EXPECT_NE(eqSem & kSemAcquireRelease, 0U) << label;
            EXPECT_NE(neqSem & kSemAcquire, 0U) << label;
            EXPECT_EQ(neqSem & (kSemRelease | kSemAcquireRelease), 0U) << label;
            if (expectedCasDesired != 0U && consts.contains(words[pos + 7U]) && consts.contains(words[pos + 8U])) {
                // SPIR-V OpAtomicCompareExchange operand order: word 7 = Value (desired), word 8 = Comparator
                // (expected).
                EXPECT_EQ(consts.at(words[pos + 7U]), expectedCasDesired) << label;
                EXPECT_EQ(consts.at(words[pos + 8U]), expectedCasComparator) << label;
                foundExpectedCas = true;
            }
        }
        pos += wc;
    }

    if (expectMemoryBarrier) {
        EXPECT_GE(memBarrierCount, 1U) << label;
    }
    if (expectedCasDesired != 0U) {
        EXPECT_TRUE(foundExpectedCas) << label << ": expected constant OpAtomicCompareExchange operand check";
    }
}

void verifyEntryPointListsAllGlobalsAndWorkgroupHasNoInit(const std::vector<uint32_t>& words, const std::string& label,
                                                          size_t minWorkgroupVars)
{
    constexpr uint16_t kOpEntryPoint = 15U;
    constexpr uint16_t kOpFunction = 54U;
    constexpr uint16_t kOpVariable = 59U;
    constexpr uint32_t kStorageWorkgroup = 4U;

    std::set<uint32_t> epInterface;
    std::set<uint32_t> globalVars;
    size_t workgroupVarCount = 0U;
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
            // OpEntryPoint: [hdr, execModel, fnId, nameWords..., interfaceIds...]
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
            const uint32_t varId = words[pos + 2U];
            const uint32_t storageClass = words[pos + 3U];
            globalVars.insert(varId);
            if (storageClass == kStorageWorkgroup) {
                ++workgroupVarCount;
                EXPECT_EQ(wc, 4U) << label << ": Workgroup OpVariable must not have an initializer";
            }
        }
        pos += wc;
    }

    EXPECT_GE(workgroupVarCount, minWorkgroupVars) << label;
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

constexpr std::string_view kComputeSyncProgram = R"stria(module compute_sync_demo

@flat
struct WgMeta {
    tag: u32,
    scratch: [f32; 8],
}

@flat @layout(std430)
struct CounterCell {
    hits: u32,
    min_val: i32,
}

type SignedScore = distinct i32

struct VertOut {
    @builtin(position) pos: f32x4,
}

@compute(wg = (64, 1, 1), fp = .fast_gpu)
fn workgroup_reduce_and_builtins(
    @builtin(global_invocation_id) gid: u32x3,
    @builtin(local_invocation_id) lid: u32x3,
    @builtin(workgroup_id) wgid: u32x3,
    @builtin(num_workgroups) nwg: u32x3,
    @builtin(local_invocation_index) lidx: u32,
    @binding(set = 0, binding = 0) src: view [f32],
    @binding(set = 0, binding = 1) dst: view mut [f32],
) {
    @workgroup var tile: [f32; 64]
    @workgroup var meta: WgMeta
    @workgroup var wg_counter: u32

    if lidx == 0u32 {
        meta.tag = wgid.x +% nwg.x
        gpu.atomic_store(inout wg_counter, 0u32)
    }
    tile[lidx] = src[gid.x] + f32.from(lid.y)
    if lidx < 8u32 {
        meta.scratch[lidx] = tile[lidx]
    }
    gpu.barrier()

    let _prev = gpu.atomic_add(inout wg_counter, 1u32)
    gpu.barrier()
    gpu.memory_barrier()

    let total_seen = gpu.atomic_load(wg_counter)
    let partner = (lidx ^ 1u32) & 63u32
    let combined = tile[lidx] + tile[partner] + meta.scratch[lidx & 7u32] + f32.from(total_seen +% meta.tag)
    dst[gid.x] = combined
}

@compute(wg = (32, 1, 1), fp = .fast_gpu)
fn atomics_u32_all(
    @builtin(local_invocation_index) lidx: u32,
    @builtin(global_invocation_id) gid: u32x3,
    @binding(set = 0, binding = 0) ro_in: view [u32],
    @binding(set = 0, binding = 1) rw_buf: view mut [u32],
    @binding(set = 0, binding = 2) cells: view mut [CounterCell],
) {
    @workgroup var shared_u: [u32; 32]
    let base = gpu.atomic_load(ro_in[gid.x])
    gpu.atomic_store(inout shared_u[lidx], base)
    gpu.barrier()

    let a0 = gpu.atomic_add(inout rw_buf[gid.x], 1u32)
    let a1 = gpu.atomic_min(inout rw_buf[gid.x], base)
    let a2 = gpu.atomic_max(inout rw_buf[gid.x], a0 +% 3u32)
    let a3 = gpu.atomic_and(inout rw_buf[gid.x], 0xFFu32)
    let a4 = gpu.atomic_or(inout rw_buf[gid.x], 0x10u32)
    let a5 = gpu.atomic_xor(inout rw_buf[gid.x], a1 ^ a2)
    let a6 = gpu.atomic_exchange(inout rw_buf[gid.x], a3 +% a4)
    let a7 = gpu.atomic_compare_exchange(inout rw_buf[gid.x], a5, a6)
    let a8 = gpu.atomic_load(rw_buf[gid.x])
    gpu.atomic_store(inout rw_buf[gid.x], a7 +% a8)

    let w0 = gpu.atomic_add(inout shared_u[lidx], 2u32)
    let w1 = gpu.atomic_min(inout shared_u[lidx], w0)
    let w2 = gpu.atomic_max(inout shared_u[lidx], w1 +% 1u32)
    let w3 = gpu.atomic_and(inout shared_u[lidx], 0xFFFFu32)
    let w4 = gpu.atomic_or(inout shared_u[lidx], 1u32)
    let w5 = gpu.atomic_xor(inout shared_u[lidx], w2)
    let w6 = gpu.atomic_exchange(inout shared_u[lidx], w3 +% w4)
    let w7 = gpu.atomic_compare_exchange(inout shared_u[lidx], w5, w6)
    let w8 = gpu.atomic_load(shared_u[lidx])
    let _c = gpu.atomic_add(inout cells[gid.x].hits, w7 +% w8)
}

@compute(wg = (32, 1, 1), fp = .fast_gpu)
fn atomics_i32_all(
    @builtin(local_invocation_index) lidx: u32,
    @builtin(global_invocation_id) gid: u32x3,
    @binding(set = 0, binding = 0) rw_i: view mut [i32],
    @binding(set = 0, binding = 1) cells: view mut [CounterCell],
) {
    @workgroup var shared_i: [i32; 32]
    gpu.atomic_store(inout shared_i[lidx], 0i32)
    gpu.barrier()

    let s0 = gpu.atomic_add(inout rw_i[gid.x], -5i32)
    let s1 = gpu.atomic_min(inout rw_i[gid.x], s0)
    let s2 = gpu.atomic_max(inout rw_i[gid.x], 10i32)
    let s3 = gpu.atomic_and(inout rw_i[gid.x], 255i32)
    let s4 = gpu.atomic_or(inout rw_i[gid.x], 1i32)
    let s5 = gpu.atomic_xor(inout rw_i[gid.x], s1 +% s2)
    let s6 = gpu.atomic_exchange(inout rw_i[gid.x], s3 +% s4)
    let s7 = gpu.atomic_compare_exchange(inout rw_i[gid.x], s5, s6)
    let s8 = gpu.atomic_load(rw_i[gid.x])
    gpu.atomic_store(inout rw_i[gid.x], s7 +% s8)

    let ws0 = gpu.atomic_min(inout shared_i[lidx], -3i32)
    let ws1 = gpu.atomic_max(inout shared_i[lidx], 7i32)
    let _c = gpu.atomic_min(inout cells[gid.x].min_val, ws0 +% ws1)
}

@compute(wg = (16, 1, 1), fp = .fast_gpu)
fn distinct_2d_wg_and_nested_atomics(
    @builtin(local_invocation_index) lidx: u32,
    @builtin(global_invocation_id) gid: u32x3,
    @binding(set = 0, binding = 0) rw_scores: view mut [SignedScore],
    @binding(set = 0, binding = 1) rw_u: view mut [u32],
    @binding(set = 0, binding = 2) dst: view mut [f32],
) {
    @workgroup var grid: [[f32; 4]; 4]
    @workgroup var meta_arr: [WgMeta; 4]
    @workgroup var wg_u: [u32; 16]

    let row = lidx >> 2u32
    let col = lidx & 3u32
    grid[row][col] = f32.from(lidx)
    meta_arr[row].scratch[col] = f32.from(gid.x)
    gpu.atomic_store(inout wg_u[lidx], 1u32)
    gpu.barrier()

    let lo = SignedScore.new(-9i32)
    let hi = SignedScore.new(12i32)
    let _mn = gpu.atomic_min(inout rw_scores[gid.x], lo)
    let _mx = gpu.atomic_max(inout rw_scores[gid.x], hi)
    gpu.atomic_store(inout rw_scores[gid.x], lo)

    // Nested side-effecting atomic inside outer atomic operand verifies RVSDG state threading.
    let _nested = gpu.atomic_add(inout rw_u[gid.x], gpu.atomic_add(inout wg_u[lidx], 2u32))
    // Distinct constants verify OpAtomicCompareExchange operand order: Value = desired (222), Comparator = expected (111).
    let _cas = gpu.atomic_compare_exchange(inout rw_u[gid.x], 111u32, 222u32)

    dst[gid.x] = grid[row][col] + meta_arr[row].scratch[col]
}

@vertex
fn vert_mem_barrier_and_atomic(
    @builtin(vertex_index) vidx: u32,
    @binding(set = 0, binding = 0) counters: view mut [u32],
) -> VertOut {
    let old = gpu.atomic_add(inout counters[vidx], 1u32)
    gpu.memory_barrier()
    return VertOut.{ pos: f32x4.new(f32.from(old), 0.0f32, 0.0f32, 1.0f32) }
}

@fragment
fn frag_mem_barrier_and_atomic(
    @location(0) uv: f32x2,
    @binding(set = 0, binding = 0) counters: view mut [u32],
) -> f32x4 {
    let old = gpu.atomic_add(inout counters[0u32], 1u32)
    gpu.memory_barrier()
    return f32x4.new(uv.x, uv.y, f32.from(old), 1.0f32)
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
    dump_words("workgroup_reduce_and_builtins", Shader.spirv(workgroup_reduce_and_builtins))
    dump_words("atomics_u32_all", Shader.spirv(atomics_u32_all))
    dump_words("atomics_i32_all", Shader.spirv(atomics_i32_all))
    dump_words("distinct_2d_wg_and_nested_atomics", Shader.spirv(distinct_2d_wg_and_nested_atomics))
    dump_words("vert_mem_barrier_and_atomic", Shader.spirv(vert_mem_barrier_and_atomic))
    dump_words("frag_mem_barrier_and_atomic", Shader.spirv(frag_mem_barrier_and_atomic))
}
)stria";

struct NegCase
{
    const char* name;
    const char* expectedCode;
    const char* source;
};

constexpr NegCase kNegativeCases[] = {
    {
        "compute_builtin_in_vertex",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg
struct VOut { @builtin(position) pos: f32x4 }
@vertex
fn bad_v(@builtin(global_invocation_id) gid: u32x3) -> VOut {
    return VOut.{ pos: f32x4.new(f32.from(gid.x), 0.0, 0.0, 1.0) }
}
fn main() {}
)stria",
    },
    {
        "compute_builtin_in_fragment",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg
@fragment
fn bad_f(@builtin(local_invocation_index) lidx: u32) -> f32x4 {
    return f32x4.new(f32.from(lidx), 0.0, 0.0, 1.0)
}
fn main() {}
)stria",
    },
    {
        "compute_builtin_wrong_type_gid",
        "E_SEMA_SHADER_TYPE",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c(@builtin(global_invocation_id) gid: u32) {
    let _x = gid
}
fn main() {}
)stria",
    },
    {
        "compute_builtin_wrong_type_lid",
        "E_SEMA_SHADER_TYPE",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c(@builtin(local_invocation_id) lid: f32x3) {
    let _x = lid
}
fn main() {}
)stria",
    },
    {
        "compute_builtin_wrong_type_lidx",
        "E_SEMA_SHADER_TYPE",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c(@builtin(local_invocation_index) lidx: i32) {
    let _x = lidx
}
fn main() {}
)stria",
    },
    {
        "compute_builtin_inout_forbidden",
        "E_SEMA_KERNEL_PARAM",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c(@builtin(global_invocation_id) inout gid: u32x3) {
    let _x = gid
}
fn main() {}
)stria",
    },
    {
        "compute_builtin_duplicate",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c(
    @builtin(local_invocation_id) a: u32x3,
    @builtin(local_invocation_id) b: u32x3,
) {
    let _x = a.x +% b.x
}
fn main() {}
)stria",
    },
    {
        "compute_builtin_duplicate_with_implicit_gid",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c(
    gid: u32,
    @builtin(global_invocation_id) gid2: u32x3,
) {
    let _x = gid +% gid2.x
}
fn main() {}
)stria",
    },
    {
        "workgroup_var_on_host",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg
fn main() {
    @workgroup var tile: [f32; 16]
    tile[0u32] = 1.0f32
}
)stria",
    },
    {
        "workgroup_var_in_fragment",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg
@fragment
fn bad_f(@location(0) uv: f32x2) -> f32x4 {
    @workgroup var tile: [f32; 4]
    tile[0u32] = uv.x
    return f32x4.new(tile[0u32], 0.0, 0.0, 1.0)
}
fn main() {}
)stria",
    },
    {
        "workgroup_var_with_initializer",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c(@builtin(local_invocation_index) lidx: u32) {
    @workgroup var count: u32 = 0u32
    count = lidx
}
fn main() {}
)stria",
    },
    {
        "workgroup_var_missing_type",
        "E_SEMA_SHADER_TYPE",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c() {
    @workgroup var tile
}
fn main() {}
)stria",
    },
    {
        "workgroup_var_bool_illegal",
        "E_SEMA_KERNEL_ILLEGAL_TYPE",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c() {
    @workgroup var flags: [bool; 8]
}
fn main() {}
)stria",
    },
    {
        "workgroup_var_slice_illegal",
        "E_SEMA_KERNEL_ILLEGAL_TYPE",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c() {
    @workgroup var bad: view [f32]
}
fn main() {}
)stria",
    },
    {
        "workgroup_var_sampler_illegal",
        "E_SEMA_KERNEL_ILLEGAL_TYPE",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c() {
    @workgroup var tex: Sampler2D
}
fn main() {}
)stria",
    },
    {
        "barrier_in_fragment",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg
@fragment
fn bad_f(@location(0) uv: f32x2) -> f32x4 {
    gpu.barrier()
    return f32x4.new(uv.x, uv.y, 0.0, 1.0)
}
fn main() {}
)stria",
    },
    {
        "barrier_in_vertex",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg
struct VOut { @builtin(position) pos: f32x4 }
@vertex
fn bad_v(@location(0) p: f32x2) -> VOut {
    gpu.barrier()
    return VOut.{ pos: f32x4.new(p.x, p.y, 0.0, 1.0) }
}
fn main() {}
)stria",
    },
    {
        "barrier_on_host",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg
fn main() {
    gpu.barrier()
}
)stria",
    },
    {
        "memory_barrier_on_host",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg
fn main() {
    gpu.memory_barrier()
}
)stria",
    },
    {
        "atomic_on_host",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg
fn main() {
    var xs: [u32; 4] = [0u32, 0u32, 0u32, 0u32]
    let _ = gpu.atomic_add(inout xs[0u32], 1u32)
}
)stria",
    },
    {
        "atomic_missing_inout",
        "E_SEMA_INOUT_REQUIRED",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c(gid: u32, buf: view mut [u32]) {
    let _ = gpu.atomic_add(buf[gid], 1u32)
}
fn main() {}
)stria",
    },
    {
        "atomic_load_with_inout",
        "E_SEMA_INOUT_UNEXPECTED",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c(gid: u32, buf: view mut [u32]) {
    let _ = gpu.atomic_load(inout buf[gid])
}
fn main() {}
)stria",
    },
    {
        "atomic_on_readonly_ssbo",
        "E_SEMA_IMMUTABLE_ASSIGN",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c(gid: u32, buf: view [u32]) {
    let _ = gpu.atomic_add(inout buf[gid], 1u32)
}
fn main() {}
)stria",
    },
    {
        "atomic_on_f32_elem",
        "E_SEMA_TYPE_MISMATCH",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c(gid: u32, buf: view mut [f32]) {
    let _ = gpu.atomic_add(inout buf[gid], 1.0f32)
}
fn main() {}
)stria",
    },
    {
        "atomic_on_plain_local_scalar",
        "E_SEMA_SHADER_TYPE",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c() {
    var x: u32 = 0u32
    let _ = gpu.atomic_add(inout x, 1u32)
}
fn main() {}
)stria",
    },
    {
        "atomic_on_plain_local_array",
        "E_SEMA_SHADER_TYPE",
        R"stria(module neg
@compute(wg = (8, 1, 1))
fn bad_c(gid: u32) {
    var arr: [u32; 4] = [0u32, 0u32, 0u32, 0u32]
    let _ = gpu.atomic_add(inout arr[gid], 1u32)
}
fn main() {}
)stria",
    },
    {
        "dispatch_cpu_with_compute_builtin",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg
@compute(wg = (4, 1, 1))
fn gpu_only(@builtin(local_invocation_index) lidx: u32, dst: view mut [u32]) {
    dst[lidx] = lidx
}
fn main() {
    var dst: [u32; 4] = [0u32, 0u32, 0u32, 0u32]
    Shader.dispatch_cpu(gpu_only, (1u32, 1u32, 1u32), Slice.as_mut(inout dst))
}
)stria",
    },
    {
        "dispatch_cpu_with_workgroup_before_decl",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg
fn main() {
    var dst: [u32; 4] = [0u32, 0u32, 0u32, 0u32]
    Shader.dispatch_cpu(gpu_wg, (1u32, 1u32, 1u32), Slice.as_mut(inout dst))
}
@compute(wg = (4, 1, 1))
fn gpu_wg(gid: u32, dst: view mut [u32]) {
    @workgroup var tile: [u32; 4]
    tile[gid] = gid
    gpu.barrier()
    dst[gid] = tile[gid]
}
)stria",
    },
    {
        "dispatch_cpu_with_atomic",
        "E_SEMA_GPU_STAGE",
        R"stria(module neg
@compute(wg = (4, 1, 1))
fn gpu_atom(gid: u32, dst: view mut [u32]) {
    let _ = gpu.atomic_add(inout dst[gid], 1u32)
}
fn main() {
    var dst: [u32; 4] = [0u32, 0u32, 0u32, 0u32]
    Shader.dispatch_cpu(gpu_atom, (1u32, 1u32, 1u32), Slice.as_mut(inout dst))
}
)stria",
    },
    {
        "atomic_on_workgroup_simd_index",
        "E_SEMA_SHADER_TYPE",
        R"stria(module neg
@compute(wg = (4, 1, 1))
fn bad_c(@builtin(local_invocation_index) lidx: u32) {
    @workgroup var v: u32x4
    let _ = gpu.atomic_add(inout v[lidx], 1u32)
}
fn main() {}
)stria",
    },
    {
        "atomic_on_workgroup_simd_lane",
        "E_SEMA_SHADER_TYPE",
        R"stria(module neg
@compute(wg = (4, 1, 1))
fn bad_c() {
    @workgroup var v: u32x4
    let _ = gpu.atomic_add(inout v.x, 1u32)
}
fn main() {}
)stria",
    },
    {
        "atomic_on_ssbo_simd_lane",
        "E_SEMA_SHADER_TYPE",
        R"stria(module neg
@compute(wg = (4, 1, 1))
fn bad_c(@builtin(global_invocation_id) gid: u32x3, buf: view mut [u32x4]) {
    let _ = gpu.atomic_add(inout buf[gid.x].x, 1u32)
}
fn main() {}
)stria",
    },
    {
        "unknown_attr_on_var",
        "E_SEMA_UNKNOWN_ATTR",
        R"stria(module neg
@compute(wg = (4, 1, 1))
fn bad_c() {
    @unknown var x: u32 = 0u32
    let _ = x
}
fn main() {}
)stria",
    },
    {
        "workgroup_attr_with_args",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg
@compute(wg = (4, 1, 1))
fn bad_c() {
    @workgroup(1) var x: u32
}
fn main() {}
)stria",
    },
    {
        "workgroup_attr_duplicate",
        "E_SEMA_SHADER_ATTR",
        R"stria(module neg
@compute(wg = (4, 1, 1))
fn bad_c() {
    @workgroup @workgroup var x: u32
}
fn main() {}
)stria",
    },
    {
        "workgroup_attr_on_let",
        "E_PARSE_EXPECTED",
        R"stria(module neg
@compute(wg = (4, 1, 1))
fn bad_c() {
    @workgroup let x: u32 = 0u32
}
fn main() {}
)stria",
    },
    {
        "workgroup_var_cyclic_flat_struct",
        "E_SEMA_KERNEL_ILLEGAL_TYPE",
        R"stria(module neg
@flat
struct Bad {
    next: Bad,
}
@compute(wg = (4, 1, 1))
fn bad_c() {
    @workgroup var x: Bad
}
fn main() {}
)stria",
    },
};

} // namespace SpirvComputeSyncDetail

TEST(SpirvComputeSyncTest, BootstrapEmitValidateOpcodesDecorationsAndStrictC11)
{
    const auto u = SpirvComputeSyncDetail::checkSource(SpirvComputeSyncDetail::kComputeSyncProgram);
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
        SpirvComputeSyncDetail::validateSpirv15Vulkan12(sr.words, "bootstrap-direct:" + name);
        directWords[name] = sr.words;
    }
    ASSERT_EQ(directWords.size(), 6U);

    // Verify all 5 compute builtins, workgroup globals, barriers, and OpEntryPoint interface listing.
    {
        const auto& w = directWords.at("workgroup_reduce_and_builtins");
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasBuiltIn(w, 24U)); // NumWorkgroups
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasBuiltIn(w, 26U)); // WorkgroupId
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasBuiltIn(w, 27U)); // LocalInvocationId
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasBuiltIn(w, 28U)); // GlobalInvocationId
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasBuiltIn(w, 29U)); // LocalInvocationIndex
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 224U)); // OpControlBarrier
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 225U)); // OpMemoryBarrier
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 227U)); // OpAtomicLoad
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 228U)); // OpAtomicStore
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 234U)); // OpAtomicIAdd
        SpirvComputeSyncDetail::verifyEntryPointListsAllGlobalsAndWorkgroupHasNoInit(w, "workgroup_reduce_and_builtins",
                                                                                     3U);
        SpirvComputeSyncDetail::verifyAtomicAndBarrierSemantics(w, "workgroup_reduce_and_builtins", true, true, 0U, 0U);
    }

    // Verify all unsigned atomic opcodes.
    {
        const auto& w = directWords.at("atomics_u32_all");
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 224U)); // OpControlBarrier
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 227U)); // OpAtomicLoad
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 228U)); // OpAtomicStore
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 229U)); // OpAtomicExchange
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 230U)); // OpAtomicCompareExchange
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 234U)); // OpAtomicIAdd
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 237U)); // OpAtomicUMin
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 239U)); // OpAtomicUMax
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 240U)); // OpAtomicAnd
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 241U)); // OpAtomicOr
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 242U)); // OpAtomicXor
        SpirvComputeSyncDetail::verifyEntryPointListsAllGlobalsAndWorkgroupHasNoInit(w, "atomics_u32_all", 1U);
        SpirvComputeSyncDetail::verifyAtomicAndBarrierSemantics(w, "atomics_u32_all", true, false, 0U, 0U);
    }

    // Verify all signed atomic opcodes.
    {
        const auto& w = directWords.at("atomics_i32_all");
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 227U)); // OpAtomicLoad
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 228U)); // OpAtomicStore
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 229U)); // OpAtomicExchange
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 230U)); // OpAtomicCompareExchange
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 234U)); // OpAtomicIAdd
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 236U)); // OpAtomicSMin
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 238U)); // OpAtomicSMax
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 240U)); // OpAtomicAnd
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 241U)); // OpAtomicOr
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 242U)); // OpAtomicXor
        SpirvComputeSyncDetail::verifyEntryPointListsAllGlobalsAndWorkgroupHasNoInit(w, "atomics_i32_all", 1U);
        SpirvComputeSyncDetail::verifyAtomicAndBarrierSemantics(w, "atomics_i32_all", true, false, 0U, 0U);
    }

    // Verify distinct i32 signed atomics, 2D @workgroup stores, nested atomics, and CAS operand order.
    {
        const auto& w = directWords.at("distinct_2d_wg_and_nested_atomics");
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 236U)); // OpAtomicSMin (distinct i32)
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 238U)); // OpAtomicSMax (distinct i32)
        EXPECT_FALSE(SpirvComputeSyncDetail::spirvHasOpcode(w, 237U)); // must not emit OpAtomicUMin
        EXPECT_FALSE(SpirvComputeSyncDetail::spirvHasOpcode(w, 239U)); // must not emit OpAtomicUMax
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 230U)); // OpAtomicCompareExchange
        SpirvComputeSyncDetail::verifyEntryPointListsAllGlobalsAndWorkgroupHasNoInit(
            w, "distinct_2d_wg_and_nested_atomics", 3U);
        SpirvComputeSyncDetail::verifyAtomicAndBarrierSemantics(w, "distinct_2d_wg_and_nested_atomics", true, false,
                                                                222U, 111U);
    }

    // Verify vertex memory barrier (no WorkgroupMemory bit) + SSBO atomic.
    {
        const auto& w = directWords.at("vert_mem_barrier_and_atomic");
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 225U)); // OpMemoryBarrier
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 234U)); // OpAtomicIAdd
        SpirvComputeSyncDetail::verifyEntryPointListsAllGlobalsAndWorkgroupHasNoInit(w, "vert_mem_barrier_and_atomic",
                                                                                     0U);
        SpirvComputeSyncDetail::verifyAtomicAndBarrierSemantics(w, "vert_mem_barrier_and_atomic", false, true, 0U, 0U);
    }

    // Verify fragment memory barrier (no WorkgroupMemory bit) + SSBO atomic.
    {
        const auto& w = directWords.at("frag_mem_barrier_and_atomic");
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 225U)); // OpMemoryBarrier
        EXPECT_TRUE(SpirvComputeSyncDetail::spirvHasOpcode(w, 234U)); // OpAtomicIAdd
        SpirvComputeSyncDetail::verifyEntryPointListsAllGlobalsAndWorkgroupHasNoInit(w, "frag_mem_barrier_and_atomic",
                                                                                     0U);
        SpirvComputeSyncDetail::verifyAtomicAndBarrierSemantics(w, "frag_mem_barrier_and_atomic", false, true, 0U, 0U);
    }

    // Verify formatter and linter accept the new syntax cleanly.
    std::string formatted;
    std::string fmtErr;
    ASSERT_TRUE(Stria::formatStriaSource(SpirvComputeSyncDetail::kComputeSyncProgram, formatted, fmtErr)) << fmtErr;
    EXPECT_EQ(formatted, SpirvComputeSyncDetail::kComputeSyncProgram);
    const auto lintRes =
        Stria::lintStriaSource("compute_sync_demo.stria", SpirvComputeSyncDetail::kComputeSyncProgram, false);
    EXPECT_FALSE(lintRes.hasSyntaxErrors);
    EXPECT_TRUE(lintRes.diagnostics.empty()) << Stria::renderLintHuman(lintRes.diagnostics, false);

    // Emit C11, compile with every detected C11 compiler, run, and confirm embedded Shader.spirv matches.
    Stria::DiagSink emitDiags;
    const std::string cSrc = Stria::emitC11(u.ast, u.root, u.strings, u.sema, emitDiags, &u.sources);
    ASSERT_FALSE(emitDiags.hasErrors()) << emitDiags.renderHuman(u.sources);

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_csync_boot_c11");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto cPath = tmpDir / "compute_sync.c";
    ASSERT_TRUE(StriaTest::writeTextFile(cPath, cSrc));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    for (const auto& cc : compilers) {
        const auto binPath = tmpDir / ("csync_" + std::filesystem::path(cc).filename().string());
        std::string buildErr;
        ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, cc, binPath, buildErr)) << "cc=" << cc << "\n"
                                                                                         << buildErr;
        const auto runRes = StriaTest::runCommand({binPath.string()});
        ASSERT_EQ(runRes.exitCode, 0) << "cc=" << cc << "\nstderr:\n" << runRes.stderrText;
        EXPECT_TRUE(runRes.stderrText.empty()) << "cc=" << cc << "\nstderr:\n" << runRes.stderrText;
        const auto dumped = SpirvComputeSyncDetail::parseDumpedSpirvStdout(runRes.stdoutText);
        ASSERT_EQ(dumped.size(), 6U);
        for (const auto& [name, words] : directWords) {
            ASSERT_TRUE(dumped.contains(name)) << name;
            EXPECT_EQ(dumped.at(name), words) << "embedded C11 mismatch for " << name;
        }
    }
}

TEST(SpirvComputeSyncTest, BootstrapNegativeDiagnostics)
{
    for (const auto& tc : SpirvComputeSyncDetail::kNegativeCases) {
        const auto u = SpirvComputeSyncDetail::checkSource(tc.source);
        EXPECT_TRUE(u.diags.hasErrors()) << tc.name;
        EXPECT_TRUE(u.hasCode(tc.expectedCode)) << tc.name << " expected " << tc.expectedCode << ", got:\n"
                                                << u.diags.renderHuman(u.sources);
    }
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(SpirvComputeSyncTest, SelfHostByteParitySpirvValNativeElfAndNegatives)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_csync_selfhost");
    ASSERT_FALSE(tmpDir.empty());
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto cacheDir = tmpDir / "xdg_cache";
    std::filesystem::create_directories(cacheDir);

    const StriaTest::ScopedSetEnv stdEnv("STRIA_STD_DIR", selfHost->stdDir.string());
    const StriaTest::ScopedSetEnv cacheEnv("XDG_CACHE_HOME", cacheDir.string());

    // Reference SPIR-V 1.5 words from bootstrap compiler.
    const auto uBoot = SpirvComputeSyncDetail::checkSource(SpirvComputeSyncDetail::kComputeSyncProgram);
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
    ASSERT_EQ(bootWords.size(), 6U);

    const auto srcPath = tmpDir / "compute_sync_demo.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, SpirvComputeSyncDetail::kComputeSyncProgram));

    // 1. Self-hosted emit-c + strict C11 build + byte-for-byte parity + spirv-val.
    const auto cPath = tmpDir / "compute_sync_sh.c";
    const auto emitRes =
        StriaTest::runCommand({selfHost->native.string(), "emit-c", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty());
    const auto cBin = tmpDir / "compute_sync_sh_c11";
    std::string buildErr;
    ASSERT_TRUE(StriaSelfHost::buildStandaloneProgram(cPath, compilers.front(), cBin, buildErr)) << buildErr;

    const auto cRun = StriaTest::runCommand({cBin.string()});
    ASSERT_EQ(cRun.exitCode, 0) << cRun.stderrText;
    EXPECT_TRUE(cRun.stderrText.empty()) << cRun.stderrText;
    const auto shCWords = SpirvComputeSyncDetail::parseDumpedSpirvStdout(cRun.stdoutText);
    ASSERT_EQ(shCWords.size(), 6U);
    for (const auto& [name, words] : bootWords) {
        ASSERT_TRUE(shCWords.contains(name)) << name;
        SpirvComputeSyncDetail::validateSpirv15Vulkan12(shCWords.at(name), "selfhost-c11:" + name);
        EXPECT_EQ(shCWords.at(name), words) << "bootstrap vs selfhost-c11 mismatch for " << name;
    }

    // 2. Self-hosted native x86-64 ELF64 build with PATH="" + byte-for-byte parity.
    const auto nativeBin = tmpDir / "compute_sync_sh_native";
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
    const auto shNatWords = SpirvComputeSyncDetail::parseDumpedSpirvStdout(natRun.stdoutText);
    ASSERT_EQ(shNatWords.size(), 6U);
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
    for (const auto& tc : SpirvComputeSyncDetail::kNegativeCases) {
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
