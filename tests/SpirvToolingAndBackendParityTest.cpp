// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "McpServer.h"
#include "Parser.h"
#include "Query.h"
#include "Rvsdg.h"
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
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace SpirvToolingAndBackendParityDetail {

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
    const auto tmpDir = StriaTest::makeUniqueTempDir("stria_spv_val");
    ASSERT_FALSE(tmpDir.empty()) << label;
    const StriaTest::TempDirGuard guard(tmpDir);
    const auto spvPath = guard.path() / "shader.spv";
    {
        std::ofstream out(spvPath, std::ios::binary);
        ASSERT_TRUE(out.good()) << label;
        for (const uint32_t w : words) {
            const uint8_t b[4] = {
                static_cast<uint8_t>(w & 0xFFU),
                static_cast<uint8_t>((w >> 8U) & 0xFFU),
                static_cast<uint8_t>((w >> 16U) & 0xFFU),
                static_cast<uint8_t>((w >> 24U) & 0xFFU),
            };
            out.write(reinterpret_cast<const char*>(b), 4);
        }
    }
    const auto res = StriaTest::runCommand({"spirv-val", "--target-env", "vulkan1.2", spvPath.string()});
    EXPECT_EQ(res.exitCode, 0) << label << "\nstdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
}

std::map<std::string, std::vector<uint32_t>> compileAllShadersInProcess(std::string_view src)
{
    std::map<std::string, std::vector<uint32_t>> out;
    Stria::SourceManager sources;
    Stria::StringPool strings;
    Stria::DiagSink diags;
    Stria::AstPool ast;
    const auto fid = sources.addFile("<shader_ref>", std::string(src));
    const auto tokens = Stria::lexFile(fid, sources, strings, diags);
    const auto root = Stria::parseFile(tokens, sources, strings, ast, diags);
    EXPECT_FALSE(diags.hasErrors()) << (diags.diagnostics().empty() ? "" : diags.diagnostics()[0].message);
    if (diags.hasErrors()) {
        return out;
    }
    const auto sema = Stria::checkModule(ast, root, strings, diags);
    EXPECT_FALSE(diags.hasErrors()) << (diags.diagnostics().empty() ? "" : diags.diagnostics()[0].message);
    if (diags.hasErrors()) {
        return out;
    }
    const auto rvsdg = Stria::buildAndOptimizeRvsdg(ast, strings, sema);
    for (const auto& ki : sema.kernels) {
        if (ki.fnIdx >= sema.fns.size()) {
            continue;
        }
        uint32_t rvsdgIdx = UINT32_MAX;
        for (size_t ri = 0U; ri < rvsdg.functions.size(); ++ri) {
            if (rvsdg.functions[ri].fnIdx == ki.fnIdx) {
                rvsdgIdx = static_cast<uint32_t>(ri);
                break;
            }
        }
        EXPECT_NE(rvsdgIdx, UINT32_MAX);
        if (rvsdgIdx == UINT32_MAX) {
            continue;
        }
        const auto spv = Stria::emitKernelSpirv(rvsdg, rvsdgIdx, sema, strings);
        EXPECT_TRUE(spv.ok) << spv.error;
        if (spv.ok) {
            out.emplace(std::string(strings.view(sema.fns[ki.fnIdx].name)), spv.words);
        }
    }
    return out;
}

bool readUleb128(const std::vector<uint8_t>& bytes, size_t& pos, uint64_t& out)
{
    out = 0U;
    unsigned shift = 0U;
    while (pos < bytes.size() && shift < 64U) {
        const uint8_t b = bytes[pos++];
        out |= static_cast<uint64_t>(b & 0x7FU) << shift;
        if ((b & 0x80U) == 0U) {
            return true;
        }
        shift += 7U;
    }
    return false;
}

bool readSleb128(const std::vector<uint8_t>& bytes, size_t& pos, int64_t& out)
{
    out = 0;
    unsigned shift = 0U;
    uint8_t b = 0U;
    while (pos < bytes.size() && shift < 64U) {
        b = bytes[pos++];
        out |= static_cast<int64_t>(static_cast<uint64_t>(b & 0x7FU) << shift);
        shift += 7U;
        if ((b & 0x80U) == 0U) {
            if (shift < 64U && (b & 0x40U) != 0U) {
                out |= -static_cast<int64_t>(1ULL << shift);
            }
            return true;
        }
    }
    return false;
}

struct WasmDataSegment
{
    uint64_t baseAddr = 0U;
    std::vector<uint8_t> bytes;
};

// Extracts active and passive Wasm32/Wasm64 data segments (section id 11) with decoded base addresses.
std::vector<WasmDataSegment> parseWasmDataSegments(const std::vector<uint8_t>& wasm)
{
    std::vector<WasmDataSegment> segs;
    if (wasm.size() < 8U || wasm[0] != 0x00U || wasm[1] != 0x61U || wasm[2] != 0x73U || wasm[3] != 0x6DU
        || wasm[4] != 0x01U || wasm[5] != 0x00U || wasm[6] != 0x00U || wasm[7] != 0x00U) {
        return segs;
    }
    size_t pos = 8U;
    while (pos < wasm.size()) {
        const uint8_t secId = wasm[pos++];
        uint64_t secSize = 0U;
        if (!readUleb128(wasm, pos, secSize) || secSize > wasm.size() - pos) {
            return {};
        }
        const size_t secEnd = pos + static_cast<size_t>(secSize);
        if (secId == 11U) {
            uint64_t count = 0U;
            if (!readUleb128(wasm, pos, count)) {
                return {};
            }
            for (uint64_t i = 0U; i < count && pos < secEnd; ++i) {
                uint64_t flags = 0U;
                if (!readUleb128(wasm, pos, flags)) {
                    return {};
                }
                uint64_t baseAddr = 0U;
                if (flags == 0U || flags == 2U) {
                    if (flags == 2U) {
                        uint64_t memIdx = 0U;
                        if (!readUleb128(wasm, pos, memIdx)) {
                            return {};
                        }
                    }
                    if (pos >= secEnd) {
                        return {};
                    }
                    const uint8_t op = wasm[pos++];
                    if (op != 0x41U && op != 0x42U) {
                        return {};
                    }
                    int64_t addrSigned = 0;
                    if (!readSleb128(wasm, pos, addrSigned) || addrSigned < 0) {
                        return {};
                    }
                    if (pos >= secEnd || wasm[pos++] != 0x0BU) {
                        return {};
                    }
                    baseAddr = static_cast<uint64_t>(addrSigned);
                } else if (flags != 1U) {
                    return {};
                }
                uint64_t dataLen = 0U;
                if (!readUleb128(wasm, pos, dataLen) || dataLen > secEnd - pos) {
                    return {};
                }
                WasmDataSegment seg;
                seg.baseAddr = baseAddr;
                seg.bytes.assign(wasm.begin() + static_cast<std::ptrdiff_t>(pos),
                                 wasm.begin() + static_cast<std::ptrdiff_t>(pos + dataLen));
                segs.push_back(std::move(seg));
                pos += static_cast<size_t>(dataLen);
            }
        }
        pos = secEnd;
    }
    return segs;
}

bool bytesContainWords(const WasmDataSegment& seg, const std::vector<uint32_t>& words)
{
    if (words.empty() || seg.bytes.size() < words.size() * 4U) {
        return false;
    }
    std::vector<uint8_t> needle;
    needle.reserve(words.size() * 4U);
    for (const uint32_t w : words) {
        needle.push_back(static_cast<uint8_t>(w & 0xFFU));
        needle.push_back(static_cast<uint8_t>((w >> 8U) & 0xFFU));
        needle.push_back(static_cast<uint8_t>((w >> 16U) & 0xFFU));
        needle.push_back(static_cast<uint8_t>((w >> 24U) & 0xFFU));
    }
    auto searchFrom = seg.bytes.begin();
    while (searchFrom != seg.bytes.end()) {
        const auto it = std::search(searchFrom, seg.bytes.end(), needle.begin(), needle.end());
        if (it == seg.bytes.end()) {
            return false;
        }
        const uint64_t offset = static_cast<uint64_t>(std::distance(seg.bytes.begin(), it));
        if (((seg.baseAddr + offset) % 4U) == 0U) {
            return true;
        }
        searchFrom = it + 1;
    }
    return false;
}

uint16_t readLe16(const std::vector<uint8_t>& b, size_t off)
{
    return static_cast<uint16_t>(b[off]) | static_cast<uint16_t>(static_cast<uint16_t>(b[off + 1U]) << 8U);
}

uint32_t readLe32(const std::vector<uint8_t>& b, size_t off)
{
    return static_cast<uint32_t>(b[off]) | (static_cast<uint32_t>(b[off + 1U]) << 8U)
        | (static_cast<uint32_t>(b[off + 2U]) << 16U) | (static_cast<uint32_t>(b[off + 3U]) << 24U);
}

uint64_t readLe64(const std::vector<uint8_t>& b, size_t off)
{
    return static_cast<uint64_t>(readLe32(b, off)) | (static_cast<uint64_t>(readLe32(b, off + 4U)) << 32U);
}

void validateAarch64Elf64(const std::vector<uint8_t>& bytes, const std::string& label)
{
    ASSERT_GE(bytes.size(), 64U) << label;
    EXPECT_EQ(bytes[0], 0x7FU) << label;
    EXPECT_EQ(bytes[1], 'E') << label;
    EXPECT_EQ(bytes[2], 'L') << label;
    EXPECT_EQ(bytes[3], 'F') << label;
    EXPECT_EQ(bytes[4], 2U) << label; // ELFCLASS64
    EXPECT_EQ(bytes[5], 1U) << label; // ELFDATA2LSB
    EXPECT_EQ(readLe16(bytes, 18U), 183U) << label; // EM_AARCH64
    const uint64_t eEntry = readLe64(bytes, 24U);
    const uint64_t ePhoff = readLe64(bytes, 32U);
    const uint16_t ePhentsize = readLe16(bytes, 54U);
    const uint16_t ePhnum = readLe16(bytes, 56U);
    EXPECT_NE(eEntry, 0U) << label;
    ASSERT_GE(ePhnum, 1U) << label;
    ASSERT_GE(ePhentsize, 56U) << label;
    const uint64_t phTotal = static_cast<uint64_t>(ePhnum) * static_cast<uint64_t>(ePhentsize);
    ASSERT_LE(ePhoff, bytes.size()) << label;
    ASSERT_LE(phTotal, bytes.size() - ePhoff) << label;
    bool hasPtLoad = false;
    for (uint16_t i = 0U; i < ePhnum; ++i) {
        const size_t ph = static_cast<size_t>(ePhoff + static_cast<uint64_t>(i) * ePhentsize);
        const uint32_t pType = readLe32(bytes, ph);
        if (pType == 1U) { // PT_LOAD
            hasPtLoad = true;
            const uint64_t pOffset = readLe64(bytes, ph + 8U);
            const uint64_t pFilesz = readLe64(bytes, ph + 32U);
            EXPECT_LE(pOffset, bytes.size()) << label;
            if (pOffset <= bytes.size()) {
                EXPECT_LE(pFilesz, bytes.size() - pOffset) << label;
            }
        }
    }
    EXPECT_TRUE(hasPtLoad) << label;
}

std::string jsonFieldStr(const Stria::JsonValue& obj, const char* key)
{
    const auto* f = obj.find(key);
    EXPECT_NE(f, nullptr) << "missing JSON field: " << key;
    if (f == nullptr) {
        return {};
    }
    EXPECT_EQ(f->kind, Stria::JsonValue::Kind::String) << "field not string: " << key;
    return f->strVal;
}

bool jsonFieldBool(const Stria::JsonValue& obj, const char* key, bool fallback = false)
{
    const auto* f = obj.find(key);
    EXPECT_NE(f, nullptr) << "missing JSON field: " << key;
    if (f == nullptr) {
        return fallback;
    }
    EXPECT_EQ(f->kind, Stria::JsonValue::Kind::Bool) << "field not bool: " << key;
    return f->boolVal;
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
StriaTest::ProcResult runCommandWithStdinFile(const std::vector<std::string>& args,
                                              const std::filesystem::path& stdinFile)
{
    StriaTest::ProcResult res;
    if (args.empty()) {
        return res;
    }
    int outPipe[2] = {-1, -1};
    int errPipe[2] = {-1, -1};
    if (pipe2(outPipe, O_CLOEXEC) != 0) {
        return res;
    }
    if (pipe2(errPipe, O_CLOEXEC) != 0) {
        close(outPipe[0]);
        close(outPipe[1]);
        return res;
    }
    std::vector<char*> argv;
    argv.reserve(args.size() + 1U);
    for (const auto& s : args) {
        argv.push_back(const_cast<char*>(s.c_str()));
    }
    argv.push_back(nullptr);

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, stdinFile.c_str(), O_RDONLY, 0);
    posix_spawn_file_actions_adddup2(&actions, outPipe[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, errPipe[1], STDERR_FILENO);

    pid_t pid = 0;
    const int rc = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    close(outPipe[1]);
    close(errPipe[1]);
    if (rc != 0) {
        close(outPipe[0]);
        close(errPipe[0]);
        return res;
    }

    pollfd fds[2];
    fds[0].fd = outPipe[0];
    fds[0].events = POLLIN;
    fds[1].fd = errPipe[0];
    fds[1].events = POLLIN;
    int openCount = 2;
    char buf[4096];
    while (openCount > 0) {
        const int pr = poll(fds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        for (int i = 0; i < 2; ++i) {
            if (fds[i].fd < 0) {
                continue;
            }
            if ((fds[i].revents & POLLNVAL) != 0) {
                fds[i].fd = -1;
                --openCount;
                continue;
            }
            if ((fds[i].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                const ssize_t n = read(fds[i].fd, buf, sizeof(buf));
                if (n > 0) {
                    if (i == 0) {
                        res.stdoutText.append(buf, static_cast<size_t>(n));
                    } else {
                        res.stderrText.append(buf, static_cast<size_t>(n));
                    }
                } else if (n == 0 || errno != EINTR) {
                    close(fds[i].fd);
                    fds[i].fd = -1;
                    --openCount;
                }
            }
        }
    }
    if (fds[0].fd >= 0) {
        close(fds[0].fd);
    }
    if (fds[1].fd >= 0) {
        close(fds[1].fd);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return res;
        }
    }
    if (WIFEXITED(status)) {
        res.exitCode = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        res.exitCode = 128 + WTERMSIG(status);
    }
    return res;
}
#endif

std::string jsonEscapePath(const std::string& p)
{
    std::string out;
    out.reserve(p.size() + 4U);
    for (const char ch : p) {
        if (ch == '\\' || ch == '"') {
            out.push_back('\\');
        }
        out.push_back(ch);
    }
    return out;
}

int64_t jsonAsInt(const Stria::JsonValue* v)
{
    if (v == nullptr) {
        return -1;
    }
    if (v->kind == Stria::JsonValue::Kind::Uint) {
        return static_cast<int64_t>(v->uintVal);
    }
    if (v->kind == Stria::JsonValue::Kind::Int) {
        return v->intVal;
    }
    return -1;
}

const char* kRichShadersSource = R"stria(module shader_reflect

@spec_const(id = 0)
const WG_X: u32 = 8u32

@spec_const(id = 1)
const GAIN: f32 = 1.5f32

@spec_const(id = 2)
const ENABLE_BIAS: bool = true

@flat @layout(std140)
struct CameraUbo {
    mvp: mat4,
    tint: f32x4,
}

@flat @layout(std430)
struct DrawPush {
    scale: f32,
    offset: f32,
    flags: u32,
    pad: u32,
}

struct VsOut {
    @builtin(position) pos: f32x4,
    @location(0) @interp(flat) vert_id: i32,
    @location(1) uv: f32x2,
}

struct FsOut {
    @location(0) @index(0) color0: f32x4,
    @location(0) @index(1) color1: f32x4,
    @builtin(frag_depth) depth: f32,
}

@vertex
fn vs_main(
    @location(0) in_pos: f32x3,
    @builtin(vertex_index) vid: i32,
    @binding(set = 0, binding = 0) cam: Uniform[CameraUbo],
    push: DrawPush,
) -> VsOut {
    let p4 = f32x4.new(in_pos.x * push.scale, in_pos.y * push.scale, in_pos.z, 1.0f32)
    VsOut.{
        pos: cam.mvp * p4,
        vert_id: vid,
        uv: f32x2.new(in_pos.x, in_pos.y),
    }
}

@fragment
@early_fragment_tests
@depth(greater)
fn fs_main(
    @location(0) @interp(flat) vert_id: i32,
    @location(1) uv: f32x2,
    @builtin(frag_coord) fc: f32x4,
    @binding(set = 0, binding = 0) tex: Texture2D,
    @binding(set = 0, binding = 1) samp: Sampler,
    @binding(set = 1, binding = 0) palettes: [Sampler2D; 4],
    @binding(set = 2, binding = 0) bindless: view [Texture2D],
) -> FsOut {
    let base = Texture2D.sample(tex, samp, uv)
    let pal = Sampler2D.sample(palettes[0u32], samp_uv(uv))
    let extra = Texture2D.sample_lod(bindless[gpu.non_uniform(0u32)], samp, uv, 0.0f32)
    let d = gpu.clamp(fc.z + (f32.from(vert_id) * 0.001f32), 0.0f32, 1.0f32)
    FsOut.{
        color0: base + extra,
        color1: pal,
        depth: d,
    }
}

fn samp_uv(uv: f32x2) -> f32x2 {
    uv
}

@compute(wg = (WG_X, 2, 1), fp = .exact)
fn cs_main(
    @builtin(global_invocation_id) gid: u32x3,
    @binding(set = 0, binding = 0) @format(rgba16f) @readonly src_img: StorageImage2D,
    @binding(set = 0, binding = 1) @format(rgba16f) @writeonly dst_img: StorageImage2D,
    @binding(set = 0, binding = 2) ro_buf: view [f32],
    @binding(set = 0, binding = 3) rw_buf: view mut [f32],
    push: DrawPush,
) {
    let coord = i32x2.new(i32.trunc(gid.x), i32.trunc(gid.y))
    let px = StorageImage2D.image_load(src_img, coord)
    let bias = if ENABLE_BIAS { push.offset } else { 0.0f32 }
    let idx = gid.x
    let v = (ro_buf[idx] * GAIN) + bias
    rw_buf[idx] = v + px.x
    StorageImage2D.image_store(dst_img, coord, f32x4.new(v, px.y, px.z, 1.0f32))
}

fn main() -> i32 {
    0
}
)stria";

const char* kCpuDispatchParitySource = R"stria(module cpu_dispatch_parity

@spec_const(id = 0)
const EXTRA_SCALE: f32 = 2.0f32

@flat @layout(std430)
struct KernelPush {
    gain: f32,
    bias: f32,
    mask: u32,
    mode: u32,
}

fn mix_helper(a: f32, b: f32, t: f32) -> f32 {
    gpu.mix(a, b, t)
}

@compute(wg = (4, 1, 1), fp = .exact)
fn k_math_1d(gid: u32, src: view [f32], dst: view mut [f32], p: KernelPush) {
    let base = src[gid]
    let oob_zero = src[gid +% 64u32]
    let v2 = f32x2.new(base, base + 1.0f32)
    let m = mat2.new(f32x2.new(2.0f32, 0.0f32), f32x2.new(1.0f32, 3.0f32))
    let mt = gpu.transpose(m)
    let mi = gpu.inverse(m)
    let prod = m * mi
    let det_prod = gpu.determinant(prod)
    let mv = mt * v2

    let v4 = f32x4.new(mv.x, mv.y, p.gain, p.bias)
    let cond = v4 > f32x4.splat(1.0f32)
    let sel = gpu.select(cond, v4, f32x4.splat(0.5f32))
    let any_hi = if gpu.any(cond) { 1.0f32 } else { 0.0f32 }
    let all_hi = if gpu.all(cond) { 1.0f32 } else { 0.0f32 }

    let packed = gpu.pack_unorm4x8(f32x4.new(0.0f32, 0.5f32, 1.0f32, 0.25f32))
    let unpacked = gpu.unpack_unorm4x8(packed)
    let hpacked = gpu.pack_half2x16(f32x2.new(1.5f32, -2.0f32))
    let hunpacked = gpu.unpack_half2x16(hpacked)

    let bits_val = (gid +% 1u32) | (p.mask & 0xF0u32)
    let bit_score = gpu.clz(bits_val) +% gpu.ctz(bits_val) +% gpu.popcnt(bits_val)
    let extracted = gpu.bitfield_extract(bits_val, 2u32, 4u32)
    let inserted = gpu.bitfield_insert(0u32, extracted, 1u32, 4u32)

    let adj = match p.mode {
        0u32 => mix_helper(sel.x, sel.y, 0.25f32),
        1u32 => gpu.smoothstep(0.0f32, 4.0f32, base),
        _ => gpu.fract(base + 0.75f32),
    }

    let total = (adj * EXTRA_SCALE) + det_prod + oob_zero + any_hi + all_hi +
        unpacked.z + hunpacked.x + hunpacked.y +
        f32.from(bit_score +% inserted)
    dst[gid] = gpu.round(total * 100.0f32)
    // Out-of-bounds write must be a safe no-op even when the index is in a register.
    let oob_idx = gid +% 64u32
    dst[oob_idx] = 99999.0f32
}

@compute(wg = (4, 1, 1), fp = .exact)
fn k_edge_cases(gid: u32, dst: view mut [u32]) {
    // 1. Vector lane OOB read returns 0 without trapping.
    let v4 = f32x4.new(1.0f32, 2.0f32, 3.0f32, 4.0f32)
    let oob_lane = bitcast.[u32](v4[gid +% 8u32])

    // 2. boolx4 logical and/or and component-wise == / !=.
    let c1 = v4 > f32x4.splat(1.5f32)
    let c2 = v4 < f32x4.splat(3.5f32)
    let band = c1 and c2
    let bor = c1 or c2
    let beq: boolx4 = band == bor
    let bne: boolx4 = band != bor
    let sel_eq = gpu.select(beq, u32x4.splat(1u32), u32x4.splat(0u32))
    let sel_ne = gpu.select(bne, u32x4.splat(2u32), u32x4.splat(0u32))
    let bool_score = sel_eq.x +% sel_eq.y +% sel_eq.z +% sel_eq.w +% sel_ne.x +% sel_ne.y +% sel_ne.z +% sel_ne.w

    // 3. Rvalue matrix indexing: (m * mi)[0], gpu.transpose(m)[1], mat2.diag(2.0)[0].
    let m = mat2.new(f32x2.new(2.0f32, 0.0f32), f32x2.new(1.0f32, 3.0f32))
    let mi = gpu.inverse(m)
    let rcol0 = (m * mi)[0u32]
    let tcol1 = gpu.transpose(m)[1u32]
    let dcol0 = mat2.diag(2.0f32)[0u32]
    let rmat_score = u32.trunc(i32.trunc(gpu.round((rcol0.x + tcol1.x + dcol0.x) * 10.0f32)))

    // 4. Bitfield extract/insert edge cases (offset >= 32, bits >= 32, offset + bits > 32).
    let bf_u_oob = gpu.bitfield_extract(0xABCDEF12u32, 32u32, 8u32)
    let bf_u_full = gpu.bitfield_extract(0x12345678u32, 4u32, 32u32)
    let bf_s_clamp = bitcast.[u32](gpu.bitfield_extract(bitcast.[i32](0xF0000000u32), 28u32, 8u32))
    let bf_ins_oob = gpu.bitfield_insert(0x11223344u32, 0xFFu32, 32u32, 8u32)
    let bf_ins_full = gpu.bitfield_insert(0x11223344u32, 0xAABBCCDDu32, 4u32, 32u32)
    let bf_score = bf_u_oob ^ bf_u_full ^ bf_s_clamp ^ bf_ins_oob ^ bf_ins_full

    // 5. Exact single-rounding gpu.fma (1 + 2^-23)*(1 + 2^-23) - (1 + 2^-22) == 2^-46 (0x28800000).
    let fa = bitcast.[f32](0x3F800001u32)
    let fb = bitcast.[f32](0x3F800001u32)
    let fc = bitcast.[f32](0xBF800002u32)
    let fma_bits = bitcast.[u32](gpu.fma(fa, fb, fc))

    // 6. pack_half2x16 ties-to-even, subnormal, and NaN payload preservation.
    let h_tie = gpu.pack_half2x16(f32x2.new(bitcast.[f32](0x3F801000u32), bitcast.[f32](0x3F803000u32)))
    let h_sub = gpu.pack_half2x16(f32x2.new(bitcast.[f32](0x33800000u32), bitcast.[f32](0x7FC12000u32)))

    // 7. NaN-ignoring min/max, step, face_forward, and signed i32 abs(INT32_MIN).
    let nan_f = bitcast.[f32](0x7FC00000u32)
    let nmin_b = bitcast.[u32](gpu.min(nan_f, 3.0f32))
    let nmax_b = bitcast.[u32](gpu.max(3.0f32, nan_f))
    let step_b = bitcast.[u32](gpu.step(1.0f32, nan_f))
    let ff_v = gpu.face_forward(f32x2.new(1.0f32, 0.0f32), f32x2.new(nan_f, 0.0f32), f32x2.new(1.0f32, 0.0f32))
    let ff_b = bitcast.[u32](ff_v.x)
    let abs_min = bitcast.[u32](gpu.abs(bitcast.[i32](0x80000000u32)))

    dst[gid] = oob_lane ^ bool_score ^ rmat_score ^ bf_score ^ fma_bits ^ h_tie ^ h_sub ^ nmin_b ^ nmax_b ^ step_b ^ ff_b ^ abs_min
    let oob_w = gid +% 32u32
    dst[oob_w] = 0xDEADBEEFu32
}

@compute(wg = (2, 2, 1), fp = .exact)
fn k_grid_3d(gid: u32x3, dst: view mut [u32], p: KernelPush) {
    let flat = gid.x +% (gid.y *% 4u32) +% (gid.z *% 8u32)
    let v = (gid.x *% 100u32) +% (gid.y *% 10u32) +% gid.z +% p.mode
    dst[flat] = v
}

fn emit_u32_bits(v: u32) {
    var i: u32 = 32u32
    loop {
        if i == 0u32 { break }
        i = i - 1u32
        if ((v >> i) & 1u32) != 0u32 {
            io.print("1")
        } else {
            io.print("0")
        }
    }
    io.println("")
}

fn main() -> i32 {
    let src_arr: [f32; 8] = [0.5f32, 1.0f32, 1.5f32, 2.0f32, 2.5f32, 3.0f32, 3.5f32, 4.0f32]
    var dst_arr: [f32; 8] = [0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32]
    let p0 = KernelPush.{ gain: 1.25f32, bias: 0.75f32, mask: 0x35u32, mode: 0u32 }
    Shader.dispatch_cpu(k_math_1d, (2u32, 1u32, 1u32), Slice.as_view(src_arr), Slice.as_mut(inout dst_arr), p0)

    var sum1d: u32 = 0u32
    for i in 0usize..8usize {
        sum1d = sum1d +% u32.trunc(i32.trunc(dst_arr[i]))
    }

    var grid_out: [u32; 16] = [0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32, 0u32]
    let p1 = KernelPush.{ gain: 1.0f32, bias: 0.0f32, mask: 0u32, mode: 7u32 }
    Shader.dispatch_cpu(k_grid_3d, (2u32, 1u32, 2u32), Slice.as_mut(inout grid_out), p1)

    var sum3d: u32 = 0u32
    for i in 0usize..16usize {
        sum3d = sum3d +% grid_out[i]
    }
    var edge_out: [u32; 4] = [0u32, 0u32, 0u32, 0u32]
    Shader.dispatch_cpu(k_edge_cases, (1u32, 1u32, 1u32), Slice.as_mut(inout edge_out))

    emit_u32_bits(sum1d)
    emit_u32_bits(sum3d)
    emit_u32_bits(grid_out[15usize])
    emit_u32_bits(edge_out[0usize])
    if (sum1d > 0u32) and (grid_out[15usize] == 318u32) and (edge_out[0usize] != 0u32) {
        0
    } else {
        1
    }
}
)stria";

const char* kWasmSpirvSource = R"stria(module wasm_spirv_test

@flat @layout(std430)
struct PushData {
    scale: f32,
}

struct VOut {
    @builtin(position) pos: f32x4,
}

struct FOut {
    @location(0) color: f32x4,
}

fn gpu_only_transform(p: f32x3, scale: f32) -> f32x4 {
    let m = gpu.transpose(mat4.diag(scale))
    let v = f32x4.new(p.x, p.y, p.z, 1.0f32)
    let mv = m * v
    let mask = mv > f32x4.splat(-100.0f32)
    gpu.select(mask, mv, v)
}

@vertex
fn vs_wasm(@location(0) p: f32x3, push: PushData) -> VOut {
    VOut.{ pos: gpu_only_transform(p, push.scale) }
}

@fragment
fn fs_wasm(@location(0) c: f32x4) -> FOut {
    FOut.{ color: c }
}

@compute(wg = (4, 1, 1), fp = .exact)
fn cs_wasm(gid: u32, dst: view mut [f32], push: PushData) {
    dst[gid] = f32.from(gid) * push.scale
}

pub fn total_spirv_words() -> u32 {
    let v = Shader.spirv(vs_wasm)
    let f = Shader.spirv(fs_wasm)
    let c = Shader.spirv(cs_wasm)
    u32.trunc(Slice.len(v) + Slice.len(f) + Slice.len(c))
}

fn main() -> i32 {
    i32.trunc(total_spirv_words())
}
)stria";

} // namespace SpirvToolingAndBackendParityDetail

TEST(SpirvToolingAndBackendParityTest, EmitSpirvCliAndDualCompilerParity)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_emit_spirv_cli");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "shaders.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, SpirvToolingAndBackendParityDetail::kRichShadersSource));

    const auto refWords = SpirvToolingAndBackendParityDetail::compileAllShadersInProcess(
        SpirvToolingAndBackendParityDetail::kRichShadersSource);
    ASSERT_EQ(refWords.size(), 3U);

    // 1. Multi-shader emit into directory.
    const auto outDir = guard.path() / "out_boot";
    const auto multiRes =
        StriaTest::runCommand({STRIA_BIN_PATH, "emit-spirv", srcPath.string(), "-o", outDir.string()});
    ASSERT_EQ(multiRes.exitCode, 0) << "stdout:\n" << multiRes.stdoutText << "\nstderr:\n" << multiRes.stderrText;
    EXPECT_TRUE(multiRes.stderrText.empty()) << multiRes.stderrText;

    for (const auto& [name, expectedWords] : refWords) {
        const auto spvPath = outDir / (name + ".spv");
        ASSERT_TRUE(std::filesystem::exists(spvPath)) << spvPath;
        const auto bytes = SpirvToolingAndBackendParityDetail::readBinaryFile(spvPath);
        const auto words = SpirvToolingAndBackendParityDetail::bytesToWordsLe(bytes);
        EXPECT_EQ(words, expectedWords) << "bootstrap emit-spirv mismatch for " << name;
        SpirvToolingAndBackendParityDetail::validateSpirv15Vulkan12(words, "bootstrap emit-spirv " + name);
    }

    // 2. Single shader via --shader and direct -o file.spv.
    const auto singlePath = guard.path() / "single_cs.spv";
    const auto singleRes = StriaTest::runCommand(
        {STRIA_BIN_PATH, "emit-spirv", srcPath.string(), "--shader", "cs_main", "-o", singlePath.string()});
    ASSERT_EQ(singleRes.exitCode, 0) << singleRes.stderrText;
    EXPECT_TRUE(singleRes.stderrText.empty()) << singleRes.stderrText;
    const auto singleWords = SpirvToolingAndBackendParityDetail::bytesToWordsLe(
        SpirvToolingAndBackendParityDetail::readBinaryFile(singlePath));
    EXPECT_EQ(singleWords, refWords.at("cs_main"));

    // 3. Negative cases: unknown shader, no shaders, multi-shader with .spv file path.
    const auto unknownRes = StriaTest::runCommand({STRIA_BIN_PATH, "emit-spirv", srcPath.string(), "--shader",
                                                   "does_not_exist", "-o", (guard.path() / "bad1.spv").string()});
    EXPECT_NE(unknownRes.exitCode, 0);
    EXPECT_NE(unknownRes.stderrText.find("does_not_exist"), std::string::npos) << unknownRes.stderrText;
    EXPECT_FALSE(std::filesystem::exists(guard.path() / "bad1.spv"));

    const auto noShaderSrc = guard.path() / "no_shaders.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(noShaderSrc, "module none\nfn main() -> i32 { 0 }\n"));
    const auto noShaderRes = StriaTest::runCommand(
        {STRIA_BIN_PATH, "emit-spirv", noShaderSrc.string(), "-o", (guard.path() / "bad2.spv").string()});
    EXPECT_NE(noShaderRes.exitCode, 0);
    EXPECT_NE(noShaderRes.stderrText.find("no shader"), std::string::npos) << noShaderRes.stderrText;
    EXPECT_FALSE(std::filesystem::exists(guard.path() / "bad2.spv"));

    const auto badFileOut = guard.path() / "multi_file.spv";
    const auto multiFileRes =
        StriaTest::runCommand({STRIA_BIN_PATH, "emit-spirv", srcPath.string(), "-o", badFileOut.string()});
    EXPECT_NE(multiFileRes.exitCode, 0);
    EXPECT_NE(multiFileRes.stderrText.find("directory"), std::string::npos) << multiFileRes.stderrText;
    EXPECT_FALSE(std::filesystem::exists(badFileOut));

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto sh = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(sh.has_value()) << sh.error();

    const auto shOutDir = guard.path() / "out_sh";
    const auto shMultiRes =
        StriaTest::runCommand({sh->native.string(), "emit-spirv", srcPath.string(), "-o", shOutDir.string()});
    ASSERT_EQ(shMultiRes.exitCode, 0) << shMultiRes.stderrText;
    EXPECT_TRUE(shMultiRes.stderrText.empty()) << shMultiRes.stderrText;
    for (const auto& [name, expectedWords] : refWords) {
        const auto bootBytes = SpirvToolingAndBackendParityDetail::readBinaryFile(outDir / (name + ".spv"));
        const auto shBytes = SpirvToolingAndBackendParityDetail::readBinaryFile(shOutDir / (name + ".spv"));
        EXPECT_EQ(shBytes, bootBytes) << "self-host emit-spirv byte mismatch for " << name;
    }

    const auto shSinglePath = guard.path() / "sh_single_cs.spv";
    const auto shSingleRes = StriaTest::runCommand(
        {sh->native.string(), "emit-spirv", srcPath.string(), "--shader", "cs_main", "-o", shSinglePath.string()});
    ASSERT_EQ(shSingleRes.exitCode, 0) << shSingleRes.stderrText;
    EXPECT_TRUE(shSingleRes.stderrText.empty()) << shSingleRes.stderrText;
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::readBinaryFile(shSinglePath),
              SpirvToolingAndBackendParityDetail::readBinaryFile(singlePath));

    const auto shBadMulti =
        StriaTest::runCommand({sh->native.string(), "emit-spirv", srcPath.string(), "-o", badFileOut.string()});
    EXPECT_NE(shBadMulti.exitCode, 0);
    EXPECT_NE(shBadMulti.stderrText.find("directory"), std::string::npos) << shBadMulti.stderrText;
    EXPECT_FALSE(std::filesystem::exists(badFileOut));
    const auto shUnknown =
        StriaTest::runCommand({sh->native.string(), "emit-spirv", srcPath.string(), "--shader", "does_not_exist"});
    EXPECT_NE(shUnknown.exitCode, 0);
    EXPECT_NE(shUnknown.stderrText.find("does_not_exist"), std::string::npos) << shUnknown.stderrText;
#endif
}

TEST(SpirvToolingAndBackendParityTest, QueryShaderJsonReflectionAndMcpParity)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_query_shader");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "shaders.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, SpirvToolingAndBackendParityDetail::kRichShadersSource));

    // 1. CLI JSON query via bootstrap.
    const auto bootJsonRes = StriaTest::runCommand({STRIA_BIN_PATH, "query", "shader", srcPath.string(), "--json"});
    ASSERT_EQ(bootJsonRes.exitCode, 0) << bootJsonRes.stderrText;
    EXPECT_TRUE(bootJsonRes.stderrText.empty()) << bootJsonRes.stderrText;

    Stria::JsonValue root;
    std::string parseErr;
    ASSERT_TRUE(Stria::parseJson(bootJsonRes.stdoutText, root, parseErr)) << parseErr << "\nJSON:\n"
                                                                          << bootJsonRes.stdoutText;
    const auto* shaders = root.find("shaders");
    ASSERT_NE(shaders, nullptr);
    ASSERT_EQ(shaders->kind, Stria::JsonValue::Kind::Array);
    ASSERT_EQ(shaders->arrVal.size(), 3U);

    // Inspect vertex shader reflection.
    const auto& vs = shaders->arrVal[0];
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(vs, "name"), "vs_main");
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(vs, "module"), "shader_reflect");
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(vs, "stage"), "vertex");
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonAsInt(vs.find("push_size")), 16);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(vs, "push_type"), "DrawPush");
    const auto* vsWg = vs.find("workgroup_size");
    ASSERT_NE(vsWg, nullptr);
    EXPECT_EQ(vsWg->kind, Stria::JsonValue::Kind::Null);
    const auto* vsInputs = vs.find("inputs");
    ASSERT_NE(vsInputs, nullptr);
    ASSERT_EQ(vsInputs->arrVal.size(), 1U);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(vsInputs->arrVal[0], "name"), "in_pos");
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonAsInt(vsInputs->arrVal[0].find("location")), 0);
    const auto* vsOutputs = vs.find("outputs");
    ASSERT_NE(vsOutputs, nullptr);
    ASSERT_EQ(vsOutputs->arrVal.size(), 2U);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(vsOutputs->arrVal[0], "name"), "vert_id");
    const auto* vsBuiltins = vs.find("builtins");
    ASSERT_NE(vsBuiltins, nullptr);
    EXPECT_GE(vsBuiltins->arrVal.size(), 2U);

    // Inspect fragment shader reflection (early_fragment_tests, depth_greater, dual-source @index, descriptor arrays).
    const auto& fs = shaders->arrVal[1];
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(fs, "name"), "fs_main");
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(fs, "stage"), "fragment");
    const auto* fsModes = fs.find("execution_modes");
    ASSERT_NE(fsModes, nullptr);
    ASSERT_EQ(fsModes->arrVal.size(), 2U);
    EXPECT_EQ(fsModes->arrVal[0].strVal, "early_fragment_tests");
    EXPECT_EQ(fsModes->arrVal[1].strVal, "depth_greater");
    const auto* fsOutputs = fs.find("outputs");
    ASSERT_NE(fsOutputs, nullptr);
    ASSERT_EQ(fsOutputs->arrVal.size(), 2U);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonAsInt(fsOutputs->arrVal[0].find("location")), 0);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonAsInt(fsOutputs->arrVal[0].find("index")), 0);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonAsInt(fsOutputs->arrVal[1].find("location")), 0);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonAsInt(fsOutputs->arrVal[1].find("index")), 1);
    const auto* fsBindings = fs.find("bindings");
    ASSERT_NE(fsBindings, nullptr);
    ASSERT_EQ(fsBindings->arrVal.size(), 4U);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonAsInt(fsBindings->arrVal[2].find("array_len")), 4);
    EXPECT_FALSE(SpirvToolingAndBackendParityDetail::jsonFieldBool(fsBindings->arrVal[2], "runtime_array", true));
    const auto* fsBind3Len = fsBindings->arrVal[3].find("array_len");
    ASSERT_NE(fsBind3Len, nullptr);
    EXPECT_EQ(fsBind3Len->kind, Stria::JsonValue::Kind::Null);
    EXPECT_TRUE(SpirvToolingAndBackendParityDetail::jsonFieldBool(fsBindings->arrVal[3], "runtime_array", false));

    // Inspect compute shader reflection (@spec_const workgroup + scalar spec_consts + StorageImage2D access/format).
    const auto& cs = shaders->arrVal[2];
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(cs, "name"), "cs_main");
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(cs, "stage"), "compute");
    const auto* wgSize = cs.find("workgroup_size");
    ASSERT_NE(wgSize, nullptr);
    ASSERT_EQ(wgSize->arrVal.size(), 3U);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonAsInt(&wgSize->arrVal[0]), 8);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonAsInt(&wgSize->arrVal[1]), 2);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonAsInt(&wgSize->arrVal[2]), 1);
    const auto* wgSpecIds = cs.find("workgroup_spec_const_ids");
    ASSERT_NE(wgSpecIds, nullptr);
    ASSERT_EQ(wgSpecIds->arrVal.size(), 3U);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonAsInt(&wgSpecIds->arrVal[0]), 0);
    EXPECT_EQ(wgSpecIds->arrVal[1].kind, Stria::JsonValue::Kind::Null);
    EXPECT_EQ(wgSpecIds->arrVal[2].kind, Stria::JsonValue::Kind::Null);
    const auto* csBindings = cs.find("bindings");
    ASSERT_NE(csBindings, nullptr);
    ASSERT_EQ(csBindings->arrVal.size(), 4U);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(csBindings->arrVal[0], "access"), "read_only");
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(csBindings->arrVal[0], "format"), "rgba16f");
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(csBindings->arrVal[1], "access"), "write_only");
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(csBindings->arrVal[1], "format"), "rgba16f");
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(csBindings->arrVal[2], "access"), "read_only");
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(csBindings->arrVal[3], "access"), "read_write");
    const auto* specConsts = cs.find("spec_consts");
    ASSERT_NE(specConsts, nullptr);
    EXPECT_GE(specConsts->arrVal.size(), 3U);

    // 2. --shader filtering and human-readable output.
    const auto bootFilteredRes =
        StriaTest::runCommand({STRIA_BIN_PATH, "query", "shader", srcPath.string(), "--shader", "cs_main", "--json"});
    ASSERT_EQ(bootFilteredRes.exitCode, 0) << bootFilteredRes.stderrText;
    EXPECT_TRUE(bootFilteredRes.stderrText.empty()) << bootFilteredRes.stderrText;
    Stria::JsonValue filteredRoot;
    ASSERT_TRUE(Stria::parseJson(bootFilteredRes.stdoutText, filteredRoot, parseErr)) << parseErr;
    const auto* filteredShaders = filteredRoot.find("shaders");
    ASSERT_NE(filteredShaders, nullptr);
    ASSERT_EQ(filteredShaders->arrVal.size(), 1U);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(filteredShaders->arrVal[0], "name"), "cs_main");

    const auto bootHumanRes = StriaTest::runCommand({STRIA_BIN_PATH, "query", "shader", srcPath.string()});
    ASSERT_EQ(bootHumanRes.exitCode, 0) << bootHumanRes.stderrText;
    EXPECT_TRUE(bootHumanRes.stderrText.empty()) << bootHumanRes.stderrText;
    EXPECT_NE(bootHumanRes.stdoutText.find("vs_main"), std::string::npos);
    EXPECT_NE(bootHumanRes.stdoutText.find("fs_main"), std::string::npos);
    EXPECT_NE(bootHumanRes.stdoutText.find("cs_main"), std::string::npos);

    // 3. MCP stria_query_shader tool call.
    const std::string mcpReq =
        std::string(
            R"({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"stria_query_shader","arguments":{"path":")")
        + SpirvToolingAndBackendParityDetail::jsonEscapePath(srcPath.string()) + R"(","shader":"cs_main"}}})";
    const auto mcpRespOpt = Stria::handleMcpRequest(mcpReq);
    ASSERT_TRUE(mcpRespOpt.has_value());
    Stria::JsonValue mcpResp;
    ASSERT_TRUE(Stria::parseJson(*mcpRespOpt, mcpResp, parseErr)) << parseErr << "\n" << *mcpRespOpt;
    const auto* mcpResult = mcpResp.find("result");
    ASSERT_NE(mcpResult, nullptr);
    const auto* mcpContent = mcpResult->find("content");
    ASSERT_NE(mcpContent, nullptr);
    ASSERT_EQ(mcpContent->arrVal.size(), 1U);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(mcpContent->arrVal[0], "text"),
              bootFilteredRes.stdoutText);

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto sh = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(sh.has_value()) << sh.error();

    const auto shJsonRes = StriaTest::runCommand({sh->native.string(), "query", "shader", srcPath.string(), "--json"});
    ASSERT_EQ(shJsonRes.exitCode, 0) << shJsonRes.stderrText;
    EXPECT_TRUE(shJsonRes.stderrText.empty()) << shJsonRes.stderrText;
    EXPECT_EQ(shJsonRes.stdoutText, bootJsonRes.stdoutText)
        << "byte-for-byte JSON mismatch between bootstrap and self-host query shader";

    const auto shFilteredRes = StriaTest::runCommand(
        {sh->native.string(), "query", "shader", srcPath.string(), "--shader", "cs_main", "--json"});
    ASSERT_EQ(shFilteredRes.exitCode, 0) << shFilteredRes.stderrText;
    EXPECT_TRUE(shFilteredRes.stderrText.empty()) << shFilteredRes.stderrText;
    EXPECT_EQ(shFilteredRes.stdoutText, bootFilteredRes.stdoutText);

    const auto shHumanRes = StriaTest::runCommand({sh->native.string(), "query", "shader", srcPath.string()});
    ASSERT_EQ(shHumanRes.exitCode, 0) << shHumanRes.stderrText;
    EXPECT_TRUE(shHumanRes.stderrText.empty()) << shHumanRes.stderrText;
    EXPECT_EQ(shHumanRes.stdoutText, bootHumanRes.stdoutText);

    // 4. Self-hosted MCP stria_query_shader parity.
    const auto mcpInFile = guard.path() / "mcp_req.ndjson";
    ASSERT_TRUE(StriaTest::writeTextFile(mcpInFile, mcpReq + "\n"));
    const auto shMcpRes =
        SpirvToolingAndBackendParityDetail::runCommandWithStdinFile({sh->native.string(), "mcp"}, mcpInFile);
    ASSERT_EQ(shMcpRes.exitCode, 0) << shMcpRes.stderrText;
    EXPECT_TRUE(shMcpRes.stderrText.empty()) << shMcpRes.stderrText;
    Stria::JsonValue shMcpResp;
    ASSERT_TRUE(Stria::parseJson(shMcpRes.stdoutText, shMcpResp, parseErr)) << parseErr << "\n" << shMcpRes.stdoutText;
    const auto* shMcpResult = shMcpResp.find("result");
    ASSERT_NE(shMcpResult, nullptr);
    const auto* shMcpContent = shMcpResult->find("content");
    ASSERT_NE(shMcpContent, nullptr);
    ASSERT_EQ(shMcpContent->arrVal.size(), 1U);
    EXPECT_EQ(SpirvToolingAndBackendParityDetail::jsonFieldStr(shMcpContent->arrVal[0], "text"),
              bootFilteredRes.stdoutText);
#endif
}

TEST(SpirvToolingAndBackendParityTest, NativeX86_64AndAarch64DispatchCpuParity)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_dispatch_cpu_parity");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "dispatch.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, SpirvToolingAndBackendParityDetail::kCpuDispatchParitySource));

    // AArch64 ELF64 compilation + structural + disassembly verification (cross-platform, PATH="").
    const auto armBootBin = guard.path() / "dispatch_arm_boot";
    const auto armBootRes = StriaTest::runCommandWithEnv(
        {STRIA_BIN_PATH, "build-native", srcPath.string(), "--target", "aarch64-linux-elf", "-o", armBootBin.string()},
        {{"PATH", std::string("")}});
    ASSERT_EQ(armBootRes.exitCode, 0) << armBootRes.stderrText;
    EXPECT_TRUE(armBootRes.stderrText.empty()) << armBootRes.stderrText;
    const auto armBootBytes = SpirvToolingAndBackendParityDetail::readBinaryFile(armBootBin);
    SpirvToolingAndBackendParityDetail::validateAarch64Elf64(armBootBytes, "bootstrap AArch64 ELF64");

    if (StriaTest::hasExecutableInPath("llvm-objdump")) {
        const auto dis = StriaTest::runCommand({"llvm-objdump", "-d", armBootBin.string()});
        ASSERT_EQ(dis.exitCode, 0) << dis.stderrText;
        EXPECT_TRUE(dis.stderrText.empty()) << dis.stderrText;
        const bool hasFpcr =
            dis.stdoutText.find("FPCR") != std::string::npos || dis.stdoutText.find("fpcr") != std::string::npos;
        EXPECT_TRUE(hasFpcr) << "expected exact-mode FPCR save/restore";
        EXPECT_NE(dis.stdoutText.find("bl\t"), std::string::npos) << "expected compute kernel call instruction";
        const bool hasDispatchLoop =
            (dis.stdoutText.find("b.hs") != std::string::npos || dis.stdoutText.find("b.cs") != std::string::npos)
            && dis.stdoutText.find("#0x1") != std::string::npos;
        EXPECT_TRUE(hasDispatchLoop) << "expected AArch64 dispatch loop comparison and increment";
    }

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto sh = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(sh.has_value()) << sh.error();

    // 1. Reference C11 build & run.
    const auto c11Bin = guard.path() / "dispatch_c11";
    const auto c11Build = StriaTest::runCommand({STRIA_BIN_PATH, "build", srcPath.string(), "-o", c11Bin.string()});
    ASSERT_EQ(c11Build.exitCode, 0) << c11Build.stderrText;
    EXPECT_TRUE(c11Build.stderrText.empty()) << c11Build.stderrText;
    const auto c11Run = StriaTest::runCommand({c11Bin.string()});
    ASSERT_EQ(c11Run.exitCode, 0) << c11Run.stderrText;
    EXPECT_TRUE(c11Run.stderrText.empty()) << c11Run.stderrText;
    // 318 in 32-bit binary: 00000000000000000000000100111110
    EXPECT_NE(c11Run.stdoutText.find("00000000000000000000000100111110\n"), std::string::npos) << c11Run.stdoutText;

    // 2. Bootstrap native x86-64 build & run (with PATH="" to guarantee zero C toolchain usage).
    const auto natBootBin = guard.path() / "dispatch_nat_boot";
    const auto natBootBuild = StriaTest::runCommandWithEnv(
        {STRIA_BIN_PATH, "build-native", srcPath.string(), "-o", natBootBin.string()}, {{"PATH", std::string("")}});
    ASSERT_EQ(natBootBuild.exitCode, 0) << natBootBuild.stderrText;
    EXPECT_TRUE(natBootBuild.stderrText.empty()) << natBootBuild.stderrText;
    const auto natBootRun = StriaTest::runCommand({natBootBin.string()});
    ASSERT_EQ(natBootRun.exitCode, 0) << natBootRun.stderrText;
    EXPECT_TRUE(natBootRun.stderrText.empty()) << natBootRun.stderrText;
    EXPECT_EQ(natBootRun.stdoutText, c11Run.stdoutText);

    // 3. Self-hosted native x86-64 build & run (with PATH="").
    const auto natShBin = guard.path() / "dispatch_nat_sh";
    const auto natShBuild = StriaTest::runCommandWithEnv(
        {sh->native.string(), "build-native", srcPath.string(), "-o", natShBin.string()}, {{"PATH", std::string("")}});
    ASSERT_EQ(natShBuild.exitCode, 0) << natShBuild.stderrText;
    EXPECT_TRUE(natShBuild.stderrText.empty()) << natShBuild.stderrText;
    const auto natShRun = StriaTest::runCommand({natShBin.string()});
    ASSERT_EQ(natShRun.exitCode, 0) << natShRun.stderrText;
    EXPECT_TRUE(natShRun.stderrText.empty()) << natShRun.stderrText;
    EXPECT_EQ(natShRun.stdoutText, c11Run.stdoutText);

    // 4. DWARF (-g) native x86-64 build & run on both compilers (with PATH="").
    const auto natBootDbg = guard.path() / "dispatch_nat_boot_g";
    const auto natBootDbgBuild = StriaTest::runCommandWithEnv(
        {STRIA_BIN_PATH, "build-native", "-g", srcPath.string(), "-o", natBootDbg.string()},
        {{"PATH", std::string("")}});
    ASSERT_EQ(natBootDbgBuild.exitCode, 0) << natBootDbgBuild.stderrText;
    EXPECT_TRUE(natBootDbgBuild.stderrText.empty()) << natBootDbgBuild.stderrText;
    const auto natBootDbgRun = StriaTest::runCommand({natBootDbg.string()});
    ASSERT_EQ(natBootDbgRun.exitCode, 0) << natBootDbgRun.stderrText;
    EXPECT_TRUE(natBootDbgRun.stderrText.empty()) << natBootDbgRun.stderrText;
    EXPECT_EQ(natBootDbgRun.stdoutText, c11Run.stdoutText);

    const auto natShDbg = guard.path() / "dispatch_nat_sh_g";
    const auto natShDbgBuild = StriaTest::runCommandWithEnv(
        {sh->native.string(), "build-native", "-g", srcPath.string(), "-o", natShDbg.string()},
        {{"PATH", std::string("")}});
    ASSERT_EQ(natShDbgBuild.exitCode, 0) << natShDbgBuild.stderrText;
    EXPECT_TRUE(natShDbgBuild.stderrText.empty()) << natShDbgBuild.stderrText;
    const auto natShDbgRun = StriaTest::runCommand({natShDbg.string()});
    ASSERT_EQ(natShDbgRun.exitCode, 0) << natShDbgRun.stderrText;
    EXPECT_TRUE(natShDbgRun.stderrText.empty()) << natShDbgRun.stderrText;
    EXPECT_EQ(natShDbgRun.stdoutText, c11Run.stdoutText);

    // 5. Self-hosted AArch64 ELF64 build + disassembly (+ guarded qemu-aarch64 run if installed, PATH="").
    const auto armShBin = guard.path() / "dispatch_arm_sh";
    const auto armShRes = StriaTest::runCommandWithEnv({sh->native.string(), "build-native", srcPath.string(),
                                                        "--target", "aarch64-linux-elf", "-o", armShBin.string()},
                                                       {{"PATH", std::string("")}});
    ASSERT_EQ(armShRes.exitCode, 0) << armShRes.stderrText;
    EXPECT_TRUE(armShRes.stderrText.empty()) << armShRes.stderrText;
    const auto armShBytes = SpirvToolingAndBackendParityDetail::readBinaryFile(armShBin);
    SpirvToolingAndBackendParityDetail::validateAarch64Elf64(armShBytes, "self-host AArch64 ELF64");

    if (StriaTest::hasExecutableInPath("llvm-objdump")) {
        const auto disSh = StriaTest::runCommand({"llvm-objdump", "-d", armShBin.string()});
        ASSERT_EQ(disSh.exitCode, 0) << disSh.stderrText;
        EXPECT_TRUE(disSh.stderrText.empty()) << disSh.stderrText;
        const bool hasFpcr =
            disSh.stdoutText.find("FPCR") != std::string::npos || disSh.stdoutText.find("fpcr") != std::string::npos;
        EXPECT_TRUE(hasFpcr);
        EXPECT_NE(disSh.stdoutText.find("bl\t"), std::string::npos);
        const bool hasDispatchLoop =
            (disSh.stdoutText.find("b.hs") != std::string::npos || disSh.stdoutText.find("b.cs") != std::string::npos)
            && disSh.stdoutText.find("#0x1") != std::string::npos;
        EXPECT_TRUE(hasDispatchLoop);
    }

    if (StriaTest::hasExecutableInPath("qemu-aarch64")) {
        const auto qBoot = StriaTest::runCommand({"qemu-aarch64", armBootBin.string()});
        EXPECT_EQ(qBoot.exitCode, 0) << qBoot.stderrText;
        EXPECT_TRUE(qBoot.stderrText.empty()) << qBoot.stderrText;
        EXPECT_EQ(qBoot.stdoutText, c11Run.stdoutText);
        const auto qSh = StriaTest::runCommand({"qemu-aarch64", armShBin.string()});
        EXPECT_EQ(qSh.exitCode, 0) << qSh.stderrText;
        EXPECT_TRUE(qSh.stderrText.empty()) << qSh.stderrText;
        EXPECT_EQ(qSh.stdoutText, c11Run.stdoutText);
    }
#endif
}

TEST(SpirvToolingAndBackendParityTest, Wasm32ShaderSpirvDualCompilerParity)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_wasm32_spirv");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto srcPath = guard.path() / "wasm_spirv.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, SpirvToolingAndBackendParityDetail::kWasmSpirvSource));

    const auto refWords = SpirvToolingAndBackendParityDetail::compileAllShadersInProcess(
        SpirvToolingAndBackendParityDetail::kWasmSpirvSource);
    ASSERT_EQ(refWords.size(), 3U);

    const auto bootWasmPath = guard.path() / "boot.wasm";
    const auto bootRes = StriaTest::runCommandWithEnv(
        {STRIA_BIN_PATH, "build-native", srcPath.string(), "--target", "wasm32", "-o", bootWasmPath.string()},
        {{"PATH", std::string("")}});
    ASSERT_EQ(bootRes.exitCode, 0) << bootRes.stderrText;
    EXPECT_TRUE(bootRes.stderrText.empty()) << bootRes.stderrText;
    const auto bootWasm = SpirvToolingAndBackendParityDetail::readBinaryFile(bootWasmPath);
    const auto bootSegs = SpirvToolingAndBackendParityDetail::parseWasmDataSegments(bootWasm);
    ASSERT_FALSE(bootSegs.empty()) << "expected Wasm32 data segments containing SPIR-V words";

    for (const auto& [name, expectedWords] : refWords) {
        SpirvToolingAndBackendParityDetail::validateSpirv15Vulkan12(expectedWords, "wasm32 ref " + name);
        bool found = false;
        for (const auto& seg : bootSegs) {
            if (SpirvToolingAndBackendParityDetail::bytesContainWords(seg, expectedWords)) {
                found = true;
                break;
            }
        }
        EXPECT_TRUE(found) << "bootstrap Wasm32 missing exact 4-byte-aligned SPIR-V words for " << name;
    }

    if (StriaTest::hasExecutableInPath("wasm-validate")) {
        const auto wv = StriaTest::runCommand({"wasm-validate", bootWasmPath.string()});
        EXPECT_EQ(wv.exitCode, 0) << wv.stderrText;
        EXPECT_TRUE(wv.stderrText.empty()) << wv.stderrText;
    }

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto sh = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(sh.has_value()) << sh.error();

    const auto shWasmPath = guard.path() / "sh.wasm";
    const auto shRes = StriaTest::runCommandWithEnv(
        {sh->native.string(), "build-native", srcPath.string(), "--target", "wasm32", "-o", shWasmPath.string()},
        {{"PATH", std::string("")}});
    ASSERT_EQ(shRes.exitCode, 0) << shRes.stderrText;
    EXPECT_TRUE(shRes.stderrText.empty()) << shRes.stderrText;
    const auto shWasm = SpirvToolingAndBackendParityDetail::readBinaryFile(shWasmPath);
    const auto shSegs = SpirvToolingAndBackendParityDetail::parseWasmDataSegments(shWasm);
    ASSERT_FALSE(shSegs.empty());

    for (const auto& [name, expectedWords] : refWords) {
        bool found = false;
        for (const auto& seg : shSegs) {
            if (SpirvToolingAndBackendParityDetail::bytesContainWords(seg, expectedWords)) {
                found = true;
                break;
            }
        }
        EXPECT_TRUE(found) << "self-host Wasm32 missing exact 4-byte-aligned SPIR-V words for " << name;
    }

    if (StriaTest::hasExecutableInPath("wasm-validate")) {
        const auto wvSh = StriaTest::runCommand({"wasm-validate", shWasmPath.string()});
        EXPECT_EQ(wvSh.exitCode, 0) << wvSh.stderrText;
        EXPECT_TRUE(wvSh.stderrText.empty()) << wvSh.stderrText;
    }
#endif
}
