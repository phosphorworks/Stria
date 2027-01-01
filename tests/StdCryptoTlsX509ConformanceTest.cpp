// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#endif

namespace StdCryptoTlsX509ConformanceDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

bool buildConformanceC11Program(const std::filesystem::path& cPath, const std::string& cc,
                                const std::filesystem::path& outBin, std::string& errOut)
{
    return StriaSelfHost::buildStandaloneProgram(cPath, cc, outBin, errOut);
}

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

const std::vector<const char*>& crossOsTargets()
{
    static const std::vector<const char*> kTargets = {
        "x86_64-linux-gnu", "aarch64-linux-gnu",  "x86_64-freebsd", "aarch64-macos",
        "x86_64-macos",     "x86_64-windows-gnu", "wasm32-wasi",
    };
    return kTargets;
}

const std::vector<const char*>& checkMatrixModules()
{
    static const std::vector<const char*> kModules = {
        "crypto.stria",      "crypto/rsa.stria",   "crypto/aes_gcm.stria",
        "crypto/x509.stria", "crypto/tls13.stria", "hash/sha256.stria",
    };
    return kModules;
}

void verifyCheckMatrix(const std::string& compilerBin)
{
    const std::filesystem::path stdRoot = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    std::vector<std::string> mods;
    for (const char* m : checkMatrixModules()) {
        mods.emplace_back(m);
    }
    std::vector<std::string> tgts;
    for (const char* t : crossOsTargets()) {
        tgts.emplace_back(t);
    }
    const auto outcome = StriaSelfHost::checkStdModuleMatrix(compilerBin, stdRoot, mods, tgts);
    for (const auto& missing : outcome.missingModules) {
        ADD_FAILURE() << "missing std module: " << missing;
    }
    ASSERT_EQ(outcome.targets.size(), tgts.size());
    for (const auto& tc : outcome.targets) {
        SCOPED_TRACE(tc.target);
        EXPECT_EQ(tc.result.exitCode, 0) << "stdout:\n"
                                         << tc.result.stdoutText << "\nstderr:\n"
                                         << tc.result.stderrText;
        EXPECT_TRUE(tc.result.stderrText.empty()) << tc.result.stderrText;
        EXPECT_NE(tc.result.stdoutText.find("\"ok\":true"), std::string::npos) << tc.result.stdoutText;
        EXPECT_NE(tc.result.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << tc.result.stdoutText;
    }
}

std::string safeCompilerTag(const std::string& cc, size_t idx)
{
    std::string base = std::filesystem::path(cc).filename().string();
    for (char& ch : base) {
        const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_';
        if (!ok) {
            ch = '_';
        }
    }
    if (base.empty()) {
        base = "cc";
    }
    return base + "_" + std::to_string(idx);
}

constexpr std::string_view kConformanceProgramHead = R"stria(
module main

import std/crypto/aes_gcm as aes_gcm
import std/crypto/ed25519 as ed25519
import std/crypto/rsa as rsa
import std/crypto/tls13 as tls13
import std/crypto/x509 as x509
import std/encoding/asn1 as asn1
import std/io/stream as stream
import std/mem as mem
import std/rand/csprng as csprng
import std/time/civil as civil

@flat
struct Buf16 {
    bytes: [u8; 16],
}

@flat
struct Buf24 {
    bytes: [u8; 24],
}

@flat
struct Buf32 {
    bytes: [u8; 32],
}

@flat
struct Buf64 {
    bytes: [u8; 64],
}

struct MemPipe {
    buf: Vec[u8],
    pos: usize,
}

impl MemPipe {
    fn new() -> Self {
        Self.{
            buf: Vec.[u8].new(),
            pos: 0usize,
        }
    }
}

impl stream.Read for MemPipe {
    fn read(inout self: Self, inout dst: view mut [u8]) -> usize fails stream.IoError {
        let avail = Vec.len(self.buf) - self.pos
        if avail == 0usize {
            return 0usize
        }
        let want = Slice.len(dst)
        let take = if avail < want { avail } else { want }
        for i in 0usize..take {
            dst[i] = self.buf[self.pos + i]
        }
        self.pos = self.pos + take
        if self.pos == Vec.len(self.buf) {
            Vec.clear(inout self.buf)
            self.pos = 0usize
        }
        take
    }
}

impl stream.Write for MemPipe {
    fn write(inout self: Self, src: view [u8]) -> usize needs Alloc fails stream.IoError {
        Vec.extend_from_slice(inout self.buf, src)
        Slice.len(src)
    }

    fn flush(inout self: Self) needs Alloc fails stream.IoError {}
}

struct DuplexPipe {
    rx: MemPipe,
    tx: MemPipe,
}

impl DuplexPipe {
    fn new(move rx: MemPipe, move tx: MemPipe) -> Self {
        Self.{ rx: move rx, tx: move tx }
    }
}

impl stream.Read for DuplexPipe {
    fn read(inout self: Self, inout dst: view mut [u8]) -> usize fails stream.IoError {
        MemPipe.read(inout self.rx, inout dst)?
    }
}

impl stream.Write for DuplexPipe {
    fn write(inout self: Self, src: view [u8]) -> usize needs Alloc fails stream.IoError {
        MemPipe.write(inout self.tx, src)?
    }

    fn flush(inout self: Self) needs Alloc fails stream.IoError {}
}

fn read_der_int_mag(inout r: asn1.DerReader) -> Vec[u8] needs Alloc {
    let sp = asn1.DerReader.read_integer_span(inout r) catch |_| {
        assert(false)
        return Vec.[u8].new()
    }
    let val = asn1.DerReader.slice_of(in r, sp)
    let n = Slice.len(val)
    let start = if (n > 1usize) and (val[0usize] == 0u8) { 1usize } else { 0usize }
    var out = Vec.[u8].with_capacity(n - start)
    Vec.extend_from_slice(inout out, Slice.sub(val, start, n))
    move out
}

fn flip_last_byte(src: view [u8]) -> Vec[u8] needs Alloc {
    var out = Vec.[u8].with_capacity(Slice.len(src))
    Vec.extend_from_slice(inout out, src)
    let n = Vec.len(out)
    assert(n > 0usize)
    out[n - 1usize] = out[n - 1usize] ^ 0x02u8
    move out
}

fn hex_nib(ch: u8) -> u8 {
    if (ch >= '0') and (ch <= '9') {
        return ch - '0'
    }
    if (ch >= 'a') and (ch <= 'f') {
        return (ch - 'a') + 10u8
    }
    assert((ch >= 'A') and (ch <= 'F'))
    (ch - 'A') + 10u8
}

fn hex_to_vec(s: Str) -> Vec[u8] needs Alloc {
    let n = Slice.len(s)
    assert((n % 2usize) == 0usize)
    let out_len = n / 2usize
    var out = Vec.[u8].with_capacity(out_len)
    for i in 0usize..out_len {
        let hi = hex_nib(s[i * 2usize])
        let lo = hex_nib(s[(i * 2usize) + 1usize])
        Vec.push(inout out, u8.trunc((u32.from(hi) << 4u32) | u32.from(lo)))
    }
    move out
}

fn hex_to_16(s: Str) -> [u8; 16] {
    assert(Slice.len(s) == 32usize)
    var b = Buf16.{ ..zeroed }
    for i in 0usize..16usize {
        b.bytes[i] = u8.trunc((u32.from(hex_nib(s[i * 2usize])) << 4u32) | u32.from(hex_nib(s[(i * 2usize) + 1usize])))
    }
    b.bytes
}

fn hex_to_24(s: Str) -> [u8; 24] {
    assert(Slice.len(s) == 48usize)
    var b = Buf24.{ ..zeroed }
    for i in 0usize..24usize {
        b.bytes[i] = u8.trunc((u32.from(hex_nib(s[i * 2usize])) << 4u32) | u32.from(hex_nib(s[(i * 2usize) + 1usize])))
    }
    b.bytes
}

fn hex_to_32(s: Str) -> [u8; 32] {
    assert(Slice.len(s) == 64usize)
    var b = Buf32.{ ..zeroed }
    for i in 0usize..32usize {
        b.bytes[i] = u8.trunc((u32.from(hex_nib(s[i * 2usize])) << 4u32) | u32.from(hex_nib(s[(i * 2usize) + 1usize])))
    }
    b.bytes
}

fn assert_hex(actual: view [u8], expected: Str) {
    let n = Slice.len(actual)
    assert(Slice.len(expected) == (n * 2usize))
    for i in 0usize..n {
        let want = u8.trunc((u32.from(hex_nib(expected[i * 2usize])) << 4u32) | u32.from(hex_nib(expected[(i * 2usize) + 1usize])))
        assert(actual[i] == want)
    }
}

fn fill_seed(base: u8) -> [u8; 32] {
    var out = Buf32.{ ..zeroed }
    for i in 0usize..32usize {
        out.bytes[i] = base +% u8.trunc((i * 7usize) + 3usize)
    }
    out.bytes
}

fn test_rsa1024_pkcs8_der() -> Vec[u8] needs Alloc {
    var hex = String.with_capacity(1300usize)
    String.push_str(inout hex, "30820277020100300d06092a864886f70d0101010500048202613082025d02010002818100cd8d6269c1ea28f9845b758a452f197ccb9560fadd38d43a0ed3c3")
    String.push_str(inout hex, "01424ca47583a071cc16a3fd5291465334390c5bb50520ef38efaf4261af889cf2c4853a5c2a91034220e6aafb7d6b950428731a5b4d55402a22338776853176")
    String.push_str(inout hex, "de148601a216ce3a089e5e016788c228d3e19eaeaaee74b516abb1e52bbd8867dd732daacd0203010001028181009d6bad360f7394a3db50ec08d409493cc0f1")
    String.push_str(inout hex, "8b0f350343cd9ef360c203138d540e557f316d1974759a9ac0381b84b26b451d3ef85cdfdd37d0e61045006a841118352bdcfca09c8d916f4221b39234cd38b7")
    String.push_str(inout hex, "0ba0429a7dc1eb3e965ca561812509b3ae3288dc5c1e2295ca1eae86843cf01d641d5505e12357519b82eae3b485024100efe4e288616a9582e111b523908c31")
    String.push_str(inout hex, "60aca3ec8f4c0984068976e0f993d69339b6bf3a5a77da4531f99cafac6621ba44db3800e17613d98e1259089cda00490b024100db5a4253b45e1cc0f62d5967")
    String.push_str(inout hex, "04dc146c4b904f27d6d4154c1f1fb48ba5dcb7511b8253b86ae099b3a29edb5a2090b71d1c47565c19a5225f8eb05061b4293287024044ab784d21d5a8c6b636")
    String.push_str(inout hex, "a36b72cd2eb545b606d95e22bb3043d94bbd259c9eb83e9faecc86d26c4c49ef9839f9625e37a7a8f85791bd4ce1664f2630001764d1024100c5a169d70ed028")
    String.push_str(inout hex, "69f6a35f44814d649d39ebb855b5a9f9d24ecc7b17c305bca8b7f75144fc0e868d21bcacf76415ded5bc8fcd90478ed00c767c06c030d9596b0240281d429f66")
    String.push_str(inout hex, "bafebfc6cb2c881b6cfdf9f8944b7a6ffd510080602f4a8870aa01505c22dbc593a2b785b547f76525ad7ba4caba0c57f9b2afb16af74d3ece7c62")
    hex_to_vec(String.as_str(hex))
}

fn test_rsa2048_pkcs8_der() -> Vec[u8] needs Alloc {
    var hex = String.with_capacity(2500usize)
    String.push_str(inout hex, "308204bd020100300d06092a864886f70d0101010500048204a7308204a30201000282010100be3410de73d766626ae11f4cbae7f4639e048693654139f59b20")
    String.push_str(inout hex, "9b03666daf5159495a08b4d794446b4acb2aaec48dc1f045f1ee16cb005b7391ba241c823a9f9d6ef6a288e108ec8b877837e2956390ff2f9c08909d1dabbecd")
    String.push_str(inout hex, "88e1ae1095bbf85537b43399ddda23b058be909c5712f48c6d06b26cdcc17e077c3df02be5acd4a90340218206a25cbbde9d8ea6c008860b52e401c1bed3ff08")
    String.push_str(inout hex, "c7efbea90c594aa1fbcf37805ddb47d00837f5c27dfff4d9b2eb1eca5a314446241482567e138b3e45a1eee13ced9515903bdd3f0bf410834fe3a424746df900")
    String.push_str(inout hex, "698b8cdb25ef9b4919d6581b61920ca1c157963f3f9c99525e8aeb003f1cef0fa64b137fafb102030100010282010009108b7fee8964c9bff4e6a6f8d40bce4b")
    String.push_str(inout hex, "939a4e4aa9bc77660de715571101cff604b6e914a5498851375ea35ec78df1f634d47e2cfbe91272aee3ee20a5b18c35d68f4e83b37b2cbacc440075d34f76c8")
    String.push_str(inout hex, "e7f349bd354a5ab5b1d9ef8224d6ddff21cb3bd2a711eef97b1d5f9cf36125a2c8a67c3138b049fb15a43d821ab576b2afc968978142dec96c3c0230e7238ac1")
    String.push_str(inout hex, "1ec9d3c3a654f81818224a3451a53c96f58c959ee97efefd07b8aeedadccd290fb1d43ca45278938b4632ddfcc9b936fdc661a9f6aff88d9be48761954114e4f")
    String.push_str(inout hex, "550b56c8e680204fc2972b2605fd4626d9cc8c223470b9439a0a9642cb7d213002029e6889c1f47cf47f5d53cf0f2102818100f433371c9c96016734c8b2143c")
    String.push_str(inout hex, "eef0d6bf28c317c065a5ae22bf0ffcf26a5e5a0f4eb49c76ba120304a178c5da1c2d19a732ab670fdeea4d660ca06d1f41c7f4880dab71c112a7bd9dfc480a33")
    String.push_str(inout hex, "1b923d3b31f7eb68700b04b0a76c3432e7896dc304d6418203fefcd99fea1806f04f6fc79162b5f3baa84a4b90dbd17340e0ed02818100c764e7b3c1505e2f62")
    String.push_str(inout hex, "476cb4d9654343893b2b35de1105fcf495cdd513bac128408f42214109c989933ac4e33030af2eb88132560864fa52c5c6e245ef170ebf6130390139c006414a")
    String.push_str(inout hex, "9bdc5a63f6c7d26e18add3b6618b5512ff4cc2146862a1170e0da7a054ac27e33b412cde3b8bd9c76204b44dddd65a13d0668c61a5e555028180101bacbffb68")
    String.push_str(inout hex, "3db1741ee4f846c8b0244a39c31cb6f93d838e113259ca17d01f7ab10362eac5fd582b9f071b6df6bbd6dc5b9048dd18243674cbd26d4049938a02cb7c0aa5e4")
    String.push_str(inout hex, "b821dee0fc5387e982acfd519f7becc8af4160f1ba467b3120b497cfa2de71581822cfac27c1ebfb40122c84df910701c2061c93f29c0f51314502818100867a")
    String.push_str(inout hex, "e6ced4bdc8983ab7a378a1faeb0fdcb97c5e3b64cdde1a7402bc082f77e11711c7ef37b74b272f967e7e1fdd65f9a3d4f747112851b08bd5a47cb8519bcfb5d3")
    String.push_str(inout hex, "d94e9b4d88aa76908260b0751bb6302d12e7ec65039d204ff1cc20097b23dcb1ccc1d69fe4f08e1043d7e816cf2ed58ba5529a05d9712d55ec241823d4750281")
    String.push_str(inout hex, "804524d41325b5b3dea1ea4877f9bdadb1dafdfd8cfd0959b0d0777c239841c1a3b1e371330024a5f4df416572146aa8f990c4fe3d75f98b26c93ea57cd86850")
    String.push_str(inout hex, "0753da4ced229c9f2bac199205a6b52430287d6981337a4a12b06eb6ea6efc47fd72eee90ed080f3fac8b23de6233e84ea2b78c1b7e2cd572fe2b69954874163")
    String.push_str(inout hex, "86")
    hex_to_vec(String.as_str(hex))
}

fn test_rsa_conformance() needs Alloc {
    let pkcs8_der = test_rsa2048_pkcs8_der()
    var sk = rsa.RsaPrivateKey.from_pkcs8_der(Vec.as_slice(pkcs8_der)) catch |_| {
        assert(false)
        return
    }
    assert(rsa.RsaPrivateKey.bits(in sk) == 2048usize)
    assert(rsa.RsaPrivateKey.byte_len(in sk) == 256usize)

    // PKCS#1 and PKCS#8 private key round-trip.
    let pkcs1_out = rsa.RsaPrivateKey.to_pkcs1_der(in sk) catch |_| {
        assert(false)
        return
    }
    var sk_p1 = rsa.RsaPrivateKey.from_pkcs1_der(Vec.as_slice(pkcs1_out)) catch |_| {
        assert(false)
        return
    }
    let pkcs8_out = rsa.RsaPrivateKey.to_pkcs8_der(in sk_p1) catch |_| {
        assert(false)
        return
    }
    assert(Vec.as_slice(pkcs8_out) == Vec.as_slice(pkcs8_der))

    // Public key PKCS#1 and SPKI DER round-trip.
    let pk = rsa.RsaPrivateKey.public_key(in sk)
    let pk_p1 = rsa.RsaPublicKey.to_pkcs1_der(in pk) catch |_| {
        assert(false)
        return
    }
    let pk_p1_parsed = rsa.RsaPublicKey.from_pkcs1_der(Vec.as_slice(pk_p1)) catch |_| {
        assert(false)
        return
    }
    assert(rsa.RsaPublicKey.bits(in pk_p1_parsed) == 2048usize)
    let pk_spki = rsa.RsaPublicKey.to_spki_der(in pk) catch |_| {
        assert(false)
        return
    }
    let pk_spki_parsed = rsa.RsaPublicKey.from_spki_der(Vec.as_slice(pk_spki)) catch |_| {
        assert(false)
        return
    }
    assert(rsa.RsaPublicKey.bits(in pk_spki_parsed) == 2048usize)

    // Use 1024-bit key for SHA-256 and SHA-384 matrix, and 2048-bit key for SHA-512.
    let pkcs8_1024 = test_rsa1024_pkcs8_der()
    var sk1 = rsa.RsaPrivateKey.from_pkcs8_der(Vec.as_slice(pkcs8_1024)) catch |_| {
        assert(false)
        return
    }
    let pk1 = rsa.RsaPrivateKey.public_key(in sk1)

    // PKCS#1 v1.5 signing and verification for SHA-256, SHA-384 (1024-bit) and SHA-512 (2048-bit).
    let msg: Str = "RFC 8017 conformance message for Stria RSA"
    let h12: [rsa.RsaHash; 2] = [rsa.RsaHash.Sha256, rsa.RsaHash.Sha384]
    for hi in 0usize..2usize {
        let h = h12[hi]
        var sig = rsa.sign_pkcs1v15(in sk1, h, msg) catch |_| {
            assert(false)
            return
        }
        assert(Vec.len(sig) == 128usize)
        assert(rsa.verify_pkcs1v15(in pk1, h, msg, Vec.as_slice(sig)))
        sig[10usize] = sig[10usize] ^ 0x01u8
        assert(!rsa.verify_pkcs1v15(in pk1, h, msg, Vec.as_slice(sig)))
    }
    {
        var sig512 = rsa.sign_pkcs1v15(in sk, rsa.RsaHash.Sha512, msg) catch |_| {
            assert(false)
            return
        }
        assert(Vec.len(sig512) == 256usize)
        assert(rsa.verify_pkcs1v15(in pk, rsa.RsaHash.Sha512, msg, Vec.as_slice(sig512)))
        sig512[10usize] = sig512[10usize] ^ 0x01u8
        assert(!rsa.verify_pkcs1v15(in pk, rsa.RsaHash.Sha512, msg, Vec.as_slice(sig512)))
    }

    // RSASSA-PSS signing (randomized and deterministic salt) for SHA-256, SHA-384, SHA-512.
    var rng = csprng.Csprng.from_seed(fill_seed(0x11u8))
    let sl12: [usize; 2] = [32usize, 48usize]
    for hi in 0usize..2usize {
        let h = h12[hi]
        let slen = sl12[hi]
        var sig = rsa.sign_pss(in sk1, h, slen, msg, inout rng) catch |_| {
            assert(false)
            return
        }
        assert(rsa.verify_pss(in pk1, h, slen, msg, Vec.as_slice(sig)))
        sig[12usize] = sig[12usize] ^ 0x80u8
        assert(!rsa.verify_pss(in pk1, h, slen, msg, Vec.as_slice(sig)))
    }
    {
        var sig512 = rsa.sign_pss(in sk, rsa.RsaHash.Sha512, 64usize, msg, inout rng) catch |_| {
            assert(false)
            return
        }
        assert(rsa.verify_pss(in pk, rsa.RsaHash.Sha512, 64usize, msg, Vec.as_slice(sig512)))
        sig512[12usize] = sig512[12usize] ^ 0x80u8
        assert(!rsa.verify_pss(in pk, rsa.RsaHash.Sha512, 64usize, msg, Vec.as_slice(sig512)))
    }
    let det_salt = fill_seed(0x22u8)
    let det_sig1 = rsa.sign_pss_with_salt(in sk1, rsa.RsaHash.Sha256, Slice.as_view(det_salt), msg) catch |_| {
        assert(false)
        return
    }
    let det_sig2 = rsa.sign_pss_with_salt(in sk1, rsa.RsaHash.Sha256, Slice.as_view(det_salt), msg) catch |_| {
        assert(false)
        return
    }
    assert(Vec.as_slice(det_sig1) == Vec.as_slice(det_sig2))
    assert(rsa.verify_pss(in pk1, rsa.RsaHash.Sha256, 32usize, msg, Vec.as_slice(det_sig1)))

    // RSAES-OAEP encrypt/decrypt for SHA-256, SHA-384, SHA-512 with labels and opaque error check.
    let pt: Str = "RFC 8017 OAEP secret payload"
    let label: Str = "stria-oaep-label"
    for hi in 0usize..2usize {
        let h = h12[hi]
        var ct_vec = rsa.encrypt_oaep(in pk1, h, label, pt, inout rng) catch |_| {
            assert(false)
            return
        }
        let dec = rsa.decrypt_oaep(in sk1, h, label, Vec.as_slice(ct_vec)) catch |_| {
            assert(false)
            return
        }
        assert(Vec.as_slice(dec) == pt)

        // Wrong label returns opaque DecryptionFailed.
        var saw_wrong_label = false
        let _ = rsa.decrypt_oaep(in sk1, h, "wrong-label", Vec.as_slice(ct_vec)) catch |e| {
            saw_wrong_label = rsa.RsaError.eq(in e, in rsa.RsaError.DecryptionFailed)
            Vec.[u8].new()
        }
        assert(saw_wrong_label)

        // Tampered ciphertext returns opaque DecryptionFailed.
        ct_vec[20usize] = ct_vec[20usize] ^ 0x40u8
        var saw_tampered = false
        let _ = rsa.decrypt_oaep(in sk1, h, label, Vec.as_slice(ct_vec)) catch |e| {
            saw_tampered = rsa.RsaError.eq(in e, in rsa.RsaError.DecryptionFailed)
            Vec.[u8].new()
        }
        assert(saw_tampered)
    }
    {
        var ct512 = rsa.encrypt_oaep(in pk, rsa.RsaHash.Sha512, label, pt, inout rng) catch |_| {
            assert(false)
            return
        }
        let dec512 = rsa.decrypt_oaep(in sk, rsa.RsaHash.Sha512, label, Vec.as_slice(ct512)) catch |_| {
            assert(false)
            return
        }
        assert(Vec.as_slice(dec512) == pt)
        ct512[20usize] = ct512[20usize] ^ 0x40u8
        var saw_t512 = false
        let _ = rsa.decrypt_oaep(in sk, rsa.RsaHash.Sha512, label, Vec.as_slice(ct512)) catch |e| {
            saw_t512 = rsa.RsaError.eq(in e, in rsa.RsaError.DecryptionFailed)
            Vec.[u8].new()
        }
        assert(saw_t512)
    }

    // Deterministic OAEP seed round-trip.
    let oaep_seed = fill_seed(0x33u8)
    let det_ct = rsa.encrypt_oaep_with_seed(in pk1, rsa.RsaHash.Sha256, "", pt, Slice.as_view(oaep_seed)) catch |_| {
        assert(false)
        return
    }
    let det_dec = rsa.decrypt_oaep(in sk1, rsa.RsaHash.Sha256, "", Vec.as_slice(det_ct)) catch |_| {
        assert(false)
        return
    }
    assert(Vec.as_slice(det_dec) == pt)

    // Negative OAEP oversized plaintext check (k - 2*hLen - 2 + 1 = 63 bytes for 1024-bit SHA-256).
    var too_long_pt = Vec.[u8].new()
    Vec.resize(inout too_long_pt, 63usize, 0x41u8)
    var saw_too_long = false
    let _ = rsa.encrypt_oaep(in pk1, rsa.RsaHash.Sha256, "", Vec.as_slice(too_long_pt), inout rng) catch |e| {
        saw_too_long = rsa.RsaError.eq(in e, in rsa.RsaError.MessageTooLong)
        Vec.[u8].new()
    }
    assert(saw_too_long)

    // Negative RsaPrivateKey.from_components checks for bad p*q, d == 1, dp, dq, and qinv.
    let sk1_p1 = rsa.RsaPrivateKey.to_pkcs1_der(in sk1) catch |_| {
        assert(false)
        return
    }
    var pr = asn1.DerReader.new(Vec.as_slice(sk1_p1))
    let pseq = asn1.DerReader.read_sequence(inout pr) catch |_| {
        assert(false)
        return
    }
    var pb = asn1.DerReader.new(asn1.DerReader.slice_of(in pr, pseq))
    let _ = read_der_int_mag(inout pb)
    let cn = read_der_int_mag(inout pb)
    let ce = read_der_int_mag(inout pb)
    let cd = read_der_int_mag(inout pb)
    let cp = read_der_int_mag(inout pb)
    let cq = read_der_int_mag(inout pb)
    let cdp = read_der_int_mag(inout pb)
    let cdq = read_der_int_mag(inout pb)
    let cqinv = read_der_int_mag(inout pb)
    let bad_p = flip_last_byte(Vec.as_slice(cp))
    let bad_dp = flip_last_byte(Vec.as_slice(cdp))
    let bad_dq = flip_last_byte(Vec.as_slice(cdq))
    let bad_qinv = flip_last_byte(Vec.as_slice(cqinv))
    let one_b: [u8; 1] = [1u8]
    for case_i in 0usize..5usize {
        var got_invalid = false
        let res_ok = match case_i {
            0usize => {
                var k = rsa.RsaPrivateKey.from_components(
                    Vec.as_slice(cn), Vec.as_slice(ce), Vec.as_slice(cd),
                    Vec.as_slice(bad_p), Vec.as_slice(cq), Vec.as_slice(cdp),
                    Vec.as_slice(cdq), Vec.as_slice(cqinv),
                ) catch |e| {
                    got_invalid = rsa.RsaError.eq(in e, in rsa.RsaError.InvalidKey)
                    rsa.RsaPrivateKey.clone_key(in sk1)
                }
                rsa.RsaPrivateKey.zeroize(inout k)
                got_invalid
            }
            1usize => {
                var k = rsa.RsaPrivateKey.from_components(
                    Vec.as_slice(cn), Vec.as_slice(ce), Slice.as_view(one_b),
                    Vec.as_slice(cp), Vec.as_slice(cq), Vec.as_slice(cdp),
                    Vec.as_slice(cdq), Vec.as_slice(cqinv),
                ) catch |e| {
                    got_invalid = rsa.RsaError.eq(in e, in rsa.RsaError.InvalidKey)
                    rsa.RsaPrivateKey.clone_key(in sk1)
                }
                rsa.RsaPrivateKey.zeroize(inout k)
                got_invalid
            }
            2usize => {
                var k = rsa.RsaPrivateKey.from_components(
                    Vec.as_slice(cn), Vec.as_slice(ce), Vec.as_slice(cd),
                    Vec.as_slice(cp), Vec.as_slice(cq), Vec.as_slice(bad_dp),
                    Vec.as_slice(cdq), Vec.as_slice(cqinv),
                ) catch |e| {
                    got_invalid = rsa.RsaError.eq(in e, in rsa.RsaError.InvalidKey)
                    rsa.RsaPrivateKey.clone_key(in sk1)
                }
                rsa.RsaPrivateKey.zeroize(inout k)
                got_invalid
            }
            3usize => {
                var k = rsa.RsaPrivateKey.from_components(
                    Vec.as_slice(cn), Vec.as_slice(ce), Vec.as_slice(cd),
                    Vec.as_slice(cp), Vec.as_slice(cq), Vec.as_slice(cdp),
                    Vec.as_slice(bad_dq), Vec.as_slice(cqinv),
                ) catch |e| {
                    got_invalid = rsa.RsaError.eq(in e, in rsa.RsaError.InvalidKey)
                    rsa.RsaPrivateKey.clone_key(in sk1)
                }
                rsa.RsaPrivateKey.zeroize(inout k)
                got_invalid
            }
            _ => {
                var k = rsa.RsaPrivateKey.from_components(
                    Vec.as_slice(cn), Vec.as_slice(ce), Vec.as_slice(cd),
                    Vec.as_slice(cp), Vec.as_slice(cq), Vec.as_slice(cdp),
                    Vec.as_slice(cdq), Vec.as_slice(bad_qinv),
                ) catch |e| {
                    got_invalid = rsa.RsaError.eq(in e, in rsa.RsaError.InvalidKey)
                    rsa.RsaPrivateKey.clone_key(in sk1)
                }
                rsa.RsaPrivateKey.zeroize(inout k)
                got_invalid
            }
        }
        assert(res_ok)
    }

    csprng.Csprng.zeroize(inout rng)
    rsa.RsaPrivateKey.zeroize(inout sk1)
    rsa.RsaPrivateKey.zeroize(inout sk_p1)
    rsa.RsaPrivateKey.zeroize(inout sk)
    assert(rsa.RsaPrivateKey.bits(in sk) == 0usize)
}

fn test_aes_gcm_arbitrary_iv_conformance() needs Alloc {
    let k128 = hex_to_16("feffe9928665731c6d6a8f9467308308")
    let k192 = hex_to_24("feffe9928665731c6d6a8f9467308308feffe9928665731c")
    let k256 = hex_to_32("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    let pt = hex_to_vec("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    let aad = hex_to_vec("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    let iv8 = hex_to_vec("cafebabefacedbad")
    let iv16 = hex_to_vec("cafebabefacedbaddecaf88801020304")
    let iv60 = hex_to_vec("9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b")

    // Verify NIST SP 800-38D Test Case 5 for AES-128-GCM with an 8-byte IV.
    let (c5, t5) = aes_gcm.seal_128_iv(k128, Vec.as_slice(iv8), Vec.as_slice(aad), Vec.as_slice(pt)) catch |_| {
        assert(false)
        return
    }
    assert_hex(Vec.as_slice(c5), "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c742373806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598")
    assert_hex(Slice.as_view(t5), "3612d2e79e3b0785561be14aaca2fccb")
    let o5 = aes_gcm.open_128_iv(k128, Vec.as_slice(iv8), Vec.as_slice(aad), Vec.as_slice(c5), t5) catch |_| {
        assert(false)
        return
    }
    assert(Vec.as_slice(o5) == Vec.as_slice(pt))

    // Verify NIST SP 800-38D Test Case 6 for AES-128-GCM with a 60-byte IV.
    let (c6, t6) = aes_gcm.seal_128_iv(k128, Vec.as_slice(iv60), Vec.as_slice(aad), Vec.as_slice(pt)) catch |_| {
        assert(false)
        return
    }
    assert_hex(Vec.as_slice(c6), "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca701e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5")
    assert_hex(Slice.as_view(t6), "619cc5aefffe0bfa462af43c1699d050")
    let o6 = aes_gcm.open_128_iv(k128, Vec.as_slice(iv60), Vec.as_slice(aad), Vec.as_slice(c6), t6) catch |_| {
        assert(false)
        return
    }
    assert(Vec.as_slice(o6) == Vec.as_slice(pt))

    // AES-128-GCM with 128-bit (16-byte) IV.
    let (c128_16, t128_16) = aes_gcm.seal_128_iv(k128, Vec.as_slice(iv16), Vec.as_slice(aad), Vec.as_slice(pt)) catch |_| {
        assert(false)
        return
    }
    assert_hex(Vec.as_slice(c128_16), "1f0e5905eff6d789fed960a183a18f158443a6433cad25bf79800a24c426eb62bbb75659ef4f489b7409d0fb69821b3c528c7abc4e01088af02d3f0d")
    assert_hex(Slice.as_view(t128_16), "92fccf69884e31a9356e0186dd0131f1")
    let o128_16 = aes_gcm.open_128_iv(k128, Vec.as_slice(iv16), Vec.as_slice(aad), Vec.as_slice(c128_16), t128_16) catch |_| {
        assert(false)
        return
    }
    assert(Vec.as_slice(o128_16) == Vec.as_slice(pt))

    // Verify NIST SP 800-38D Test Cases 11 and 12 for AES-192-GCM with 8-byte and 60-byte IVs.
    let (c11, t11) = aes_gcm.seal_192_iv(k192, Vec.as_slice(iv8), Vec.as_slice(aad), Vec.as_slice(pt)) catch |_| {
        assert(false)
        return
    }
    assert_hex(Vec.as_slice(c11), "0f10f599ae14a154ed24b36e25324db8c566632ef2bbb34f8347280fc4507057fddc29df9a471f75c66541d4d4dad1c9e93a19a58e8b473fa0f062f7")
    assert_hex(Slice.as_view(t11), "65dcc57fcf623a24094fcca40d3533f8")
    let o11 = aes_gcm.open_192_iv(k192, Vec.as_slice(iv8), Vec.as_slice(aad), Vec.as_slice(c11), t11) catch |_| {
        assert(false)
        return
    }
    assert(Vec.as_slice(o11) == Vec.as_slice(pt))

    let (c12, t12) = aes_gcm.seal_192_iv(k192, Vec.as_slice(iv60), Vec.as_slice(aad), Vec.as_slice(pt)) catch |_| {
        assert(false)
        return
    }
    assert_hex(Vec.as_slice(c12), "d27e88681ce3243c4830165a8fdcf9ff1de9a1d8e6b447ef6ef7b79828666e4581e79012af34ddd9e2f037589b292db3e67c036745fa22e7e9b7373b")
    assert_hex(Slice.as_view(t12), "dcf566ff291c25bbb8568fc3d376a6d9")
    let o12 = aes_gcm.open_192_iv(k192, Vec.as_slice(iv60), Vec.as_slice(aad), Vec.as_slice(c12), t12) catch |_| {
        assert(false)
        return
    }
    assert(Vec.as_slice(o12) == Vec.as_slice(pt))

    // Verify NIST SP 800-38D Test Cases 17 and 18 plus a 16-byte IV for AES-256-GCM.
    let (c17, t17) = aes_gcm.seal_256_iv(k256, Vec.as_slice(iv8), Vec.as_slice(aad), Vec.as_slice(pt)) catch |_| {
        assert(false)
        return
    }
    assert_hex(Vec.as_slice(c17), "c3762df1ca787d32ae47c13bf19844cbaf1ae14d0b976afac52ff7d79bba9de0feb582d33934a4f0954cc2363bc73f7862ac430e64abe499f47c9b1f")
    assert_hex(Slice.as_view(t17), "3a337dbf46a792c45e454913fe2ea8f2")
    let o17 = aes_gcm.open_256_iv(k256, Vec.as_slice(iv8), Vec.as_slice(aad), Vec.as_slice(c17), t17) catch |_| {
        assert(false)
        return
    }
    assert(Vec.as_slice(o17) == Vec.as_slice(pt))

    let (c18, t18) = aes_gcm.seal_256_iv(k256, Vec.as_slice(iv60), Vec.as_slice(aad), Vec.as_slice(pt)) catch |_| {
        assert(false)
        return
    }
    assert_hex(Vec.as_slice(c18), "5a8def2f0c9e53f1f75d7853659e2a20eeb2b22aafde6419a058ab4f6f746bf40fc0c3b780f244452da3ebf1c5d82cdea2418997200ef82e44ae7e3f")
    assert_hex(Slice.as_view(t18), "a44a8266ee1c8eb0c8b5d4cf5ae9f19a")
    let o18 = aes_gcm.open_256_iv(k256, Vec.as_slice(iv60), Vec.as_slice(aad), Vec.as_slice(c18), t18) catch |_| {
        assert(false)
        return
    }
    assert(Vec.as_slice(o18) == Vec.as_slice(pt))

    let (c256_16, t256_16) = aes_gcm.seal_256_iv(k256, Vec.as_slice(iv16), Vec.as_slice(aad), Vec.as_slice(pt)) catch |_| {
        assert(false)
        return
    }
    assert_hex(Vec.as_slice(c256_16), "fa76a4e31e666d87210f2cdfbee624bfe6c5b18f48d71f323404e3ce3f1c1a25151f051f2735a6746df3a9cde4e6d9d39fac6cf81a3bd57d368a666b")
    assert_hex(Slice.as_view(t256_16), "6e405696d0c904edc7cb4a6207b016d5")
    let o256_16 = aes_gcm.open_256_iv(k256, Vec.as_slice(iv16), Vec.as_slice(aad), Vec.as_slice(c256_16), t256_16) catch |_| {
        assert(false)
        return
    }
    assert(Vec.as_slice(o256_16) == Vec.as_slice(pt))

    // Empty IV must fail with InvalidIv per NIST SP 800-38D 5.2.1.1.
    var saw_empty_128 = false
    let _ = aes_gcm.seal_128_iv(k128, "", "", "abc") catch |e| {
        saw_empty_128 = match e {
            .InvalidIv => true,
            _ => false,
        }
        (Vec.[u8].new(), (Buf16.{ ..zeroed }).bytes)
    }
    assert(saw_empty_128)
    var saw_empty_192 = false
    let _ = aes_gcm.open_192_iv(k192, "", "", "abc", (Buf16.{ ..zeroed }).bytes) catch |e| {
        saw_empty_192 = match e {
            .InvalidIv => true,
            _ => false,
        }
        Vec.[u8].new()
    }
    assert(saw_empty_192)
    var saw_empty_256 = false
    let _ = aes_gcm.seal_256_iv(k256, "", "", "abc") catch |e| {
        saw_empty_256 = match e {
            .InvalidIv => true,
            _ => false,
        }
        (Vec.[u8].new(), (Buf16.{ ..zeroed }).bytes)
    }
    assert(saw_empty_256)
}
)stria";

constexpr std::string_view kConformanceProgramTail = R"stria(
fn test_x509_conformance() needs Alloc {
    let t_start = civil.DateTime.utc(
        civil.Date.new(2025, 1u8, 1u8) catch |_| { assert(false)
        civil.Date.default() },
        civil.Time.midnight(),
    ) catch |_| { assert(false)
    civil.DateTime.default() }
    let t_end = civil.DateTime.utc(
        civil.Date.new(2030, 1u8, 1u8) catch |_| { assert(false)
        civil.Date.default() },
        civil.Time.midnight(),
    ) catch |_| { assert(false)
    civil.DateTime.default() }
    let now_s = civil.DateTime.to_unix_secs(
        civil.DateTime.utc(
            civil.Date.new(2026, 12u8, 28u8) catch |_| { assert(false)
            civil.Date.default() },
            civil.Time.midnight(),
        ) catch |_| { assert(false)
        civil.DateTime.default() },
    )

    // 1. Build a 4-tier chain with SKI/AKI, RFC 5280 7.1 DN equivalence, and shuffled intermediates.
    let root_seed = fill_seed(0x41u8)
    let inter1_seed = fill_seed(0x42u8)
    let inter2_seed = fill_seed(0x43u8)
    let decoy_seed = fill_seed(0x44u8)
    let leaf_seed = fill_seed(0x45u8)

    let root_pub = x509.PublicKey.Ed25519(ed25519.public_key(root_seed))
    let inter1_pub = x509.PublicKey.Ed25519(ed25519.public_key(inter1_seed))
    let inter2_pub = x509.PublicKey.Ed25519(ed25519.public_key(inter2_seed))
    let decoy_pub = x509.PublicKey.Ed25519(ed25519.public_key(decoy_seed))
    let leaf_pub = x509.PublicKey.Ed25519(ed25519.public_key(leaf_seed))

    let root_dn_print = x509.encode_dn_org_cn("  Phosphor   Works  ", "Root CA", true) catch |_| { assert(false)
    return }
    let root_dn_utf8 = x509.encode_dn_org_cn("phosphor works", "root  ca", false) catch |_| { assert(false)
    return }
    let inter1_dn = x509.encode_dn_org_cn("Phosphor Works", "Inter One", false) catch |_| { assert(false)
    return }
    let inter2_dn = x509.encode_dn_org_cn("Phosphor Works", "Inter Two", false) catch |_| { assert(false)
    return }
    let decoy_dn = x509.encode_dn_org_cn("Other Org", "Decoy CA", false) catch |_| { assert(false)
    return }
    let permitted_org_dn = x509.encode_dn_org_cn("PHOSPHOR   WORKS", "", false) catch |_| { assert(false)
    return }
    let excluded_org_dn = x509.encode_dn_org_cn("Blocked Org", "", false) catch |_| { assert(false)
    return }

    let ski_root: [u8; 4] = [0xAAu8, 0x01u8, 0x02u8, 0x03u8]
    let ski_i1: [u8; 4] = [0xBBu8, 0x11u8, 0x12u8, 0x13u8]
    let ski_i2: [u8; 4] = [0xCCu8, 0x21u8, 0x22u8, 0x23u8]
    let ski_decoy: [u8; 4] = [0xDDu8, 0x31u8, 0x32u8, 0x33u8]

    var root_p = x509.CertParams.ca(1u64, "Root CA", "Root CA", t_start, t_end, true, 3u32)
    x509.CertParams.set_subject_dn_der(inout root_p, Vec.as_slice(root_dn_print))
    x509.CertParams.set_issuer_dn_der(inout root_p, Vec.as_slice(root_dn_print))
    x509.CertParams.set_ski(inout root_p, Slice.as_view(ski_root))
    x509.CertParams.add_permitted_email(inout root_p, ".corp.example")
    x509.CertParams.add_excluded_email(inout root_p, "revoked@eng.corp.example")
    x509.CertParams.add_permitted_uri(inout root_p, ".api.example")
    x509.CertParams.add_excluded_uri(inout root_p, "bad.api.example")
    x509.CertParams.add_permitted_dir_name_der(inout root_p, Vec.as_slice(permitted_org_dn))
    x509.CertParams.add_excluded_dir_name_der(inout root_p, Vec.as_slice(excluded_org_dn))
    let root_der = x509.build_certificate_ed25519(in root_p, root_pub, root_seed) catch |_| { assert(false)
    return }

    // Inter1 uses UTF8String lowercase and collapsed issuer DN matching Root's PrintableString DN.
    var inter1_p = x509.CertParams.ca(2u64, "Inter One", "Root CA", t_start, t_end, true, 2u32)
    x509.CertParams.set_subject_dn_der(inout inter1_p, Vec.as_slice(inter1_dn))
    x509.CertParams.set_issuer_dn_der(inout inter1_p, Vec.as_slice(root_dn_utf8))
    x509.CertParams.set_ski(inout inter1_p, Slice.as_view(ski_i1))
    x509.CertParams.set_aki_key_id(inout inter1_p, Slice.as_view(ski_root))
    let inter1_der = x509.build_certificate_ed25519(in inter1_p, inter1_pub, root_seed) catch |_| { assert(false)
    return }

    var inter2_p = x509.CertParams.ca(3u64, "Inter Two", "Inter One", t_start, t_end, true, 0u32)
    x509.CertParams.set_subject_dn_der(inout inter2_p, Vec.as_slice(inter2_dn))
    x509.CertParams.set_issuer_dn_der(inout inter2_p, Vec.as_slice(inter1_dn))
    x509.CertParams.set_ski(inout inter2_p, Slice.as_view(ski_i2))
    x509.CertParams.set_aki_key_id(inout inter2_p, Slice.as_view(ski_i1))
    let inter2_der = x509.build_certificate_ed25519(in inter2_p, inter2_pub, inter1_seed) catch |_| { assert(false)
    return }

    var decoy_p = x509.CertParams.ca(4u64, "Decoy CA", "Decoy CA", t_start, t_end, false, 0u32)
    x509.CertParams.set_subject_dn_der(inout decoy_p, Vec.as_slice(decoy_dn))
    x509.CertParams.set_issuer_dn_der(inout decoy_p, Vec.as_slice(decoy_dn))
    x509.CertParams.set_ski(inout decoy_p, Slice.as_view(ski_decoy))
    let decoy_der = x509.build_certificate_ed25519(in decoy_p, decoy_pub, decoy_seed) catch |_| { assert(false)
    return }

    let leaf_dn = x509.encode_dn_org_cn_email("  phosphor works ", "svc.api.example", "ops@eng.corp.example") catch |_| { assert(false)
    return }
    var leaf_p = x509.CertParams.leaf(5u64, "svc.api.example", "Inter Two", t_start, t_end)
    x509.CertParams.set_subject_dn_der(inout leaf_p, Vec.as_slice(leaf_dn))
    x509.CertParams.set_issuer_dn_der(inout leaf_p, Vec.as_slice(inter2_dn))
    x509.CertParams.set_aki_key_id(inout leaf_p, Slice.as_view(ski_i2))
    x509.CertParams.add_dns(inout leaf_p, "svc.api.example")
    x509.CertParams.add_email(inout leaf_p, "alice@eng.corp.example")
    x509.CertParams.add_uri(inout leaf_p, "https://v1.api.example:8443/status")
    let leaf_der = x509.build_certificate_ed25519(in leaf_p, leaf_pub, inter2_seed) catch |_| { assert(false)
    return }

    let root_cert = x509.parse_der(Vec.as_slice(root_der)) catch |_| { assert(false)
    return }
    let inter1_cert = x509.parse_der(Vec.as_slice(inter1_der)) catch |_| { assert(false)
    return }
    let inter2_cert = x509.parse_der(Vec.as_slice(inter2_der)) catch |_| { assert(false)
    return }
    let decoy_cert = x509.parse_der(Vec.as_slice(decoy_der)) catch |_| { assert(false)
    return }
    let leaf_cert = x509.parse_der(Vec.as_slice(leaf_der)) catch |_| { assert(false)
    return }

    // Verify SKI/AKI getters and RFC 5280 7.1 DN equivalence.
    match x509.Certificate.subject_key_id(in root_cert) {
        .Some(k) => assert(k == Slice.as_view(ski_root)),
        .None => assert(false),
    }
    match x509.Certificate.authority_key_id(in leaf_cert) {
        .Some(k) => assert(k == Slice.as_view(ski_i2)),
        .None => assert(false),
    }
    assert(x509.DistinguishedName.equivalent(in root_cert.subject, in inter1_cert.issuer))
    assert(x509.DistinguishedName.raw_der(in root_cert.subject) != x509.DistinguishedName.raw_der(in inter1_cert.issuer))

    var anchors = Vec.[x509.Certificate].new()
    Vec.push(inout anchors, move root_cert)

    // Supply shuffled intermediates with an unrelated decoy certificate.
    var shuffled_chain = Vec.[x509.Certificate].new()
    Vec.push(inout shuffled_chain, move leaf_cert)
    Vec.push(inout shuffled_chain, move decoy_cert)
    Vec.push(inout shuffled_chain, move inter1_cert)
    Vec.push(inout shuffled_chain, move inter2_cert)
    x509.verify_chain(
        Vec.as_slice(shuffled_chain),
        Vec.as_slice(anchors),
        now_s,
        Option.[Str].Some("svc.api.example"),
        true,
    ) catch |_| {
        assert(false)
    }

    // Negative NameConstraints checks for excluded email, URI, and DN.
    var bad_email_p = x509.CertParams.leaf(6u64, "svc.api.example", "Inter Two", t_start, t_end)
    x509.CertParams.set_subject_dn_der(inout bad_email_p, Vec.as_slice(leaf_dn))
    x509.CertParams.set_issuer_dn_der(inout bad_email_p, Vec.as_slice(inter2_dn))
    x509.CertParams.add_dns(inout bad_email_p, "svc.api.example")
    x509.CertParams.add_email(inout bad_email_p, "revoked@eng.corp.example")
    let bad_email_der = x509.build_certificate_ed25519(in bad_email_p, leaf_pub, inter2_seed) catch |_| { assert(false)
    return }
    var bad_email_chain = Vec.[x509.Certificate].new()
    Vec.push(inout bad_email_chain, x509.parse_der(Vec.as_slice(bad_email_der)) catch |_| { assert(false)
    return })
    Vec.push(inout bad_email_chain, x509.parse_der(Vec.as_slice(inter2_der)) catch |_| { assert(false)
    return })
    Vec.push(inout bad_email_chain, x509.parse_der(Vec.as_slice(inter1_der)) catch |_| { assert(false)
    return })
    var saw_email_nc = false
    x509.verify_chain(Vec.as_slice(bad_email_chain), Vec.as_slice(anchors), now_s, Option.[Str].Some("svc.api.example"), true) catch |e| {
        saw_email_nc = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_email_nc)

    var bad_uri_p = x509.CertParams.leaf(7u64, "svc.api.example", "Inter Two", t_start, t_end)
    x509.CertParams.set_subject_dn_der(inout bad_uri_p, Vec.as_slice(leaf_dn))
    x509.CertParams.set_issuer_dn_der(inout bad_uri_p, Vec.as_slice(inter2_dn))
    x509.CertParams.add_dns(inout bad_uri_p, "svc.api.example")
    x509.CertParams.add_uri(inout bad_uri_p, "https://bad.api.example/x")
    let bad_uri_der = x509.build_certificate_ed25519(in bad_uri_p, leaf_pub, inter2_seed) catch |_| { assert(false)
    return }
    var bad_uri_chain = Vec.[x509.Certificate].new()
    Vec.push(inout bad_uri_chain, x509.parse_der(Vec.as_slice(bad_uri_der)) catch |_| { assert(false)
    return })
    Vec.push(inout bad_uri_chain, x509.parse_der(Vec.as_slice(inter2_der)) catch |_| { assert(false)
    return })
    Vec.push(inout bad_uri_chain, x509.parse_der(Vec.as_slice(inter1_der)) catch |_| { assert(false)
    return })
    var saw_uri_nc = false
    x509.verify_chain(Vec.as_slice(bad_uri_chain), Vec.as_slice(anchors), now_s, Option.[Str].Some("svc.api.example"), true) catch |e| {
        saw_uri_nc = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_uri_nc)

    let bad_org_dn = x509.encode_dn_org_cn("Blocked Org", "svc.api.example", false) catch |_| { assert(false)
    return }
    var bad_dn_p = x509.CertParams.leaf(8u64, "svc.api.example", "Inter Two", t_start, t_end)
    x509.CertParams.set_subject_dn_der(inout bad_dn_p, Vec.as_slice(bad_org_dn))
    x509.CertParams.set_issuer_dn_der(inout bad_dn_p, Vec.as_slice(inter2_dn))
    x509.CertParams.add_dns(inout bad_dn_p, "svc.api.example")
    let bad_dn_der = x509.build_certificate_ed25519(in bad_dn_p, leaf_pub, inter2_seed) catch |_| { assert(false)
    return }
    var bad_dn_chain = Vec.[x509.Certificate].new()
    Vec.push(inout bad_dn_chain, x509.parse_der(Vec.as_slice(bad_dn_der)) catch |_| { assert(false)
    return })
    Vec.push(inout bad_dn_chain, x509.parse_der(Vec.as_slice(inter2_der)) catch |_| { assert(false)
    return })
    Vec.push(inout bad_dn_chain, x509.parse_der(Vec.as_slice(inter1_der)) catch |_| { assert(false)
    return })
    var saw_dn_nc = false
    x509.verify_chain(Vec.as_slice(bad_dn_chain), Vec.as_slice(anchors), now_s, Option.[Str].Some("svc.api.example"), true) catch |e| {
        saw_dn_nc = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_dn_nc)

    // Negative URI scheme and IPv6 suffix bypass checks under NameConstraints.
    for uri_i in 0usize..3usize {
        let bad_u = match uri_i {
            0usize => "mailto:a@evil.com?x=https://svc.api.example",
            1usize => "://svc.api.example",
            _ => "https://[::1]evil.com/x",
        }
        var u_p = x509.CertParams.leaf(9u64 + u64.from(uri_i), "svc.api.example", "Inter Two", t_start, t_end)
        x509.CertParams.set_subject_dn_der(inout u_p, Vec.as_slice(leaf_dn))
        x509.CertParams.set_issuer_dn_der(inout u_p, Vec.as_slice(inter2_dn))
        x509.CertParams.add_dns(inout u_p, "svc.api.example")
        x509.CertParams.add_uri(inout u_p, bad_u)
        let u_der = x509.build_certificate_ed25519(in u_p, leaf_pub, inter2_seed) catch |_| { assert(false)
        return }
        var u_chain = Vec.[x509.Certificate].new()
        Vec.push(inout u_chain, x509.parse_der(Vec.as_slice(u_der)) catch |_| { assert(false)
        return })
        Vec.push(inout u_chain, x509.parse_der(Vec.as_slice(inter2_der)) catch |_| { assert(false)
        return })
        Vec.push(inout u_chain, x509.parse_der(Vec.as_slice(inter1_der)) catch |_| { assert(false)
        return })
        var saw_bypass_reject = false
        x509.verify_chain(Vec.as_slice(u_chain), Vec.as_slice(anchors), now_s, Option.[Str].Some("svc.api.example"), true) catch |e| {
            saw_bypass_reject = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
        }
        assert(saw_bypass_reject)
    }

    // Negative malformed email fails closed under email NameConstraints.
    var mal_em_p = x509.CertParams.leaf(12u64, "svc.api.example", "Inter Two", t_start, t_end)
    x509.CertParams.set_subject_dn_der(inout mal_em_p, Vec.as_slice(leaf_dn))
    x509.CertParams.set_issuer_dn_der(inout mal_em_p, Vec.as_slice(inter2_dn))
    x509.CertParams.add_dns(inout mal_em_p, "svc.api.example")
    x509.CertParams.add_email(inout mal_em_p, "malformed-no-at-sign")
    let mal_em_der = x509.build_certificate_ed25519(in mal_em_p, leaf_pub, inter2_seed) catch |_| { assert(false)
    return }
    var mal_em_chain = Vec.[x509.Certificate].new()
    Vec.push(inout mal_em_chain, x509.parse_der(Vec.as_slice(mal_em_der)) catch |_| { assert(false)
    return })
    Vec.push(inout mal_em_chain, x509.parse_der(Vec.as_slice(inter2_der)) catch |_| { assert(false)
    return })
    Vec.push(inout mal_em_chain, x509.parse_der(Vec.as_slice(inter1_der)) catch |_| { assert(false)
    return })
    var saw_mal_em = false
    x509.verify_chain(Vec.as_slice(mal_em_chain), Vec.as_slice(anchors), now_s, Option.[Str].Some("svc.api.example"), true) catch |e| {
        saw_mal_em = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_mal_em)

    // Verify parent CA NameConstraints reject a violating subordinate intermediate CA.
    let bad_inter_dn = x509.encode_dn_org_cn("Blocked Org", "Bad Inter Two", false) catch |_| { assert(false)
    return }
    var bad_inter_p = x509.CertParams.ca(13u64, "Bad Inter Two", "Inter One", t_start, t_end, true, 0u32)
    x509.CertParams.set_subject_dn_der(inout bad_inter_p, Vec.as_slice(bad_inter_dn))
    x509.CertParams.set_issuer_dn_der(inout bad_inter_p, Vec.as_slice(inter1_dn))
    let bad_inter_der = x509.build_certificate_ed25519(in bad_inter_p, inter2_pub, inter1_seed) catch |_| { assert(false)
    return }
    var clean_leaf_p = x509.CertParams.leaf(14u64, "svc.api.example", "Bad Inter Two", t_start, t_end)
    x509.CertParams.set_subject_dn_der(inout clean_leaf_p, Vec.as_slice(leaf_dn))
    x509.CertParams.set_issuer_dn_der(inout clean_leaf_p, Vec.as_slice(bad_inter_dn))
    x509.CertParams.add_dns(inout clean_leaf_p, "svc.api.example")
    let clean_leaf_der = x509.build_certificate_ed25519(in clean_leaf_p, leaf_pub, inter2_seed) catch |_| { assert(false)
    return }
    var bad_inter_chain = Vec.[x509.Certificate].new()
    Vec.push(inout bad_inter_chain, x509.parse_der(Vec.as_slice(clean_leaf_der)) catch |_| { assert(false)
    return })
    Vec.push(inout bad_inter_chain, x509.parse_der(Vec.as_slice(bad_inter_der)) catch |_| { assert(false)
    return })
    Vec.push(inout bad_inter_chain, x509.parse_der(Vec.as_slice(inter1_der)) catch |_| { assert(false)
    return })
    var saw_inter_nc = false
    x509.verify_chain(Vec.as_slice(bad_inter_chain), Vec.as_slice(anchors), now_s, Option.[Str].Some("svc.api.example"), true) catch |e| {
        saw_inter_nc = x509.X509Error.eq(in e, in x509.X509Error.NameConstraintsViolation)
    }
    assert(saw_inter_nc)
}

fn test_tls13_rsa_resumption_and_mtls() needs Alloc {
    let t_start = civil.DateTime.utc(
        civil.Date.new(2025, 1u8, 1u8) catch |_| { assert(false)
        civil.Date.default() },
        civil.Time.midnight(),
    ) catch |_| { assert(false)
    civil.DateTime.default() }
    let t_end = civil.DateTime.utc(
        civil.Date.new(2030, 1u8, 1u8) catch |_| { assert(false)
        civil.Date.default() },
        civil.Time.midnight(),
    ) catch |_| { assert(false)
    civil.DateTime.default() }
    let now_s = civil.DateTime.to_unix_secs(
        civil.DateTime.utc(
            civil.Date.new(2026, 12u8, 28u8) catch |_| { assert(false)
            civil.Date.default() },
            civil.Time.midnight(),
        ) catch |_| { assert(false)
        civil.DateTime.default() },
    )

    let ca_seed = fill_seed(0x51u8)
    let ca_pub = x509.PublicKey.Ed25519(ed25519.public_key(ca_seed))
    let ca_p = x509.CertParams.ca(1u64, "TLS Conformance CA", "TLS Conformance CA", t_start, t_end, true, 1u32)
    let ca_der = x509.build_certificate_ed25519(in ca_p, ca_pub, ca_seed) catch |_| { assert(false)
    return }

    // Build an RSA-2048 server certificate that the CA signs.
    let rsa_der = test_rsa2048_pkcs8_der()
    var rsa_sk = rsa.RsaPrivateKey.from_pkcs8_der(Vec.as_slice(rsa_der)) catch |_| { assert(false)
    return }
    let rsa_pk = rsa.RsaPrivateKey.public_key(in rsa_sk)
    let rsa_spki = rsa.RsaPublicKey.to_spki_der(in rsa_pk) catch |_| { assert(false)
    return }
    var srv_p = x509.CertParams.leaf(2u64, "rsa.conformance.test", "TLS Conformance CA", t_start, t_end)
    x509.CertParams.add_dns(inout srv_p, "rsa.conformance.test")
    let srv_der = x509.build_certificate_ed25519_spki(in srv_p, Vec.as_slice(rsa_spki), ca_seed) catch |_| { assert(false)
    return }

    // Client certificate for mTLS (Ed25519 with clientAuth EKU).
    let cli_seed = fill_seed(0x52u8)
    let cli_pub = x509.PublicKey.Ed25519(ed25519.public_key(cli_seed))
    var cli_p = x509.CertParams.leaf(3u64, "client.conformance.test", "TLS Conformance CA", t_start, t_end)
    x509.CertParams.set_eku_server_auth(inout cli_p, false)
    x509.CertParams.set_eku_client_auth(inout cli_p, true)
    let cli_der = x509.build_certificate_ed25519(in cli_p, cli_pub, ca_seed) catch |_| { assert(false)
    return }

    // Build an untrusted client certificate that a rogue CA signs.
    let rogue_seed = fill_seed(0x53u8)
    var rogue_cli_p = x509.CertParams.leaf(4u64, "rogue.conformance.test", "Rogue CA", t_start, t_end)
    x509.CertParams.set_eku_server_auth(inout rogue_cli_p, false)
    x509.CertParams.set_eku_client_auth(inout rogue_cli_p, true)
    let rogue_cli_der = x509.build_certificate_ed25519(in rogue_cli_p, cli_pub, rogue_seed) catch |_| { assert(false)
    return }

    let ticket_key = fill_seed(0x60u8)

    // (a) Full RSA-2048 server handshake + NewSessionTicket + (b) PSK resumption handshake.
    var saved_ticket_opt = Vec.[tls13.SessionTicket].new()
    {
        var srv_der_copy = Vec.[u8].with_capacity(Vec.len(srv_der))
        Vec.extend_from_slice(inout srv_der_copy, Vec.as_slice(srv_der))
        var scfg = tls13.ServerConfig.new(move srv_der_copy, tls13.ServerPrivateKey.Rsa(rsa.RsaPrivateKey.clone_key(in rsa_sk)))
        tls13.ServerConfig.set_preferred_cipher(inout scfg, tls13.CipherSuite.Aes256GcmSha384)
        tls13.ServerConfig.enable_session_tickets(inout scfg, ticket_key, now_s)

        var ccfg = tls13.ClientConfig.new("rsa.conformance.test", now_s) catch |_| { assert(false)
        return }
        tls13.ClientConfig.add_trust_anchor(inout ccfg, x509.parse_der(Vec.as_slice(ca_der)) catch |_| { assert(false)
        return })
        tls13.ClientConfig.set_preferred_cipher(inout ccfg, tls13.CipherSuite.Aes256GcmSha384)

        var c_rng = csprng.Csprng.from_seed(fill_seed(0x61u8))
        var s_rng = csprng.Csprng.from_seed(fill_seed(0x62u8))
        var c2s = MemPipe.new()
        var s2c = MemPipe.new()
        var chs = tls13.ClientHandshake.new(in ccfg, inout c_rng)
        var shs = tls13.ServerHandshake.new()

        tls13.ClientHandshake.write_client_hello(inout chs, inout c2s, inout c_rng) catch |_| { assert(false)
        return }
        tls13.ServerHandshake.read_client_hello_and_write_flight(inout shs, inout c2s, inout s2c, in scfg, inout s_rng) catch |_| { assert(false)
        return }
        let full_flight_len = Vec.len(s2c.buf)
        var csess = tls13.ClientHandshake.read_server_flight_and_finish(inout chs, inout s2c, inout c2s, Vec.as_slice(ccfg.trust_anchors)) catch |_| { assert(false)
        return }
        var ssess = tls13.ServerHandshake.read_client_finish(inout shs, inout c2s) catch |_| { assert(false)
        return }
        assert(!tls13.TlsSession.is_resumed(in csess))
        assert(!tls13.TlsSession.is_resumed(in ssess))

        // Server sends NewSessionTicket and app data. Client reads both.
        tls13.TlsSession.send_new_session_ticket(inout ssess, inout s2c, ticket_key, 3600u32, now_s, inout s_rng) catch |_| { assert(false)
        return }
        let _ = tls13.TlsSession.write_app(inout ssess, inout s2c, "hello-rsa-full") catch |_| { assert(false)
        0usize }
        var rbuf = Buf64.{ ..zeroed }
        var rbm = Slice.as_mut(inout rbuf.bytes)
        let rn = tls13.TlsSession.read_app(inout csess, inout s2c, inout c2s, inout rbm) catch |_| { assert(false)
        0usize }
        assert(Slice.sub(Slice.as_view(rbuf.bytes), 0usize, rn) == "hello-rsa-full")
        assert(tls13.TlsSession.session_ticket_count(in csess) == 1usize)
        saved_ticket_opt = tls13.TlsSession.take_session_tickets(inout csess)

        tls13.TlsSession.zeroize(inout csess)
        tls13.TlsSession.zeroize(inout ssess)
        tls13.ServerConfig.zeroize_key(inout scfg)
        csprng.Csprng.zeroize(inout c_rng)
        csprng.Csprng.zeroize(inout s_rng)

        // (b) Resumed handshake using the received SessionTicket skips Certificate and CertificateVerify.
        let ticket = match Vec.pop(inout saved_ticket_opt) {
            .Some(t) => move t,
            .None => {
                assert(false)
                return
            }
        }
        var srv_der_copy2 = Vec.[u8].with_capacity(Vec.len(srv_der))
        Vec.extend_from_slice(inout srv_der_copy2, Vec.as_slice(srv_der))
        var scfg2 = tls13.ServerConfig.new(move srv_der_copy2, tls13.ServerPrivateKey.Rsa(rsa.RsaPrivateKey.clone_key(in rsa_sk)))
        tls13.ServerConfig.set_preferred_cipher(inout scfg2, tls13.CipherSuite.Aes256GcmSha384)
        tls13.ServerConfig.enable_session_tickets(inout scfg2, ticket_key, now_s + 10i64)

        var ccfg2 = tls13.ClientConfig.new("rsa.conformance.test", now_s + 10i64) catch |_| { assert(false)
        return }
        tls13.ClientConfig.add_trust_anchor(inout ccfg2, x509.parse_der(Vec.as_slice(ca_der)) catch |_| { assert(false)
        return })
        tls13.ClientConfig.set_resumption_ticket(inout ccfg2, move ticket)

        var c_rng2 = csprng.Csprng.from_seed(fill_seed(0x63u8))
        var s_rng2 = csprng.Csprng.from_seed(fill_seed(0x64u8))
        var c2s2 = MemPipe.new()
        var s2c2 = MemPipe.new()
        var chs2 = tls13.ClientHandshake.new(in ccfg2, inout c_rng2)
        var shs2 = tls13.ServerHandshake.new()

        tls13.ClientHandshake.write_client_hello(inout chs2, inout c2s2, inout c_rng2) catch |_| { assert(false)
        return }

        // Strip psk_key_exchange_modes (0x002D) from a copy of CH and verify server fails MissingExtension.
        {
            let raw_ch = Vec.as_slice(c2s2.buf)
            let rlen = Slice.len(raw_ch)
            assert(rlen > 50usize)
            let sid_len = usize.from(raw_ch[43usize])
            var off = 44usize + sid_len
            let cs_len = (usize.from(raw_ch[off]) << 8usize) | usize.from(raw_ch[off + 1usize])
            off = off + 2usize + cs_len
            let comp_len = usize.from(raw_ch[off])
            off = off + 1usize + comp_len
            let exts_len_off = off
            let exts_len = (usize.from(raw_ch[off]) << 8usize) | usize.from(raw_ch[off + 1usize])
            off = off + 2usize
            let exts_end = off + exts_len
            var stripped_exts = Vec.[u8].with_capacity(exts_len)
            var found_modes = false
            loop {
                if off >= exts_end { break }
                let et = (usize.from(raw_ch[off]) << 8usize) | usize.from(raw_ch[off + 1usize])
                let el = (usize.from(raw_ch[off + 2usize]) << 8usize) | usize.from(raw_ch[off + 3usize])
                if et == 0x002Dusize {
                    found_modes = true
                } else {
                    Vec.extend_from_slice(inout stripped_exts, Slice.sub(raw_ch, off, off + 4usize + el))
                }
                off = off + 4usize + el
            }
            assert(found_modes)
            var bad_ch = Vec.[u8].with_capacity(rlen)
            Vec.extend_from_slice(inout bad_ch, Slice.sub(raw_ch, 0usize, exts_len_off))
            let new_elen = Vec.len(stripped_exts)
            Vec.push(inout bad_ch, u8.trunc((new_elen >> 8usize) & 0xFFusize))
            Vec.push(inout bad_ch, u8.trunc(new_elen & 0xFFusize))
            Vec.extend_from_slice(inout bad_ch, Vec.as_slice(stripped_exts))
            let new_rec_body = Vec.len(bad_ch) - 5usize
            bad_ch[3usize] = u8.trunc((new_rec_body >> 8usize) & 0xFFusize)
            bad_ch[4usize] = u8.trunc(new_rec_body & 0xFFusize)
            let new_hs_body = new_rec_body - 4usize
            bad_ch[6usize] = u8.trunc((new_hs_body >> 16usize) & 0xFFusize)
            bad_ch[7usize] = u8.trunc((new_hs_body >> 8usize) & 0xFFusize)
            bad_ch[8usize] = u8.trunc(new_hs_body & 0xFFusize)
            var bad_in = MemPipe.new()
            Vec.extend_from_slice(inout bad_in.buf, Vec.as_slice(bad_ch))
            var bad_out = MemPipe.new()
            var bad_shs = tls13.ServerHandshake.new()
            var saw_missing_modes = false
            tls13.ServerHandshake.read_client_hello_and_write_flight(inout bad_shs, inout bad_in, inout bad_out, in scfg2, inout s_rng2) catch |e| {
                saw_missing_modes = tls13.TlsError.eq(in e, in tls13.TlsError.MissingExtension)
            }
            assert(saw_missing_modes)
        }

        tls13.ServerHandshake.read_client_hello_and_write_flight(inout shs2, inout c2s2, inout s2c2, in scfg2, inout s_rng2) catch |_| { assert(false)
        return }
        // Resumed server flight skips Certificate and CertificateVerify, so it is much shorter.
        assert(Vec.len(s2c2.buf) < full_flight_len)
        var csess2 = tls13.ClientHandshake.read_server_flight_and_finish(inout chs2, inout s2c2, inout c2s2, Vec.as_slice(ccfg2.trust_anchors)) catch |_| { assert(false)
        return }
        var ssess2 = tls13.ServerHandshake.read_client_finish(inout shs2, inout c2s2) catch |_| { assert(false)
        return }
        assert(tls13.TlsSession.is_resumed(in csess2))
        assert(tls13.TlsSession.is_resumed(in ssess2))
        assert(!tls13.TlsSession.is_peer_authenticated(in ssess2))

        // Issue a non-mTLS ticket to test that an mTLS-required server refuses to resume it.
        tls13.TlsSession.send_new_session_ticket(inout ssess2, inout s2c2, ticket_key, 3600u32, now_s + 10i64, inout s_rng2) catch |_| { assert(false)
        return }
        let _ = tls13.TlsSession.write_app(inout ssess2, inout s2c2, "non-mtls-tkt") catch |_| { assert(false)
        0usize }
        var r2buf = Buf64.{ ..zeroed }
        var r2bm = Slice.as_mut(inout r2buf.bytes)
        let r2n = tls13.TlsSession.read_app(inout csess2, inout s2c2, inout c2s2, inout r2bm) catch |_| { assert(false)
        0usize }
        assert(Slice.sub(Slice.as_view(r2buf.bytes), 0usize, r2n) == "non-mtls-tkt")
        saved_ticket_opt = tls13.TlsSession.take_session_tickets(inout csess2)

        let _ = tls13.TlsSession.write_app(inout csess2, inout c2s2, "resumed-ping") catch |_| { assert(false)
        0usize }
        var sbuf = Buf64.{ ..zeroed }
        var sbm = Slice.as_mut(inout sbuf.bytes)
        let sn = tls13.TlsSession.read_app(inout ssess2, inout c2s2, inout s2c2, inout sbm) catch |_| { assert(false)
        0usize }
        assert(Slice.sub(Slice.as_view(sbuf.bytes), 0usize, sn) == "resumed-ping")

        tls13.TlsSession.zeroize(inout csess2)
        tls13.TlsSession.zeroize(inout ssess2)
        tls13.ClientConfig.zeroize_key(inout ccfg2)
        tls13.ServerConfig.zeroize_key(inout scfg2)
        csprng.Csprng.zeroize(inout c_rng2)
        csprng.Csprng.zeroize(inout s_rng2)
    }

    // (c) mTLS client certificate authentication, resumed mTLS, and certificate_required alert.
    {
        let ed_srv_seed = fill_seed(0x54u8)
        let ed_srv_pub = x509.PublicKey.Ed25519(ed25519.public_key(ed_srv_seed))
        var ed_srv_p = x509.CertParams.leaf(5u64, "mtls.conformance.test", "TLS Conformance CA", t_start, t_end)
        x509.CertParams.add_dns(inout ed_srv_p, "mtls.conformance.test")
        let ed_srv_der = x509.build_certificate_ed25519(in ed_srv_p, ed_srv_pub, ca_seed) catch |_| { assert(false)
        return }
        var scfg = tls13.ServerConfig.new(move ed_srv_der, tls13.ServerPrivateKey.Ed25519(ed_srv_seed))
        tls13.ServerConfig.add_client_root(inout scfg, x509.parse_der(Vec.as_slice(ca_der)) catch |_| { assert(false)
        return })
        tls13.ServerConfig.set_require_client_cert(inout scfg, true, now_s + 10i64)
        tls13.ServerConfig.enable_session_tickets(inout scfg, ticket_key, now_s + 10i64)

        // Valid mTLS client succeeds and receives an authenticated session ticket.
        var ccfg = tls13.ClientConfig.new("mtls.conformance.test", now_s + 10i64) catch |_| { assert(false)
        return }
        tls13.ClientConfig.add_trust_anchor(inout ccfg, x509.parse_der(Vec.as_slice(ca_der)) catch |_| { assert(false)
        return })
        var cchain = Vec.[Vec[u8]].new()
        var cli_der_copy = Vec.[u8].with_capacity(Vec.len(cli_der))
        Vec.extend_from_slice(inout cli_der_copy, Vec.as_slice(cli_der))
        Vec.push(inout cchain, move cli_der_copy)
        tls13.ClientConfig.set_client_identity(inout ccfg, move cchain, tls13.ServerPrivateKey.Ed25519(cli_seed))

        var c_rng = csprng.Csprng.from_seed(fill_seed(0x71u8))
        var s_rng = csprng.Csprng.from_seed(fill_seed(0x72u8))
        var c2s = MemPipe.new()
        var s2c = MemPipe.new()
        var chs = tls13.ClientHandshake.new(in ccfg, inout c_rng)
        var shs = tls13.ServerHandshake.new()
        tls13.ClientHandshake.write_client_hello(inout chs, inout c2s, inout c_rng) catch |_| { assert(false)
        return }
        tls13.ServerHandshake.read_client_hello_and_write_flight(inout shs, inout c2s, inout s2c, in scfg, inout s_rng) catch |_| { assert(false)
        return }
        var csess = tls13.ClientHandshake.read_server_flight_and_finish(inout chs, inout s2c, inout c2s, Vec.as_slice(ccfg.trust_anchors)) catch |_| { assert(false)
        return }
        var ssess = tls13.ServerHandshake.read_client_finish(inout shs, inout c2s) catch |_| { assert(false)
        return }
        assert(tls13.TlsSession.is_peer_authenticated(in ssess))
        tls13.TlsSession.send_new_session_ticket(inout ssess, inout s2c, ticket_key, 3600u32, now_s + 10i64, inout s_rng) catch |_| { assert(false)
        return }
        let _ = tls13.TlsSession.write_app(inout ssess, inout s2c, "mtls-tkt") catch |_| { assert(false)
        0usize }
        var mtbuf = Buf64.{ ..zeroed }
        var mtbm = Slice.as_mut(inout mtbuf.bytes)
        let mtn = tls13.TlsSession.read_app(inout csess, inout s2c, inout c2s, inout mtbm) catch |_| { assert(false)
        0usize }
        assert(Slice.sub(Slice.as_view(mtbuf.bytes), 0usize, mtn) == "mtls-tkt")
        var mtls_tickets = tls13.TlsSession.take_session_tickets(inout csess)
        assert(Vec.len(mtls_tickets) == 1usize)
        let _ = tls13.TlsSession.write_app(inout csess, inout c2s, "mtls-ok") catch |_| { assert(false)
        0usize }
        var mbuf = Buf64.{ ..zeroed }
        var mbm = Slice.as_mut(inout mbuf.bytes)
        let mn = tls13.TlsSession.read_app(inout ssess, inout c2s, inout s2c, inout mbm) catch |_| { assert(false)
        0usize }
        assert(Slice.sub(Slice.as_view(mbuf.bytes), 0usize, mn) == "mtls-ok")
        tls13.TlsSession.zeroize(inout csess)
        tls13.TlsSession.zeroize(inout ssess)
        tls13.ClientConfig.zeroize_key(inout ccfg)

        // Resuming an mTLS ticket preserves is_peer_authenticated == true.
        let mtls_tk = match Vec.pop(inout mtls_tickets) {
            .Some(t) => move t,
            .None => {
                assert(false)
                return
            }
        }
        var mres_cfg = tls13.ClientConfig.new("mtls.conformance.test", now_s + 15i64) catch |_| { assert(false)
        return }
        tls13.ClientConfig.add_trust_anchor(inout mres_cfg, x509.parse_der(Vec.as_slice(ca_der)) catch |_| { assert(false)
        return })
        tls13.ClientConfig.set_resumption_ticket(inout mres_cfg, move mtls_tk)
        var c2s_mr = MemPipe.new()
        var s2c_mr = MemPipe.new()
        var chs_mr = tls13.ClientHandshake.new(in mres_cfg, inout c_rng)
        var shs_mr = tls13.ServerHandshake.new()
        tls13.ClientHandshake.write_client_hello(inout chs_mr, inout c2s_mr, inout c_rng) catch |_| { assert(false)
        return }
        tls13.ServerHandshake.read_client_hello_and_write_flight(inout shs_mr, inout c2s_mr, inout s2c_mr, in scfg, inout s_rng) catch |_| { assert(false)
        return }
        var csess_mr = tls13.ClientHandshake.read_server_flight_and_finish(inout chs_mr, inout s2c_mr, inout c2s_mr, Vec.as_slice(mres_cfg.trust_anchors)) catch |_| { assert(false)
        return }
        var ssess_mr = tls13.ServerHandshake.read_client_finish(inout shs_mr, inout c2s_mr) catch |_| { assert(false)
        return }
        assert(tls13.TlsSession.is_resumed(in csess_mr))
        assert(tls13.TlsSession.is_resumed(in ssess_mr))
        assert(tls13.TlsSession.is_peer_authenticated(in ssess_mr))
        tls13.TlsSession.zeroize(inout csess_mr)
        tls13.TlsSession.zeroize(inout ssess_mr)
        tls13.ClientConfig.zeroize_key(inout mres_cfg)

        // Non-mTLS ticket cannot bypass require_client_cert and triggers certificate_required alert.
        let non_mtls_tk = match Vec.pop(inout saved_ticket_opt) {
            .Some(t) => move t,
            .None => {
                assert(false)
                return
            }
        }
        var bypass_cfg = tls13.ClientConfig.new("mtls.conformance.test", now_s + 15i64) catch |_| { assert(false)
        return }
        tls13.ClientConfig.add_trust_anchor(inout bypass_cfg, x509.parse_der(Vec.as_slice(ca_der)) catch |_| { assert(false)
        return })
        tls13.ClientConfig.set_resumption_ticket(inout bypass_cfg, move non_mtls_tk)
        var c2s_bp = MemPipe.new()
        var s2c_bp = MemPipe.new()
        var chs_bp = tls13.ClientHandshake.new(in bypass_cfg, inout c_rng)
        var shs_bp = tls13.ServerHandshake.new()
        tls13.ClientHandshake.write_client_hello(inout chs_bp, inout c2s_bp, inout c_rng) catch |_| { assert(false)
        return }
        tls13.ServerHandshake.read_client_hello_and_write_flight(inout shs_bp, inout c2s_bp, inout s2c_bp, in scfg, inout s_rng) catch |_| { assert(false)
        return }
        var csess_bp = tls13.ClientHandshake.read_server_flight_and_finish(inout chs_bp, inout s2c_bp, inout c2s_bp, Vec.as_slice(bypass_cfg.trust_anchors)) catch |_| { assert(false)
        return }
        assert(!tls13.TlsSession.is_resumed(in csess_bp))
        var bp_duplex = DuplexPipe.new(move c2s_bp, move s2c_bp)
        var saw_bp_empty = false
        let _ = tls13.ServerHandshake.read_client_finish_stream(inout shs_bp, inout bp_duplex) catch |e| {
            saw_bp_empty = tls13.TlsError.eq(in e, in tls13.TlsError.BadCertificate(x509.X509Error.EmptyChain))
            tls13.TlsSession.closed()
        }
        assert(saw_bp_empty)
        let DuplexPipe { rx: bp_rx_init, tx: bp_tx_init } = move bp_duplex
        var bp_rx = move bp_rx_init
        var bp_tx = move bp_tx_init
        var al_buf = Buf64.{ ..zeroed }
        var al_bm = Slice.as_mut(inout al_buf.bytes)
        var saw_cert_req_alert = false
        let _ = tls13.TlsSession.read_app(inout csess_bp, inout bp_tx, inout bp_rx, inout al_bm) catch |e| {
            saw_cert_req_alert = tls13.TlsError.eq(in e, in tls13.TlsError.AlertReceived(tls13.ALERT_CERTIFICATE_REQUIRED))
            0usize
        }
        assert(saw_cert_req_alert)
        tls13.TlsSession.zeroize(inout csess_bp)
        tls13.ClientConfig.zeroize_key(inout bypass_cfg)

        // Missing client cert fails with BadCertificate(EmptyChain).
        var no_cert_cfg = tls13.ClientConfig.new("mtls.conformance.test", now_s) catch |_| { assert(false)
        return }
        tls13.ClientConfig.add_trust_anchor(inout no_cert_cfg, x509.parse_der(Vec.as_slice(ca_der)) catch |_| { assert(false)
        return })
        var c2s_nc = MemPipe.new()
        var s2c_nc = MemPipe.new()
        var chs_nc = tls13.ClientHandshake.new(in no_cert_cfg, inout c_rng)
        var shs_nc = tls13.ServerHandshake.new()
        tls13.ClientHandshake.write_client_hello(inout chs_nc, inout c2s_nc, inout c_rng) catch |_| { assert(false)
        return }
        tls13.ServerHandshake.read_client_hello_and_write_flight(inout shs_nc, inout c2s_nc, inout s2c_nc, in scfg, inout s_rng) catch |_| { assert(false)
        return }
        var csess_nc = tls13.ClientHandshake.read_server_flight_and_finish(inout chs_nc, inout s2c_nc, inout c2s_nc, Vec.as_slice(no_cert_cfg.trust_anchors)) catch |_| { assert(false)
        return }
        var saw_empty_cert = false
        let _ = tls13.ServerHandshake.read_client_finish(inout shs_nc, inout c2s_nc) catch |e| {
            saw_empty_cert = tls13.TlsError.eq(in e, in tls13.TlsError.BadCertificate(x509.X509Error.EmptyChain))
            tls13.TlsSession.closed()
        }
        assert(saw_empty_cert)
        tls13.TlsSession.zeroize(inout csess_nc)

        // Untrusted client cert fails with BadCertificate(UntrustedRoot).
        var rogue_cfg = tls13.ClientConfig.new("mtls.conformance.test", now_s) catch |_| { assert(false)
        return }
        tls13.ClientConfig.add_trust_anchor(inout rogue_cfg, x509.parse_der(Vec.as_slice(ca_der)) catch |_| { assert(false)
        return })
        var rchain = Vec.[Vec[u8]].new()
        var rder_copy = Vec.[u8].with_capacity(Vec.len(rogue_cli_der))
        Vec.extend_from_slice(inout rder_copy, Vec.as_slice(rogue_cli_der))
        Vec.push(inout rchain, move rder_copy)
        tls13.ClientConfig.set_client_identity(inout rogue_cfg, move rchain, tls13.ServerPrivateKey.Ed25519(cli_seed))
        var c2s_rg = MemPipe.new()
        var s2c_rg = MemPipe.new()
        var chs_rg = tls13.ClientHandshake.new(in rogue_cfg, inout c_rng)
        var shs_rg = tls13.ServerHandshake.new()
        tls13.ClientHandshake.write_client_hello(inout chs_rg, inout c2s_rg, inout c_rng) catch |_| { assert(false)
        return }
        tls13.ServerHandshake.read_client_hello_and_write_flight(inout shs_rg, inout c2s_rg, inout s2c_rg, in scfg, inout s_rng) catch |_| { assert(false)
        return }
        var csess_rg = tls13.ClientHandshake.read_server_flight_and_finish(inout chs_rg, inout s2c_rg, inout c2s_rg, Vec.as_slice(rogue_cfg.trust_anchors)) catch |_| { assert(false)
        return }
        var saw_untrusted_cli = false
        let _ = tls13.ServerHandshake.read_client_finish(inout shs_rg, inout c2s_rg) catch |e| {
            saw_untrusted_cli = tls13.TlsError.eq(in e, in tls13.TlsError.BadCertificate(x509.X509Error.UntrustedRoot))
            tls13.TlsSession.closed()
        }
        assert(saw_untrusted_cli)
        tls13.TlsSession.zeroize(inout csess_rg)
        tls13.ClientConfig.zeroize_key(inout rogue_cfg)
        tls13.ServerConfig.zeroize_key(inout scfg)
        csprng.Csprng.zeroize(inout c_rng)
        csprng.Csprng.zeroize(inout s_rng)
    }

    rsa.RsaPrivateKey.zeroize(inout rsa_sk)
}

fn check_ta_clean(in ta: mem.TestingAllocator) {
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    }
}

fn main() -> i32 needs Alloc {
    {
        var ta = mem.TestingAllocator.with_capacity(4194304usize, 16384usize)
        with Alloc = ta {
            test_rsa_conformance()
        }
        check_ta_clean(in ta)
    }
    {
        var ta = mem.TestingAllocator.with_capacity(2097152usize, 8192usize)
        with Alloc = ta {
            test_aes_gcm_arbitrary_iv_conformance()
            test_x509_conformance()
        }
        check_ta_clean(in ta)
    }
    {
        var ta = mem.TestingAllocator.with_capacity(4194304usize, 16384usize)
        with Alloc = ta {
            test_tls13_rsa_resumption_and_mtls()
        }
        check_ta_clean(in ta)
    }
    io.println("crypto tls x509 conformance ok")
    0
}
)stria";

std::string conformanceProgram()
{
    std::string out;
    out.reserve(kConformanceProgramHead.size() + kConformanceProgramTail.size());
    out.append(kConformanceProgramHead);
    out.append(kConformanceProgramTail);
    return out;
}

TEST(StdCryptoTlsX509ConformanceTest, BootstrapCrossTargetChecksCryptoTlsX509)
{
    verifyCheckMatrix(STRIA_BOOTSTRAP_BIN_PATH);
}

TEST(StdCryptoTlsX509ConformanceTest, BootstrapC11EndToEndCryptoTlsX509Conformance)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const StriaTest::ScopedUnsetEnv unsetSslFile("SSL_CERT_FILE");
    const StriaTest::ScopedUnsetEnv unsetSslDir("SSL_CERT_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_crypto_conf_bs");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    const auto cPath = guard.path() / "conformance_bs.c";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, conformanceProgram()));

    const ProcResult emitRes =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", mainPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    struct CcOutcome
    {
        std::string tag;
        bool built = false;
        std::string buildErr;
        bool ran = false;
        ProcResult execRes;
    };
    std::vector<CcOutcome> ccOutcomes(compilers.size());
    StriaTest::runInParallel(
        compilers.size(),
        [&](size_t i) {
            auto& out = ccOutcomes[i];
            out.tag = safeCompilerTag(compilers[i], i);
            const auto binPath = guard.path() / ("conformance_bs_" + out.tag);
            out.built = buildConformanceC11Program(cPath, compilers[i], binPath, out.buildErr);
            if (!out.built) {
                return;
            }
            // Under sanitizers, run the first compiler here and the last compiler in the self-hosted test.
            if (StriaSelfHost::kSanitizersActive && i != 0U) {
                return;
            }
            out.ran = true;
            out.execRes = runCommand({binPath.string()});
        },
        2U);
    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto& out = ccOutcomes[i];
        SCOPED_TRACE("bootstrap-c11-" + out.tag);
        EXPECT_TRUE(out.built) << compilers[i] << ":\n" << out.buildErr;
        if (!out.built || !out.ran) {
            continue;
        }
        EXPECT_EQ(out.execRes.exitCode, 0) << compilers[i] << ":\n" << out.execRes.stderrText;
        EXPECT_TRUE(out.execRes.stderrText.empty()) << compilers[i] << ":\n" << out.execRes.stderrText;
        EXPECT_EQ(out.execRes.stdoutText, "crypto tls x509 conformance ok\n") << compilers[i];
    }
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

void runOpenSslChecked(const std::vector<std::string>& args)
{
    const ProcResult res = runCommand(args);
    ASSERT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
}

uint16_t pickEphemeralLoopbackPort()
{
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 0U;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    uint16_t port = 0U;
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0) {
        socklen_t len = sizeof(addr);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
            port = ntohs(addr.sin_port);
        }
    }
    ::close(fd);
    return port;
}

class ScopedChildProcess
{
public:
    ScopedChildProcess() = default;
    ~ScopedChildProcess()
    {
        stop();
    }

    ScopedChildProcess(const ScopedChildProcess&) = delete;
    ScopedChildProcess& operator=(const ScopedChildProcess&) = delete;

    bool start(const std::vector<std::string>& args, const std::filesystem::path& logPath)
    {
        stop();
        if (args.empty()) {
            return false;
        }
        std::vector<char*> argv;
        argv.reserve(args.size() + 1U);
        for (const auto& a : args) {
            argv.push_back(const_cast<char*>(a.c_str()));
        }
        argv.push_back(nullptr);
        const std::string logPathStr = logPath.string();

        const pid_t pid = ::fork();
        if (pid < 0) {
            return false;
        }
        if (pid == 0) {
            const int nullFd = ::open("/dev/null", O_RDWR);
            if (nullFd >= 0) {
                ::dup2(nullFd, STDIN_FILENO);
            }
            const int logFd = ::open(logPathStr.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (logFd >= 0) {
                ::dup2(logFd, STDOUT_FILENO);
                ::dup2(logFd, STDERR_FILENO);
                if (logFd > STDERR_FILENO) {
                    ::close(logFd);
                }
            } else if (nullFd >= 0) {
                ::dup2(nullFd, STDOUT_FILENO);
                ::dup2(nullFd, STDERR_FILENO);
            } else {
                ::_exit(127);
            }
            if (nullFd > STDERR_FILENO) {
                ::close(nullFd);
            }
            ::execvp(argv[0], argv.data());
            ::_exit(127);
        }
        m_pid = pid;
        return true;
    }

    bool hasExited()
    {
        if (m_pid <= 0) {
            return true;
        }
        int status = 0;
        pid_t res = 0;
        do {
            res = ::waitpid(m_pid, &status, WNOHANG);
        } while (res < 0 && errno == EINTR);
        if (res == m_pid || (res < 0 && errno == ECHILD)) {
            m_pid = -1;
            return true;
        }
        return false;
    }

    void stop()
    {
        if (m_pid <= 0) {
            return;
        }
        int status = 0;
        pid_t res = 0;
        do {
            res = ::waitpid(m_pid, &status, WNOHANG);
        } while (res < 0 && errno == EINTR);
        if (res == 0) {
            ::kill(m_pid, SIGTERM);
            for (int i = 0; i < 50; ++i) {
                do {
                    res = ::waitpid(m_pid, &status, WNOHANG);
                } while (res < 0 && errno == EINTR);
                if (res == m_pid || (res < 0 && errno == ECHILD)) {
                    m_pid = -1;
                    return;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            ::kill(m_pid, SIGKILL);
            do {
                res = ::waitpid(m_pid, &status, 0);
            } while (res < 0 && errno == EINTR);
        }
        m_pid = -1;
    }

private:
    pid_t m_pid = -1;
};

bool waitForLoopbackPortReady(uint16_t port, ScopedChildProcess& child, int timeoutMs)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (std::chrono::steady_clock::now() < deadline) {
        if (child.hasExited()) {
            return false;
        }
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0) {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = htons(port);
            if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0) {
                ::close(fd);
                return true;
            }
            ::close(fd);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return false;
}

bool startOpenSslServerWithRetry(const std::vector<std::string>& extraArgs, const std::filesystem::path& logPath,
                                 ScopedChildProcess& server, uint16_t& outPort, std::string& outLog)
{
    outPort = 0U;
    outLog.clear();
    for (int attempt = 0; attempt < 5; ++attempt) {
        server.stop();
        const uint16_t port = pickEphemeralLoopbackPort();
        if (port == 0U) {
            continue;
        }
        std::vector<std::string> args = {
            "openssl",
            "s_server",
            "-accept",
            "127.0.0.1:" + std::to_string(port),
        };
        args.insert(args.end(), extraArgs.begin(), extraArgs.end());
        if (!server.start(args, logPath)) {
            continue;
        }
        if (waitForLoopbackPortReady(port, server, 5000)) {
            outPort = port;
            return true;
        }
        (void)StriaSelfHost::readFileBytes(logPath, outLog);
    }
    server.stop();
    (void)StriaSelfHost::readFileBytes(logPath, outLog);
    return false;
}

TEST(StdCryptoTlsX509ConformanceTest, SelfHostNativeCrossTargetChecksCryptoTlsX509)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    verifyCheckMatrix(selfHost->native.string());
}

TEST(StdCryptoTlsX509ConformanceTest, SelfHostC11AndNativeElf64EndToEndCryptoTlsX509Conformance)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const StriaTest::ScopedUnsetEnv unsetSslFile("SSL_CERT_FILE");
    const StriaTest::ScopedUnsetEnv unsetSslDir("SSL_CERT_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_crypto_conf_sh");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    const auto cPath = guard.path() / "conformance_sh.c";
    const auto nativeBin = guard.path() / "conformance_native";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, conformanceProgram()));

    const std::vector<StriaTest::EnvOverride> stdEnv = {
        {"STRIA_STD_DIR", stdDirStr()},
        {"SSL_CERT_FILE", std::nullopt},
        {"SSL_CERT_DIR", std::nullopt},
    };
    const std::vector<StriaTest::EnvOverride> nativeBuildEnv = {
        {"STRIA_STD_DIR", stdDirStr()},
        {"SSL_CERT_FILE", std::nullopt},
        {"SSL_CERT_DIR", std::nullopt},
        {"PATH", std::string{}},
    };

    struct CcOutcome
    {
        std::string tag;
        bool built = false;
        std::string buildErr;
        bool ran = false;
        ProcResult execRes;
    };
    std::vector<CcOutcome> ccOutcomes(compilers.size());
    ProcResult emitRes;
    ProcResult nativeBuild;
    ProcResult nativeRun;

    // Run C11 emission + compilation/execution in parallel with native ELF64 build + execution.
    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                emitRes = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "emit-c", mainPath.string(), "-o", cPath.string()}, stdEnv);
                if (emitRes.exitCode != 0) {
                    return;
                }
                StriaTest::runInParallel(
                    compilers.size(),
                    [&](size_t i) {
                        auto& out = ccOutcomes[i];
                        out.tag = safeCompilerTag(compilers[i], i);
                        const auto binPath = guard.path() / ("conformance_sh_" + out.tag);
                        out.built = buildConformanceC11Program(cPath, compilers[i], binPath, out.buildErr);
                        if (!out.built) {
                            return;
                        }
                        // Under sanitizers, run the last compiler here so both GCC and Clang execute RSA under ASan.
                        if (StriaSelfHost::kSanitizersActive && i + 1U != compilers.size()) {
                            return;
                        }
                        out.ran = true;
                        out.execRes = StriaTest::runCommandWithEnv({binPath.string()}, stdEnv);
                    },
                    2U);
            } else {
                nativeBuild = StriaTest::runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache",
                                                            mainPath.string(), "-o", nativeBin.string()},
                                                           nativeBuildEnv);
                if (nativeBuild.exitCode == 0) {
                    nativeRun = StriaTest::runCommandWithEnv({nativeBin.string()}, stdEnv);
                }
            }
        },
        2U);

    ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    for (size_t i = 0; i < compilers.size(); ++i) {
        const auto& out = ccOutcomes[i];
        SCOPED_TRACE("selfhost-c11-" + out.tag);
        EXPECT_TRUE(out.built) << compilers[i] << ":\n" << out.buildErr;
        if (!out.built || !out.ran) {
            continue;
        }
        EXPECT_EQ(out.execRes.exitCode, 0) << compilers[i] << ":\n" << out.execRes.stderrText;
        EXPECT_TRUE(out.execRes.stderrText.empty()) << compilers[i] << ":\n" << out.execRes.stderrText;
        EXPECT_EQ(out.execRes.stdoutText, "crypto tls x509 conformance ok\n") << compilers[i];
    }

    ASSERT_EQ(nativeBuild.exitCode, 0) << "stdout:\n"
                                       << nativeBuild.stdoutText << "\nstderr:\n"
                                       << nativeBuild.stderrText;
    EXPECT_TRUE(nativeBuild.stderrText.empty()) << nativeBuild.stderrText;

    EXPECT_EQ(nativeRun.exitCode, 0) << nativeRun.stderrText;
    EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
    EXPECT_EQ(nativeRun.stdoutText, "crypto tls x509 conformance ok\n");
}

TEST(StdCryptoTlsX509ConformanceTest, LiveOpenSslInteropRsaOaepPssAndTls13MtlsResumption)
{
    if (!StriaTest::hasExecutableInPath("openssl")) {
        GTEST_SKIP() << "openssl executable not found in PATH";
    }

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const StriaTest::ScopedUnsetEnv unsetSslFile("SSL_CERT_FILE");
    const StriaTest::ScopedUnsetEnv unsetSslDir("SSL_CERT_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_openssl_conf_interop");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    // 1. Generate CA, RSA-2048 server cert, and RSA-2048 client cert for mTLS and RSA cross-checks.
    const auto caKey = guard.path() / "ca.key";
    const auto caCert = guard.path() / "ca.pem";
    const auto srvKey = guard.path() / "srv.key";
    const auto srvCsr = guard.path() / "srv.csr";
    const auto srvCert = guard.path() / "srv.pem";
    const auto cliKey = guard.path() / "cli.key";
    const auto cliKeyDer = guard.path() / "cli_pkcs8.der";
    const auto cliPubPem = guard.path() / "cli_pub.pem";
    const auto cliCsr = guard.path() / "cli.csr";
    const auto cliCert = guard.path() / "cli.pem";
    const auto cliCertDer = guard.path() / "cli.der";
    const auto srvExtPath = guard.path() / "srv.ext";
    const auto cliExtPath = guard.path() / "cli.ext";

    ASSERT_TRUE(StriaTest::writeTextFile(srvExtPath,
                                         "basicConstraints=CA:FALSE\n"
                                         "keyUsage=critical,digitalSignature\n"
                                         "extendedKeyUsage=serverAuth\n"
                                         "subjectAltName=DNS:localhost,IP:127.0.0.1\n"));
    ASSERT_TRUE(StriaTest::writeTextFile(cliExtPath,
                                         "basicConstraints=CA:FALSE\n"
                                         "keyUsage=critical,digitalSignature\n"
                                         "extendedKeyUsage=clientAuth\n"));

    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", caKey.string()}));
    ASSERT_NO_FATAL_FAILURE(
        runOpenSslChecked({"openssl", "req", "-x509", "-new", "-key", caKey.string(), "-sha256", "-days", "365",
                           "-subj", "/CN=OpenSSL Conformance CA", "-addext", "basicConstraints=critical,CA:TRUE",
                           "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", caCert.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", srvKey.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "req", "-new", "-key", srvKey.string(), "-subj", "/CN=localhost", "-out", srvCsr.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "x509", "-req", "-in", srvCsr.string(), "-CA", caCert.string(), "-CAkey", caKey.string(),
         "-CAcreateserial", "-sha256", "-days", "365", "-extfile", srvExtPath.string(), "-out", srvCert.string()}));

    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", cliKey.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl", "pkcs8", "-topk8", "-nocrypt", "-in", cliKey.string(),
                                               "-outform", "DER", "-out", cliKeyDer.string()}));
    ASSERT_NO_FATAL_FAILURE(
        runOpenSslChecked({"openssl", "pkey", "-in", cliKey.string(), "-pubout", "-out", cliPubPem.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl", "req", "-new", "-key", cliKey.string(), "-subj",
                                               "/CN=stria-mtls-client", "-out", cliCsr.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "x509", "-req", "-in", cliCsr.string(), "-CA", caCert.string(), "-CAkey", caKey.string(),
         "-CAcreateserial", "-sha256", "-days", "365", "-extfile", cliExtPath.string(), "-out", cliCert.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "x509", "-in", cliCert.string(), "-outform", "DER", "-out", cliCertDer.string()}));

    // 2. Produce OpenSSL RSA-PSS signature and RSAES-OAEP ciphertext for Stria to verify and decrypt.
    const auto msgFile = guard.path() / "msg.bin";
    const auto osslPssSig = guard.path() / "ossl_pss.sig";
    const auto osslOaepCt = guard.path() / "ossl_oaep.ct";
    const auto striaPssSig = guard.path() / "stria_pss.sig";
    const auto striaOaepCt = guard.path() / "stria_oaep.ct";
    const auto striaPkcs8Out = guard.path() / "stria_pkcs8.der";
    const auto osslDecOut = guard.path() / "ossl_dec.bin";
    const std::string kMsg = "cross-library RSA PSS and OAEP message";
    ASSERT_TRUE(StriaTest::writeTextFile(msgFile, kMsg));

    ASSERT_NO_FATAL_FAILURE(
        runOpenSslChecked({"openssl", "dgst", "-sha256", "-sign", cliKey.string(), "-sigopt", "rsa_padding_mode:pss",
                           "-sigopt", "rsa_pss_saltlen:digest", "-out", osslPssSig.string(), msgFile.string()}));
    ASSERT_NO_FATAL_FAILURE(
        runOpenSslChecked({"openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", cliPubPem.string(), "-pkeyopt",
                           "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256",
                           "-in", msgFile.string(), "-out", osslOaepCt.string()}));

    // 3. Start OpenSSL TLS 1.3 s_server with RSA-2048 cert, mandatory mTLS (-Verify 1), and session tickets.
    uint16_t srvPort = 0U;
    std::string srvStartLog;
    const auto srvLogPath = guard.path() / "openssl_mtls_server.log";
    ScopedChildProcess mtlsServer;
    ASSERT_TRUE(startOpenSslServerWithRetry(
        {
            "-cert",
            srvCert.string(),
            "-key",
            srvKey.string(),
            "-CAfile",
            caCert.string(),
            "-Verify",
            "1",
            "-tls1_3",
            "-groups",
            "X25519:P-256:P-384",
            "-ciphersuites",
            "TLS_AES_256_GCM_SHA384",
            "-rev",
        },
        srvLogPath, mtlsServer, srvPort, srvStartLog))
        << "OpenSSL mTLS s_server failed to start:\n"
        << srvStartLog;

    // 3b. Start a P-256-only OpenSSL TLS 1.3 s_server to verify HRR plus PSK binder recomputation.
    uint16_t hrrPort = 0U;
    std::string hrrStartLog;
    const auto hrrLogPath = guard.path() / "openssl_hrr_psk_server.log";
    ScopedChildProcess hrrServer;
    ASSERT_TRUE(startOpenSslServerWithRetry(
        {
            "-cert",
            srvCert.string(),
            "-key",
            srvKey.string(),
            "-tls1_3",
            "-groups",
            "P-256",
            "-ciphersuites",
            "TLS_AES_128_GCM_SHA256",
            "-rev",
        },
        hrrLogPath, hrrServer, hrrPort, hrrStartLog))
        << "OpenSSL HRR s_server failed to start:\n"
        << hrrStartLog;

    const auto nowSecs =
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();

    std::string prog;
    prog += "module main\n";
    prog += "import std/crypto/rsa as rsa\n";
    prog += "import std/crypto/tls13 as tls13\n";
    prog += "import std/crypto/x509 as x509\n";
    prog += "import std/fs/ops as fs_ops\n";
    prog += "import std/io/stream as stream\n";
    prog += "import std/net/addr as addr\n";
    prog += "import std/net/tcp as tcp\n";
    prog += "import std/rand/csprng as csprng\n";
    prog += "import std/text/str as str\n";
    prog += "@flat struct Buf128 { bytes: [u8; 128] }\n";
    prog += "fn test_rsa_openssl_interop() needs Alloc {\n";
    prog += "    let sk_der = fs_ops.read_file(\"" + cliKeyDer.string()
        + "\") catch |_| { io.eprintln(\"rsa: read sk_der failed\")\nassert(false)\nreturn }\n";
    prog += "    let ossl_sig = fs_ops.read_file(\"" + osslPssSig.string()
        + "\") catch |_| { io.eprintln(\"rsa: read ossl_sig failed\")\nassert(false)\nreturn }\n";
    prog += "    let ossl_ct = fs_ops.read_file(\"" + osslOaepCt.string()
        + "\") catch |_| { io.eprintln(\"rsa: read ossl_ct failed\")\nassert(false)\nreturn }\n";
    prog +=
        "    var sk = rsa.RsaPrivateKey.from_pkcs8_der(Vec.as_slice(sk_der)) catch |_| { io.eprintln(\"rsa: parse "
        "pkcs8 failed\")\nassert(false)\nreturn }\n";
    prog += "    let pk = rsa.RsaPrivateKey.public_key(in sk)\n";
    prog += "    let msg: Str = \"" + kMsg + "\"\n";
    prog +=
        "    if !rsa.verify_pss(in pk, rsa.RsaHash.Sha256, 32usize, msg, Vec.as_slice(ossl_sig)) { "
        "io.eprintln(\"rsa: verify_pss failed\")\nassert(false) }\n";
    prog +=
        "    let dec = rsa.decrypt_oaep(in sk, rsa.RsaHash.Sha256, \"\", Vec.as_slice(ossl_ct)) catch |_| { "
        "io.eprintln(\"rsa: decrypt_oaep failed\")\nassert(false)\nreturn }\n";
    prog += "    if Vec.as_slice(dec) != msg { io.eprintln(\"rsa: oaep mismatch\")\nassert(false) }\n";
    prog +=
        "    var rng = csprng.Csprng.from_os_entropy() catch |_| { io.eprintln(\"rsa: os_entropy "
        "failed\")\nassert(false)\nreturn }\n";
    prog +=
        "    let my_sig = rsa.sign_pss(in sk, rsa.RsaHash.Sha256, 32usize, msg, inout rng) catch |_| { "
        "io.eprintln(\"rsa: sign_pss failed\")\nassert(false)\nreturn }\n";
    prog +=
        "    let my_ct = rsa.encrypt_oaep(in pk, rsa.RsaHash.Sha256, \"\", msg, inout rng) catch |_| { "
        "io.eprintln(\"rsa: encrypt_oaep failed\")\nassert(false)\nreturn }\n";
    prog +=
        "    let my_p8 = rsa.RsaPrivateKey.to_pkcs8_der(in sk) catch |_| { io.eprintln(\"rsa: to_pkcs8 "
        "failed\")\nassert(false)\nreturn }\n";
    prog += "    fs_ops.write_file(\"" + striaPssSig.string()
        + "\", Vec.as_slice(my_sig)) catch |_| { io.eprintln(\"rsa: write sig failed\")\nassert(false) }\n";
    prog += "    fs_ops.write_file(\"" + striaOaepCt.string()
        + "\", Vec.as_slice(my_ct)) catch |_| { io.eprintln(\"rsa: write ct failed\")\nassert(false) }\n";
    prog += "    fs_ops.write_file(\"" + striaPkcs8Out.string()
        + "\", Vec.as_slice(my_p8)) catch |_| { io.eprintln(\"rsa: write p8 failed\")\nassert(false) }\n";
    prog += "    csprng.Csprng.zeroize(inout rng)\n";
    prog += "    rsa.RsaPrivateKey.zeroize(inout sk)\n";
    prog += "}\n";
    prog += "fn test_openssl_mtls_and_resumption(port: u16, hrr_port: u16, now_s: i64) needs Alloc {\n";
    prog += "    let roots = x509.load_roots_from_pem_file(\"" + caCert.string()
        + "\") catch |_| { io.eprintln(\"tls: load roots failed\")\nassert(false)\nreturn }\n";
    prog += "    assert(Vec.len(roots) == 1usize)\n";
    prog += "    let cli_der = fs_ops.read_file(\"" + cliCertDer.string()
        + "\") catch |_| { io.eprintln(\"tls: read cli_der failed\")\nassert(false)\nreturn }\n";
    prog += "    let sk_der = fs_ops.read_file(\"" + cliKeyDer.string()
        + "\") catch |_| { io.eprintln(\"tls: read sk_der failed\")\nassert(false)\nreturn }\n";
    prog +=
        "    var sk = rsa.RsaPrivateKey.from_pkcs8_der(Vec.as_slice(sk_der)) catch |_| { io.eprintln(\"tls: parse "
        "sk failed\")\nassert(false)\nreturn }\n";
    prog +=
        "    var rng = csprng.Csprng.from_os_entropy() catch |_| { io.eprintln(\"tls: os_entropy "
        "failed\")\nassert(false)\nreturn }\n";
    prog += "    // Connection 1 performs mTLS with an RSA client cert and collects OpenSSL NewSessionTicket.\n";
    prog +=
        "    var sock1 = tcp.TcpStream.connect_addr_timeout_ms(addr.SocketAddr.V4(addr.SocketAddrV4.localhost(port)), "
        "5000u64) catch |e| { let msg = String.fmt(\"sock1 connect err: {}\", e)\nio.eprintln(String.as_str(msg))\n"
        "assert(false)\nreturn }\n";
    prog +=
        "    tcp.TcpStream.set_read_timeout_ms(in sock1, 5000u64) catch |e| { let msg = String.fmt(\"sock1 rto err: "
        "{}\", e)\nio.eprintln(String.as_str(msg))\nassert(false) }\n";
    prog +=
        "    tcp.TcpStream.set_write_timeout_ms(in sock1, 5000u64) catch |e| { let msg = String.fmt(\"sock1 wto err: "
        "{}\", e)\nio.eprintln(String.as_str(msg))\nassert(false) }\n";
    prog +=
        "    var cfg1 = tls13.ClientConfig.new(\"localhost\", now_s) catch |_| { io.eprintln(\"cfg1 new "
        "failed\")\nassert(false)\nreturn }\n";
    prog +=
        "    tls13.ClientConfig.add_trust_anchor(inout cfg1, x509.parse_der(x509.Certificate.der_bytes(in "
        "roots[0usize])) catch |_| { io.eprintln(\"cfg1 anchor failed\")\nassert(false)\nreturn })\n";
    prog += "    tls13.ClientConfig.set_preferred_cipher(inout cfg1, tls13.CipherSuite.Aes256GcmSha384)\n";
    prog += "    var cchain = Vec.[Vec[u8]].new()\n";
    prog += "    Vec.push(inout cchain, move cli_der)\n";
    prog +=
        "    tls13.ClientConfig.set_client_identity(inout cfg1, move cchain, tls13.ServerPrivateKey.Rsa(move sk))\n";
    prog +=
        "    let sess1 = tls13.perform_client_handshake(inout sock1, in cfg1, inout rng) catch |e| { var msg = "
        "String.from_str(\"hs1 err: \")\ntls13.TlsError.fmt_display(in e, inout msg)\nio.eprintln(String.as_str(msg))\n"
        "assert(false)\nreturn }\n";
    prog += "    assert(!tls13.TlsSession.is_resumed(in sess1))\n";
    prog += "    var ts1 = tls13.TlsStream.[tcp.TcpStream].from_session(move sock1, move sess1)\n";
    prog +=
        "    stream.write_str(inout ts1, \"mtls-first\\n\") catch |_| { io.eprintln(\"ts1 write "
        "failed\")\nassert(false) }\n";
    prog +=
        "    tls13.TlsStream.[tcp.TcpStream].flush(inout ts1) catch |e| { var msg = String.from_str(\"ts1 flush err: "
        "\")\ntls13.TlsError.fmt_display(in e, inout msg)\nio.eprintln(String.as_str(msg))\nassert(false) }\n";
    prog += "    var buf1 = Buf128.{ ..zeroed }\n";
    prog += "    var line1 = String.new()\n";
    prog += "    loop {\n";
    prog += "        var bm = Slice.as_mut(inout buf1.bytes)\n";
    prog +=
        "        let nr = tls13.TlsStream.[tcp.TcpStream].read_app(inout ts1, inout bm) catch |e| { var msg = "
        "String.from_str(\"read1 err: \")\ntls13.TlsError.fmt_display(in e, inout "
        "msg)\nio.eprintln(String.as_str(msg))\nassert(false)\n0usize }\n";
    prog += "        if nr == 0usize { break }\n";
    prog += "        String.push_str(inout line1, Slice.sub(Slice.as_view(buf1.bytes), 0usize, nr))\n";
    prog += "        if str.contains(String.as_str(line1), \"\\n\") { break }\n";
    prog += "    }\n";
    prog +=
        "    if !str.contains(String.as_str(line1), \"tsrif-sltm\") { io.eprintln(String.as_str(line1))\nassert(false) "
        "}\n";
    prog += "    var tickets = tls13.TlsStream.[tcp.TcpStream].take_session_tickets(inout ts1)\n";
    prog +=
        "    if Vec.len(tickets) < 1usize { let msg = String.fmt(\"tickets len: {}\", "
        "u64.from(Vec.len(tickets)))\nio.eprintln(String.as_str(msg))\nassert(false) }\n";
    prog +=
        "    tls13.TlsStream.[tcp.TcpStream].close_notify(inout ts1) catch |_| { io.eprintln(\"ts1 close_notify "
        "failed\")\nassert(false) }\n";
    prog += "    var raw1 = tls13.TlsStream.[tcp.TcpStream].into_inner(move ts1)\n";
    prog += "    let _ = tcp.TcpStream.close(inout raw1)\n";
    prog += "    tls13.ClientConfig.zeroize_key(inout cfg1)\n";
    prog += "    // Connection 2 resumes the session with the OpenSSL ticket using psk_dhe_ke.\n";
    prog += "    let tk = match Vec.pop(inout tickets) { .Some(t) => move t, .None => { assert(false)\nreturn } }\n";
    prog +=
        "    loop { match Vec.pop(inout tickets) { .Some(t) => { var tz = move t\ntls13.SessionTicket.zeroize(inout "
        "tz) }, .None => { break } } }\n";
    prog +=
        "    var sock2 = tcp.TcpStream.connect_addr_timeout_ms(addr.SocketAddr.V4(addr.SocketAddrV4.localhost(port)), "
        "5000u64) catch |e| { let msg = String.fmt(\"sock2 connect err: {}\", e)\nio.eprintln(String.as_str(msg))\n"
        "assert(false)\nreturn }\n";
    prog +=
        "    tcp.TcpStream.set_read_timeout_ms(in sock2, 5000u64) catch |e| { let msg = String.fmt(\"sock2 rto err: "
        "{}\", e)\nio.eprintln(String.as_str(msg))\nassert(false) }\n";
    prog +=
        "    tcp.TcpStream.set_write_timeout_ms(in sock2, 5000u64) catch |e| { let msg = String.fmt(\"sock2 wto err: "
        "{}\", e)\nio.eprintln(String.as_str(msg))\nassert(false) }\n";
    prog +=
        "    var cfg2 = tls13.ClientConfig.new(\"localhost\", now_s) catch |_| { io.eprintln(\"cfg2 new "
        "failed\")\nassert(false)\nreturn }\n";
    prog +=
        "    tls13.ClientConfig.add_trust_anchor(inout cfg2, x509.parse_der(x509.Certificate.der_bytes(in "
        "roots[0usize])) catch |_| { io.eprintln(\"cfg2 anchor failed\")\nassert(false)\nreturn })\n";
    prog += "    tls13.ClientConfig.set_resumption_ticket(inout cfg2, move tk)\n";
    prog +=
        "    let sess2 = tls13.perform_client_handshake(inout sock2, in cfg2, inout rng) catch |e| { var msg = "
        "String.from_str(\"hs2 err: \")\ntls13.TlsError.fmt_display(in e, inout "
        "msg)\nio.eprintln(String.as_str(msg))\nassert(false)\nreturn }\n";
    prog += "    if !tls13.TlsSession.is_resumed(in sess2) { io.eprintln(\"hs2 not resumed\")\nassert(false) }\n";
    prog += "    var ts2 = tls13.TlsStream.[tcp.TcpStream].from_session(move sock2, move sess2)\n";
    prog +=
        "    stream.write_str(inout ts2, \"psk-resumed\\n\") catch |_| { io.eprintln(\"ts2 write "
        "failed\")\nassert(false) }\n";
    prog +=
        "    tls13.TlsStream.[tcp.TcpStream].flush(inout ts2) catch |e| { var msg = String.from_str(\"ts2 flush err: "
        "\")\ntls13.TlsError.fmt_display(in e, inout msg)\nio.eprintln(String.as_str(msg))\nassert(false) }\n";
    prog += "    var buf2 = Buf128.{ ..zeroed }\n";
    prog += "    var line2 = String.new()\n";
    prog += "    loop {\n";
    prog += "        var bm = Slice.as_mut(inout buf2.bytes)\n";
    prog +=
        "        let nr = tls13.TlsStream.[tcp.TcpStream].read_app(inout ts2, inout bm) catch |e| { var msg = "
        "String.from_str(\"read2 err: \")\ntls13.TlsError.fmt_display(in e, inout "
        "msg)\nio.eprintln(String.as_str(msg))\n"
        "assert(false)\n0usize }\n";
    prog += "        if nr == 0usize { break }\n";
    prog += "        String.push_str(inout line2, Slice.sub(Slice.as_view(buf2.bytes), 0usize, nr))\n";
    prog += "        if str.contains(String.as_str(line2), \"\\n\") { break }\n";
    prog += "    }\n";
    prog +=
        "    if !str.contains(String.as_str(line2), \"demuser-ksp\") { "
        "io.eprintln(String.as_str(line2))\nassert(false) }\n";
    prog +=
        "    tls13.TlsStream.[tcp.TcpStream].close_notify(inout ts2) catch |_| { io.eprintln(\"ts2 close_notify "
        "failed\")\nassert(false) }\n";
    prog += "    var raw2 = tls13.TlsStream.[tcp.TcpStream].into_inner(move ts2)\n";
    prog += "    let _ = tcp.TcpStream.close(inout raw2)\n";
    prog += "    tls13.ClientConfig.zeroize_key(inout cfg2)\n";
    prog += "    // Connection 3 and 4 verify HRR plus PSK binder recomputation against P-256-only OpenSSL.\n";
    prog +=
        "    var hsock1 = "
        "tcp.TcpStream.connect_addr_timeout_ms(addr.SocketAddr.V4(addr.SocketAddrV4.localhost(hrr_port)), "
        "5000u64) catch |e| { let msg = String.fmt(\"hsock1 connect err: {}\", e)\nio.eprintln(String.as_str(msg))\n"
        "assert(false)\nreturn }\n";
    prog +=
        "    tcp.TcpStream.set_read_timeout_ms(in hsock1, 5000u64) catch |e| { let msg = String.fmt(\"hsock1 rto err: "
        "{}\", e)\nio.eprintln(String.as_str(msg))\nassert(false) }\n";
    prog +=
        "    tcp.TcpStream.set_write_timeout_ms(in hsock1, 5000u64) catch |e| { let msg = String.fmt(\"hsock1 wto err: "
        "{}\", e)\nio.eprintln(String.as_str(msg))\nassert(false) }\n";
    prog +=
        "    var hcfg1 = tls13.ClientConfig.new(\"localhost\", now_s) catch |_| { io.eprintln(\"hcfg1 new "
        "failed\")\nassert(false)\nreturn }\n";
    prog +=
        "    tls13.ClientConfig.add_trust_anchor(inout hcfg1, x509.parse_der(x509.Certificate.der_bytes(in "
        "roots[0usize])) catch |_| { io.eprintln(\"hcfg1 anchor failed\")\nassert(false)\nreturn })\n";
    prog +=
        "    let hsess1 = tls13.perform_client_handshake(inout hsock1, in hcfg1, inout rng) catch |e| { var msg = "
        "String.from_str(\"hrr1 err: \")\ntls13.TlsError.fmt_display(in e, inout "
        "msg)\nio.eprintln(String.as_str(msg))\n"
        "assert(false)\nreturn }\n";
    prog += "    assert(!tls13.TlsSession.is_resumed(in hsess1))\n";
    prog += "    var hts1 = tls13.TlsStream.[tcp.TcpStream].from_session(move hsock1, move hsess1)\n";
    prog +=
        "    stream.write_str(inout hts1, \"hrr-first\\n\") catch |_| { io.eprintln(\"hts1 write "
        "failed\")\nassert(false) }\n";
    prog +=
        "    tls13.TlsStream.[tcp.TcpStream].flush(inout hts1) catch |e| { var msg = String.from_str(\"hts1 flush err: "
        "\")\ntls13.TlsError.fmt_display(in e, inout msg)\nio.eprintln(String.as_str(msg))\nassert(false) }\n";
    prog += "    var hbuf1 = Buf128.{ ..zeroed }\n";
    prog += "    var hline1 = String.new()\n";
    prog += "    loop {\n";
    prog += "        var bm = Slice.as_mut(inout hbuf1.bytes)\n";
    prog +=
        "        let nr = tls13.TlsStream.[tcp.TcpStream].read_app(inout hts1, inout bm) catch |e| { var msg = "
        "String.from_str(\"hread1 err: \")\ntls13.TlsError.fmt_display(in e, inout "
        "msg)\nio.eprintln(String.as_str(msg))\n"
        "assert(false)\n0usize }\n";
    prog += "        if nr == 0usize { break }\n";
    prog += "        String.push_str(inout hline1, Slice.sub(Slice.as_view(hbuf1.bytes), 0usize, nr))\n";
    prog += "        if str.contains(String.as_str(hline1), \"\\n\") { break }\n";
    prog += "    }\n";
    prog +=
        "    if !str.contains(String.as_str(hline1), \"tsrif-rrh\") { "
        "io.eprintln(String.as_str(hline1))\nassert(false) }\n";
    prog += "    var htickets = tls13.TlsStream.[tcp.TcpStream].take_session_tickets(inout hts1)\n";
    prog +=
        "    if Vec.len(htickets) < 1usize { let msg = String.fmt(\"htickets len: {}\", "
        "u64.from(Vec.len(htickets)))\nio.eprintln(String.as_str(msg))\nassert(false) }\n";
    prog +=
        "    tls13.TlsStream.[tcp.TcpStream].close_notify(inout hts1) catch |_| { io.eprintln(\"hts1 close_notify "
        "failed\")\nassert(false) }\n";
    prog += "    var hraw1 = tls13.TlsStream.[tcp.TcpStream].into_inner(move hts1)\n";
    prog += "    let _ = tcp.TcpStream.close(inout hraw1)\n";
    prog += "    let htk = match Vec.pop(inout htickets) { .Some(t) => move t, .None => { assert(false)\nreturn } }\n";
    prog +=
        "    loop { match Vec.pop(inout htickets) { .Some(t) => { var tz = move t\ntls13.SessionTicket.zeroize(inout "
        "tz) }, .None => { break } } }\n";
    prog +=
        "    var hsock2 = "
        "tcp.TcpStream.connect_addr_timeout_ms(addr.SocketAddr.V4(addr.SocketAddrV4.localhost(hrr_port)), "
        "5000u64) catch |e| { let msg = String.fmt(\"hsock2 connect err: {}\", e)\nio.eprintln(String.as_str(msg))\n"
        "assert(false)\nreturn }\n";
    prog +=
        "    tcp.TcpStream.set_read_timeout_ms(in hsock2, 5000u64) catch |e| { let msg = String.fmt(\"hsock2 rto err: "
        "{}\", e)\nio.eprintln(String.as_str(msg))\nassert(false) }\n";
    prog +=
        "    tcp.TcpStream.set_write_timeout_ms(in hsock2, 5000u64) catch |e| { let msg = String.fmt(\"hsock2 wto err: "
        "{}\", e)\nio.eprintln(String.as_str(msg))\nassert(false) }\n";
    prog +=
        "    var hcfg2 = tls13.ClientConfig.new(\"localhost\", now_s) catch |_| { io.eprintln(\"hcfg2 new "
        "failed\")\nassert(false)\nreturn }\n";
    prog +=
        "    tls13.ClientConfig.add_trust_anchor(inout hcfg2, x509.parse_der(x509.Certificate.der_bytes(in "
        "roots[0usize])) catch |_| { io.eprintln(\"hcfg2 anchor failed\")\nassert(false)\nreturn })\n";
    prog += "    tls13.ClientConfig.set_resumption_ticket(inout hcfg2, move htk)\n";
    prog +=
        "    let hsess2 = tls13.perform_client_handshake(inout hsock2, in hcfg2, inout rng) catch |e| { var msg = "
        "String.from_str(\"hrr2 err: \")\ntls13.TlsError.fmt_display(in e, inout "
        "msg)\nio.eprintln(String.as_str(msg))\n"
        "assert(false)\nreturn }\n";
    prog += "    if !tls13.TlsSession.is_resumed(in hsess2) { io.eprintln(\"hrr2 not resumed\")\nassert(false) }\n";
    prog += "    var hts2 = tls13.TlsStream.[tcp.TcpStream].from_session(move hsock2, move hsess2)\n";
    prog +=
        "    stream.write_str(inout hts2, \"hrr-psk-ok\\n\") catch |_| { io.eprintln(\"hts2 write "
        "failed\")\nassert(false) }\n";
    prog +=
        "    tls13.TlsStream.[tcp.TcpStream].flush(inout hts2) catch |e| { var msg = String.from_str(\"hts2 flush err: "
        "\")\ntls13.TlsError.fmt_display(in e, inout msg)\nio.eprintln(String.as_str(msg))\nassert(false) }\n";
    prog += "    var hbuf2 = Buf128.{ ..zeroed }\n";
    prog += "    var hline2 = String.new()\n";
    prog += "    loop {\n";
    prog += "        var bm = Slice.as_mut(inout hbuf2.bytes)\n";
    prog +=
        "        let nr = tls13.TlsStream.[tcp.TcpStream].read_app(inout hts2, inout bm) catch |e| { var msg = "
        "String.from_str(\"hread2 err: \")\ntls13.TlsError.fmt_display(in e, inout "
        "msg)\nio.eprintln(String.as_str(msg))\n"
        "assert(false)\n0usize }\n";
    prog += "        if nr == 0usize { break }\n";
    prog += "        String.push_str(inout hline2, Slice.sub(Slice.as_view(hbuf2.bytes), 0usize, nr))\n";
    prog += "        if str.contains(String.as_str(hline2), \"\\n\") { break }\n";
    prog += "    }\n";
    prog +=
        "    if !str.contains(String.as_str(hline2), \"ko-ksp-rrh\") { "
        "io.eprintln(String.as_str(hline2))\nassert(false) }\n";
    prog +=
        "    tls13.TlsStream.[tcp.TcpStream].close_notify(inout hts2) catch |_| { io.eprintln(\"hts2 close_notify "
        "failed\")\nassert(false) }\n";
    prog += "    var hraw2 = tls13.TlsStream.[tcp.TcpStream].into_inner(move hts2)\n";
    prog += "    let _ = tcp.TcpStream.close(inout hraw2)\n";
    prog += "    tls13.ClientConfig.zeroize_key(inout hcfg2)\n";
    prog += "    csprng.Csprng.zeroize(inout rng)\n";
    prog += "}\n";
    prog += "fn main() -> i32 needs Alloc {\n";
    prog += "    test_rsa_openssl_interop()\n";
    prog += "    test_openssl_mtls_and_resumption(" + std::to_string(srvPort) + "u16, " + std::to_string(hrrPort)
        + "u16, " + std::to_string(nowSecs) + "i64)\n";
    prog += "    io.println(\"openssl rsa mtls psk interop ok\")\n";
    prog += "    0\n";
    prog += "}\n";

    const auto srcPath = guard.path() / "live_conf_interop.stria";
    const auto nativeBin = guard.path() / "live_conf_interop_native";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, prog));

    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult nativeBuild = runCommand({
            selfHost->native.string(),
            "build-native",
            "--no-cache",
            srcPath.string(),
            "-o",
            nativeBin.string(),
        });
        ASSERT_EQ(nativeBuild.exitCode, 0) << "stdout:\n"
                                           << nativeBuild.stdoutText << "\nstderr:\n"
                                           << nativeBuild.stderrText;
        EXPECT_TRUE(nativeBuild.stderrText.empty()) << nativeBuild.stderrText;
    }

    const ProcResult runRes = runCommand({nativeBin.string()});
    mtlsServer.stop();
    hrrServer.stop();

    std::string srvLog;
    (void)StriaSelfHost::readFileBytes(srvLogPath, srvLog);
    std::string hrrLog;
    (void)StriaSelfHost::readFileBytes(hrrLogPath, hrrLog);
    ASSERT_EQ(runRes.exitCode, 0) << "stdout:\n"
                                  << runRes.stdoutText << "\nstderr:\n"
                                  << runRes.stderrText << "\nserver.log:\n"
                                  << srvLog << "\nhrr_server.log:\n"
                                  << hrrLog;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "openssl rsa mtls psk interop ok\n");

    // 4. Cross-verify Stria-produced RSA PSS signature, OAEP ciphertext, and PKCS#8 DER with OpenSSL.
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl", "dgst", "-sha256", "-verify", cliPubPem.string(), "-sigopt",
                                               "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest",
                                               "-signature", striaPssSig.string(), msgFile.string()}));
    ASSERT_NO_FATAL_FAILURE(
        runOpenSslChecked({"openssl", "pkeyutl", "-decrypt", "-inkey", cliKey.string(), "-pkeyopt",
                           "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256",
                           "-in", striaOaepCt.string(), "-out", osslDecOut.string()}));
    std::string decText;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(osslDecOut, decText));
    EXPECT_EQ(decText, kMsg);
    ASSERT_NO_FATAL_FAILURE(
        runOpenSslChecked({"openssl", "pkey", "-inform", "DER", "-in", striaPkcs8Out.string(), "-check", "-noout"}));
}

#endif

} // namespace StdCryptoTlsX509ConformanceDetail
