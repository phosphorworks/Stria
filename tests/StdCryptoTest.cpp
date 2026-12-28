// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>

namespace StdCryptoDetail {

using StriaSelfHost::buildStandaloneProgram;
using StriaTest::ProcResult;
using StriaTest::runCommand;

constexpr const char* kCryptoAndRandSubmodules[] = {
    "crypto/ct.stria",      "crypto/secret.stria", "crypto/sha256.stria",   "crypto/sha512.stria",
    "crypto/sha3.stria",    "crypto/blake2.stria", "crypto/blake3.stria",   "crypto/hmac.stria",
    "crypto/hkdf.stria",    "crypto/pbkdf2.stria", "crypto/argon2.stria",   "crypto/chacha20.stria",
    "crypto/aes_gcm.stria", "crypto/x25519.stria", "crypto/ed25519.stria",  "crypto.stria",
    "rand/entropy.stria",   "rand/pcg32.stria",    "rand/xoshiro256.stria", "rand/csprng.stria",
    "rand/dist.stria",      "rand.stria",
};

constexpr std::string_view kCombinedCryptoProgram = R"stria(
module main

import std/crypto as crypto
import std/crypto/aes_gcm as aes_gcm
import std/crypto/argon2 as argon2
import std/crypto/blake2 as blake2
import std/crypto/blake3 as blake3
import std/crypto/chacha20 as chacha20
import std/crypto/ct as ct
import std/crypto/ed25519 as ed25519
import std/crypto/hkdf as hkdf
import std/crypto/hmac as hmac
import std/crypto/pbkdf2 as pbkdf2
import std/crypto/secret as secret
import std/crypto/sha256 as sha256
import std/crypto/sha3 as sha3
import std/crypto/sha512 as sha512
import std/crypto/x25519 as x25519
import std/encoding/hex as hex
import std/math as math
import std/mem as mem
import std/rand as rand
import std/rand/csprng as csprng

@flat
struct Key32 {
    bytes: [u8; 32],
}

@flat
struct Nonce12 {
    bytes: [u8; 12],
}

@flat
struct Nonce16 {
    bytes: [u8; 16],
}

@flat
struct Nonce24 {
    bytes: [u8; 24],
}

@flat
struct Tag16 {
    bytes: [u8; 16],
}

fn fill_pattern_32(seed: u8) -> [u8; 32] {
    var out = Key32.{ ..zeroed }
    for i in 0usize..32usize {
        out.bytes[i] = seed +% u8.trunc((i * 7usize) + 3usize)
    }
    out.bytes
}

fn run_pipeline() needs Alloc {
    // 1. X25519 key exchange between Alice and Bob.
    let alice_priv = fill_pattern_32(0x11u8)
    let bob_priv = fill_pattern_32(0x73u8)
    let alice_pub = x25519.public_key(alice_priv)
    let bob_pub = x25519.public_key(bob_priv)

    let shared_a = x25519.diffie_hellman(alice_priv, bob_pub) catch |_| {
        assert(false)
        (Key32.{ ..zeroed }).bytes
    }
    let shared_b = x25519.diffie_hellman(bob_priv, alice_pub) catch |_| {
        assert(false)
        (Key32.{ ..zeroed }).bytes
    }
    assert(ct.eq_bytes(Slice.as_view(shared_a), Slice.as_view(shared_b)))

    // Wrap shared secret in Secret32 and verify redaction and unwrap.
    var sec_shared = secret.Secret32.from_bytes(shared_a)
    let sec_other = secret.Secret32.from_bytes(shared_b)
    assert(secret.Secret32.eq_ct(in sec_shared, in sec_other))
    let red = secret.Redacted.[secret.Secret32].new(move sec_other)
    assert(secret.Redacted.[secret.Secret32].format(in red) == "[REDACTED]")
    var unwrapped = secret.Redacted.[secret.Secret32].into_inner(move red)
    assert(secret.Secret32.eq_ct(in sec_shared, in unwrapped))
    secret.Secret32.zeroize_and_clear(inout unwrapped)

    // 2. Derive 64 bytes of key material (two 32-byte AEAD keys) with HKDF-SHA256.
    let shared_exposed = secret.Secret32.expose(in sec_shared)
    let okm = hkdf.derive("stria-crypto-salt", Slice.as_view(shared_exposed), "aead-session-keys", 64usize) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(Vec.len(okm) == 64usize)

    var k_chacha = Key32.{ ..zeroed }
    var k_aes = Key32.{ ..zeroed }
    for i in 0usize..32usize {
        k_chacha.bytes[i] = okm[i]
        k_aes.bytes[i] = okm[32usize + i]
    }
    var nonce = Nonce12.{ ..zeroed }
    for i in 0usize..12usize {
        nonce.bytes[i] = u8.trunc(0xA0usize + i)
    }

    let aad: Str = "stria-e2e-v1"
    let payload: Str = "authenticated end-to-end crypto payload"

    // 3. Seal and open with ChaCha20-Poly1305 and XChaCha20-Poly1305.
    let (cc_ct, cc_tag) = chacha20.seal(k_chacha.bytes, nonce.bytes, aad, payload) catch |_| {
        assert(false)
        (Vec.[u8].new(), (Tag16.{ ..zeroed }).bytes)
    }
    let cc_pt = chacha20.open(k_chacha.bytes, nonce.bytes, aad, Vec.as_slice(cc_ct), cc_tag) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(Vec.as_slice(cc_pt) == payload)

    var cs = rand.csprng_from_seed(k_chacha.bytes)
    var xnonce = Nonce24.{ ..zeroed }
    {
        var xnm = Slice.as_mut(inout xnonce.bytes)
        csprng.Csprng.fill_bytes(inout cs, inout xnm)
    }
    var n16 = Nonce16.{ ..zeroed }
    for i in 0usize..16usize {
        n16.bytes[i] = xnonce.bytes[i]
    }
    let subk = crypto.hchacha20(k_chacha.bytes, n16.bytes)
    assert(!ct.eq_bytes(Slice.as_view(subk), Slice.as_view(k_chacha.bytes)))

    let (xcc_ct, xcc_tag) = crypto.xchacha20_poly1305_seal(k_chacha.bytes, xnonce.bytes, aad, payload) catch |_| {
        assert(false)
        (Vec.[u8].new(), (Tag16.{ ..zeroed }).bytes)
    }
    let xcc_pt = crypto.xchacha20_poly1305_open(k_chacha.bytes, xnonce.bytes, aad, Vec.as_slice(xcc_ct), xcc_tag) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(Vec.as_slice(xcc_pt) == payload)

    // 4. Seal and open with AES-256-GCM.
    let (aes_ct, aes_tag) = aes_gcm.seal_256(k_aes.bytes, nonce.bytes, aad, payload) catch |_| {
        assert(false)
        (Vec.[u8].new(), (Tag16.{ ..zeroed }).bytes)
    }
    let aes_pt = aes_gcm.open_256(k_aes.bytes, nonce.bytes, aad, Vec.as_slice(aes_ct), aes_tag) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(Vec.as_slice(aes_pt) == payload)

    // 5. Password KDFs: PBKDF2-HMAC-SHA256, PBKDF2-HMAC-SHA512, and Argon2id.
    let pbk256 = pbkdf2.derive_sha256("stria-pass", "stria-salt", 16u32, 32usize) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(pbkdf2.verify_sha256("stria-pass", "stria-salt", 16u32, Vec.as_slice(pbk256)) catch |_| false)

    let pbk512 = crypto.pbkdf2_sha512("stria-pass", "stria-salt", 8u32, 40usize) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(crypto.pbkdf2_verify_sha512("stria-pass", "stria-salt", 8u32, Vec.as_slice(pbk512)) catch |_| false)

    let a2p = argon2.Params.new(32u32, 2u32, 4u32, 32u32)
    let a2_tag = crypto.argon2id_hash_raw("stria-pass", "stria-salt-16byt", "pepper", aad, a2p) catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(crypto.argon2id_verify_raw("stria-pass", "stria-salt-16byt", "pepper", aad, a2p, Vec.as_slice(a2_tag)) catch |_| false)

    // 6. Authenticate and hash transcript with HMAC, SHA-256, SHA-512, SHA-384, SHA3-256, BLAKE2b, and BLAKE3.
    let mac = hmac.sha256(Slice.as_view(k_chacha.bytes), Vec.as_slice(aes_ct))
    assert(hmac.verify_sha256(Slice.as_view(k_chacha.bytes), Vec.as_slice(aes_ct), Slice.as_view(mac)))

    let h256 = sha256.hash(Vec.as_slice(cc_ct))
    let h512 = sha512.hash(Slice.as_view(h256))
    let h384 = sha512.hash_384(Slice.as_view(h512))
    let h3 = sha3.hash_256(Slice.as_view(h384))
    let hb2 = blake2.b_256(Slice.as_view(h3))
    let hb3 = blake3.derive_key("stria e2e transcript", Slice.as_view(hb2))
    let b3_xof = blake3.hash_xof(Slice.as_view(hb3), 96usize)
    assert(Vec.len(b3_xof) == 96usize)
    let digest_hex = hex.encode(Slice.as_view(hb3))
    assert(String.len(digest_hex) == 64usize)

    // 7. Sign the final transcript digest with Ed25519 and verify.
    let ed_seed = fill_pattern_32(0x42u8)
    let ed_pub = ed25519.public_key(ed_seed)
    let sig = ed25519.sign(ed_seed, Slice.as_view(hb3))
    assert(ed25519.verify(ed_pub, Slice.as_view(hb3), sig))

    var tampered = hb3
    tampered[0usize] = tampered[0usize] ^ 0x01u8
    assert(!ed25519.verify(ed_pub, Slice.as_view(tampered), sig))

    // 8. Exercise std/rand distributions, shuffling, sampling, and OS-seeded CSPRNG.
    var pcg = rand.pcg32_new(42u64, 54u64)
    var xosh = rand.xoshiro256_from_seed(123456u64)
    var cs_os = rand.csprng_from_os_entropy() catch |_| {
        assert(false)
        rand.csprng_from_seed(ed_seed)
    }
    let rb = rand.range_u64(inout pcg, 37u64)
    assert(rb < 37u64)
    let ru = rand.uniform_range_u64(inout pcg, 100u64, 200u64)
    assert((ru >= 100u64) and (ru < 200u64))
    let ri = rand.uniform_range_i64(inout xosh, -100i64, 100i64)
    assert((ri >= -100i64) and (ri < 100i64))
    let rf = rand.uniform_range_f64(inout cs, -4.0, 4.0)
    assert(math.is_finite(rf) and (rf >= -4.0) and (rf < 4.0))
    let norm = rand.normal_f64(inout xosh, 0.0, 1.0)
    assert(math.is_finite(norm))
    let expo = rand.exponential_f64(inout cs, 2.0)
    assert(math.is_finite(expo) and (expo >= 0.0))
    assert(rand.bernoulli(inout cs_os, 1.0))

    var vals = Vec.[u32].with_capacity(16usize)
    for i in 0u32..16u32 {
        Vec.push(inout vals, i)
    }
    {
        var vm = Vec.as_mut_slice(inout vals)
        rand.shuffle(inout cs, inout vm)
    }
    match rand.choose(inout pcg, Vec.as_slice(vals)) {
        .Some(v) => { assert(v < 16u32) },
        .None => { assert(false) },
    }
    let picks = rand.sample_indices(inout xosh, 100usize, 8usize)
    assert(Vec.len(picks) == 8usize)

    // Zeroize secret material before exiting.
    csprng.Csprng.zeroize(inout cs)
    csprng.Csprng.zeroize(inout cs_os)
    secret.Secret32.zeroize_and_clear(inout sec_shared)
    var k_cc_mut = Slice.as_mut(inout k_chacha.bytes)
    var k_aes_mut = Slice.as_mut(inout k_aes.bytes)
    ct.zeroize(inout k_cc_mut)
    ct.zeroize(inout k_aes_mut)
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(524288usize, 4096usize)
    with Alloc = ta {
        run_pipeline()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })
    io.println("crypto ok")
    0
}
)stria";

TEST(StdCryptoTest, InlineTestsPassForAllCryptoAndRandSubmodules)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    for (const char* mod : kCryptoAndRandSubmodules) {
        SCOPED_TRACE(mod);
        std::string modRel(mod);
        if (modRel.ends_with(".stria")) {
            modRel.resize(modRel.size() - 6U);
        }
        const std::string modFilter = "std/" + modRel + "::";
        const ProcResult res =
            runCommand({STRIA_BIN_PATH, "test", (stdDir / mod).string(), "--filter", modFilter, "--no-tests=error"});
        EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
        if (res.exitCode != 0) {
            continue;
        }
        EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
        EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
        EXPECT_NE(res.stdoutText.find("0 failed"), std::string::npos) << res.stdoutText;
    }
}

TEST(StdCryptoTest, EndToEndCryptoPipelineRunsCleanlyUnderStrictC11AndSanitizers)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_crypto_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedCryptoProgram));

    const ProcResult runRes = runCommand({STRIA_BIN_PATH, "run", mainPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;
    EXPECT_EQ(runRes.stdoutText, "crypto ok\n");

    // 1. Bootstrap C11 backend under strict -Wall -Wextra -Wpedantic -Werror.
    const auto cPath = guard.path() / "combined_crypto_boot.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", mainPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    for (size_t i = 0; i < compilers.size(); ++i) {
        SCOPED_TRACE(compilers[i]);
        const auto binPath = guard.path() / ("combined_crypto_boot_cc_" + std::to_string(i));
        std::string buildErr;
        const bool built = buildStandaloneProgram(cPath, compilers[i], binPath, buildErr);
        EXPECT_TRUE(built) << compilers[i] << ":\n" << buildErr;
        if (!built) {
            continue;
        }
        const ProcResult execRes = runCommand({binPath.string()});
        EXPECT_EQ(execRes.exitCode, 0) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_TRUE(execRes.stderrText.empty()) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_EQ(execRes.stdoutText, "crypto ok\n") << compilers[i];
    }

#if defined(__linux__) && defined(__x86_64__)
    // 2. Self-hosted C11 backend under strict -Wall -Wextra -Wpedantic -Werror.
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setNativeStd("STRIA_STD_DIR", selfHost->stdDir.string());

    const auto selfCPath = guard.path() / "combined_crypto_self.c";
    const ProcResult selfEmit =
        runCommand({selfHost->native.string(), "emit-c", mainPath.string(), "-o", selfCPath.string()});
    ASSERT_EQ(selfEmit.exitCode, 0) << "stdout:\n" << selfEmit.stdoutText << "\nstderr:\n" << selfEmit.stderrText;
    EXPECT_TRUE(selfEmit.stderrText.empty()) << selfEmit.stderrText;

    for (size_t i = 0; i < compilers.size(); ++i) {
        SCOPED_TRACE("selfhost-c11-" + compilers[i]);
        const auto binPath = guard.path() / ("combined_crypto_self_cc_" + std::to_string(i));
        std::string buildErr;
        const bool built = buildStandaloneProgram(selfCPath, compilers[i], binPath, buildErr);
        EXPECT_TRUE(built) << compilers[i] << ":\n" << buildErr;
        if (!built) {
            continue;
        }
        const ProcResult execRes = runCommand({binPath.string()});
        EXPECT_EQ(execRes.exitCode, 0) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_TRUE(execRes.stderrText.empty()) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_EQ(execRes.stdoutText, "crypto ok\n") << compilers[i];
    }

    // 3. Self-hosted native x86-64 ELF64 backend with PATH="".
    const auto nativeBin = guard.path() / "combined_crypto_native";
    {
        const StriaTest::ScopedSetEnv emptyPath("PATH", "");
        const ProcResult nativeBuild = runCommand({
            selfHost->native.string(),
            "build-native",
            mainPath.string(),
            "-o",
            nativeBin.string(),
        });
        ASSERT_EQ(nativeBuild.exitCode, 0) << "stdout:\n"
                                           << nativeBuild.stdoutText << "\nstderr:\n"
                                           << nativeBuild.stderrText;
        EXPECT_TRUE(nativeBuild.stderrText.empty()) << nativeBuild.stderrText;
    }
    const ProcResult nativeRun = runCommand({nativeBin.string()});
    EXPECT_EQ(nativeRun.exitCode, 0) << nativeRun.stderrText;
    EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
    EXPECT_EQ(nativeRun.stdoutText, "crypto ok\n");
#endif
}

#if defined(__linux__) && defined(__x86_64__)
TEST(StdCryptoTest, SelfHostNativeTypechecksAllCryptoAndRandSubmodulesAndCombinedProgram)
{
    const StriaTest::ScopedUnsetEnv unsetStd("STRIA_STD_DIR");
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_crypto_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setNativeStd("STRIA_STD_DIR", selfHost->stdDir.string());

    for (const char* mod : kCryptoAndRandSubmodules) {
        SCOPED_TRACE(mod);
        const ProcResult checkRes =
            runCommand({selfHost->native.string(), "check", "--json", (selfHost->stdDir / mod).string()});
        EXPECT_EQ(checkRes.exitCode, 0) << "stdout:\n" << checkRes.stdoutText << "\nstderr:\n" << checkRes.stderrText;
        if (checkRes.exitCode != 0) {
            continue;
        }
        EXPECT_TRUE(checkRes.stderrText.empty()) << checkRes.stderrText;
        EXPECT_NE(checkRes.stdoutText.find("\"ok\":true"), std::string::npos) << checkRes.stdoutText;
        EXPECT_NE(checkRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << checkRes.stdoutText;
    }

    const auto mainPath = guard.path() / "combined_crypto.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedCryptoProgram));
    const ProcResult combCheck = runCommand({selfHost->native.string(), "check", "--json", mainPath.string()});
    EXPECT_EQ(combCheck.exitCode, 0) << "stdout:\n" << combCheck.stdoutText << "\nstderr:\n" << combCheck.stderrText;
    EXPECT_TRUE(combCheck.stderrText.empty()) << combCheck.stderrText;
    EXPECT_NE(combCheck.stdoutText.find("\"ok\":true"), std::string::npos) << combCheck.stdoutText;
    EXPECT_NE(combCheck.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << combCheck.stdoutText;
}
#endif

} // namespace StdCryptoDetail
