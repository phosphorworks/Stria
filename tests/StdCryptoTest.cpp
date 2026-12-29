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
    "encoding/asn1.stria",   "crypto/ct.stria",       "crypto/secret.stria",  "crypto/sha1.stria",
    "crypto/sha256.stria",   "crypto/sha512.stria",   "crypto/sha3.stria",    "crypto/blake2.stria",
    "crypto/blake3.stria",   "crypto/hmac.stria",     "crypto/hkdf.stria",    "crypto/pbkdf2.stria",
    "crypto/argon2.stria",   "crypto/chacha20.stria", "crypto/aes_gcm.stria", "crypto/curve25519_field.stria",
    "crypto/x25519.stria",   "crypto/ed25519.stria",  "crypto/p256.stria",    "crypto/x509.stria",
    "crypto/tls13.stria",    "crypto.stria",          "rand/entropy.stria",   "rand/pcg32.stria",
    "rand/xoshiro256.stria", "rand/csprng.stria",     "rand/dist.stria",      "rand.stria",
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

constexpr std::string_view kTlsX509P256Asn1Program = R"stria(
module main

import std/crypto as crypto
import std/crypto/ct as ct
import std/crypto/ed25519 as ed25519
import std/crypto/p256 as p256
import std/crypto/tls13 as tls13
import std/crypto/x509 as x509
import std/encoding/asn1 as asn1
import std/encoding/pem as pem
import std/io/stream as stream
import std/mem as mem
import std/net/addr as addr
import std/rand/csprng as csprng
import std/time/civil as civil

@flat
struct Buf32 {
    b: [u8; 32],
}

@flat
struct Buf64 {
    b: [u8; 64],
}

@flat
struct Buf65 {
    b: [u8; 65],
}

struct DuplexPipe {
    buf: Vec[u8],
    pos: usize,
}

impl DuplexPipe {
    fn new() -> Self {
        Self.{ buf: Vec.[u8].new(), pos: 0usize }
    }

    fn as_mut_bytes(inout p: Self) -> view mut [u8] {
        Vec.as_mut_slice(inout p.buf)
    }
}

impl stream.Read for DuplexPipe {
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

impl stream.Write for DuplexPipe {
    fn write(inout self: Self, src: view [u8]) -> usize needs Alloc fails stream.IoError {
        Vec.extend_from_slice(inout self.buf, src)
        Slice.len(src)
    }

    fn flush(inout self: Self) needs Alloc fails stream.IoError {}
}

fn hex_nib(ch: u8) -> u8 {
    if (ch >= '0') and (ch <= '9') {
        return ch - '0'
    }
    if (ch >= 'a') and (ch <= 'f') {
        return (ch - 'a') + 10u8
    }
    (ch - 'A') + 10u8
}

fn from_hex32(s: Str) -> [u8; 32] {
    var out = Buf32.{ ..zeroed }
    for i in 0usize..32usize {
        out.b[i] = u8.trunc((u32.from(hex_nib(s[i * 2usize])) << 4u32) | u32.from(hex_nib(s[(i * 2usize) + 1usize])))
    }
    out.b
}

fn assert_hex(actual: view [u8], expected: Str) {
    let n = Slice.len(actual)
    assert(Slice.len(expected) == (n * 2usize))
    for i in 0usize..n {
        let want = u8.trunc((u32.from(hex_nib(expected[i * 2usize])) << 4u32) | u32.from(hex_nib(expected[(i * 2usize) + 1usize])))
        assert(actual[i] == want)
    }
}

fn seed_from(base: u8) -> [u8; 32] {
    var out = Buf32.{ ..zeroed }
    for i in 0usize..32usize {
        out.b[i] = base +% u8.trunc((i * 11usize) + 5usize)
    }
    out.b
}

fn run_e2e() needs Alloc {
    // 1. ASN.1 DER strictness and malformed rejections.
    let indef: [u8; 4] = [0x30u8, 0x80u8, 0x00u8, 0x00u8]
    var saw_indef = false
    asn1.validate_der(Slice.as_view(indef)) catch |e| {
        saw_indef = asn1.Asn1Error.eq(in e, in asn1.Asn1Error.IndefiniteLength)
    }
    assert(saw_indef)
    let nonmin_len: [u8; 4] = [0x04u8, 0x81u8, 0x01u8, 0x42u8]
    var saw_nonmin = false
    asn1.validate_der(Slice.as_view(nonmin_len)) catch |e| {
        saw_nonmin = asn1.Asn1Error.eq(in e, in asn1.Asn1Error.NonMinimalLength)
    }
    assert(saw_nonmin)
    let bad_bool: [u8; 3] = [0x01u8, 0x01u8, 0x02u8]
    var saw_bool = false
    asn1.validate_der(Slice.as_view(bad_bool)) catch |e| {
        saw_bool = asn1.Asn1Error.eq(in e, in asn1.Asn1Error.InvalidBoolean)
    }
    assert(saw_bool)
    let bad_int: [u8; 4] = [0x02u8, 0x02u8, 0x00u8, 0x7Fu8]
    var saw_int = false
    asn1.validate_der(Slice.as_view(bad_int)) catch |e| {
        saw_int = asn1.Asn1Error.eq(in e, in asn1.Asn1Error.InvalidInteger)
    }
    assert(saw_int)
    let bad_oid: [u8; 5] = [0x06u8, 0x03u8, 0x2Au8, 0x80u8, 0x01u8]
    var saw_oid = false
    asn1.validate_der(Slice.as_view(bad_oid)) catch |e| {
        saw_oid = asn1.Asn1Error.eq(in e, in asn1.Asn1Error.InvalidOid)
    }
    assert(saw_oid)

    // 2. P-256 RFC 5903 ECDH + RFC 6979 A.2.5 ECDSA vectors.
    let di = from_hex32("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433")
    let dr = from_hex32("C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53")
    let pi = crypto.p256_public_key(di) catch |_| (Buf65.{ ..zeroed }).b
    let pr = crypto.p256_public_key(dr) catch |_| (Buf65.{ ..zeroed }).b
    let s_ab = crypto.p256_ecdh(di, Slice.as_view(pr)) catch |_| (Buf32.{ ..zeroed }).b
    let s_ba = crypto.p256_ecdh(dr, Slice.as_view(pi)) catch |_| (Buf32.{ ..zeroed }).b
    assert_hex(Slice.as_view(s_ab), "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE")
    assert(ct.eq_bytes(Slice.as_view(s_ab), Slice.as_view(s_ba)))

    let rfc_x = from_hex32("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721")
    let rfc_pub = p256.public_key_from_scalar(rfc_x) catch |_| (Buf65.{ ..zeroed }).b
    let sig_sample = p256.sign(rfc_x, "sample") catch |_| (Buf64.{ ..zeroed }).b
    assert_hex(
        Slice.sub(Slice.as_view(sig_sample), 0usize, 32usize),
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
    )
    assert_hex(
        Slice.sub(Slice.as_view(sig_sample), 32usize, 64usize),
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
    )
    assert(p256.verify(Slice.as_view(rfc_pub), "sample", sig_sample))
    assert(!p256.verify_low_s(Slice.as_view(rfc_pub), "sample", sig_sample))
    let sig_test = p256.sign_low_s(rfc_x, "test") catch |_| (Buf64.{ ..zeroed }).b
    assert(p256.verify_low_s(Slice.as_view(rfc_pub), "test", sig_test))

    // 3. X.509 v3 Ed25519 + P-256 chain verify, PEM decode, and rejections.
    let t_nb = civil.DateTime.utc(
        civil.Date.new(2025, 1u8, 1u8) catch |_| civil.Date.default(),
        civil.Time.hms(0u8, 0u8, 0u8) catch |_| civil.Time.midnight(),
    ) catch |_| civil.DateTime.default()
    let t_na = civil.DateTime.utc(
        civil.Date.new(2030, 1u8, 1u8) catch |_| civil.Date.default(),
        civil.Time.hms(0u8, 0u8, 0u8) catch |_| civil.Time.midnight(),
    ) catch |_| civil.DateTime.default()
    let now_ok = civil.DateTime.to_unix_secs(
        civil.DateTime.utc(
            civil.Date.new(2026, 12u8, 28u8) catch |_| civil.Date.default(),
            civil.Time.hms(12u8, 0u8, 0u8) catch |_| civil.Time.midnight(),
        ) catch |_| civil.DateTime.default(),
    )
    let now_exp = civil.DateTime.to_unix_secs(
        civil.DateTime.utc(
            civil.Date.new(2032, 1u8, 1u8) catch |_| civil.Date.default(),
            civil.Time.hms(0u8, 0u8, 0u8) catch |_| civil.Time.midnight(),
        ) catch |_| civil.DateTime.default(),
    )

    let root_seed = seed_from(0x10u8)
    let root_pub = x509.PublicKey.Ed25519(ed25519.public_key(root_seed))
    let root_params = x509.CertParams.ca(1u64, "E2E Root CA", "E2E Root CA", t_nb, t_na, true, 1u32)
    let root_der = x509.build_certificate_ed25519(in root_params, root_pub, root_seed) catch |_| Vec.[u8].new()

    let leaf_p256_sec = seed_from(0x20u8)
    let leaf_p256_pub = x509.PublicKey.P256(p256.public_key_from_scalar(leaf_p256_sec) catch |_| (Buf65.{ ..zeroed }).b)
    var leaf_params = x509.CertParams.leaf(2u64, "app.stria.test", "E2E Root CA", t_nb, t_na)
    x509.CertParams.add_dns(inout leaf_params, "app.stria.test")
    x509.CertParams.add_dns(inout leaf_params, "*.edge.stria.test")
    x509.CertParams.add_ip(inout leaf_params, addr.IpAddr.V4(addr.IpV4.new(10u8, 20u8, 30u8, 40u8)))
    let leaf_der = x509.build_certificate_ed25519(in leaf_params, leaf_p256_pub, root_seed) catch |_| Vec.[u8].new()

    let root_pem_blk = pem.PemBlock.from_bytes("CERTIFICATE", Vec.as_slice(root_der))
    let root_pem = pem.encode(in root_pem_blk) catch |_| String.new()
    let root_cert = x509.parse_pem(String.as_str(root_pem)) catch |_| {
        assert(false)
        return
    }
    let leaf_cert = x509.parse_der(Vec.as_slice(leaf_der)) catch |_| {
        assert(false)
        return
    }
    var chain = Vec.[x509.Certificate].new()
    Vec.push(inout chain, move leaf_cert)
    var anchors = Vec.[x509.Certificate].new()
    Vec.push(inout anchors, move root_cert)
    x509.verify_chain(Vec.as_slice(chain), Vec.as_slice(anchors), now_ok, Option.[Str].Some("node1.edge.stria.test"), true) catch |_| {
        assert(false)
    }
    x509.verify_chain(Vec.as_slice(chain), Vec.as_slice(anchors), now_ok, Option.[Str].Some("10.20.30.40"), true) catch |_| {
        assert(false)
    }
    var saw_exp = false
    x509.verify_chain(Vec.as_slice(chain), Vec.as_slice(anchors), now_exp, Option.[Str].Some("app.stria.test"), true) catch |e| {
        saw_exp = x509.X509Error.eq(in e, in x509.X509Error.Expired)
    }
    assert(saw_exp)
    var saw_bad_host = false
    x509.verify_chain(Vec.as_slice(chain), Vec.as_slice(anchors), now_ok, Option.[Str].Some("other.stria.test"), true) catch |e| {
        saw_bad_host = x509.X509Error.eq(in e, in x509.X509Error.HostnameMismatch)
    }
    assert(saw_bad_host)

    // 4. RFC 8448 Section 3 TLS 1.3 key schedule exact vectors.
    let early = tls13.early_secret_no_psk()
    assert_hex(Slice.as_view(early), "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
    let shared8448 = from_hex32("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d")
    let hs8448 = tls13.handshake_secret(early, Slice.as_view(shared8448)) catch |_| (Buf32.{ ..zeroed }).b
    assert_hex(Slice.as_view(hs8448), "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac")
    let master8448 = tls13.master_secret(hs8448) catch |_| (Buf32.{ ..zeroed }).b
    assert_hex(Slice.as_view(master8448), "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919")

    // 5. Full in-memory TLS 1.3 Client <-> Server handshake, bidirectional app data, KeyUpdate, close_notify, and tampering.
    {
        var c_rng = csprng.Csprng.from_seed(seed_from(0x41u8))
        var s_rng = csprng.Csprng.from_seed(seed_from(0x52u8))
        var c2s = DuplexPipe.new()
        var s2c = DuplexPipe.new()

        var c_cfg = tls13.ClientConfig.new("app.stria.test", now_ok) catch |_| {
            assert(false)
            return
        }
        let anchor_c = x509.parse_der(Vec.as_slice(root_der)) catch |_| {
            assert(false)
            return
        }
        tls13.ClientConfig.add_trust_anchor(inout c_cfg, move anchor_c)
        tls13.ClientConfig.set_preferred_group(inout c_cfg, tls13.NamedGroup.Secp256r1)
        tls13.ClientConfig.set_preferred_cipher(inout c_cfg, tls13.CipherSuite.Aes128GcmSha256)

        var srv_der = Vec.[u8].with_capacity(Vec.len(leaf_der))
        Vec.extend_from_slice(inout srv_der, Vec.as_slice(leaf_der))
        var s_cfg = tls13.ServerConfig.new(move srv_der, tls13.ServerPrivateKey.P256(leaf_p256_sec))
        tls13.ServerConfig.set_preferred_cipher(inout s_cfg, tls13.CipherSuite.Aes128GcmSha256)

        var c_hs = tls13.ClientHandshake.new(in c_cfg, inout c_rng)
        var s_hs = tls13.ServerHandshake.new()
        tls13.ClientHandshake.write_client_hello(inout c_hs, inout c2s, inout c_rng) catch |_| {
            assert(false)
            return
        }
        tls13.ServerHandshake.read_client_hello_and_write_flight(inout s_hs, inout c2s, inout s2c, in s_cfg, inout s_rng) catch |_| {
            assert(false)
            return
        }
        var c_sess = tls13.ClientHandshake.read_server_flight_and_finish(
            inout c_hs,
            inout s2c,
            inout c2s,
            Vec.as_slice(c_cfg.trust_anchors),
        ) catch |_| {
            assert(false)
            return
        }
        var s_sess = tls13.ServerHandshake.read_client_finish(inout s_hs, inout c2s) catch |_| {
            assert(false)
            return
        }

        let _ = tls13.TlsSession.write_app(inout c_sess, inout c2s, "hello tls13 p256") catch |_| {
            assert(false)
            0usize
        }
        var rbuf = Buf64.{ ..zeroed }
        var n1: usize = 0usize
        {
            var rm = Slice.as_mut(inout rbuf.b)
            n1 = tls13.TlsSession.read_app(inout s_sess, inout c2s, inout s2c, inout rm) catch |_| {
                assert(false)
                0usize
            }
        }
        assert(Slice.sub(Slice.as_view(rbuf.b), 0usize, n1) == "hello tls13 p256")

        tls13.TlsSession.send_key_update(inout s_sess, inout s2c, true) catch |_| {
            assert(false)
        }
        let _ = tls13.TlsSession.write_app(inout s_sess, inout s2c, "post-rekey response") catch |_| {
            assert(false)
            0usize
        }
        var n2: usize = 0usize
        {
            var rm = Slice.as_mut(inout rbuf.b)
            n2 = tls13.TlsSession.read_app(inout c_sess, inout s2c, inout c2s, inout rm) catch |_| {
                assert(false)
                0usize
            }
        }
        assert(Slice.sub(Slice.as_view(rbuf.b), 0usize, n2) == "post-rekey response")
        assert(tls13.TlsSession.key_updates_received(in c_sess) == 1u32)

        // Graceful close_notify from healthy server -> clean EOF (0) on client.
        tls13.TlsSession.send_close_notify(inout s_sess, inout s2c) catch |_| {
            assert(false)
        }
        var n_eof: usize = 1usize
        {
            var rm = Slice.as_mut(inout rbuf.b)
            n_eof = tls13.TlsSession.read_app(inout c_sess, inout s2c, inout c2s, inout rm) catch |_| {
                assert(false)
                1usize
            }
        }
        assert((n_eof == 0usize) and tls13.TlsSession.is_peer_closed(in c_sess))

        // Tampered ciphertext byte must fail with DecryptError and fail-close the server session.
        let _ = tls13.TlsSession.write_app(inout c_sess, inout c2s, "tamper-target") catch |_| {
            assert(false)
            0usize
        }
        {
            let wire = DuplexPipe.as_mut_bytes(inout c2s)
            let last = Slice.len(wire) - 1usize
            wire[last] = wire[last] ^ 0xFFu8
        }
        var saw_dec_err = false
        {
            var rm = Slice.as_mut(inout rbuf.b)
            let _ = tls13.TlsSession.read_app(inout s_sess, inout c2s, inout s2c, inout rm) catch |e| {
                saw_dec_err = tls13.TlsError.eq(in e, in tls13.TlsError.DecryptError)
                0usize
            }
        }
        assert(saw_dec_err and tls13.TlsSession.is_failed(in s_sess))
        var saw_closed_after = false
        {
            var rm = Slice.as_mut(inout rbuf.b)
            let _ = tls13.TlsSession.read_app(inout s_sess, inout c2s, inout s2c, inout rm) catch |e| {
                saw_closed_after = tls13.TlsError.eq(in e, in tls13.TlsError.Closed)
                0usize
            }
        }
        assert(saw_closed_after)

        tls13.TlsSession.zeroize(inout c_sess)
        tls13.TlsSession.zeroize(inout s_sess)
        tls13.ServerConfig.zeroize_key(inout s_cfg)
        csprng.Csprng.zeroize(inout c_rng)
        csprng.Csprng.zeroize(inout s_rng)
    }

    // 6. Downgrade sentinel in ServerHello.random must fail with DowngradeDetected.
    {
        var c_rng = csprng.Csprng.from_seed(seed_from(0x61u8))
        var s_rng = csprng.Csprng.from_seed(seed_from(0x62u8))
        var c2s = DuplexPipe.new()
        var s2c = DuplexPipe.new()
        var c_cfg = tls13.ClientConfig.new("app.stria.test", now_ok) catch |_| {
            assert(false)
            return
        }
        let anchor_c = x509.parse_der(Vec.as_slice(root_der)) catch |_| {
            assert(false)
            return
        }
        tls13.ClientConfig.add_trust_anchor(inout c_cfg, move anchor_c)
        var srv_der = Vec.[u8].with_capacity(Vec.len(leaf_der))
        Vec.extend_from_slice(inout srv_der, Vec.as_slice(leaf_der))
        var s_cfg = tls13.ServerConfig.new(move srv_der, tls13.ServerPrivateKey.P256(leaf_p256_sec))
        var c_hs = tls13.ClientHandshake.new(in c_cfg, inout c_rng)
        var s_hs = tls13.ServerHandshake.new()
        tls13.ClientHandshake.write_client_hello(inout c_hs, inout c2s, inout c_rng) catch |_| {
            assert(false)
            return
        }
        tls13.ServerHandshake.read_client_hello_and_write_flight(inout s_hs, inout c2s, inout s2c, in s_cfg, inout s_rng) catch |_| {
            assert(false)
            return
        }
        {
            let wire = DuplexPipe.as_mut_bytes(inout s2c)
            let dg: [u8; 8] = [0x44u8, 0x4Fu8, 0x57u8, 0x4Eu8, 0x47u8, 0x52u8, 0x44u8, 0x01u8]
            for i in 0usize..8usize {
                wire[35usize + i] = dg[i]
            }
        }
        var saw_dg = false
        let _ = tls13.ClientHandshake.read_server_flight_and_finish(
            inout c_hs,
            inout s2c,
            inout c2s,
            Vec.as_slice(c_cfg.trust_anchors),
        ) catch |e| {
            saw_dg = tls13.TlsError.eq(in e, in tls13.TlsError.DowngradeDetected)
            tls13.TlsSession.{
                is_server: false,
                cipher_suite: tls13.CipherSuite.Aes128GcmSha256,
                negotiated_group: tls13.NamedGroup.X25519,
                peer_sni: String.new(),
                has_negotiated_alpn: false,
                negotiated_alpn: String.new(),
                read_cipher: tls13.RecordCipher.inactive(),
                write_cipher: tls13.RecordCipher.inactive(),
                app_read_buf: Vec.[u8].new(),
                app_read_pos: 0usize,
                post_hs_buf: Vec.[u8].new(),
                post_hs_pos: 0usize,
                peer_closed: true,
                self_closed: true,
                failed: true,
                key_updates_received: 0u32,
                key_updates_sent: 0u32,
            }
        }
        assert(saw_dg)
        tls13.ServerHandshake.zeroize(inout s_hs)
        tls13.ServerConfig.zeroize_key(inout s_cfg)
        csprng.Csprng.zeroize(inout c_rng)
        csprng.Csprng.zeroize(inout s_rng)
    }

    // 7. Tampered ClientFinished record must be rejected by server handshake with DecryptError.
    {
        var c_rng = csprng.Csprng.from_seed(seed_from(0x71u8))
        var s_rng = csprng.Csprng.from_seed(seed_from(0x72u8))
        var c2s = DuplexPipe.new()
        var s2c = DuplexPipe.new()
        var c_cfg = tls13.ClientConfig.new("app.stria.test", now_ok) catch |_| {
            assert(false)
            return
        }
        let anchor_c = x509.parse_der(Vec.as_slice(root_der)) catch |_| {
            assert(false)
            return
        }
        tls13.ClientConfig.add_trust_anchor(inout c_cfg, move anchor_c)
        var srv_der = Vec.[u8].with_capacity(Vec.len(leaf_der))
        Vec.extend_from_slice(inout srv_der, Vec.as_slice(leaf_der))
        var s_cfg = tls13.ServerConfig.new(move srv_der, tls13.ServerPrivateKey.P256(leaf_p256_sec))
        var c_hs = tls13.ClientHandshake.new(in c_cfg, inout c_rng)
        var s_hs = tls13.ServerHandshake.new()
        tls13.ClientHandshake.write_client_hello(inout c_hs, inout c2s, inout c_rng) catch |_| {
            assert(false)
            return
        }
        tls13.ServerHandshake.read_client_hello_and_write_flight(inout s_hs, inout c2s, inout s2c, in s_cfg, inout s_rng) catch |_| {
            assert(false)
            return
        }
        var c_sess = tls13.ClientHandshake.read_server_flight_and_finish(
            inout c_hs,
            inout s2c,
            inout c2s,
            Vec.as_slice(c_cfg.trust_anchors),
        ) catch |_| {
            assert(false)
            return
        }
        {
            let wire = DuplexPipe.as_mut_bytes(inout c2s)
            let last = Slice.len(wire) - 1usize
            wire[last] = wire[last] ^ 0x01u8
        }
        var saw_fin_reject = false
        let _ = tls13.ServerHandshake.read_client_finish(inout s_hs, inout c2s) catch |e| {
            saw_fin_reject = tls13.TlsError.eq(in e, in tls13.TlsError.DecryptError)
            tls13.TlsSession.{
                is_server: true,
                cipher_suite: tls13.CipherSuite.Aes128GcmSha256,
                negotiated_group: tls13.NamedGroup.X25519,
                peer_sni: String.new(),
                has_negotiated_alpn: false,
                negotiated_alpn: String.new(),
                read_cipher: tls13.RecordCipher.inactive(),
                write_cipher: tls13.RecordCipher.inactive(),
                app_read_buf: Vec.[u8].new(),
                app_read_pos: 0usize,
                post_hs_buf: Vec.[u8].new(),
                post_hs_pos: 0usize,
                peer_closed: true,
                self_closed: true,
                failed: true,
                key_updates_received: 0u32,
                key_updates_sent: 0u32,
            }
        }
        assert(saw_fin_reject)
        tls13.TlsSession.zeroize(inout c_sess)
        tls13.ServerHandshake.zeroize(inout s_hs)
        tls13.ServerConfig.zeroize_key(inout s_cfg)
        csprng.Csprng.zeroize(inout c_rng)
        csprng.Csprng.zeroize(inout s_rng)
    }
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(2097152usize, 16384usize)
    with Alloc = ta {
        run_e2e()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })
    io.println("tls13 x509 p256 asn1 ok")
    0
}
)stria";

TEST(StdCryptoTest, InlineTestsPassForAllCryptoAndRandSubmodules)
{
#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
    const auto& stdDir = selfHost->stdDir;
#else
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
#endif
    for (const char* mod : kCryptoAndRandSubmodules) {
        SCOPED_TRACE(mod);
        std::string modRel(mod);
        if (modRel.ends_with(".stria")) {
            modRel.resize(modRel.size() - 6U);
        }
        const std::string modFilter = "std/" + modRel + "::";
#if defined(__linux__) && defined(__x86_64__)
        const ProcResult res = StriaSelfHost::runStdModuleInlineTests(selfHost->native, stdDir / mod, modFilter);
#else
        const ProcResult res =
            runCommand({STRIA_BIN_PATH, "test", (stdDir / mod).string(), "--filter", modFilter, "--no-tests=error"});
#endif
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

TEST(StdCryptoTest, Tls13X509P256Asn1EndToEndRunsOnCAndNativeBackends)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_tls13_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kTlsX509P256Asn1Program));

    const auto cPath = guard.path() / "tls13_e2e_boot.c";
    const ProcResult emitRes = runCommand({STRIA_BIN_PATH, "emit-c", mainPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    for (size_t i = 0; i < compilers.size(); ++i) {
        SCOPED_TRACE(compilers[i]);
        const auto binPath = guard.path() / ("tls13_e2e_boot_cc_" + std::to_string(i));
        std::string buildErr;
        const bool built = buildStandaloneProgram(cPath, compilers[i], binPath, buildErr);
        EXPECT_TRUE(built) << compilers[i] << ":\n" << buildErr;
        if (!built) {
            continue;
        }
        const ProcResult execRes = runCommand({binPath.string()});
        EXPECT_EQ(execRes.exitCode, 0) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_TRUE(execRes.stderrText.empty()) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_EQ(execRes.stdoutText, "tls13 x509 p256 asn1 ok\n") << compilers[i];
    }

#if defined(__linux__) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setNativeStd("STRIA_STD_DIR", stdDir.string());

    const auto selfCPath = guard.path() / "tls13_e2e_self.c";
    const ProcResult selfEmit =
        runCommand({selfHost->native.string(), "emit-c", mainPath.string(), "-o", selfCPath.string()});
    ASSERT_EQ(selfEmit.exitCode, 0) << "stdout:\n" << selfEmit.stdoutText << "\nstderr:\n" << selfEmit.stderrText;
    EXPECT_TRUE(selfEmit.stderrText.empty()) << selfEmit.stderrText;

    for (size_t i = 0; i < compilers.size(); ++i) {
        SCOPED_TRACE("selfhost-c11-" + compilers[i]);
        const auto binPath = guard.path() / ("tls13_e2e_self_cc_" + std::to_string(i));
        std::string buildErr;
        const bool built = buildStandaloneProgram(selfCPath, compilers[i], binPath, buildErr);
        EXPECT_TRUE(built) << compilers[i] << ":\n" << buildErr;
        if (!built) {
            continue;
        }
        const ProcResult execRes = runCommand({binPath.string()});
        EXPECT_EQ(execRes.exitCode, 0) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_TRUE(execRes.stderrText.empty()) << compilers[i] << ":\n" << execRes.stderrText;
        EXPECT_EQ(execRes.stdoutText, "tls13 x509 p256 asn1 ok\n") << compilers[i];
    }

    const auto nativeBin = guard.path() / "tls13_e2e_native";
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
    EXPECT_EQ(nativeRun.stdoutText, "tls13 x509 p256 asn1 ok\n");
#endif
}

TEST(StdCryptoTest, EndToEndCryptoPipelineRunsCleanlyUnderStrictC11AndSanitizers)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_crypto_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedCryptoProgram));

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
    const StriaTest::ScopedSetEnv setNativeStd("STRIA_STD_DIR", stdDir.string());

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
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const auto dir = StriaTest::makeUniqueTempDir("stria_std_crypto_native");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setNativeStd("STRIA_STD_DIR", stdDir.string());

    for (const char* mod : kCryptoAndRandSubmodules) {
        SCOPED_TRACE(mod);
        const ProcResult checkRes = runCommand({selfHost->native.string(), "check", "--json", (stdDir / mod).string()});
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

    const auto tlsPath = guard.path() / "tls13_x509_p256_asn1.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(tlsPath, kTlsX509P256Asn1Program));
    const ProcResult tlsCheck = runCommand({selfHost->native.string(), "check", "--json", tlsPath.string()});
    EXPECT_EQ(tlsCheck.exitCode, 0) << "stdout:\n" << tlsCheck.stdoutText << "\nstderr:\n" << tlsCheck.stderrText;
    EXPECT_TRUE(tlsCheck.stderrText.empty()) << tlsCheck.stderrText;
    EXPECT_NE(tlsCheck.stdoutText.find("\"ok\":true"), std::string::npos) << tlsCheck.stdoutText;
    EXPECT_NE(tlsCheck.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << tlsCheck.stdoutText;
}
#endif

} // namespace StdCryptoDetail
