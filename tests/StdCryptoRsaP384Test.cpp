// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

namespace StdCryptoRsaP384TestDetail {

using StriaSelfHost::buildStandaloneProgram;
using StriaTest::ProcResult;
using StriaTest::runCommand;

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
        "crypto/rsa.stria",
        "crypto/p384.stria",
        "crypto.stria",
    };
    return kModules;
}

void verifyCheckMatrix(const std::string& compilerBin)
{
    const std::filesystem::path stdRoot = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    std::vector<std::string> mods;
    for (const char* relMod : checkMatrixModules()) {
        mods.emplace_back(relMod);
    }
    std::vector<std::string> tgts;
    for (const char* target : crossOsTargets()) {
        tgts.emplace_back(target);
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

std::string toHex(std::string_view raw)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(raw.size() * 2U);
    for (unsigned char ch : raw) {
        out.push_back(kHex[(ch >> 4U) & 0x0FU]);
        out.push_back(kHex[ch & 0x0FU]);
    }
    return out;
}

bool decodeHexToFile(std::string_view hexText, const std::filesystem::path& outPath)
{
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return 10 + (c - 'a');
        }
        if (c >= 'A' && c <= 'F') {
            return 10 + (c - 'A');
        }
        return -1;
    };

    std::string trimmed;
    trimmed.reserve(hexText.size());
    for (char c : hexText) {
        if (c != '\n' && c != '\r' && c != ' ' && c != '\t') {
            trimmed.push_back(c);
        }
    }
    if (trimmed.empty() || (trimmed.size() % 2U) != 0U) {
        return false;
    }

    std::string bytes;
    bytes.reserve(trimmed.size() / 2U);
    for (size_t i = 0; i < trimmed.size(); i += 2U) {
        const int hi = nibble(trimmed[i]);
        const int lo = nibble(trimmed[i + 1U]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        bytes.push_back(static_cast<char>((hi << 4) | lo));
    }
    std::ofstream out(outPath, std::ios::binary);
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    return out.good();
}

constexpr std::string_view kCombinedRsaP384Program = R"stria(
module main

import std/crypto as crypto
import std/crypto/ct as ct
import std/crypto/p384 as p384
import std/crypto/rsa as rsa
import std/crypto/sha512 as sha512
import std/mem as mem

@flat
struct Buf48 {
    bytes: [u8; 48],
}

@flat
struct Buf96 {
    bytes: [u8; 96],
}

@flat
struct Buf97 {
    bytes: [u8; 97],
}

fn hex_nibble(ch: u8) -> u8 {
    if (ch >= '0') and (ch <= '9') {
        return ch - '0'
    }
    if (ch >= 'a') and (ch <= 'f') {
        return (ch - 'a') + 10u8
    }
    (ch - 'A') + 10u8
}

fn from_hex_vec(s: Str) -> Vec[u8] needs Alloc {
    let n = Slice.len(s)
    assert((n % 2usize) == 0usize)
    let out_len = n / 2usize
    var out = Vec.[u8].with_capacity(out_len)
    for i in 0usize..out_len {
        let hi = hex_nibble(s[i * 2usize])
        let lo = hex_nibble(s[(i * 2usize) + 1usize])
        Vec.push(inout out, u8.trunc((u32.from(hi) << 4u32) | u32.from(lo)))
    }
    move out
}

fn from_hex_48(s: Str) -> [u8; 48] {
    assert(Slice.len(s) == 96usize)
    var out = Buf48.{ ..zeroed }
    for i in 0usize..48usize {
        let hi = hex_nibble(s[i * 2usize])
        let lo = hex_nibble(s[(i * 2usize) + 1usize])
        out.bytes[i] = u8.trunc((u32.from(hi) << 4u32) | u32.from(lo))
    }
    out.bytes
}

fn assert_hex_eq(actual: view [u8], expected: Str) {
    let n = Slice.len(actual)
    assert(Slice.len(expected) == (n * 2usize))
    for i in 0usize..n {
        let hi = hex_nibble(expected[i * 2usize])
        let lo = hex_nibble(expected[(i * 2usize) + 1usize])
        let want = u8.trunc((u32.from(hi) << 4u32) | u32.from(lo))
        assert(actual[i] == want)
    }
}

fn run_rsa_and_p384_e2e() needs Alloc {
    let msg: Str = "Stria RSA RFC 8017 verification vector"

    // 1. RSA-2048 SPKI and PKCS#1 parsing plus PKCS1-v1_5 and PSS verification.
    let spki_2048 = from_hex_vec("30820122300d06092a864886f70d01010105000382010f003082010a0282010100c16471ecf9de45724c8cfb13f3a094298be5613968375c901c3f7186a627f278fa836d4872197bccde2637e8c9cae6aee1d52b5fe4aae2b6044557d497fdc7be2eccc8d1b9084f6ca23c55dd5225fc99f86c418a4f64a58943bf603ab4283ff8d7c17534f333ada56e02920aeb523753146ea24fe44a2c1301c7aa776a596f158b6a3640c6ab65ab4605b8d045a7f53bfdda61aa53fe5f431d453aea3c487be19fd4418f886ad1ccf0e05c7f8bd0c8d1b58b849ae742765211311a38908bdf0338361c368de91dc98056c69519fd6893e4eca25255a08e89ef30c322c97daad7676ba4f08bd3b414d760884b01698ff1163f5b14067a0da1be368974922f9fc50203010001")
    let key_2048 = crypto.rsa_public_key_from_spki_der(Vec.as_slice(spki_2048)) catch |_| {
        assert(false)
        return
    }
    assert(rsa.RsaPublicKey.bits(in key_2048) == 2048usize)

    let v15_256 = from_hex_vec("527a10baf3da26646ba4f81dc067a5a6e4de7129af124f3fa7ca635c4e5694a986aa45bd0bc32cae836bc133f0d697036309008317f7bd72ab48bea9856ba8e2858c8b1901b80ae306efec72eb0ff512ab44b4986bb4c6ec3a4942f4f620835e6e718eac0987fcdba47da6a578be9e40d642d59cc341ce251b7f6dc68d459f818d72dd2e50ddb11bfe98e704aff4c2a7dda572aea573f19e7c4524ae5366d6b95257ca106a8a3bd9ca3b73881064974a8b53f2c0aa1ca6bb70dcb82cbce57c219c6d876a02ce021baa2bde129eceafd987bfc4b434ba4db0190efc6fda109a065099615616e880af640b9da7a1746325a78bd01d9d1e8c4daf372848400dad17")
    let pss_256 = from_hex_vec("a2612872469c4805fc6b96c8390d81aa1f0a9f8e2e3e8e213720456e99dbc50543a6614042370fc77532040208c709bb65bc8eb5737a76fc051997f305aa49774b40a82706ac1e52940b56d80e77bfe6ed7f8a8ec92f0f355688439795d9ebb60c1be6b0661292e6b926f52b1194d9252525d4a484385507c655ebb7a855529ab58d612445441e898b545c1c5b3e34efa6fc0c502f5d1327147815d2e0d5f78384156476d81ff09fb4e7c6fe08ac3f7cbd9419915ad001dd3db7dfaa5bc4f000178832a7e5494c58ae65511ec7604f82ce17955d8b7c15d06738a871e6177ca2998a2205845d96d70195e6e9cf008ae6b8093d947f93ce6e0afbbe11a69625d6")
    assert(crypto.rsa_verify_pkcs1v15(in key_2048, rsa.RsaHash.Sha256, msg, Vec.as_slice(v15_256)))
    assert(crypto.rsa_verify_pss(in key_2048, rsa.RsaHash.Sha256, 32usize, msg, Vec.as_slice(pss_256)))

    // 2. RSA-3072 PKCS1-v1_5 SHA-384 and RSASSA-PSS SHA-512 verification.
    let spki_3072 = from_hex_vec("308201a2300d06092a864886f70d01010105000382018f003082018a0282018100b61b8662ebbfc18c5210176118866b35e4630897c861c992fabdc880a6731b323dfda666f45a32c429843923ad7e1b90fcbba5eeeaafc7ec439ead720a0e70db5b36538361c0f87891fedf8ee6636adf64b3d0c6aaa3aa9f643d318e7245227cfe906f50cedcf06d3c805ad7692918a92e795e166f4db3f9c624ccf84ff8419a82d5c32c8c1b5a138e62b91f89db4f6b1bd57be420b21883a5b60f6f4856d5f010e47e97fa6499912f1e05cd81aab4efcdb236bd2ce7e02ca757caf54884d939ea119be7d8dff5dbdc7c39db359c74a997bb6aafb703c451bc005beb3f539725ded681ab427111bf0cac9dda26d09732afc15160d8dc3e9dfb408f2437684d3532a8e30344df6cce9e78d9e1bff364a115f96c992197d216bd5df53028c683bb6cfbdcb33b617bc1275a718cfb75fc9478e15ad972c57e3d110701c80cf4ab3f677bc8c6ed1d18f53fbe71cb5b439c0e783a533a64082e5cd9b107bac9ca0e2751d920d608878b71284364cc19169767a5d9a64d2b34209bb9961ab5769b8cef0203010001")
    let key_3072 = rsa.RsaPublicKey.from_spki_der(Vec.as_slice(spki_3072)) catch |_| {
        assert(false)
        return
    }
    assert((rsa.RsaPublicKey.bits(in key_3072) == 3072usize) and (rsa.RsaPublicKey.byte_len(in key_3072) == 384usize))
    let v15_3072 = from_hex_vec("af574a97435f33b99cbf00379351feae3aa0966fb37fd1e216973fcdf20215ff88dad4f1f4d9bbcd1cd186679533bd8f1c373d5d8303fb1d0d2c24cc86e164b2b8b057c480a06ab8d6f581aa170c56af33509cd783423941d0aeb6bd4c400cd970ef85b7fd4c526dbd855c4e0cc6f5df41828ff22c9774c950a946eeee706da7b92276cb4d42571e762b25eac4ff10fcc6f8aaac9879b29f45f2614fd80985d80b1f957cc9edd6f4cf3da85ea5f474a98dffec7040ab8672aa84549b81744e5c4661be0770218cbc3eb5e95e160207ef5ebe8eb220d4fe034115ae96faeda69d86d2943cf463bf0e82588eb00652f99dc4eae4fc43aa66af053c179c9f401e2fa3a24cd5a0472199497f4286a47cb6c701ea5dc18aca798fb1370ffec6395e9dfe1142e9759aed75ea73b2643f5792c6d9e5fdb0e7e09c55b7343c59a2fdbb10f57c6a86a1ffd5c911ea6b1136865e3b785f06c228481b3af02907b712c1d63f60ac2c78d2fffad8b761a714d53d75d771fb04ff77c5441ac809a1cb07eafa9d")
    let pss_3072 = from_hex_vec("28b409f24c6c49846a64f8e6e4fed13776d7f61f3b5136613728d908e6047248cf128beac8c31957c36f6a5b3f8b236d720ec8a5526c9fbf89244832acc35519e3380ead5e2878d9afe80c338c5e22c1bd35c972698e9ed609da5baca11816d8528c78851fc7806bcf89c973142f3fe68a0310fac3178c4f039ab2504a368702ee8fc9cb104544d49baa119578042893999f3fc7fa0da446a836f0f22e87db86f28aea0f50276f26e380c124df669007c24a5c2c5cab6656d31f0ef6d79a73e822a52638212ea5bbd5ae42bac4c5d39d1d8f7e1ffbd792e032b0d5a3af15726bb54fcf49c825dea5cf231c034ecaeb96887e559824beb10c051ed320da1c4bf8375230848b14aec0a900401cca1ce9a5d0b070a89c0166a339bd61df7f96612f250363c8d9454333ad2def84ed3e1fa9a957184775b123f85045e4a668af9f1f1752f43f51c6829a4f6e50f3f26664acff6868dbdcdfeda876042697105d5f61e498009f13bd745f347a47956fd83f899ae20b2278c90e5e3ff5706447eb3cc2")
    assert(rsa.verify_pkcs1v15(in key_3072, rsa.RsaHash.Sha384, msg, Vec.as_slice(v15_3072)))
    assert(rsa.verify_pss(in key_3072, rsa.RsaHash.Sha512, 64usize, msg, Vec.as_slice(pss_3072)))
    assert(!rsa.verify_pss(in key_3072, rsa.RsaHash.Sha512, 64usize, "wrong", Vec.as_slice(pss_3072)))

    // 3. RSA-4096 PKCS1-v1_5 SHA-384 and RSASSA-PSS SHA-512 verification.
    let spki_4096 = from_hex_vec("30820222300d06092a864886f70d01010105000382020f003082020a02820201008e551bbe4fc56327ca0f9e9cf0aaf383c05b260ca63af57815d487c407f3da1aa6654c4869743da34dbe80cc3d5d73f883c3d28a3637f3011348834003f3d3c7d85279efdd51abb8c2ddcf68ff4c1435b1313f4374e5da5309a63edb3c450fb515c40938e2b27a7fb8e9002f924e3f80aed944274dca4e780e2f2a04ae086c81f20b1f35230f19be30a8ddc38686e0df1ba6ae65fae88e131295d06fd306e970a0b09debad908bdd0beb5fa081114377fe6d924dab4777c7640b0f5f092d90d73f084299100404499906e330a11082a3203d038d18a69d6eb25a162ac5df27d8f88f33634b7a7e16e503e6fae9ca45e0d66cfb676fc2495128eed1ea57ad4cbb4040f522a494b72db69c1d340bcf2012dadfd7c614771ea820803954d84e75a0020ba90ad24503bc4ba08dc1faad69d228614434fd1abdf73a0c62adee408bacecca0634cf54d52efe2972c2388f046ead9b5ab5d4d1d2139c57da99846966cd13ebcd54c1617d4288bc217846b7ae3a2258bf8e1b00660d44ddc23b926d562032698ad34061bb74910cf6e00107b8abc6b162245aa504f6f59705075bdea19ff756ed11ec087bd9ce5fa9d745ccd2d0a9d54a188cc3027fa0b0c78799df8db4a09a74c198d6f979569e02e381fc6d9207bbede761d5e647078fe63ae9c427d41c299de9b2fad625c23730eeffd3714929545170fdd139c32d1d196700499ce70203010001")
    let key_4096 = rsa.RsaPublicKey.from_spki_der(Vec.as_slice(spki_4096)) catch |_| {
        assert(false)
        return
    }
    assert((rsa.RsaPublicKey.bits(in key_4096) == 4096usize) and (rsa.RsaPublicKey.byte_len(in key_4096) == 512usize))
    let v15_4096 = from_hex_vec("2e9205d62d64ba9c01bce96e05ed6f61875a2036cfc32c1a773adeebc500944d2e5f5162049ef05b160de130e2200f580c6c3276ccf83bcaa3756e7872f89855670394c2ba5c29ca1426695432e71816b0defd6a664f2fc85e5aced230141701a34e375476957c2dcbf6f127bd4099cbeb7be20cc0d6eb8bcd65652fd05c3c5be55fb43dabf1243a35b5f7582557436f0b44076d72719a6ce38af32f907132906251e6a92c0fc1538c135feacc2cf969ed8c92d929a151b9529f88441a7ca7796d5a0a19494ff7aa706f8dd561e4e584fc57f29154ef1c555d2f6016b26bee9eb13b82a827ab14a12532a5a3d00e62d3e0426f1822dff8ed0a1492d7b6ce3b255ee5e72dfc12d0d618ce09f41850732ce2f8b52385a99ce27a56022c0854322bf1668f01af0433545146a264858713058d53e71a046ada2ab0892813042ce55609fafddd9709234be60ef23d1f9a239640c1cba9c7709f55da74b705117295f0723636ab13b8fc582d5b79c7e1f5f87145e93aa45d240eb0a7fcd8a8ddbed77d537855194cb0bf7e3f83f4d364331decd9eb83bc6601eaf6553ecac7da2c70f02f6f0de72168e781d20d55dbc86f2ebdbbe584ade8ce2a51aa9c8068c80d25d3634c6d6c1c6360b402d3713e9ea5f7637d377d1d8b3bb33d77d548de912cc9dfaa55f0762a69d127c53c1e09af49c9ecd1dd81247aa7567be62fda70fd9ed058")
    let pss_4096 = from_hex_vec("500dd27b7f3e120dea612529ccae085930965cf930bedf2a2c63ac9f41c273e4c821f799fa776851d09d64852ef05de5175060a4a358f805498fb0766a08c19f28b04379136ec962f7e69685fb4bc5cf960bd4dfedee0bbc365a223072dd1aee029ea4c9b743f76f178967050eba924dc7fdb1f7d47362c8f51a6d584f70e72ab0e430c6d6f3cfb3463e6230f8d4f028c8602d031e339ad01d2acdffbbc2e4e35d56a4e237a9aef72b0939ba1bf70336f656007fdfdd24ee82888c39f7d041f69759dbd62b9dec79336cfd45c1abab353dfe8a9c51d06a5e87d5a3f4cf0053084049923aa6d3bf2158b5374bf155eec97fa64f2c25e6bc4c9ec246875920ac10f342ae9ce81b3041d8165965b1dcc03add664d2eb40f235fcdacc1130bbd3ab586bc3c6b0ff3af734a79d9d0166bd13b39458bd07b5c0e17e0f2af8d97322cd39e1ffe8c9b4368cea0844833b791e7e07ed90e4302147a757142b48a8da13992e07d818e8ddb3b922a9a51fb0d2d542e58124bbe354890eaf066d067550ca97c34a9c70ea1c7400b279ca32b34e33c92cb37b2187944bb83bb140e42d0c1902a52c65ed4d806b9bec67e6d734f9b1352555f1a672a14c5cdb6750aa7ad99c7f84536449da45c6b239c24934ca7add29fea85414e3baf6cd4b0e68eb463bf8a2112c97fc2fb4da6d487c11ba0821fd56911c1f26e9cf5c372675b80c0776cabfa")
    assert(rsa.verify_pkcs1v15(in key_4096, rsa.RsaHash.Sha384, msg, Vec.as_slice(v15_4096)))
    assert(rsa.verify_pss(in key_4096, rsa.RsaHash.Sha512, 64usize, msg, Vec.as_slice(pss_4096)))

    // 4. NIST P-384 RFC 5903 8.2 ECDH and RFC 6979 A.2.6 ECDSA-SHA384 through std/crypto facade.
    let di = from_hex_48("099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655E35B538041E649EE3FAEF896783AB194")
    let dr = from_hex_48("41CB0779B4BDB85D47846725FBEC3C9430FAB46CC8DC5060855CC9BDA0AA2942E0308312916B8ED2960E4BD55A7448FC")
    let pi = crypto.p384_public_key(Slice.as_view(di)) catch |_| {
        assert(false)
        (Buf97.{ ..zeroed }).bytes
    }
    let pr = crypto.p384_public_key(Slice.as_view(dr)) catch |_| {
        assert(false)
        (Buf97.{ ..zeroed }).bytes
    }
    let sh_a = crypto.p384_ecdh(Slice.as_view(di), Slice.as_view(pr)) catch |_| {
        assert(false)
        (Buf48.{ ..zeroed }).bytes
    }
    let sh_b = crypto.p384_ecdh(Slice.as_view(dr), Slice.as_view(pi)) catch |_| {
        assert(false)
        (Buf48.{ ..zeroed }).bytes
    }
    assert_hex_eq(Slice.as_view(sh_a), "11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4D603135569B9E9D09CF5D4A270F59746")
    assert(ct.eq_bytes(Slice.as_view(sh_a), Slice.as_view(sh_b)))

    let rfc_x = from_hex_48("6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5")
    let rfc_pub = p384.public_key_from_scalar(Slice.as_view(rfc_x)) catch |_| {
        assert(false)
        (Buf97.{ ..zeroed }).bytes
    }
    let sig_s = crypto.p384_sign(Slice.as_view(rfc_x), "sample") catch |_| {
        assert(false)
        (Buf96.{ ..zeroed }).bytes
    }
    assert_hex_eq(
        Slice.sub(Slice.as_view(sig_s), 0usize, 48usize),
        "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
    )
    assert_hex_eq(
        Slice.sub(Slice.as_view(sig_s), 48usize, 96usize),
        "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
    )
    assert(crypto.p384_verify(Slice.as_view(rfc_pub), "sample", Slice.as_view(sig_s)))
    assert(!crypto.p384_verify_low_s(Slice.as_view(rfc_pub), "sample", Slice.as_view(sig_s)))

    let sig_s_low = crypto.p384_sign_low_s(Slice.as_view(rfc_x), "sample") catch |_| {
        assert(false)
        (Buf96.{ ..zeroed }).bytes
    }
    assert(crypto.p384_verify_low_s(Slice.as_view(rfc_pub), "sample", Slice.as_view(sig_s_low)))

    let der_sig = crypto.p384_sign_der(Slice.as_view(rfc_x), "p384 e2e") catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(crypto.p384_verify_der(Slice.as_view(rfc_pub), "p384 e2e", Vec.as_slice(der_sig)))
    assert(!crypto.p384_verify_der(Slice.as_view(rfc_pub), "tampered", Vec.as_slice(der_sig)))

    let h384 = sha512.hash_384("p384 e2e")
    assert(p384.verify_prehashed_der(Slice.as_view(rfc_pub), Slice.as_view(h384), Vec.as_slice(der_sig)))
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(4194304usize, 65536usize)
    with Alloc = ta {
        run_rsa_and_p384_e2e()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })
    io.println("rsa p384 ok")
    0
}
)stria";

TEST(StdCryptoRsaP384Test, BootstrapCrossTargetChecksRsaAndP384)
{
    verifyCheckMatrix(STRIA_BOOTSTRAP_BIN_PATH);
}

TEST(StdCryptoRsaP384Test, BootstrapC11EndToEndRsaAndP384)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_rsa_p384_boot");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedRsaP384Program));

    const auto cPath = guard.path() / "rsa_p384_boot.c";
    const ProcResult emitRes =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", mainPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto runs = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "rsa_p384_boot_cc", compilers);
    for (const auto& r : runs) {
        SCOPED_TRACE(r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "rsa p384 ok\n") << r.compiler;
    }
}

void runOpenSslChecked(const std::vector<std::string>& args)
{
    const ProcResult res = runCommand(args);
    ASSERT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
}

TEST(StdCryptoRsaP384Test, OpenSslInteropVerifiesRsa2048AndP384CrossImplementation)
{
    if (!StriaTest::hasExecutableInPath("openssl")) {
        GTEST_SKIP() << "openssl executable not found in PATH";
    }

    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_openssl_rsa_p384");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto msgPath = guard.path() / "msg.bin";
    const std::string msgText = "Stria OpenSSL live interoperability check";
    ASSERT_TRUE(StriaTest::writeTextFile(msgPath, msgText));

    // Generate RSA-2048 key and OpenSSL PKCS1-v1_5 and PSS signatures.
    const auto rsaPriv = guard.path() / "rsa.pem";
    const auto rsaSpki = guard.path() / "rsa_spki.der";
    const auto rsaPkcs1 = guard.path() / "rsa_pkcs1.der";
    const auto rsaV15Sig = guard.path() / "rsa_v15.sig";
    const auto rsaPssSig = guard.path() / "rsa_pss.sig";

    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", rsaPriv.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "pkey", "-in", rsaPriv.string(), "-pubout", "-outform", "DER", "-out", rsaSpki.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl", "rsa", "-in", rsaPriv.string(), "-RSAPublicKey_out",
                                               "-outform", "DER", "-out", rsaPkcs1.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "dgst", "-sha256", "-sign", rsaPriv.string(), "-out", rsaV15Sig.string(), msgPath.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "dgst", "-sha384", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest",
         "-sigopt", "rsa_mgf1_md:sha384", "-sign", rsaPriv.string(), "-out", rsaPssSig.string(), msgPath.string()}));

    // Generate two P-384 keys, ECDHE shared secret, and ECDSA-SHA384 DER signature.
    const auto ecPrivA = guard.path() / "ec_a.pem";
    const auto ecPrivB = guard.path() / "ec_b.pem";
    const auto ecPubA = guard.path() / "ec_a_pub.der";
    const auto ecPubB = guard.path() / "ec_b_pub.der";
    const auto ecSecA = guard.path() / "ec_a_sec1.der";
    const auto ecShared = guard.path() / "ec_shared.bin";
    const auto ecSigA = guard.path() / "ec_a.sig";

    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                                               "ec_paramgen_curve:secp384r1", "-out", ecPrivA.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                                               "ec_paramgen_curve:secp384r1", "-out", ecPrivB.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "pkey", "-in", ecPrivA.string(), "-pubout", "-outform", "DER", "-out", ecPubA.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "pkey", "-in", ecPrivB.string(), "-pubout", "-outform", "DER", "-out", ecPubB.string()}));
    ASSERT_NO_FATAL_FAILURE(
        runOpenSslChecked({"openssl", "ec", "-in", ecPrivA.string(), "-outform", "DER", "-out", ecSecA.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked({"openssl", "pkeyutl", "-derive", "-inkey", ecPrivA.string(), "-peerkey",
                                               ecPubB.string(), "-peerform", "DER", "-out", ecShared.string()}));
    ASSERT_NO_FATAL_FAILURE(runOpenSslChecked(
        {"openssl", "dgst", "-sha384", "-sign", ecPrivA.string(), "-out", ecSigA.string(), msgPath.string()}));

    std::string rsaSpkiBytes;
    std::string rsaPkcs1Bytes;
    std::string rsaV15Bytes;
    std::string rsaPssBytes;
    std::string ecPubABytes;
    std::string ecPubBBytes;
    std::string ecSecABytes;
    std::string ecSharedBytes;
    std::string ecSigABytes;
    ASSERT_TRUE(StriaSelfHost::readFileBytes(rsaSpki, rsaSpkiBytes));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(rsaPkcs1, rsaPkcs1Bytes));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(rsaV15Sig, rsaV15Bytes));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(rsaPssSig, rsaPssBytes));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(ecPubA, ecPubABytes));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(ecPubB, ecPubBBytes));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(ecSecA, ecSecABytes));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(ecShared, ecSharedBytes));
    ASSERT_TRUE(StriaSelfHost::readFileBytes(ecSigA, ecSigABytes));

    ASSERT_GE(ecPubABytes.size(), 97U);
    ASSERT_GE(ecPubBBytes.size(), 97U);
    const std::string_view ecPubASec1(ecPubABytes.data() + (ecPubABytes.size() - 97U), 97U);
    const std::string_view ecPubBSec1(ecPubBBytes.data() + (ecPubBBytes.size() - 97U), 97U);
    ASSERT_EQ(static_cast<unsigned char>(ecPubASec1[0]), 0x04U);
    ASSERT_EQ(static_cast<unsigned char>(ecPubBSec1[0]), 0x04U);

    const std::string kEcScalarMarker("\x02\x01\x01\x04\x30", 5U);
    const size_t markerPos = ecSecABytes.find(kEcScalarMarker);
    ASSERT_NE(markerPos, std::string::npos);
    ASSERT_GE(ecSecABytes.size(), markerPos + 5U + 48U);
    const std::string_view ecScalarA(ecSecABytes.data() + markerPos + 5U, 48U);
    ASSERT_EQ(ecSharedBytes.size(), 48U);

    // Build a Stria program that verifies all OpenSSL artifacts and emits a Stria P-384 DER signature.
    std::string prog;
    prog += "module main\n";
    prog += "import std/crypto/ct as ct\n";
    prog += "import std/crypto/p384 as p384\n";
    prog += "import std/crypto/rsa as rsa\n";
    prog += "import std/encoding/hex as hex\n";
    prog += "fn main() -> i32 needs Alloc {\n";
    prog += "    let msg: Str = \"" + msgText + "\"\n";
    prog += "    let rsa_spki = hex.decode(\"" + toHex(rsaSpkiBytes) + "\") catch |_| { return 1 }\n";
    prog += "    let rsa_p1 = hex.decode(\"" + toHex(rsaPkcs1Bytes) + "\") catch |_| { return 2 }\n";
    prog += "    let rsa_v15 = hex.decode(\"" + toHex(rsaV15Bytes) + "\") catch |_| { return 3 }\n";
    prog += "    let rsa_pss = hex.decode(\"" + toHex(rsaPssBytes) + "\") catch |_| { return 4 }\n";
    prog += "    let k_spki = rsa.RsaPublicKey.from_spki_der(Vec.as_slice(rsa_spki)) catch |_| { return 10 }\n";
    prog += "    let k_p1 = rsa.RsaPublicKey.from_pkcs1_der(Vec.as_slice(rsa_p1)) catch |_| { return 11 }\n";
    prog += "    if !rsa.verify_pkcs1v15(in k_spki, rsa.RsaHash.Sha256, msg, Vec.as_slice(rsa_v15)) { return 12 }\n";
    prog += "    if !rsa.verify_pkcs1v15(in k_p1, rsa.RsaHash.Sha256, msg, Vec.as_slice(rsa_v15)) { return 13 }\n";
    prog +=
        "    if !rsa.verify_pss(in k_spki, rsa.RsaHash.Sha384, 48usize, msg, Vec.as_slice(rsa_pss)) { return 14 }\n";
    prog +=
        "    if rsa.verify_pss(in k_spki, rsa.RsaHash.Sha384, 48usize, \"bad\", Vec.as_slice(rsa_pss)) { return 15 }\n";
    prog += "    let ec_sk_a = hex.decode(\"" + toHex(ecScalarA) + "\") catch |_| { return 5 }\n";
    prog += "    let ec_pub_a = hex.decode(\"" + toHex(ecPubASec1) + "\") catch |_| { return 6 }\n";
    prog += "    let ec_pub_b = hex.decode(\"" + toHex(ecPubBSec1) + "\") catch |_| { return 7 }\n";
    prog += "    let ec_sh_exp = hex.decode(\"" + toHex(ecSharedBytes) + "\") catch |_| { return 8 }\n";
    prog += "    let ec_sig_a = hex.decode(\"" + toHex(ecSigABytes) + "\") catch |_| { return 9 }\n";
    prog += "    let derived_pub = p384.public_key_from_scalar(Vec.as_slice(ec_sk_a)) catch |_| { return 20 }\n";
    prog += "    if !ct.eq_bytes(Slice.as_view(derived_pub), Vec.as_slice(ec_pub_a)) { return 21 }\n";
    prog += "    let shared = p384.ecdh(Vec.as_slice(ec_sk_a), Vec.as_slice(ec_pub_b)) catch |_| { return 22 }\n";
    prog += "    if !ct.eq_bytes(Slice.as_view(shared), Vec.as_slice(ec_sh_exp)) { return 23 }\n";
    prog += "    if !p384.verify_der(Vec.as_slice(ec_pub_a), msg, Vec.as_slice(ec_sig_a)) { return 24 }\n";
    prog += "    let stria_der = p384.sign_der(Vec.as_slice(ec_sk_a), msg) catch |_| { return 25 }\n";
    prog += "    let der_hex = hex.encode(Vec.as_slice(stria_der))\n";
    prog += "    io.println(String.as_str(der_hex))\n";
    prog += "    0\n";
    prog += "}\n";

    const auto srcPath = guard.path() / "interop.stria";
    const auto cPath = guard.path() / "interop.c";
    const auto binPath = guard.path() / "interop_bin";
    ASSERT_TRUE(StriaTest::writeTextFile(srcPath, prog));

    const ProcResult emitRes = runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", srcPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    std::string buildErr;
    ASSERT_TRUE(buildStandaloneProgram(cPath, compilers[0], binPath, buildErr)) << buildErr;

    const ProcResult runRes = runCommand({binPath.string()});
    ASSERT_EQ(runRes.exitCode, 0) << "stdout:\n" << runRes.stdoutText << "\nstderr:\n" << runRes.stderrText;
    EXPECT_TRUE(runRes.stderrText.empty()) << runRes.stderrText;

    // Cross-verify Stria's P-384 DER signature using OpenSSL.
    const auto striaSigPath = guard.path() / "stria_p384.sig";
    ASSERT_TRUE(decodeHexToFile(runRes.stdoutText, striaSigPath)) << runRes.stdoutText;
    const ProcResult osslVerify = runCommand({"openssl", "dgst", "-sha384", "-keyform", "DER", "-verify",
                                              ecPubA.string(), "-signature", striaSigPath.string(), msgPath.string()});
    EXPECT_EQ(osslVerify.exitCode, 0) << "stdout:\n" << osslVerify.stdoutText << "\nstderr:\n" << osslVerify.stderrText;
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)

TEST(StdCryptoRsaP384Test, SelfHostNativeCrossTargetChecksRsaAndP384)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    verifyCheckMatrix(selfHost->native.string());
}

TEST(StdCryptoRsaP384Test, SelfHostInlineTestsPassForRsaAndP384)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const std::filesystem::path stdRoot = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const std::vector<std::string> inlineMods = {
        "crypto/rsa.stria",
        "crypto/p384.stria",
    };

    const ProcResult res = StriaSelfHost::runStdModuleBatchInlineTests(selfHost->native.string(), stdRoot, inlineMods,
                                                                       {"--backend=native"}, {}, true);
    ASSERT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find(", 0 failed"), std::string::npos) << res.stdoutText;
    for (const auto& relMod : inlineMods) {
        SCOPED_TRACE(relMod);
        const std::string filter = StriaSelfHost::stdModuleFilter(relMod);
        EXPECT_NE(res.stdoutText.find("PASS " + filter), std::string::npos) << res.stdoutText;
    }
}

TEST(StdCryptoRsaP384Test, SelfHostC11AndNativeElf64EndToEndRsaAndP384)
{
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const auto dir = StriaTest::makeUniqueTempDir("stria_rsa_p384_sh");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    const auto cPath = guard.path() / "rsa_p384_sh.c";
    const auto nativeBin = guard.path() / "rsa_p384_native";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedRsaP384Program));

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const std::vector<StriaTest::EnvOverride> stdEnv = {
        {"STRIA_STD_DIR", stdDirStr()},
    };
    const std::vector<StriaTest::EnvOverride> nativeEnv = {
        {"STRIA_STD_DIR", stdDirStr()},
        {"PATH", std::string{}},
    };

    ProcResult emitRes;
    std::vector<StriaSelfHost::MultiCompilerC11Result> ccRuns;
    ProcResult nativeBuild;
    ProcResult nativeRun;

    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                emitRes = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "emit-c", mainPath.string(), "-o", cPath.string()}, stdEnv);
                if (emitRes.exitCode == 0) {
                    ccRuns =
                        StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "rsa_p384_sh_cc", compilers);
                }
            } else {
                nativeBuild = StriaTest::runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache",
                                                            mainPath.string(), "-o", nativeBin.string()},
                                                           nativeEnv);
                if (nativeBuild.exitCode == 0) {
                    nativeRun = runCommand({nativeBin.string()});
                }
            }
        },
        2U);

    ASSERT_EQ(emitRes.exitCode, 0) << "stdout:\n" << emitRes.stdoutText << "\nstderr:\n" << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;
    for (const auto& r : ccRuns) {
        SCOPED_TRACE("selfhost-c11-" + r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "rsa p384 ok\n") << r.compiler;
    }

    ASSERT_EQ(nativeBuild.exitCode, 0) << "stdout:\n"
                                       << nativeBuild.stdoutText << "\nstderr:\n"
                                       << nativeBuild.stderrText;
    EXPECT_TRUE(nativeBuild.stderrText.empty()) << nativeBuild.stderrText;
    EXPECT_EQ(nativeRun.exitCode, 0) << nativeRun.stderrText;
    EXPECT_TRUE(nativeRun.stderrText.empty()) << nativeRun.stderrText;
    EXPECT_EQ(nativeRun.stdoutText, "rsa p384 ok\n");
}

#endif

} // namespace StdCryptoRsaP384TestDetail
