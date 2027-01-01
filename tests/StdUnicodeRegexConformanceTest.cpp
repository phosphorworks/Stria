// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdUnicodeRegexConformanceDetail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

constexpr const char* kConformanceModules[] = {
    "unicode/grapheme.stria",
    "unicode/case.stria",
    "unicode/norm.stria",
    "regex.stria",
};

constexpr const char* kSevenTargets[] = {
    "x86_64-linux-gnu", "aarch64-linux-gnu",  "x86_64-freebsd", "aarch64-macos",
    "x86_64-macos",     "x86_64-windows-gnu", "wasm32-wasi",
};

constexpr std::string_view kExpectedStdout =
    "grapheme_digest=55918D3E4B15A926\n"
    "gc_digest=2F09AAEE28C9EB71\n"
    "qc_digest=A25CACE4673C935A\n"
    "unicode16 regex conformance ok\n";

constexpr std::string_view kCombinedConformanceProgram = R"stria(
module main

import std/io as io
import std/mem as mem
import std/regex as regex
import std/text/utf8 as utf8
import std/unicode/case as ucase
import std/unicode/grapheme as grapheme
import std/unicode/norm as unorm

const FNV_OFFSET: u64 = 0xCBF29CE484222325u64
const FNV_PRIME: u64 = 0x00000100000001B3u64

@flat
struct Utf8Buf4 {
    bytes: [u8; 4],
}

fn fnv_mix(h: u64, byte_val: u64) -> u64 {
    (h ^ byte_val) *% FNV_PRIME
}

fn hex_u64(v: u64) -> String needs Alloc {
    let digits: Str = "0123456789ABCDEF"
    var out = Vec.[u8].with_capacity(16usize)
    var i: usize = 0usize
    loop {
        if i >= 16usize {
            break
        }
        let shift: u64 = u64.from(15usize - i) * 4u64
        let nib = usize.from((v >> shift) & 0xFu64)
        Vec.push(inout out, digits[nib])
        i = i + 1usize
    }
    String.from_str(Vec.as_slice(out))
}

fn gcb_code(c: grapheme.GraphemeBreakClass) -> u64 {
    match c {
        .Other => 0u64,
        .Cr => 1u64,
        .Lf => 2u64,
        .Control => 3u64,
        .Extend => 4u64,
        .Zwj => 5u64,
        .RegionalIndicator => 6u64,
        .Prepend => 7u64,
        .SpacingMark => 8u64,
        .L => 9u64,
        .V => 10u64,
        .T => 11u64,
        .Lv => 12u64,
        .Lvt => 13u64,
    }
}

fn incb_code(c: grapheme.IndicConjunctBreak) -> u64 {
    match c {
        .None => 0u64,
        .Consonant => 1u64,
        .Extend => 2u64,
        .Linker => 3u64,
    }
}

fn gc_str_code(s: Str) -> u64 {
    if s == "Lu" { return 0u64 }
    if s == "Ll" { return 1u64 }
    if s == "Lt" { return 2u64 }
    if s == "Lm" { return 3u64 }
    if s == "Lo" { return 4u64 }
    if s == "Mn" { return 5u64 }
    if s == "Mc" { return 6u64 }
    if s == "Me" { return 7u64 }
    if s == "Nd" { return 8u64 }
    if s == "Nl" { return 9u64 }
    if s == "No" { return 10u64 }
    if s == "Pc" { return 11u64 }
    if s == "Pd" { return 12u64 }
    if s == "Ps" { return 13u64 }
    if s == "Pe" { return 14u64 }
    if s == "Pi" { return 15u64 }
    if s == "Pf" { return 16u64 }
    if s == "Po" { return 17u64 }
    if s == "Sm" { return 18u64 }
    if s == "Sc" { return 19u64 }
    if s == "Sk" { return 20u64 }
    if s == "So" { return 21u64 }
    if s == "Zs" { return 22u64 }
    if s == "Zl" { return 23u64 }
    if s == "Zp" { return 24u64 }
    if s == "Cc" { return 25u64 }
    if s == "Cf" { return 26u64 }
    if s == "Cs" { return 27u64 }
    if s == "Co" { return 28u64 }
    assert(s == "Cn")
    29u64
}

fn qc_code(r: unorm.QuickCheckResult) -> u64 {
    match r {
        .Yes => 0u64,
        .No => 1u64,
        .Maybe => 2u64,
    }
}

fn assert_re_match(pat: Str, text: Str, expect: bool) needs Alloc {
    let re = regex.compile(pat) catch |e| {
        assert(Slice.len(regex.error_message(e)) == 0usize)
        return
    }
    assert(regex.is_match(in re, text) == expect)
}

fn assert_re_err(pat: Str, expect: regex.RegexError) needs Alloc {
    var got_err = false
    let _ = (regex.compile(pat) catch |e| {
        assert(e == expect)
        got_err = true
        regex.compile("a") catch |e2| {
            assert(Slice.len(regex.error_message(e2)) == 0usize)
            return
        }
    })
    assert(got_err)
}

fn assert_str_eq(move got: String, exp: Str) {
    assert(String.as_str(got) == exp)
}

fn verify_grapheme_conformance() -> u64 needs Alloc {
    // 1. Exhaustive 1,114,112-codepoint UAX #29 property digest.
    var h = FNV_OFFSET
    var cp: u32 = 0u32
    loop {
        if cp > 0x10FFFFu32 {
            break
        }
        let g = gcb_code(grapheme.grapheme_break_class(cp))
        let ic = incb_code(grapheme.indic_conjunct_break(cp))
        let xp: u64 = if grapheme.is_extended_pictographic(cp) { 1u64 } else { 0u64 }
        h = fnv_mix(h, (g & 0xFu64) | ((ic & 0x3u64) << 4u64) | (xp << 6u64))
        cp = cp + 1u32
    }
    assert(h == 0x55918D3E4B15A926u64)

    // 2. U+1F130 + ZWJ + U+1F131 does not merge (enclosed alphanumerics are not Extended_Pictographic).
    assert(!grapheme.is_extended_pictographic(0x1F130u32))
    assert(!grapheme.is_extended_pictographic(0x1F131u32))
    let enc_zwj: [u8; 11] = [
        0xF0u8, 0x9Fu8, 0x84u8, 0xB0u8,
        0xE2u8, 0x80u8, 0x8Du8,
        0xF0u8, 0x9Fu8, 0x84u8, 0xB1u8,
    ]
    assert(grapheme.count_graphemes(Slice.as_view(enc_zwj)) == 2usize)

    // 3. GB9c breaks on ZWNJ U+200C (InCB None) and SpacingMark U+093E (InCB None).
    // Unicode 16.0.0 DerivedCoreProperties classifies U+1F3FB as InCB Extend.
    assert(grapheme.grapheme_break_class(0x200Cu32) == grapheme.GraphemeBreakClass.Extend)
    assert(grapheme.indic_conjunct_break(0x200Cu32) == grapheme.IndicConjunctBreak.None)
    assert(grapheme.grapheme_break_class(0x093Eu32) == grapheme.GraphemeBreakClass.SpacingMark)
    assert(grapheme.indic_conjunct_break(0x093Eu32) == grapheme.IndicConjunctBreak.None)
    assert(grapheme.grapheme_break_class(0x1F3FBu32) == grapheme.GraphemeBreakClass.Extend)
    assert(grapheme.indic_conjunct_break(0x1F3FBu32) == grapheme.IndicConjunctBreak.Extend)
    let deva_zwnj_before: [u8; 12] = [
        0xE0u8, 0xA4u8, 0x95u8,
        0xE2u8, 0x80u8, 0x8Cu8,
        0xE0u8, 0xA5u8, 0x8Du8,
        0xE0u8, 0xA4u8, 0x95u8,
    ]
    assert(grapheme.count_graphemes(Slice.as_view(deva_zwnj_before)) == 2usize)
    let deva_aa_before: [u8; 12] = [
        0xE0u8, 0xA4u8, 0x95u8,
        0xE0u8, 0xA4u8, 0xBEu8,
        0xE0u8, 0xA5u8, 0x8Du8,
        0xE0u8, 0xA4u8, 0x95u8,
    ]
    assert(grapheme.count_graphemes(Slice.as_view(deva_aa_before)) == 2usize)

    // 4. Full Unicode 16.0.0 GB9c Indic conjuncts across Devanagari, Myanmar, Khmer, and Tulu-Tigalari.
    let deva_conj: [u8; 12] = [
        0xE0u8, 0xA4u8, 0x95u8,
        0xE0u8, 0xA4u8, 0xBCu8,
        0xE0u8, 0xA5u8, 0x8Du8,
        0xE0u8, 0xA4u8, 0xB7u8,
    ]
    assert(grapheme.count_graphemes(Slice.as_view(deva_conj)) == 1usize)
    // Myanmar KA (U+1000) + Virama (U+1039) + KHA (U+1001).
    let myan_conj: [u8; 9] = [0xE1u8, 0x80u8, 0x80u8, 0xE1u8, 0x80u8, 0xB9u8, 0xE1u8, 0x80u8, 0x81u8]
    assert(grapheme.count_graphemes(Slice.as_view(myan_conj)) == 1usize)
    // Khmer KA (U+1780) + Coeng (U+17D2) + KHA (U+1781).
    let khmer_conj: [u8; 9] = [0xE1u8, 0x9Eu8, 0x80u8, 0xE1u8, 0x9Fu8, 0x92u8, 0xE1u8, 0x9Eu8, 0x81u8]
    assert(grapheme.count_graphemes(Slice.as_view(khmer_conj)) == 1usize)
    // Tulu-Tigalari KA (U+11380) + Conjoiner (U+113D0) + KHA (U+11381).
    let tulu_conj: [u8; 12] = [
        0xF0u8, 0x91u8, 0x8Eu8, 0x80u8,
        0xF0u8, 0x91u8, 0x8Fu8, 0x90u8,
        0xF0u8, 0x91u8, 0x8Eu8, 0x81u8,
    ]
    assert(grapheme.count_graphemes(Slice.as_view(tulu_conj)) == 1usize)

    // 5. GB9b Prepend attaches to following scalar, including RI pair, but breaks before LF.
    let prepend_a: [u8; 3] = [0xD8u8, 0x80u8, 0x61u8]
    assert(grapheme.count_graphemes(Slice.as_view(prepend_a)) == 1usize)
    let prepend_lf: [u8; 3] = [0xD8u8, 0x80u8, 0x0Au8]
    assert(grapheme.count_graphemes(Slice.as_view(prepend_lf)) == 2usize)
    let prepend_flag: [u8; 10] = [
        0xD8u8, 0x80u8,
        0xF0u8, 0x9Fu8, 0x87u8, 0xBAu8,
        0xF0u8, 0x9Fu8, 0x87u8, 0xB8u8,
    ]
    assert(grapheme.count_graphemes(Slice.as_view(prepend_flag)) == 1usize)

    // 6. Hangul LV + T, RI triplets, and ZWJ emoji with skin tone.
    let lv_t: [u8; 6] = [0xEAu8, 0xB0u8, 0x80u8, 0xE1u8, 0x86u8, 0xA8u8]
    assert(grapheme.count_graphemes(Slice.as_view(lv_t)) == 1usize)
    let three_ri: [u8; 12] = [
        0xF0u8, 0x9Fu8, 0x87u8, 0xBAu8,
        0xF0u8, 0x9Fu8, 0x87u8, 0xB8u8,
        0xF0u8, 0x9Fu8, 0x87u8, 0xAFu8,
    ]
    let sp3 = grapheme.collect_graphemes(Slice.as_view(three_ri))
    assert((Vec.len(sp3) == 2usize) and (sp3[0usize].end == 8usize) and (sp3[1usize].end == 12usize))
    h
}

fn verify_regex_conformance() -> u64 needs Alloc {
    // 1. Exhaustive 1,114,112-codepoint Unicode 16.0.0 General Category digest.
    var h = FNV_OFFSET
    var cp: u32 = 0u32
    loop {
        if cp > 0x10FFFFu32 {
            break
        }
        let code = gc_str_code(regex.unicode_general_category(cp))
        h = fnv_mix(h, code)
        cp = cp + 1u32
    }
    assert(h == 0x2F09AAEE28C9EB71u64)

    // 2. All 30 minor + 7 major General Categories + LC + ASCII + White_Space + Alphabetic + shorthands.
    assert_re_match("^\\p{Lu}$", "A", true)
    assert_re_match("^\\p{Ll}$", "a", true)
    assert_re_match("^\\p{Lt}$", "ǅ", true)
    assert_re_match("^\\p{Lm}$", "ʰ", true)
    assert_re_match("^\\p{Lo}$", "漢", true)
    assert_re_match("^\\p{LC}+$", "Aaǅ", true)
    assert_re_match("^\\p{LC}$", "漢", false)
    assert_re_match("^\\pL+$", "Aaǅʰ漢", true)

    // Mark categories Mn, Mc, Me, and M.
    let mn_s: [u8; 2] = [0xCCu8, 0x81u8]
    let mc_s: [u8; 3] = [0xE0u8, 0xA4u8, 0xBEu8]
    let me_s: [u8; 3] = [0xE2u8, 0x83u8, 0x9Du8]
    assert_re_match("^\\p{Mn}$", Slice.as_view(mn_s), true)
    assert_re_match("^\\p{Mc}$", Slice.as_view(mc_s), true)
    assert_re_match("^\\p{Me}$", Slice.as_view(me_s), true)
    assert_re_match("^\\pM$", Slice.as_view(mn_s), true)
    assert_re_match("^\\pM$", Slice.as_view(mc_s), true)
    assert_re_match("^\\pM$", Slice.as_view(me_s), true)

    // Number categories Nd (Tamil, Gujarati, Mathematical bold), Nl, No, and N.
    assert_re_match("^\\p{Nd}+$", "09௦௯૦૯𝟎𝟗", true)
    assert_re_match("^\\p{Nl}$", "Ⅻ", true)
    assert_re_match("^\\p{No}$", "½", true)
    assert_re_match("^\\pN+$", "9Ⅻ½", true)

    // Punctuation categories Pc, Pd, Ps, Pe, Pi, Pf, Po, and P.
    assert_re_match("^\\p{Pc}$", "_", true)
    assert_re_match("^\\p{Pd}$", "-", true)
    assert_re_match("^\\p{Ps}$", "(", true)
    assert_re_match("^\\p{Pe}$", ")", true)
    assert_re_match("^\\p{Pi}$", "«", true)
    assert_re_match("^\\p{Pf}$", "»", true)
    assert_re_match("^\\p{Po}$", "!", true)
    assert_re_match("^\\pP+$", "_-()«»!", true)

    // Symbol categories Sm, Sc, Sk, So, and S.
    assert_re_match("^\\p{Sm}$", "+", true)
    assert_re_match("^\\p{Sc}$", "€", true)
    assert_re_match("^\\p{Sk}$", "^", true)
    assert_re_match("^\\p{So}$", "😀", true)
    assert_re_match("^\\pS+$", "+€^😀", true)

    // Separator categories Zs, Zl, Zp, and Z.
    let zl_s: [u8; 3] = [0xE2u8, 0x80u8, 0xA8u8]
    let zp_s: [u8; 3] = [0xE2u8, 0x80u8, 0xA9u8]
    assert_re_match("^\\p{Zs}$", " ", true)
    assert_re_match("^\\p{Zl}$", Slice.as_view(zl_s), true)
    assert_re_match("^\\p{Zp}$", Slice.as_view(zp_s), true)
    assert_re_match("^\\pZ$", Slice.as_view(zl_s), true)

    // Other categories Cc, Cf, Co, Cn, and C. Direct helper checks verify surrogate Cs.
    let cf_s: [u8; 3] = [0xE2u8, 0x80u8, 0x8Du8]
    let co_s: [u8; 3] = [0xEEu8, 0x80u8, 0x80u8]
    let cn_s: [u8; 3] = [0xEFu8, 0xB7u8, 0x90u8]
    assert_re_match("^\\p{Cc}$", "\n", true)
    assert_re_match("^\\p{Cf}$", Slice.as_view(cf_s), true)
    assert_re_match("^\\p{Co}$", Slice.as_view(co_s), true)
    assert_re_match("^\\p{Cn}$", Slice.as_view(cn_s), true)
    assert_re_match("^\\pC$", "\n", true)
    assert(regex.unicode_general_category(0xD800u32) == "Cs")
    assert(regex.unicode_general_category(0xDFFFu32) == "Cs")

    // Negations \P{...}, \PL, gc=/sc= prefixes, White_Space, Alphabetic.
    assert_re_match("^\\P{Nd}+$", "abc!", true)
    assert_re_match("^\\P{Nd}+$", "ab5c", false)
    assert_re_match("^\\PL+$", "123!", true)
    assert_re_match("^\\p{gc=Lu}+$", "ABC", true)
    assert_re_match("^\\p{White_Space}+$", " \t\n\r", true)
    assert_re_match("^\\p{Alphabetic}+$", "HelloⅫ", true)

    // 3. Common Unicode Scripts and negations.
    assert_re_match("^\\p{Latin}+$", "Hello", true)
    assert_re_match("^\\p{Greek}+$", "Όσος", true)
    assert_re_match("^\\p{Cyrillic}+$", "Привет", true)
    assert_re_match("^\\p{Arabic}+$", "مرحبا", true)
    assert_re_match("^\\p{Hebrew}+$", "שלום", true)
    assert_re_match("^\\p{Devanagari}+$", "नमस्ते", true)
    assert_re_match("^\\p{Bengali}+$", "বাংলা", true)
    assert_re_match("^\\p{Tamil}+$", "தமிழ்", true)
    assert_re_match("^\\p{Telugu}+$", "తెలుగు", true)
    assert_re_match("^\\p{Thai}+$", "ไทย", true)
    assert_re_match("^\\p{Han}+$", "漢字", true)
    assert_re_match("^\\p{Hiragana}+$", "ひらがな", true)
    assert_re_match("^\\p{Katakana}+$", "カタカナ", true)
    assert_re_match("^\\p{Hangul}+$", "한글", true)
    assert_re_match("^\\p{Common}+$", "123 !", true)
    assert_re_match("^\\p{Inherited}$", Slice.as_view(mn_s), true)
    assert_re_match("^\\p{Script=Greek}+$", "αβγ", true)
    assert_re_match("^\\P{Greek}+$", "Hello123", true)
    assert_re_match("^\\P{Greek}+$", "Helloα", false)

    // 4. Character classes, case-insensitive fold partners, UAX #44-LM3 loose names, and errors.
    assert_re_match("^[\\p{Lu}\\p{Nd}]+$", "A5௦", true)
    assert_re_match("^[\\p{Lu}\\p{Nd}]+$", "a", false)
    assert_re_match("^[^\\p{L}]+$", "5!", true)
    assert_re_match("^[^\\p{L}]+$", "A", false)
    assert_re_match("^[\\P{ASCII}]+$", "α漢", true)
    assert_re_match("^[\\P{ASCII}]+$", "A", false)
    assert_re_match("^[^\\P{ASCII}]+$", "Az9", true)
    assert_re_match("^[^\\P{ASCII}]+$", "α", false)
    assert_re_err("[\\p{Lu}-a]", regex.RegexError.InvalidRange)
    assert_re_err("[a-\\p{Lu}]", regex.RegexError.InvalidRange)

    // Case-insensitive titlecase digraphs and cross-category/cross-script simple-fold partners.
    assert_re_match("^(?i)\\p{Lt}$", "Ǆ", true)
    assert_re_match("^(?i)\\p{Lt}$", "ǆ", true)
    assert_re_match("^(?i)\\p{Lu}$", "ß", true)
    assert_re_match("^(?i)\\p{Mn}$", "ι", true)
    assert_re_match("^(?i)\\p{Common}$", "μ", true)

    // UAX #44-LM3 loose property names, colon separators, and standard aliases.
    assert_re_match("^\\p{gc:lu}+$", "ABC", true)
    assert_re_match("^\\p{WhiteSpace}+$", " \t", true)
    assert_re_match("^\\p{script:greek}+$", "αβγ", true)
    assert_re_match("^\\p{white-space}+$", "\t\n", true)
    assert_re_match("^\\p{space}+$", " \r\n", true)
    assert_re_match("^\\p{digit}+$", "09௦", true)
    assert_re_match("^\\p{cntrl}$", "\n", true)
    assert_re_match("^\\p{punct}+$", "!_-", true)
    assert_re_match("^\\p{qaai}$", Slice.as_view(mn_s), true)

    // Invalid Unicode property classes fail with InvalidUnicodeClass.
    assert_re_err("\\p{Unknown}", regex.RegexError.InvalidUnicodeClass)
    assert_re_err("\\p{gc=Latin}", regex.RegexError.InvalidUnicodeClass)
    assert_re_err("\\p{sc=Lu}", regex.RegexError.InvalidUnicodeClass)
    assert_re_err("\\p{", regex.RegexError.InvalidUnicodeClass)
    assert_re_err("\\p{}", regex.RegexError.InvalidUnicodeClass)
    assert_re_err("\\pX", regex.RegexError.InvalidUnicodeClass)
    assert_re_err("\\pl", regex.RegexError.InvalidUnicodeClass)
    h
}

fn verify_case_conformance() needs Alloc {
    // 1. Unicode 16.0.0 Section 3.13 R3 toTitlecase(X) with UAX #29 Word_Break.
    assert_str_eq(ucase.to_titlecase("foo1bar"), "Foo1bar")
    assert_str_eq(ucase.to_titlecase("hello^world"), "Hello^World")
    assert_str_eq(ucase.to_titlecase("hello`world"), "Hello`World")
    assert_str_eq(ucase.to_titlecase("don't stop"), "Don't Stop")
    assert_str_eq(ucase.to_titlecase("don't stop-now"), "Don't Stop-Now")
    assert_str_eq(ucase.to_titlecase("123abc"), "123Abc")
    assert_str_eq(ucase.to_titlecase("ﬁle"), "File")
    assert_str_eq(ucase.to_titlecase("ΌΣΟΣ"), "Όσος")
    assert_str_eq(ucase.to_titlecase("a_b a.b a:b"), "A_b A.b A:b")

    // 2. Turkic SpecialCasing (tr/az).
    assert_str_eq(ucase.to_uppercase_locale("i", ucase.CaseLocale.Turkic), "İ")
    assert_str_eq(ucase.to_uppercase_locale("istanbul", ucase.CaseLocale.Turkic), "İSTANBUL")
    assert_str_eq(ucase.to_lowercase_locale("I", ucase.CaseLocale.Turkic), "ı")
    assert_str_eq(ucase.to_lowercase_locale("İ", ucase.CaseLocale.Turkic), "i")
    assert_str_eq(ucase.to_lowercase_locale("ISTANBUL", ucase.CaseLocale.Turkic), "ıstanbul")
    // Turkic lowercasing drops U+0307 after I with no intervening CCC 230 mark.
    let tr_i_dot: [u8; 3] = [0x49u8, 0xCCu8, 0x87u8]
    assert_str_eq(ucase.to_lowercase_locale(Slice.as_view(tr_i_dot), ucase.CaseLocale.Turkic), "i")
    // Turkic lowercasing drops U+0307 across a CCC 220 mark after I.
    let tr_i_sub_dot: [u8; 5] = [0x49u8, 0xCCu8, 0xA3u8, 0xCCu8, 0x87u8]
    let tr_exp_i_sub: [u8; 3] = [0x69u8, 0xCCu8, 0xA3u8]
    assert_str_eq(
        ucase.to_lowercase_locale(Slice.as_view(tr_i_sub_dot), ucase.CaseLocale.Turkic),
        Slice.as_view(tr_exp_i_sub),
    )
    // An intervening CCC 230 mark blocks After_I and keeps U+0307.
    let tr_i_acute_dot: [u8; 5] = [0x49u8, 0xCCu8, 0x81u8, 0xCCu8, 0x87u8]
    let tr_exp_dotless: [u8; 6] = [0xC4u8, 0xB1u8, 0xCCu8, 0x81u8, 0xCCu8, 0x87u8]
    assert_str_eq(
        ucase.to_lowercase_locale(Slice.as_view(tr_i_acute_dot), ucase.CaseLocale.Turkic),
        Slice.as_view(tr_exp_dotless),
    )
    assert_str_eq(ucase.to_titlecase_locale("istanbul", ucase.CaseLocale.Turkic), "İstanbul")
    let tr_ai_dot: [u8; 4] = [0x41u8, 0x49u8, 0xCCu8, 0x87u8]
    assert_str_eq(ucase.to_titlecase_locale(Slice.as_view(tr_ai_dot), ucase.CaseLocale.Turkic), "Ai")

    // 3. Lithuanian SpecialCasing (lt).
    // I/J/Į + More_Above introduces U+0307 on lowercase.
    let lt_cap_i_grave: [u8; 3] = [0x49u8, 0xCCu8, 0x80u8]
    let lt_exp_i_dot_grave: [u8; 5] = [0x69u8, 0xCCu8, 0x87u8, 0xCCu8, 0x80u8]
    assert_str_eq(
        ucase.to_lowercase_locale(Slice.as_view(lt_cap_i_grave), ucase.CaseLocale.Lithuanian),
        Slice.as_view(lt_exp_i_dot_grave),
    )
    let lt_cap_j_acute: [u8; 3] = [0x4Au8, 0xCCu8, 0x81u8]
    let lt_exp_j_dot_acute: [u8; 5] = [0x6Au8, 0xCCu8, 0x87u8, 0xCCu8, 0x81u8]
    assert_str_eq(
        ucase.to_lowercase_locale(Slice.as_view(lt_cap_j_acute), ucase.CaseLocale.Lithuanian),
        Slice.as_view(lt_exp_j_dot_acute),
    )
    // Precomposed Ì (U+00CC) lowers to i + U+0307 + U+0300 in Lithuanian.
    assert_str_eq(
        ucase.to_lowercase_locale("Ì", ucase.CaseLocale.Lithuanian),
        Slice.as_view(lt_exp_i_dot_grave),
    )
    // I + U+0323 (ccc=220, NOT More_Above) lowers without U+0307.
    let lt_cap_i_sub: [u8; 3] = [0x49u8, 0xCCu8, 0xA3u8]
    assert_str_eq(
        ucase.to_lowercase_locale(Slice.as_view(lt_cap_i_sub), ucase.CaseLocale.Lithuanian),
        Slice.as_view(tr_exp_i_sub),
    )
    // Soft_Dotted + U+0307 drops U+0307 on uppercase and titlecase.
    let lt_i_dot_acute: [u8; 5] = [0x69u8, 0xCCu8, 0x87u8, 0xCCu8, 0x81u8]
    let lt_exp_cap_i_acute: [u8; 3] = [0x49u8, 0xCCu8, 0x81u8]
    assert_str_eq(
        ucase.to_uppercase_locale(Slice.as_view(lt_i_dot_acute), ucase.CaseLocale.Lithuanian),
        Slice.as_view(lt_exp_cap_i_acute),
    )
    assert_str_eq(
        ucase.to_titlecase_locale(Slice.as_view(lt_i_dot_acute), ucase.CaseLocale.Lithuanian),
        Slice.as_view(lt_exp_cap_i_acute),
    )
    // An intervening CCC 230 mark blocks After_Soft_Dotted and retains U+0307.
    let lt_i_acute_dot: [u8; 5] = [0x69u8, 0xCCu8, 0x81u8, 0xCCu8, 0x87u8]
    let lt_exp_cap_i_acute_dot: [u8; 5] = [0x49u8, 0xCCu8, 0x81u8, 0xCCu8, 0x87u8]
    assert_str_eq(
        ucase.to_uppercase_locale(Slice.as_view(lt_i_acute_dot), ucase.CaseLocale.Lithuanian),
        Slice.as_view(lt_exp_cap_i_acute_dot),
    )
    // Non-initial Soft_Dotted + U+0307 inside a titlecased word keeps U+0307.
    let lt_ai_dot_acute: [u8; 6] = [0x61u8, 0x69u8, 0xCCu8, 0x87u8, 0xCCu8, 0x81u8]
    let lt_exp_Ai_dot_acute: [u8; 6] = [0x41u8, 0x69u8, 0xCCu8, 0x87u8, 0xCCu8, 0x81u8]
    assert_str_eq(
        ucase.to_titlecase_locale(Slice.as_view(lt_ai_dot_acute), ucase.CaseLocale.Lithuanian),
        Slice.as_view(lt_exp_Ai_dot_acute),
    )
}

fn verify_norm_conformance() -> u64 needs Alloc {
    // 1. Exhaustive QuickCheck digest across all 1,112,064 Unicode 16.0.0 scalars.
    var h = FNV_OFFSET
    var buf = Utf8Buf4.{ ..zeroed }
    var cp: u32 = 0u32
    loop {
        if cp > 0x10FFFFu32 {
            break
        }
        if (cp >= 0xD800u32) and (cp <= 0xDFFFu32) {
            cp = 0xE000u32
            continue
        }
        var mut_s = Slice.as_mut(inout buf.bytes)
        let n = utf8.encode_char(cp, inout mut_s)
        let view_s = Slice.sub(Slice.as_view(buf.bytes), 0usize, n)
        let q0 = qc_code(unorm.quick_check_nfd(view_s))
        let q1 = qc_code(unorm.quick_check_nfkd(view_s))
        let q2 = qc_code(unorm.quick_check_nfc(view_s))
        let q3 = qc_code(unorm.quick_check_nfkc(view_s))
        h = fnv_mix(h, q0 | (q1 << 2u64) | (q2 << 4u64) | (q3 << 6u64))
        cp = cp + 1u32
    }
    assert(h == 0xA25CACE4673C935Au64)

    // 2. QuickCheck Yes / No / Maybe multi-character sequences.
    assert(unorm.quick_check_nfc("hello") == unorm.QuickCheckResult.Yes)
    assert(unorm.quick_check_nfd("hello") == unorm.QuickCheckResult.Yes)
    let e_acute_nfd: [u8; 3] = [0x65u8, 0xCCu8, 0x81u8]
    assert(unorm.quick_check_nfc(Slice.as_view(e_acute_nfd)) == unorm.QuickCheckResult.Maybe)
    assert(unorm.quick_check_nfd(Slice.as_view(e_acute_nfd)) == unorm.QuickCheckResult.Yes)
    let bad_ccc: [u8; 5] = [0x61u8, 0xCCu8, 0x82u8, 0xCCu8, 0xA3u8]
    assert(unorm.quick_check_nfc(Slice.as_view(bad_ccc)) == unorm.QuickCheckResult.No)
    assert(unorm.quick_check_nfd(Slice.as_view(bad_ccc)) == unorm.QuickCheckResult.No)
    // Maybe followed by No must yield No.
    let maybe_then_no: [u8; 6] = [0x65u8, 0xCCu8, 0x81u8, 0xE2u8, 0x84u8, 0xABu8]
    assert(unorm.quick_check_nfc(Slice.as_view(maybe_then_no)) == unorm.QuickCheckResult.No)
    assert(unorm.quick_check_nfkc("ﬁ") == unorm.QuickCheckResult.No)
    assert(unorm.quick_check_nfc("ﬁ") == unorm.QuickCheckResult.Yes)
    // Hangul Jamo L + V (U+1100 + U+1161) and LV + T (U+AC00 + U+11A8) return Maybe.
    let hangul_lv: [u8; 6] = [0xE1u8, 0x84u8, 0x80u8, 0xE1u8, 0x85u8, 0xA1u8]
    let hangul_lvt: [u8; 6] = [0xEAu8, 0xB0u8, 0x80u8, 0xE1u8, 0x86u8, 0xA8u8]
    assert(unorm.quick_check_nfc(Slice.as_view(hangul_lv)) == unorm.QuickCheckResult.Maybe)
    assert(unorm.quick_check_nfkc(Slice.as_view(hangul_lv)) == unorm.QuickCheckResult.Maybe)
    assert(unorm.quick_check_nfc(Slice.as_view(hangul_lvt)) == unorm.QuickCheckResult.Maybe)
    assert(unorm.quick_check_nfkc(Slice.as_view(hangul_lvt)) == unorm.QuickCheckResult.Maybe)

    // 3. Unicode 16.0.0 Tulu-Tigalari combining starter U+113C2 + U+113C5.
    let tulu_seq: [u8; 8] = [
        0xF0u8, 0x91u8, 0x8Fu8, 0x82u8,
        0xF0u8, 0x91u8, 0x8Fu8, 0x85u8,
    ]
    let tulu_nfc_exp: [u8; 8] = [
        0xF0u8, 0x91u8, 0x8Fu8, 0x85u8,
        0xF0u8, 0x91u8, 0x8Fu8, 0x82u8,
    ]
    assert(unorm.quick_check_nfc(Slice.as_view(tulu_seq)) == unorm.QuickCheckResult.Maybe)
    assert(!unorm.is_nfc(Slice.as_view(tulu_seq)))
    let tulu_c = unorm.nfc(Slice.as_view(tulu_seq))
    assert(String.as_str(tulu_c) == Slice.as_view(tulu_nfc_exp))

    // 4. UAX #15 Section 12 Stream-Safe Text Process (30 ok, 31+ inserts U+034F).
    let acute: [u8; 2] = [0xCCu8, 0x81u8]
    let cgj: [u8; 2] = [0xCDu8, 0x8Fu8]
    var s30 = Vec.[u8].with_capacity(64usize)
    Vec.push(inout s30, 'a')
    for _ in 0usize..30usize {
        Vec.extend_from_slice(inout s30, Slice.as_view(acute))
    }
    assert(unorm.is_stream_safe(Vec.as_slice(s30)))
    let ss30 = unorm.stream_safe(Vec.as_slice(s30))
    assert(String.as_str(ss30) == Vec.as_slice(s30))

    // 31 combining marks -> inserts one U+034F after mark 30.
    var s31 = Vec.[u8].with_capacity(68usize)
    Vec.extend_from_slice(inout s31, Vec.as_slice(s30))
    Vec.extend_from_slice(inout s31, Slice.as_view(acute))
    assert(!unorm.is_stream_safe(Vec.as_slice(s31)))
    let ss31 = unorm.stream_safe(Vec.as_slice(s31))
    assert(unorm.is_stream_safe(String.as_str(ss31)))
    assert(String.len(ss31) == (Vec.len(s31) + 2usize))
    let ss31_v = String.as_str(ss31)
    assert((ss31_v[61usize] == cgj[0usize]) and (ss31_v[62usize] == cgj[1usize]))
    // Idempotence.
    let ss31_again = unorm.stream_safe(ss31_v)
    assert(String.as_str(ss31_again) == ss31_v)

    // 29 marks + U+0344 (decomposes to 2 non-starters U+0308 + U+0301 -> 31 > 30) inserts U+034F before U+0344.
    var s29_dial = Vec.[u8].with_capacity(64usize)
    Vec.push(inout s29_dial, 'a')
    for _ in 0usize..29usize {
        Vec.extend_from_slice(inout s29_dial, Slice.as_view(acute))
    }
    let u0344: [u8; 2] = [0xCDu8, 0x84u8]
    Vec.extend_from_slice(inout s29_dial, Slice.as_view(u0344))
    assert(!unorm.is_stream_safe(Vec.as_slice(s29_dial)))
    let ss29 = unorm.stream_safe(Vec.as_slice(s29_dial))
    assert(unorm.is_stream_safe(String.as_str(ss29)))
    let ss29_v = String.as_str(ss29)
    assert((ss29_v[59usize] == cgj[0usize]) and (ss29_v[60usize] == cgj[1usize]))

    // 5. Streaming starter-boundary flush across long mixed input (ASCII, combining, Hangul, compat).
    var big = Vec.[u8].with_capacity(4096usize)
    for _ in 0usize..64usize {
        Vec.extend_from_slice(inout big, "hello ")
        Vec.extend_from_slice(inout big, Slice.as_view(bad_ccc))
        Vec.extend_from_slice(inout big, " 한글 ﬁ² ")
    }
    let big_nfc = unorm.nfc(Vec.as_slice(big))
    let big_nfd = unorm.nfd(Vec.as_slice(big))
    let big_nfkc = unorm.nfkc(Vec.as_slice(big))
    let big_nfkd = unorm.nfkd(Vec.as_slice(big))
    assert(unorm.is_nfc(String.as_str(big_nfc)))
    assert(unorm.is_nfd(String.as_str(big_nfd)))
    assert(unorm.is_nfkc(String.as_str(big_nfkc)))
    assert(unorm.is_nfkd(String.as_str(big_nfkd)))
    // Round-trip NFD -> NFC equals direct NFC.
    let big_rt = unorm.nfc(String.as_str(big_nfd))
    assert(String.as_str(big_rt) == String.as_str(big_nfc))
    h
}

fn main() -> i32 needs Alloc {
    var gh: u64 = 0u64
    var gch: u64 = 0u64
    var qch: u64 = 0u64
    var ta = mem.TestingAllocator.with_capacity(4194304usize, 16384usize)
    with Alloc = ta {
        gh = verify_grapheme_conformance()
        gch = verify_regex_conformance()
        verify_case_conformance()
        qch = verify_norm_conformance()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |e| {
        match e {
            .OutOfMemory => assert(false),
            .InvalidSize => assert(false),
            .InvalidAlign => assert(false),
            .InvalidPointer => assert(false),
            .DoubleFree => assert(false),
            .SizeMismatch => assert(false),
            .AlignMismatch => assert(false),
            .TooLarge => assert(false),
            .OutOfBounds => assert(false),
            .LeakedMemory => assert(false),
        }
    })
    let gh_s = hex_u64(gh)
    let gch_s = hex_u64(gch)
    let qch_s = hex_u64(qch)
    let line1 = String.fmt("grapheme_digest={}", String.as_str(gh_s))
    let line2 = String.fmt("gc_digest={}", String.as_str(gch_s))
    let line3 = String.fmt("qc_digest={}", String.as_str(qch_s))
    io.println(String.as_str(line1))
    io.println(String.as_str(line2))
    io.println(String.as_str(line3))
    io.println("unicode16 regex conformance ok")
    0
}
)stria";

TEST(StdUnicodeRegexConformanceTest, BootstrapChecksAllFourModulesAcrossSevenTargets)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const std::vector<std::string> mods(std::begin(kConformanceModules), std::end(kConformanceModules));
    const std::vector<std::string> targets(std::begin(kSevenTargets), std::end(kSevenTargets));

    const auto outcome = StriaSelfHost::checkStdModuleMatrix(STRIA_BOOTSTRAP_BIN_PATH, stdDir, mods, targets);
    ASSERT_TRUE(outcome.missingModules.empty()) << outcome.missingModules.front();
    ASSERT_EQ(outcome.targets.size(), targets.size());
    for (const auto& t : outcome.targets) {
        SCOPED_TRACE(t.target);
        EXPECT_EQ(t.result.exitCode, 0) << "stdout:\n" << t.result.stdoutText << "\nstderr:\n" << t.result.stderrText;
        EXPECT_TRUE(t.result.stderrText.empty()) << t.result.stderrText;
        EXPECT_NE(t.result.stdoutText.find("\"ok\":true"), std::string::npos) << t.result.stdoutText;
        EXPECT_NE(t.result.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << t.result.stdoutText;
    }
}

TEST(StdUnicodeRegexConformanceTest, CombinedProgramRunsCleanlyUnderBootstrapC11AndPython16Oracle)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_unicode16_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedConformanceProgram));

    const auto cPath = guard.path() / "conformance.c";
    const ProcResult emitRes =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", mainPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto runs = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "conformance_cc", compilers);
    for (const auto& r : runs) {
        SCOPED_TRACE(r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, kExpectedStdout) << r.compiler;
    }

    // Cross-check all 1,114,112 General Category and QuickCheck digests dynamically against Python 3
    // unicodedata 16.0.0.
    constexpr std::string_view kPyOracle = R"py(
import sys, unicodedata
if unicodedata.unidata_version != "16.0.0":
    print("SKIP:" + unicodedata.unidata_version)
    sys.exit(0)
FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MASK64 = 0xFFFFFFFFFFFFFFFF
def fnv(h, b):
    return ((h ^ b) * FNV_PRIME) & MASK64
GC_ORDER = [
    "Lu","Ll","Lt","Lm","Lo","Mn","Mc","Me","Nd","Nl","No",
    "Pc","Pd","Ps","Pe","Pi","Pf","Po","Sm","Sc","Sk","So",
    "Zs","Zl","Zp","Cc","Cf","Cs","Co","Cn"
]
GC_ID = {n: i for i, n in enumerate(GC_ORDER)}
h_gc = FNV_OFFSET
for cp in range(0x110000):
    h_gc = fnv(h_gc, GC_ID[unicodedata.category(chr(cp))])
second_chars = set(range(0x1161, 0x1161 + 21)) | set(range(0x11A8, 0x11A7 + 28))
for cp in range(0x110000):
    d = unicodedata.decomposition(chr(cp))
    if not d or d.startswith("<"):
        continue
    parts = [int(x, 16) for x in d.split()]
    if len(parts) == 2 and unicodedata.normalize("NFC", chr(parts[0]) + chr(parts[1])) == chr(cp):
        second_chars.add(parts[1])
h_qc = FNV_OFFSET
for cp in range(0x110000):
    if 0xD800 <= cp <= 0xDFFF:
        continue
    c = chr(cp)
    q0 = 0 if unicodedata.normalize("NFD", c) == c else 1
    q1 = 0 if unicodedata.normalize("NFKD", c) == c else 1
    f0 = ord(unicodedata.normalize("NFD", c)[0])
    mb = (cp in second_chars) or (f0 in second_chars)
    q2 = 1 if unicodedata.normalize("NFC", c) != c else (2 if mb else 0)
    q3 = 1 if unicodedata.normalize("NFKC", c) != c else (2 if mb else 0)
    h_qc = fnv(h_qc, q0 | (q1 << 2) | (q2 << 4) | (q3 << 6))
print(f"gc_digest={h_gc:016X}\nqc_digest={h_qc:016X}")
)py";
    if (StriaTest::hasExecutableInPath("python3")) {
        const ProcResult pyRes = runCommand({"python3", "-I", "-c", std::string(kPyOracle)});
        ASSERT_EQ(pyRes.exitCode, 0) << pyRes.stderrText;
        EXPECT_TRUE(pyRes.stderrText.empty()) << pyRes.stderrText;
        if (pyRes.stdoutText.rfind("SKIP:", 0) != 0) {
            EXPECT_EQ(pyRes.stdoutText, "gc_digest=2F09AAEE28C9EB71\nqc_digest=A25CACE4673C935A\n");
        }
    }
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(StdUnicodeRegexConformanceTest, SelfHostChecksSevenTargetsAndRunsC11AndNativeElf64)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const std::string stdDirStrVal = stdDirStr();
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const auto dir = StriaTest::makeUniqueTempDir("stria_unicode16_selfhost");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const std::vector<std::string> mods(std::begin(kConformanceModules), std::end(kConformanceModules));
    const std::vector<std::string> targets(std::begin(kSevenTargets), std::end(kSevenTargets));
    const auto outcome = StriaSelfHost::checkStdModuleMatrix(selfHost->native.string(), stdDir, mods, targets);
    ASSERT_TRUE(outcome.missingModules.empty()) << outcome.missingModules.front();
    ASSERT_EQ(outcome.targets.size(), targets.size());
    for (const auto& t : outcome.targets) {
        SCOPED_TRACE("selfhost @ " + t.target);
        EXPECT_EQ(t.result.exitCode, 0) << "stdout:\n" << t.result.stdoutText << "\nstderr:\n" << t.result.stderrText;
        EXPECT_TRUE(t.result.stderrText.empty()) << t.result.stderrText;
        EXPECT_NE(t.result.stdoutText.find("\"ok\":true"), std::string::npos) << t.result.stdoutText;
        EXPECT_NE(t.result.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << t.result.stdoutText;
    }

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedConformanceProgram));
    const auto shCPath = guard.path() / "selfhost_conformance.c";
    const auto shCBin = guard.path() / "selfhost_conformance_c11";
    const auto nativeBin = guard.path() / "selfhost_conformance_native";

    ProcResult shEmit;
    bool shBuilt = false;
    std::string buildErr;
    ProcResult shCRun;
    ProcResult buildNative;
    ProcResult runNative;

    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                shEmit = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "emit-c", mainPath.string(), "-o", shCPath.string()},
                    {{"STRIA_STD_DIR", stdDirStrVal}});
                if (shEmit.exitCode == 0) {
                    shBuilt = StriaSelfHost::buildStandaloneProgram(shCPath, compilers[0], shCBin, buildErr);
                    if (shBuilt) {
                        shCRun = runCommand({shCBin.string()});
                    }
                }
            } else {
                buildNative = StriaTest::runCommandWithEnv({selfHost->native.string(), "build-native", "--no-cache",
                                                            mainPath.string(), "-o", nativeBin.string()},
                                                           {{"STRIA_STD_DIR", stdDirStrVal}, {"PATH", ""}});
                if (buildNative.exitCode == 0) {
                    runNative = runCommand({nativeBin.string()});
                }
            }
        },
        2U);

    ASSERT_EQ(shEmit.exitCode, 0) << shEmit.stderrText;
    EXPECT_TRUE(shEmit.stderrText.empty()) << shEmit.stderrText;
    ASSERT_TRUE(shBuilt) << buildErr;
    ASSERT_EQ(shCRun.exitCode, 0) << shCRun.stderrText;
    EXPECT_TRUE(shCRun.stderrText.empty()) << shCRun.stderrText;
    EXPECT_EQ(shCRun.stdoutText, kExpectedStdout);

    ASSERT_EQ(buildNative.exitCode, 0) << "stdout:\n"
                                       << buildNative.stdoutText << "\nstderr:\n"
                                       << buildNative.stderrText;
    EXPECT_TRUE(buildNative.stderrText.empty()) << buildNative.stderrText;
    ASSERT_EQ(runNative.exitCode, 0) << runNative.stderrText;
    EXPECT_TRUE(runNative.stderrText.empty()) << runNative.stderrText;
    EXPECT_EQ(runNative.stdoutText, kExpectedStdout);
}
#endif

} // namespace StdUnicodeRegexConformanceDetail
