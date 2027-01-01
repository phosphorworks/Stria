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

namespace StdSpecJsonSemverPercentUtf16Detail {

using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string stdDirStr()
{
    return (std::filesystem::path(STRIA_SOURCE_DIR) / "std").string();
}

constexpr const char* kSpecModules[] = {
    "json/doc.stria",        "json/parse.stria",       "json/patch.stria", "json.stria",
    "encoding/semver.stria", "encoding/percent.stria", "text/utf16.stria", "unicode/grapheme.stria",
};

constexpr const char* kSevenTargets[] = {
    "x86_64-linux-gnu", "aarch64-linux-gnu",  "x86_64-freebsd", "aarch64-macos",
    "x86_64-macos",     "x86_64-windows-gnu", "wasm32-wasi",
};

constexpr std::string_view kCombinedProgram = R"stria(
module main

import std/encoding/percent as percent
import std/encoding/semver as semver
import std/json as json
import std/mem as mem
import std/text/utf16 as utf16
import std/traits as traits
import std/unicode/grapheme as grapheme

fn verify_json_spec() needs Alloc {
    // 1. Duplicate-key policy (LastWins, FirstWins, Reject) on small and hash-indexed objects.
    let dup_src: Str = "{\"a\":1,\"b\":2,\"a\":3}"
    let d_last = json.parse_with_options(dup_src, json.ParseOptions.default()) catch |_| {
        assert(false)
        json.new_doc()
    }
    assert(match json.JsonDoc.get_i64(in d_last, json.JsonDoc.root(in d_last), "a") { .Some(v) => v == 3i64, .None => false })

    let opts_first = json.ParseOptions.{ max_depth: 64usize, dup_key_policy: json.DupKeyPolicy.FirstWins }
    let d_first = json.parse_with_options(dup_src, opts_first) catch |_| {
        assert(false)
        json.new_doc()
    }
    assert(match json.JsonDoc.get_i64(in d_first, json.JsonDoc.root(in d_first), "a") { .Some(v) => v == 1i64, .None => false })

    let opts_reject = json.ParseOptions.{ max_depth: 64usize, dup_key_policy: json.DupKeyPolicy.Reject }
    var saw_dup_err = false
    let _ = json.parse_with_options(dup_src, opts_reject) catch |e| {
        saw_dup_err = json.JsonError.eq(in e, in json.JsonError.DuplicateKey)
        json.new_doc()
    }
    assert(saw_dup_err)
    let je_dbg = traits.to_debug_string(in json.JsonError.DuplicateKey)
    let je_disp = traits.to_display_string(in json.JsonError.DuplicateKey)
    assert(String.as_str(je_dbg) == "JsonError.DuplicateKey")
    assert(String.len(je_disp) > 0usize)

    // Escaped-key duplicates ("a\u0062" and "ab") trigger DupKeyPolicy identically.
    let esc_dup: Str = "{\"a\\u0062\":1,\"ab\":2}"
    let d_esc_first = json.parse_with_options(esc_dup, opts_first) catch |_| {
        assert(false)
        json.new_doc()
    }
    assert(match json.JsonDoc.get_i64(in d_esc_first, json.JsonDoc.root(in d_esc_first), "ab") { .Some(v) => v == 1i64, .None => false })
    var saw_esc_dup = false
    let _ = json.parse_with_options(esc_dup, opts_reject) catch |e| {
        saw_esc_dup = json.JsonError.eq(in e, in json.JsonError.DuplicateKey)
        json.new_doc()
    }
    assert(saw_esc_dup)

    // Nested duplicate key rejection across large object (> 16 keys).
    var big = String.with_capacity(512usize)
    String.push_str(inout big, "{")
    for i in 0usize..20usize {
        if i > 0usize {
            String.push_str(inout big, ",")
        }
        let kv = String.fmt("\"k{}\":{}", i, i)
        String.push_str(inout big, String.as_str(kv))
    }
    String.push_str(inout big, ",\"k1\":77}")
    let d_big_first = json.parse_with_options(String.as_str(big), opts_first) catch |_| {
        assert(false)
        json.new_doc()
    }
    assert(match json.JsonDoc.get_i64(in d_big_first, json.JsonDoc.root(in d_big_first), "k1") { .Some(v) => v == 1i64, .None => false })
    var saw_big_dup = false
    let _ = json.parse_with_options(String.as_str(big), opts_reject) catch |e| {
        saw_big_dup = json.JsonError.eq(in e, in json.JsonError.DuplicateKey)
        json.new_doc()
    }
    assert(saw_big_dup)

    // 2. JSON Pointer mutators (pointer_set and pointer_remove) and PointerError traits.
    var pdoc = json.parse("{\"arr\":[10,20],\"obj\":{\"k\":\"old\"}}") catch |_| {
        assert(false)
        json.new_doc()
    }
    let proot = json.JsonDoc.root(in pdoc)
    let n30 = json.JsonDoc.add_i64(inout pdoc, 30i64)
    json.pointer_set(inout pdoc, proot, "/arr/-", n30) catch |_| { assert(false) }
    let n25 = json.JsonDoc.add_i64(inout pdoc, 25i64)
    json.pointer_set(inout pdoc, proot, "/arr/1", n25) catch |_| { assert(false) }
    let s_new = json.JsonDoc.add_string(inout pdoc, "new")
    json.pointer_set(inout pdoc, proot, "/obj/k", s_new) catch |_| { assert(false) }
    let s_added = json.JsonDoc.add_string(inout pdoc, "added")
    json.pointer_set(inout pdoc, proot, "/obj/a~1b", s_added) catch |_| { assert(false) }
    let removed = json.pointer_remove(inout pdoc, proot, "/arr/0") catch |_| {
        assert(false)
        json.JSON_NONE
    }
    assert(match json.JsonDoc.as_i64(in pdoc, removed) { .Some(v) => v == 10i64, .None => false })
    let expected_ptr = json.parse("{\"arr\":[25,30],\"obj\":{\"k\":\"new\",\"a/b\":\"added\"}}") catch |_| {
        assert(false)
        json.new_doc()
    }
    assert(json.doc_equals(in pdoc, proot, in expected_ptr, json.JsonDoc.root(in expected_ptr)))
    let pe_dbg = traits.to_debug_string(in json.PointerError.CannotRemoveRoot)
    let pe_disp = traits.to_display_string(in json.PointerError.TargetNotFound)
    assert(String.as_str(pe_dbg) == "PointerError.CannotRemoveRoot")
    assert(String.len(pe_disp) > 0usize)

    // Invalid val, non-root empty pointer, self-cycle cloning, and container non-aliasing.
    var saw_bad_val = false
    let _ = (json.pointer_set(inout pdoc, proot, "/arr/0", json.JSON_NONE) catch |e| {
        saw_bad_val = json.PointerError.eq(in e, in json.PointerError.TargetNotFound)
    })
    assert(saw_bad_val)
    let sub_arr = match json.JsonDoc.object_get(in pdoc, proot, "arr") {
        .Some(id) => id,
        .None => {
            assert(false)
            json.JSON_NONE
        }
    }
    var saw_subroot = false
    let _ = (json.pointer_set(inout pdoc, sub_arr, "", n30) catch |e| {
        saw_subroot = json.PointerError.eq(in e, in json.PointerError.CannotReplaceSubtreeRoot)
    })
    assert(saw_subroot)
    json.pointer_set(inout pdoc, proot, "/self", proot) catch |_| { assert(false) }
    assert(match json.JsonDoc.object_get(in pdoc, proot, "self") { .Some(id) => id != proot, .None => false })
    json.pointer_set(inout pdoc, proot, "/arr_copy", sub_arr) catch |_| { assert(false) }
    let n77 = json.JsonDoc.add_i64(inout pdoc, 77i64)
    json.pointer_set(inout pdoc, proot, "/arr_copy/0", n77) catch |_| { assert(false) }
    assert(match json.JsonDoc.array_get(in pdoc, sub_arr, 0usize) { .Some(id) => match json.JsonDoc.as_i64(in pdoc, id) { .Some(v) => v == 25i64, .None => false }, .None => false })

    // 3. RFC 6902 JSON Patch operations and atomic rollback.
    let patched_s = json.apply_patch_str(
        "{\"a\":1,\"arr\":[\"x\",\"y\"],\"obj\":{\"p\":10,\"q\":20}}",
        "[{\"op\":\"test\",\"path\":\"/a\",\"value\":1.0},{\"op\":\"add\",\"path\":\"/arr/1\",\"value\":\"m\"},{\"op\":\"add\",\"path\":\"/arr/-\",\"value\":\"z\"},{\"op\":\"replace\",\"path\":\"/a\",\"value\":2},{\"op\":\"move\",\"from\":\"/obj/p\",\"path\":\"/moved\"},{\"op\":\"copy\",\"from\":\"/obj\",\"path\":\"/dup\"},{\"op\":\"remove\",\"path\":\"/obj/q\"}]",
    ) catch |_| {
        assert(false)
        String.new()
    }
    let patched_doc = json.parse(String.as_str(patched_s)) catch |_| {
        assert(false)
        json.new_doc()
    }
    let patched_exp = json.parse("{\"a\":2,\"arr\":[\"x\",\"m\",\"y\",\"z\"],\"obj\":{},\"moved\":10,\"dup\":{\"q\":20}}") catch |_| {
        assert(false)
        json.new_doc()
    }
    assert(json.doc_equals(in patched_doc, json.JsonDoc.root(in patched_doc), in patched_exp, json.JsonDoc.root(in patched_exp)))

    // Atomic failure leaves target document untouched.
    var atomic_doc = json.parse("{\"v\":1}") catch |_| {
        assert(false)
        json.new_doc()
    }
    let atomic_orig = json.parse("{\"v\":1}") catch |_| {
        assert(false)
        json.new_doc()
    }
    let fail_patch = json.parse("[{\"op\":\"replace\",\"path\":\"/v\",\"value\":2},{\"op\":\"test\",\"path\":\"/v\",\"value\":999}]") catch |_| {
        assert(false)
        json.new_doc()
    }
    var saw_test_fail = false
    let atomic_root = json.JsonDoc.root(in atomic_doc)
    let fail_patch_root = json.JsonDoc.root(in fail_patch)
    let _ = json.apply_patch(inout atomic_doc, atomic_root, in fail_patch, fail_patch_root) catch |e| {
        saw_test_fail = json.PatchError.eq(in e, in json.PatchError.TestFailed)
        json.JSON_NONE
    }
    assert(saw_test_fail)
    assert(json.doc_equals(in atomic_doc, json.JsonDoc.root(in atomic_doc), in atomic_orig, json.JsonDoc.root(in atomic_orig)))

    var saw_child_move = false
    let _ = json.apply_patch_str("{\"a\":{\"b\":1}}", "[{\"op\":\"move\",\"from\":\"/a\",\"path\":\"/a/b\"}]") catch |e| {
        saw_child_move = json.PatchError.eq(in e, in json.PatchError.CannotMoveIntoChild)
        String.new()
    }
    assert(saw_child_move)

    var saw_lead0 = false
    let _ = json.apply_patch_str("[1,2]", "[{\"op\":\"add\",\"path\":\"/01\",\"value\":3}]") catch |e| {
        saw_lead0 = json.PatchError.eq(in e, in json.PatchError.InvalidPointer)
        String.new()
    }
    assert(saw_lead0)
}

fn verify_semver_spec() needs Alloc {
    let r_or = semver.Req.parse("^1.2 || ^2.0") catch |_| {
        assert(false)
        semver.Req.any()
    }
    let v12 = semver.Version.parse("1.2.5") catch |_| {
        assert(false)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    let v21 = semver.Version.parse("2.1.0") catch |_| {
        assert(false)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    let v30 = semver.Version.parse("3.0.0") catch |_| {
        assert(false)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    assert(semver.Req.matches(in r_or, in v12))
    assert(semver.Req.matches(in r_or, in v21))
    assert(!semver.Req.matches(in r_or, in v30))

    let r_hy_full = semver.Req.parse("1.0.0 - 2.0.0") catch |_| {
        assert(false)
        semver.Req.any()
    }
    let v200 = semver.Version.parse("2.0.0") catch |_| {
        assert(false)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    let v201 = semver.Version.parse("2.0.1") catch |_| {
        assert(false)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    assert(semver.Req.matches(in r_hy_full, in v200))
    assert(!semver.Req.matches(in r_hy_full, in v201))

    let r_hy_part = semver.Req.parse("1.2 - 2.3") catch |_| {
        assert(false)
        semver.Req.any()
    }
    let v239 = semver.Version.parse("2.3.9") catch |_| {
        assert(false)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    let v240 = semver.Version.parse("2.4.0") catch |_| {
        assert(false)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    assert(semver.Req.matches(in r_hy_part, in v239))
    assert(!semver.Req.matches(in r_hy_part, in v240))

    let r_hy_maj = semver.Req.parse("1 - 2") catch |_| {
        assert(false)
        semver.Req.any()
    }
    let v299 = semver.Version.parse("2.9.9") catch |_| {
        assert(false)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    assert(semver.Req.matches(in r_hy_maj, in v299))
    assert(!semver.Req.matches(in r_hy_maj, in v30))

    // Partial hyphen upper bounds block prereleases of the next component and handle u64.MAX.
    let r_hy_guard = semver.Req.parse("1.2 - 2.3, >=2.4.0-alpha.0") catch |_| {
        assert(false)
        semver.Req.any()
    }
    let v240_a1 = semver.Version.parse("2.4.0-alpha.1") catch |_| {
        assert(false)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    assert(!semver.Req.matches(in r_hy_guard, in v240_a1))
    let r_hy_umax = semver.Req.parse("1 - 18446744073709551615") catch |_| {
        assert(false)
        semver.Req.any()
    }
    let v_umax_hi = semver.Version.new(18446744073709551615u64, 9u64, 9u64)
    assert(semver.Req.matches(in r_hy_umax, in v_umax_hi))

    let v_pre = semver.Version.parse("1.2.3-rc.1+sha.42") catch |_| {
        assert(false)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    let v_maj = semver.Version.bump_major(in v_pre) catch |_| {
        assert(false)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    let v_min = semver.Version.bump_minor(in v_pre) catch |_| {
        assert(false)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    let v_pat = semver.Version.bump_patch(in v_pre) catch |_| {
        assert(false)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    let s_maj = semver.Version.format(in v_maj)
    let s_min = semver.Version.format(in v_min)
    let s_pat = semver.Version.format(in v_pat)
    assert(String.as_str(s_maj) == "2.0.0")
    assert(String.as_str(s_min) == "1.3.0")
    assert(String.as_str(s_pat) == "1.2.4")

    let v_max = semver.Version.new(18446744073709551615u64, 18446744073709551615u64, 18446744073709551615u64)
    var saw_ovf_maj = false
    let _ = semver.Version.bump_major(in v_max) catch |e| {
        saw_ovf_maj = semver.SemverError.eq(in e, in semver.SemverError.Overflow)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    var saw_ovf_min = false
    let _ = semver.Version.bump_minor(in v_max) catch |e| {
        saw_ovf_min = semver.SemverError.eq(in e, in semver.SemverError.Overflow)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    var saw_ovf_pat = false
    let _ = semver.Version.bump_patch(in v_max) catch |e| {
        saw_ovf_pat = semver.SemverError.eq(in e, in semver.SemverError.Overflow)
        semver.Version.new(0u64, 0u64, 0u64)
    }
    assert(saw_ovf_maj and saw_ovf_min and saw_ovf_pat)

    let r_clone = semver.Req.clone(in r_or)
    assert(semver.Req.eq(in r_or, in r_clone))
    let r_disp = traits.to_display_string(in r_or)
    let r_dbg = traits.to_debug_string(in r_or)
    assert(String.as_str(r_disp) == "^1.2 || ^2.0")
    assert(String.as_str(r_dbg) == "Req(^1.2 || ^2.0)")
}

fn verify_percent_spec() needs Alloc {
    let p_enc = percent.encode_str_with_set("/user:pass@host/!$&'()*+,;= ?#{}", percent.AsciiSet.path())
    assert(String.as_str(p_enc) == "/user:pass@host/!$&'()*+,;=%20%3F%23%7B%7D")

    let u_enc = percent.encode_str_with_set("a:b@c/d", percent.AsciiSet.from_preset(percent.EncodeSet.Userinfo))
    assert(String.as_str(u_enc) == "a%3Ab%40c%2Fd")

    let c_enc = percent.encode_str_with_set("a+b&c=1%", percent.AsciiSet.component())
    assert(String.as_str(c_enc) == "a%2Bb%26c%3D1%25")

    let f_enc = percent.encode_str_with_set("A0*-._!~()", percent.AsciiSet.form_urlencoded())
    assert(String.as_str(f_enc) == "A0*-._%21%7E%28%29")

    let custom = percent.AsciiSet.remove(percent.AsciiSet.add(percent.AsciiSet.empty(), 'X'), 'Y')
    let custom_out = percent.encode_with_set("XY ", custom)
    assert(String.as_str(custom_out) == "%58Y ")

    let qraw = percent.decode_query_bytes("hi+there=%80%FF") catch |_| {
        assert(false)
        Vec.[u8].new()
    }
    assert(Vec.len(qraw) == 11usize)
    assert((qraw[2usize] == ' ') and (qraw[9usize] == 0x80u8) and (qraw[10usize] == 0xFFu8))
    assert(percent.PercentError.eq(in percent.PercentError.InvalidHex, in percent.PercentError.InvalidHex))
    let perr_disp = traits.to_display_string(in percent.PercentError.InvalidHex)
    let perr_dbg = traits.to_debug_string(in percent.PercentError.TruncatedEscape)
    assert(String.len(perr_disp) > 0usize)
    assert(String.as_str(perr_dbg) == "PercentError.TruncatedEscape")
}

fn verify_utf16_and_grapheme_spec() needs Alloc {
    let sample: [u8; 10] = [0x41u8, 0xC3u8, 0xA9u8, 0xE2u8, 0x82u8, 0xACu8, 0xF0u8, 0x9Fu8, 0x98u8, 0x80u8]
    let be = utf16.encode_be_bytes(Slice.as_view(sample))
    let be_rt = utf16.decode_be_bytes(Vec.as_slice(be)) catch |_| {
        assert(false)
        String.new()
    }
    assert(String.as_str(be_rt) == Slice.as_view(sample))

    let le_bom = utf16.encode_le_bytes_with_bom(Slice.as_view(sample))
    let be_bom = utf16.encode_be_bytes_with_bom(Slice.as_view(sample))
    assert(match utf16.detect_bom(Vec.as_slice(le_bom)) { .Some(o) => utf16.ByteOrder.eq(in o, in utf16.ByteOrder.LittleEndian), .None => false })
    assert(match utf16.detect_bom(Vec.as_slice(be_bom)) { .Some(o) => utf16.ByteOrder.eq(in o, in utf16.ByteOrder.BigEndian), .None => false })
    let dec_le = utf16.decode_bytes_bom(Vec.as_slice(le_bom), utf16.ByteOrder.BigEndian) catch |_| {
        assert(false)
        String.new()
    }
    let dec_be = utf16.decode_bytes_bom(Vec.as_slice(be_bom), utf16.ByteOrder.LittleEndian) catch |_| {
        assert(false)
        String.new()
    }
    let dec_def = utf16.decode_bytes_bom(Vec.as_slice(be), utf16.ByteOrder.BigEndian) catch |_| {
        assert(false)
        String.new()
    }
    assert(String.as_str(dec_le) == Slice.as_view(sample))
    assert(String.as_str(dec_be) == Slice.as_view(sample))
    assert(String.as_str(dec_def) == Slice.as_view(sample))

    // Leading BOM strips only the first U+FEFF and preserves any interior U+FEFF code unit.
    let double_bom_le: [u8; 4] = [0xFFu8, 0xFEu8, 0xFFu8, 0xFEu8]
    let dec_inner_feff = utf16.decode_bytes_bom(Slice.as_view(double_bom_le), utf16.ByteOrder.BigEndian) catch |_| {
        assert(false)
        String.new()
    }
    let utf8_feff: [u8; 3] = [0xEFu8, 0xBBu8, 0xBFu8]
    assert(String.as_str(dec_inner_feff) == Slice.as_view(utf8_feff))

    // Lossy UTF-16BE and UTF-16LE byte decoding edge cases under TestingAllocator.
    let fffd: [u8; 3] = [0xEFu8, 0xBFu8, 0xBDu8]
    let fffd2: [u8; 6] = [0xEFu8, 0xBFu8, 0xBDu8, 0xEFu8, 0xBFu8, 0xBDu8]
    let single_b: [u8; 1] = [0x41u8]
    let empty_le = utf16.decode_le_bytes_lossy(Slice.sub(Slice.as_view(single_b), 0usize, 0usize))
    let empty_be = utf16.decode_be_bytes_lossy(Slice.sub(Slice.as_view(single_b), 0usize, 0usize))
    assert(String.is_empty(empty_le) and String.is_empty(empty_be))

    let one_le = utf16.decode_le_bytes_lossy(Slice.as_view(single_b))
    let one_be = utf16.decode_be_bytes_lossy(Slice.as_view(single_b))
    assert((String.as_str(one_le) == Slice.as_view(fffd)) and (String.as_str(one_be) == Slice.as_view(fffd)))

    let le_all = utf16.encode_le_bytes(Slice.as_view(sample))
    let lossy_le_ok = utf16.decode_le_bytes_lossy(Vec.as_slice(le_all))
    let lossy_be_ok = utf16.decode_be_bytes_lossy(Vec.as_slice(be))
    assert(String.as_str(lossy_le_ok) == Slice.as_view(sample))
    assert(String.as_str(lossy_be_ok) == Slice.as_view(sample))

    let ascii_le: [u8; 4] = [0x48u8, 0x00u8, 0x69u8, 0x00u8]
    let ascii_be: [u8; 4] = [0x00u8, 0x48u8, 0x00u8, 0x69u8]
    let d_ascii_le = utf16.decode_le_bytes_lossy(Slice.as_view(ascii_le))
    let d_ascii_be = utf16.decode_be_bytes_lossy(Slice.as_view(ascii_be))
    assert((String.as_str(d_ascii_le) == "Hi") and (String.as_str(d_ascii_be) == "Hi"))

    // Lone high surrogate at end and before BMP.
    let hi_end_le: [u8; 2] = [0x3Du8, 0xD8u8]
    let hi_end_be: [u8; 2] = [0xD8u8, 0x3Du8]
    let d_hi_end_le = utf16.decode_le_bytes_lossy(Slice.as_view(hi_end_le))
    let d_hi_end_be = utf16.decode_be_bytes_lossy(Slice.as_view(hi_end_be))
    assert((String.as_str(d_hi_end_le) == Slice.as_view(fffd)) and (String.as_str(d_hi_end_be) == Slice.as_view(fffd)))

    let hi_bmp_le: [u8; 4] = [0x3Du8, 0xD8u8, 0x41u8, 0x00u8]
    let hi_bmp_be: [u8; 4] = [0xD8u8, 0x3Du8, 0x00u8, 0x41u8]
    let fffd_a: [u8; 4] = [0xEFu8, 0xBFu8, 0xBDu8, 0x41u8]
    let d_hi_bmp_le = utf16.decode_le_bytes_lossy(Slice.as_view(hi_bmp_le))
    let d_hi_bmp_be = utf16.decode_be_bytes_lossy(Slice.as_view(hi_bmp_be))
    assert((String.as_str(d_hi_bmp_le) == Slice.as_view(fffd_a)) and (String.as_str(d_hi_bmp_be) == Slice.as_view(fffd_a)))

    // Lone high surrogate followed by a valid surrogate pair preserves the valid pair.
    let hi_pair_le: [u8; 6] = [0x3Du8, 0xD8u8, 0x3Du8, 0xD8u8, 0x00u8, 0xDEu8]
    let hi_pair_be: [u8; 6] = [0xD8u8, 0x3Du8, 0xD8u8, 0x3Du8, 0xDEu8, 0x00u8]
    let fffd_emoji: [u8; 7] = [0xEFu8, 0xBFu8, 0xBDu8, 0xF0u8, 0x9Fu8, 0x98u8, 0x80u8]
    let d_hi_pair_le = utf16.decode_le_bytes_lossy(Slice.as_view(hi_pair_le))
    let d_hi_pair_be = utf16.decode_be_bytes_lossy(Slice.as_view(hi_pair_be))
    assert((String.as_str(d_hi_pair_le) == Slice.as_view(fffd_emoji)) and (String.as_str(d_hi_pair_be) == Slice.as_view(fffd_emoji)))

    // Lone low surrogate and reversed surrogate pair.
    let lo_le: [u8; 2] = [0x00u8, 0xDCu8]
    let lo_be: [u8; 2] = [0xDCu8, 0x00u8]
    let d_lo_le = utf16.decode_le_bytes_lossy(Slice.as_view(lo_le))
    let d_lo_be = utf16.decode_be_bytes_lossy(Slice.as_view(lo_be))
    assert((String.as_str(d_lo_le) == Slice.as_view(fffd)) and (String.as_str(d_lo_be) == Slice.as_view(fffd)))

    let rev_le: [u8; 4] = [0x00u8, 0xDEu8, 0x3Du8, 0xD8u8]
    let rev_be: [u8; 4] = [0xDEu8, 0x00u8, 0xD8u8, 0x3Du8]
    let d_rev_le = utf16.decode_le_bytes_lossy(Slice.as_view(rev_le))
    let d_rev_be = utf16.decode_be_bytes_lossy(Slice.as_view(rev_be))
    assert((String.as_str(d_rev_le) == Slice.as_view(fffd2)) and (String.as_str(d_rev_be) == Slice.as_view(fffd2)))

    // Trailing odd byte after BMP and after lone high surrogate.
    let odd_a_le: [u8; 3] = [0x41u8, 0x00u8, 0xFFu8]
    let odd_a_be: [u8; 3] = [0x00u8, 0x41u8, 0xFFu8]
    let a_fffd: [u8; 4] = [0x41u8, 0xEFu8, 0xBFu8, 0xBDu8]
    let d_odd_a_le = utf16.decode_le_bytes_lossy(Slice.as_view(odd_a_le))
    let d_odd_a_be = utf16.decode_be_bytes_lossy(Slice.as_view(odd_a_be))
    assert((String.as_str(d_odd_a_le) == Slice.as_view(a_fffd)) and (String.as_str(d_odd_a_be) == Slice.as_view(a_fffd)))

    let odd_hi_le: [u8; 3] = [0x3Du8, 0xD8u8, 0xDEu8]
    let odd_hi_be: [u8; 3] = [0xD8u8, 0x3Du8, 0xDEu8]
    let d_odd_hi_le = utf16.decode_le_bytes_lossy(Slice.as_view(odd_hi_le))
    let d_odd_hi_be = utf16.decode_be_bytes_lossy(Slice.as_view(odd_hi_be))
    assert((String.as_str(d_odd_hi_le) == Slice.as_view(fffd2)) and (String.as_str(d_odd_hi_be) == Slice.as_view(fffd2)))

    // UAX #29 GB9c Indic Conjunct Break checks.
    let deva_kssa: [u8; 9] = [0xE0u8, 0xA4u8, 0x95u8, 0xE0u8, 0xA5u8, 0x8Du8, 0xE0u8, 0xA4u8, 0xB7u8]
    let deva_nukta_virama: [u8; 12] = [
        0xE0u8, 0xA4u8, 0x95u8,
        0xE0u8, 0xA4u8, 0xBCu8,
        0xE0u8, 0xA5u8, 0x8Du8,
        0xE0u8, 0xA4u8, 0xB7u8,
    ]
    let deva_no_linker: [u8; 6] = [0xE0u8, 0xA4u8, 0x95u8, 0xE0u8, 0xA4u8, 0xB7u8]
    let deva_zwnj: [u8; 12] = [
        0xE0u8, 0xA4u8, 0x95u8,
        0xE0u8, 0xA5u8, 0x8Du8,
        0xE2u8, 0x80u8, 0x8Cu8,
        0xE0u8, 0xA4u8, 0xB7u8,
    ]
    let deva_zwnj_before_linker: [u8; 12] = [
        0xE0u8, 0xA4u8, 0x95u8,
        0xE2u8, 0x80u8, 0x8Cu8,
        0xE0u8, 0xA5u8, 0x8Du8,
        0xE0u8, 0xA4u8, 0xB7u8,
    ]
    let malayalam_conj: [u8; 9] = [0xE0u8, 0xB4u8, 0x95u8, 0xE0u8, 0xB5u8, 0x8Du8, 0xE0u8, 0xB4u8, 0xB7u8]
    assert(grapheme.count_graphemes(Slice.as_view(deva_kssa)) == 1usize)
    assert(grapheme.count_graphemes(Slice.as_view(deva_nukta_virama)) == 1usize)
    assert(grapheme.count_graphemes(Slice.as_view(deva_no_linker)) == 2usize)
    assert(grapheme.count_graphemes(Slice.as_view(deva_zwnj)) == 2usize)
    assert(grapheme.count_graphemes(Slice.as_view(deva_zwnj_before_linker)) == 2usize)
    assert(grapheme.count_graphemes(Slice.as_view(malayalam_conj)) == 1usize)
}

fn verify_patch_copy_bomb() needs Alloc {
    var bomb = String.with_capacity(1200usize)
    String.push_str(inout bomb, "[")
    for i in 0usize..25usize {
        if i > 0usize {
            String.push_str(inout bomb, ",")
        }
        String.push_str(inout bomb, "{\"op\":\"copy\",\"from\":\"/v\",\"path\":\"/v/-\"}")
    }
    String.push_str(inout bomb, "]")
    var saw_limit = false
    let _ = json.apply_patch_str("{\"v\":[1]}", String.as_str(bomb)) catch |e| {
        saw_limit = json.PatchError.eq(in e, in json.PatchError.LimitExceeded)
        String.new()
    }
    assert(saw_limit)
}

fn main() -> i32 needs Alloc {
    var ta = mem.TestingAllocator.with_capacity(1048576usize, 8192usize)
    with Alloc = ta {
        verify_json_spec()
        verify_semver_spec()
        verify_percent_spec()
        verify_utf16_and_grapheme_spec()
    }
    let st = mem.TestingAllocator.stats(in ta)
    assert((st.alloc_count > 0usize) and (st.free_count == st.alloc_count))
    assert((st.live_allocs == 0usize) and (st.live_bytes == 0usize))
    assert(mem.TestingAllocator.double_free_count(in ta) == 0usize)
    assert(mem.TestingAllocator.invalid_free_count(in ta) == 0usize)
    let _ = (mem.TestingAllocator.check_leaks(in ta) catch |_| {
        assert(false)
    })
    verify_patch_copy_bomb()
    io.println("spec json semver percent utf16 ok")
    0
}
)stria";

TEST(StdSpecJsonSemverPercentUtf16Test, InlineTestsPassForJsonPatch)
{
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", selfHost->stdDir.string());
    const auto& stdDir = selfHost->stdDir;
#else
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
#endif

    const std::string modFilter = "std/json/patch::";
#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
    const ProcResult res =
        StriaSelfHost::runStdModuleInlineTests(selfHost->native, stdDir / "json/patch.stria", modFilter);
#else
    const ProcResult res = runCommand({
        STRIA_BOOTSTRAP_BIN_PATH,
        "test",
        (stdDir / "json/patch.stria").string(),
        "--filter",
        modFilter,
        "--no-tests=error",
    });
#endif
    EXPECT_EQ(res.exitCode, 0) << "stdout:\n" << res.stdoutText << "\nstderr:\n" << res.stderrText;
    EXPECT_TRUE(res.stderrText.empty()) << res.stderrText;
    EXPECT_NE(res.stdoutText.find("PASS " + modFilter), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find("test result: ok."), std::string::npos) << res.stdoutText;
    EXPECT_NE(res.stdoutText.find(", 0 failed"), std::string::npos) << res.stdoutText;
}

TEST(StdSpecJsonSemverPercentUtf16Test, BootstrapChecksAllEightModulesAcrossSevenTargets)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const std::vector<std::string> mods(std::begin(kSpecModules), std::end(kSpecModules));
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

TEST(StdSpecJsonSemverPercentUtf16Test, CombinedProgramRunsCleanlyUnderBootstrapC11)
{
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDirStr());
    const auto dir = StriaTest::makeUniqueTempDir("stria_spec_jspu_c11");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const auto mainPath = guard.path() / "main.stria";
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedProgram));

    const auto cPath = guard.path() / "combined.c";
    const ProcResult emitRes =
        runCommand({STRIA_BOOTSTRAP_BIN_PATH, "emit-c", mainPath.string(), "-o", cPath.string()});
    ASSERT_EQ(emitRes.exitCode, 0) << emitRes.stderrText;
    EXPECT_TRUE(emitRes.stderrText.empty()) << emitRes.stderrText;

    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";
    const auto runs = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, guard.path(), "combined_cc", compilers);
    for (const auto& r : runs) {
        SCOPED_TRACE(r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "spec json semver percent utf16 ok\n") << r.compiler;
    }
}

#if (defined(__linux__) || defined(__FreeBSD__)) && defined(__x86_64__)
TEST(StdSpecJsonSemverPercentUtf16Test, SelfHostChecksSevenTargetsAndRunsC11AndNativeElf64)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const auto selfHost = StriaTest::ensureSelfHostNative(compilers[0]);
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    const std::string stdDirStrVal = stdDirStr();
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const auto dir = StriaTest::makeUniqueTempDir("stria_spec_jspu_selfhost");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    const std::vector<std::string> mods(std::begin(kSpecModules), std::end(kSpecModules));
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
    ASSERT_TRUE(StriaTest::writeTextFile(mainPath, kCombinedProgram));

    const auto shCPath = guard.path() / "selfhost_spec.c";
    const auto shCBin = guard.path() / "selfhost_spec_c11";
    const auto nativeBin = guard.path() / "selfhost_spec_native";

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
    EXPECT_EQ(shCRun.stdoutText, "spec json semver percent utf16 ok\n");

    ASSERT_EQ(buildNative.exitCode, 0) << "stdout:\n"
                                       << buildNative.stdoutText << "\nstderr:\n"
                                       << buildNative.stderrText;
    EXPECT_TRUE(buildNative.stderrText.empty()) << buildNative.stderrText;
    ASSERT_EQ(runNative.exitCode, 0) << runNative.stderrText;
    EXPECT_TRUE(runNative.stderrText.empty()) << runNative.stderrText;
    EXPECT_EQ(runNative.stdoutText, "spec json semver percent utf16 ok\n");
}
#endif

} // namespace StdSpecJsonSemverPercentUtf16Detail
