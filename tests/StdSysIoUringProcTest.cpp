// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "SelfHostTestHelpers.h"
#include "TestHelpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace StdSysIoUringProcDetail {

#if defined(__linux__) && defined(__x86_64__)

using StriaTest::ProcResult;
using StriaTest::runCommand;

std::string moduleFilterForRelPath(std::string_view relPath)
{
    constexpr std::string_view kSuffix = ".stria";
    if (relPath.size() > kSuffix.size() && relPath.ends_with(kSuffix)) {
        relPath.remove_suffix(kSuffix.size());
    }
    return "std/" + std::string(relPath) + "::";
}

void compileAndRunStrictC11(const std::filesystem::path& cPath, const std::filesystem::path& workDir,
                            std::string_view expectedStdout, const std::string& binPrefix, bool linkDl)
{
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const std::vector<std::string> extraFlags = {"-pthread"};
    std::vector<std::string> extraLinkFlags;
    if (linkDl) {
        extraLinkFlags.emplace_back("-ldl");
    }
    const auto runs = StriaSelfHost::buildAndRunStrictC11Parallel(cPath, workDir, binPrefix, compilers, extraFlags, {},
                                                                  extraLinkFlags);
    for (const auto& r : runs) {
        SCOPED_TRACE(r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, expectedStdout) << r.compiler;
    }
}

TEST(StdSysIoUringProcTest, ModulesPassBootstrapStriaTestAndSelfHostCheck)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const auto tmpRoot = StriaTest::makeUniqueTempDir("stria_iouring_proc_td");
    ASSERT_FALSE(tmpRoot.empty());
    const StriaTest::TempDirGuard tmpGuard(tmpRoot);

    const std::vector<std::string> modules = {
        "sys/io_uring.stria",
        "sys/caps.stria",
        "os/dl.stria",
        "process/command.stria",
    };

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();

    ProcResult bootTestRes;
    ProcResult shCheckRes;
    StriaTest::runInParallel(
        2U,
        [&](size_t lane) {
            if (lane == 0U) {
                bootTestRes = StriaSelfHost::runStdModuleBatchInlineTests(STRIA_BIN_PATH, stdDir, modules, {},
                                                                          {{"TMPDIR", tmpGuard.path().string()}});
            } else {
                shCheckRes = StriaSelfHost::checkStdModuleBatchHost(selfHost->native.string(), stdDir, modules);
            }
        },
        2U);

    EXPECT_EQ(bootTestRes.exitCode, 0) << "stdout:\n"
                                       << bootTestRes.stdoutText << "\nstderr:\n"
                                       << bootTestRes.stderrText;
    EXPECT_TRUE(bootTestRes.stderrText.empty()) << bootTestRes.stderrText;
    EXPECT_NE(bootTestRes.stdoutText.find("test result: ok."), std::string::npos) << bootTestRes.stdoutText;
    EXPECT_NE(bootTestRes.stdoutText.find("0 failed"), std::string::npos) << bootTestRes.stdoutText;
    for (const auto& mod : modules) {
        SCOPED_TRACE(mod);
        const std::string modFilter = moduleFilterForRelPath(mod);
        EXPECT_NE(bootTestRes.stdoutText.find("PASS " + modFilter), std::string::npos) << bootTestRes.stdoutText;
    }

    EXPECT_EQ(shCheckRes.exitCode, 0) << "stdout:\n" << shCheckRes.stdoutText << "\nstderr:\n" << shCheckRes.stderrText;
    EXPECT_TRUE(shCheckRes.stderrText.empty()) << shCheckRes.stderrText;
    EXPECT_NE(shCheckRes.stdoutText.find("\"ok\":true"), std::string::npos) << shCheckRes.stdoutText;
    EXPECT_NE(shCheckRes.stdoutText.find("\"diagnostics\":[]"), std::string::npos) << shCheckRes.stdoutText;
}

TEST(StdSysIoUringProcTest, IoUringCapsAndProcessEndToEndBootstrapC11SelfHostC11AndNative)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
    const auto tmpRoot = StriaTest::makeUniqueTempDir("stria_iouring_e2e_td");
    ASSERT_FALSE(tmpRoot.empty());
    const StriaTest::TempDirGuard tmpGuard(tmpRoot);
    const StriaTest::ScopedSetEnv setTmp("TMPDIR", tmpGuard.path().string());

    const auto dir = StriaTest::makeUniqueTempDir("stria_iouring_caps_proc_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "iouring_caps_proc_e2e"
version = "0.1.0"
ffi_modules = ["main"]
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/fs/ops as fs
import std/io/stream as stream
import std/os/linux as linux
import std/process/command as cmd
import std/sys/caps as caps
import std/sys/io_uring as uring
import std/testing/temp_dir as temp_dir

@flat
struct ReadBuf64 {
    bytes: [u8; 64],
}

@flat @align(4)
struct SockAddrBuf16 {
    bytes: [u8; 16],
}

@flat @align(4)
struct SockLenBuf4 {
    bytes: [u8; 4],
}

fn verify_caps() {
    let empty = caps.OsCaps.empty()
    let denied = caps.OsCaps.all_denied()
    assert(empty != denied)
    assert(empty.epoll == caps.CapSupport.No)
    assert(denied.epoll == caps.CapSupport.Denied)

    assert(caps.probe_epoll() == caps.CapSupport.Yes)
    assert(caps.probe_getrandom() == caps.CapSupport.Yes)
    assert(caps.probe_memfd() == caps.CapSupport.Yes)

    let fd0 = linux.openat(linux.AT_FDCWD, "/dev/null", linux.O_RDONLY | linux.O_CLOEXEC, 0u32)
    assert(fd0 >= 0)
    assert(linux.close(fd0) == 0)

    let probed = caps.OsCaps.probe()
    assert(probed.epoll == caps.CapSupport.Yes)
    assert(probed.getrandom == caps.CapSupport.Yes)
    assert(probed.memfd == caps.CapSupport.Yes)

    let fd1 = linux.openat(linux.AT_FDCWD, "/dev/null", linux.O_RDONLY | linux.O_CLOEXEC, 0u32)
    assert(fd1 == fd0)
    assert(linux.close(fd1) == 0)
}

fn verify_io_uring() needs Alloc {
    // Unconditional helper and closed-ring validation.
    let ts_check = uring.TimespecBuf.from_millis(5u64)
    assert(Slice.len(Slice.as_view(ts_check.bytes)) == uring.TIMESPEC_BUF_SIZE)
    let empty_r = uring.IoUring.empty()
    assert(!uring.IoUring.is_open(in empty_r))
    assert(uring.IoUring.sq_pending(in empty_r) == 0u32)
    assert(uring.IoUring.cq_ready(in empty_r) == 0u32)
    uring.IoUring.drop(move empty_r)

    let cap_u = caps.probe_io_uring()
    if cap_u != caps.CapSupport.Yes {
        return
    }

    let td = temp_dir.TempDir.new("stria_uring_e2e") catch |_| {
        assert(false)
        return
    }
    let fpath = temp_dir.TempDir.join(in td, "ring_file.txt")
    let fpath_nul = uring.encode_cstr(String.as_str(fpath)) catch |_| {
        assert(false)
        Vec.[u8].new()
    }

    var ring = uring.IoUring.new(8u32) catch |_| {
        assert(false)
        uring.IoUring.empty()
    }
    assert(uring.IoUring.is_open(in ring))

    // Non-consuming peek_cqe returns the same CQE until cqe_seen consumes it.
    let _ = (uring.IoUring.submit_nop(inout ring, 55u64) catch |_| {
        assert(false)
    })
    let _ = (uring.IoUring.submit_and_wait(inout ring, 1u32) catch |_| {
        assert(false)
        0u32
    })
    assert(uring.IoUring.cq_ready(in ring) == 1u32)
    match uring.IoUring.peek_cqe(in ring) {
        .Some(c) => assert((c.user_data == 55u64) and (c.res == 0)),
        .None => assert(false),
    }
    match uring.IoUring.peek_cqe(in ring) {
        .Some(c) => assert((c.user_data == 55u64) and (c.res == 0)),
        .None => assert(false),
    }
    assert(uring.IoUring.cq_ready(in ring) == 1u32)
    uring.IoUring.cqe_seen(inout ring)
    assert(uring.IoUring.cq_ready(in ring) == 0u32)

    // Oversized *addrlen in submit_accept fails with EINVAL before kernel access.
    var bad_sa = SockAddrBuf16.{ ..zeroed }
    var bad_len = SockLenBuf4.{ ..zeroed }
    bad_len.bytes[0usize] = 64u8
    var bad_accept_len = false
    trust("rejects oversized *addrlen before kernel access") {
        let _ = (uring.IoUring.submit_accept(
            inout ring,
            0,
            Slice.as_mut(inout bad_sa.bytes),
            Slice.as_mut(inout bad_len.bytes),
            0,
            99u64,
        ) catch |e| {
            assert(e == linux.EINVAL)
            bad_accept_len = true
        })
    }
    assert(bad_accept_len)

    // openat -> write -> fsync -> read -> statx -> close over a temp file.
    let open_flags = linux.O_RDWR | linux.O_CREAT | linux.O_TRUNC | linux.O_CLOEXEC
    trust("fpath_nul remains live and unmoved until submit_and_wait reaps CQE 100") {
        let _ = (uring.IoUring.submit_openat(inout ring, linux.AT_FDCWD, Vec.as_slice(fpath_nul), open_flags, 420u32, 100u64) catch |_| {
            assert(false)
        })
    }
    assert(uring.IoUring.sq_pending(in ring) == 1u32)
    let _ = (uring.IoUring.submit_and_wait(inout ring, 1u32) catch |_| {
        assert(false)
        0u32
    })
    var file_fd: i32 = -1
    match uring.IoUring.pop_cqe(inout ring) {
        .Some(c) => {
            assert((c.user_data == 100u64) and (c.res >= 0))
            file_fd = c.res
        }
        .None => assert(false),
    }
    assert(file_fd >= 0)

    let msg = "hello-io-uring-file"
    trust("msg remains live and unmoved until submit_and_wait reaps CQE 101") {
        let _ = (uring.IoUring.submit_write(inout ring, file_fd, msg, 0u64, 101u64) catch |_| {
            assert(false)
        })
    }
    let _ = (uring.IoUring.submit_and_wait(inout ring, 1u32) catch |_| {
        assert(false)
        0u32
    })
    match uring.IoUring.pop_cqe(inout ring) {
        .Some(c) => assert((c.user_data == 101u64) and (c.res == 19)),
        .None => assert(false),
    }

    let _ = (uring.IoUring.submit_fsync(inout ring, file_fd, 0u32, 102u64) catch |_| {
        assert(false)
    })
    let _ = (uring.IoUring.submit_and_wait(inout ring, 1u32) catch |_| {
        assert(false)
        0u32
    })
    match uring.IoUring.pop_cqe(inout ring) {
        .Some(c) => assert((c.user_data == 102u64) and (c.res == 0)),
        .None => assert(false),
    }

    var rbuf = ReadBuf64.{ ..zeroed }
    trust("rbuf remains live and unmoved until submit_and_wait reaps CQE 103") {
        let _ = (uring.IoUring.submit_read(inout ring, file_fd, Slice.sub(Slice.as_mut(inout rbuf.bytes), 0usize, 19usize), 0u64, 103u64) catch |_| {
            assert(false)
        })
    }
    let _ = (uring.IoUring.submit_and_wait(inout ring, 1u32) catch |_| {
        assert(false)
        0u32
    })
    match uring.IoUring.pop_cqe(inout ring) {
        .Some(c) => assert((c.user_data == 103u64) and (c.res == 19)),
        .None => assert(false),
    }
    assert(Slice.sub(Slice.as_view(rbuf.bytes), 0usize, 19usize) == msg)

    var sx = uring.StatxBuf.{ ..zeroed }
    trust("fpath_nul and sx remain live and unmoved until submit_and_wait reaps CQE 104") {
        let _ = (uring.IoUring.submit_statx(
            inout ring,
            linux.AT_FDCWD,
            Vec.as_slice(fpath_nul),
            0,
            uring.STATX_BASIC_STATS,
            Slice.as_mut(inout sx.bytes),
            104u64,
        ) catch |_| {
            assert(false)
        })
    }
    let _ = (uring.IoUring.submit_and_wait(inout ring, 1u32) catch |_| {
        assert(false)
        0u32
    })
    match uring.IoUring.pop_cqe(inout ring) {
        .Some(c) => assert((c.user_data == 104u64) and (c.res == 0)),
        .None => assert(false),
    }
    assert(uring.StatxBuf.size(in sx) == 19u64)

    let _ = (uring.IoUring.submit_close(inout ring, file_fd, 105u64) catch |_| {
        assert(false)
    })
    let _ = (uring.IoUring.submit_and_wait(inout ring, 1u32) catch |_| {
        assert(false)
        0u32
    })
    match uring.IoUring.pop_cqe(inout ring) {
        .Some(c) => assert((c.user_data == 105u64) and (c.res == 0)),
        .None => assert(false),
    }

    // poll_add + cancel / cancel_fd and timeout on a pipe.
    let (p_rc, prfd, pwfd) = linux.pipe2(linux.O_CLOEXEC)
    assert(p_rc == 0)
    let _ = (uring.IoUring.submit_poll_add(inout ring, prfd, uring.POLLIN, 200u64) catch |_| {
        assert(false)
    })
    let fl = uring.IoUring.submit(inout ring) catch |_| {
        assert(false)
        0u32
    }
    assert(fl == 1u32)
    let _ = (uring.IoUring.submit_cancel(inout ring, 200u64, 0u32, 201u64) catch |_| {
        assert(false)
    })
    let _ = (uring.IoUring.submit_and_wait(inout ring, 2u32) catch |_| {
        assert(false)
        0u32
    })
    var saw_poll_cancel = false
    var saw_cancel_ok = false
    for _ in 0..2 {
        match uring.IoUring.pop_cqe(inout ring) {
            .Some(c) => {
                if c.user_data == 200u64 {
                    assert(c.res == -linux.ECANCELED)
                    saw_poll_cancel = true
                } else if c.user_data == 201u64 {
                    assert(c.res == 0)
                    saw_cancel_ok = true
                } else {
                    assert(false)
                }
            }
            .None => assert(false),
        }
    }
    assert(saw_poll_cancel and saw_cancel_ok)

    var bad_cancel_fd_flag = false
    let _ = (uring.IoUring.submit_cancel(inout ring, 200u64, uring.IORING_ASYNC_CANCEL_FD, 203u64) catch |e| {
        assert(e == linux.EINVAL)
        bad_cancel_fd_flag = true
    })
    assert(bad_cancel_fd_flag)

    let _ = (uring.IoUring.submit_poll_add(inout ring, prfd, uring.POLLIN, 204u64) catch |_| {
        assert(false)
    })
    let _ = (uring.IoUring.submit(inout ring) catch |_| {
        assert(false)
        0u32
    })
    let _ = (uring.IoUring.submit_cancel_fd(inout ring, prfd, 0u32, 205u64) catch |_| {
        assert(false)
    })
    let _ = (uring.IoUring.submit_and_wait(inout ring, 1u32) catch |_| {
        assert(false)
        0u32
    })
    var saw_fd_poll = false
    var saw_fd_cancel = false
    var cancel_fd_unsupported = false
    match uring.IoUring.pop_cqe(inout ring) {
        .Some(c) => {
            if c.user_data == 204u64 {
                assert(c.res == -linux.ECANCELED)
                saw_fd_poll = true
            } else if c.user_data == 205u64 {
                if c.res == -linux.EINVAL {
                    cancel_fd_unsupported = true
                } else {
                    assert(c.res == 0)
                    saw_fd_cancel = true
                }
            } else {
                assert(false)
            }
        }
        .None => assert(false),
    }
    if cancel_fd_unsupported {
        let _ = (uring.IoUring.submit_cancel(inout ring, 204u64, 0u32, 206u64) catch |_| {
            assert(false)
        })
        let _ = (uring.IoUring.submit_and_wait(inout ring, 2u32) catch |_| {
            assert(false)
            0u32
        })
        var fb_poll = false
        var fb_cancel = false
        for _ in 0..2 {
            match uring.IoUring.pop_cqe(inout ring) {
                .Some(c) => {
                    if c.user_data == 204u64 {
                        assert(c.res == -linux.ECANCELED)
                        fb_poll = true
                    } else if c.user_data == 206u64 {
                        assert(c.res == 0)
                        fb_cancel = true
                    } else {
                        assert(false)
                    }
                }
                .None => assert(false),
            }
        }
        assert(fb_poll and fb_cancel)
    } else {
        if uring.IoUring.cq_ready(in ring) == 0u32 {
            let _ = (uring.IoUring.submit_and_wait(inout ring, 1u32) catch |_| {
                assert(false)
                0u32
            })
        }
        match uring.IoUring.pop_cqe(inout ring) {
            .Some(c) => {
                if c.user_data == 204u64 {
                    assert(c.res == -linux.ECANCELED)
                    saw_fd_poll = true
                } else if c.user_data == 205u64 {
                    assert(c.res == 0)
                    saw_fd_cancel = true
                } else {
                    assert(false)
                }
            }
            .None => assert(false),
        }
        assert(saw_fd_poll and saw_fd_cancel)
    }
    assert(linux.close(prfd) == 0)
    assert(linux.close(pwfd) == 0)

    let ts = uring.TimespecBuf.from_millis(2u64)
    trust("ts remains live and unmoved until submit_and_wait reaps CQE 202") {
        let _ = (uring.IoUring.submit_timeout(inout ring, Slice.as_view(ts.bytes), 0u32, 0u32, 202u64) catch |_| {
            assert(false)
        })
    }
    let _ = (uring.IoUring.submit_and_wait(inout ring, 1u32) catch |_| {
        assert(false)
        0u32
    })
    match uring.IoUring.pop_cqe(inout ring) {
        .Some(c) => assert((c.user_data == 202u64) and (c.res == -linux.ETIME)),
        .None => assert(false),
    }

    uring.IoUring.drop(move ring)
    temp_dir.TempDir.cleanup(move td)
}

fn verify_process() needs Alloc {
    assert(cmd.pid() > 0)
    assert(cmd.ppid() > 0)

    // Child.empty() fails wait and try_wait with ECHILD.
    var empty_c = cmd.Child.empty()
    var ew_err = false
    let _ = (cmd.Child.wait(inout empty_c) catch |e| {
        assert(e == linux.ECHILD)
        ew_err = true
        cmd.ExitStatus.from_raw(0)
    })
    assert(ew_err)
    var et_err = false
    let _ = (cmd.Child.try_wait(inout empty_c) catch |e| {
        assert(e == linux.ECHILD)
        et_err = true
        Option.[cmd.ExitStatus].None
    })
    assert(et_err)
    cmd.Child.drop(move empty_c)

    // Spawn with piped stdin, stdout, and stderr.
    var c1 = cmd.Command.new("/bin/sh")
    cmd.Command.arg(inout c1, "-c")
    cmd.Command.arg(inout c1, "cat; printf 'stderr-msg' >&2")
    cmd.Command.stdin_mode(inout c1, cmd.Stdio.Piped)
    cmd.Command.stdout_mode(inout c1, cmd.Stdio.Piped)
    cmd.Command.stderr_mode(inout c1, cmd.Stdio.Piped)
    var ch = cmd.Command.spawn(in c1) catch |_| {
        assert(false)
        cmd.Child.empty()
    }
    assert(cmd.Child.id(in ch) > 0)

    match cmd.Child.take_stdin(inout ch) {
        .Some(f) => {
            var wf = move f
            let _ = (stream.write_all(inout wf, "streamed-input") catch |_| {
                assert(false)
            })
            let _ = (fs.File.close(move wf) catch |_| {
                assert(false)
            })
        }
        .None => assert(false),
    }
    var out_bytes = Vec.[u8].new()
    match cmd.Child.take_stdout(inout ch) {
        .Some(f) => {
            var rf = move f
            let _ = (stream.read_to_end(inout rf, inout out_bytes) catch |_| {
                assert(false)
                0usize
            })
            let _ = (fs.File.close(move rf) catch |_| {
                assert(false)
            })
        }
        .None => assert(false),
    }
    var err_bytes = Vec.[u8].new()
    match cmd.Child.take_stderr(inout ch) {
        .Some(f) => {
            var ef = move f
            let _ = (stream.read_to_end(inout ef, inout err_bytes) catch |_| {
                assert(false)
                0usize
            })
            let _ = (fs.File.close(move ef) catch |_| {
                assert(false)
            })
        }
        .None => assert(false),
    }
    let st = cmd.Child.wait(inout ch) catch |_| {
        assert(false)
        cmd.ExitStatus.from_raw(-1)
    }
    assert(cmd.ExitStatus.success(in st))
    assert(Vec.as_slice(out_bytes) == "streamed-input")
    assert(Vec.as_slice(err_bytes) == "stderr-msg")
    cmd.Child.drop(move ch)

    // merge_stderr, stdin_bytes, stdin_null, env_clear, env_remove.
    var c2 = cmd.Command.new("/bin/sh")
    cmd.Command.arg(inout c2, "-c")
    cmd.Command.arg(inout c2, "cat; printf '+err' >&2")
    cmd.Command.stdin_bytes(inout c2, "bytes-in")
    cmd.Command.merge_stderr(inout c2)
    let o2 = cmd.Command.output(in c2) catch |_| {
        assert(false)
        cmd.Output.empty()
    }
    assert(cmd.Output.success(in o2))
    assert(Vec.as_slice(o2.stdout) == "bytes-in+err")
    assert(Vec.len(o2.stderr) == 0usize)

    // Large stdin_bytes to an immediate-exit child must not kill the parent with SIGPIPE.
    var large_in = Vec.[u8].new()
    Vec.resize(inout large_in, 131072usize, 'Z')
    var c_epipe = cmd.Command.new("/bin/sh")
    cmd.Command.arg(inout c_epipe, "-c")
    cmd.Command.arg(inout c_epipe, "exit 0")
    cmd.Command.stdin_bytes(inout c_epipe, Vec.as_slice(large_in))
    let o_epipe = cmd.Command.output(in c_epipe) catch |_| {
        assert(false)
        cmd.Output.empty()
    }
    assert(cmd.Output.success(in o_epipe))
    let st_epipe = cmd.Command.status(in c_epipe) catch |_| {
        assert(false)
        -1
    }
    assert(st_epipe == 0)

    // Command.spawn rejects stdin_bytes above 4096 bytes with EINVAL.
    var spawn_oversized = false
    let _ = (cmd.Command.spawn(in c_epipe) catch |e| {
        assert(e == linux.EINVAL)
        spawn_oversized = true
        cmd.Child.empty()
    })
    assert(spawn_oversized)

    var c3 = cmd.Command.new("/bin/sh")
    cmd.Command.arg(inout c3, "-c")
    cmd.Command.arg(inout c3, "cat")
    cmd.Command.stdin_null(inout c3)
    let o3 = cmd.Command.output(in c3) catch |_| {
        assert(false)
        cmd.Output.empty()
    }
    assert(cmd.Output.success(in o3))
    assert(Vec.len(o3.stdout) == 0usize)

    var c4 = cmd.Command.new("/bin/sh")
    cmd.Command.arg(inout c4, "-c")
    cmd.Command.arg(inout c4, "printf '%s|%s|%s' \"$KEEP\" \"$GONE\" \"$HOME\"")
    cmd.Command.env_clear(inout c4)
    cmd.Command.env(inout c4, "KEEP", "v1")
    cmd.Command.env(inout c4, "GONE", "v2")
    cmd.Command.env_remove(inout c4, "GONE")
    let o4 = cmd.Command.output(in c4) catch |_| {
        assert(false)
        cmd.Output.empty()
    }
    assert(cmd.Output.success(in o4))
    assert(Vec.as_slice(o4.stdout) == "v1||")

    // try_wait, wait_timeout, signal(SIGTERM), and kill(SIGKILL) -> ExitStatus.signal.
    var c5 = cmd.Command.new("/bin/sh")
    cmd.Command.arg(inout c5, "-c")
    cmd.Command.arg(inout c5, "exec sleep 10")
    cmd.Command.stdin_null(inout c5)
    cmd.Command.stdout_mode(inout c5, cmd.Stdio.Null)
    cmd.Command.stderr_mode(inout c5, cmd.Stdio.Null)
    var s1 = cmd.Command.spawn(in c5) catch |_| {
        assert(false)
        cmd.Child.empty()
    }
    match cmd.Child.try_wait(inout s1) catch |_| {
        assert(false)
        Option.[cmd.ExitStatus].None
    } {
        .Some(_) => assert(false),
        .None => {},
    }
    match cmd.Child.wait_timeout(inout s1, 15u64) catch |_| {
        assert(false)
        Option.[cmd.ExitStatus].None
    } {
        .Some(_) => assert(false),
        .None => {},
    }
    let _ = (cmd.Child.signal(inout s1, linux.SIGTERM) catch |_| {
        assert(false)
    })
    let term_st = cmd.Child.wait_timeout(inout s1, 2000u64) catch |_| {
        assert(false)
        Option.[cmd.ExitStatus].None
    }
    match term_st {
        .Some(es) => {
            assert(!cmd.ExitStatus.success(in es))
            match cmd.ExitStatus.signal(in es) {
                .Some(sig) => assert(sig == linux.SIGTERM),
                .None => assert(false),
            }
        }
        .None => assert(false),
    }
    // Signaling an already-reaped child must fail with ESRCH.
    var reaped_sig_err = false
    let _ = (cmd.Child.signal(inout s1, linux.SIGKILL) catch |e| {
        assert(e == linux.ESRCH)
        reaped_sig_err = true
    })
    assert(reaped_sig_err)
    cmd.Child.drop(move s1)

    var s2 = cmd.Command.spawn(in c5) catch |_| {
        assert(false)
        cmd.Child.empty()
    }
    let _ = (cmd.Child.kill(inout s2) catch |_| {
        assert(false)
    })
    let kill_st = cmd.Child.wait(inout s2) catch |_| {
        assert(false)
        cmd.ExitStatus.from_raw(0)
    }
    match cmd.ExitStatus.signal(in kill_st) {
        .Some(sig) => assert(sig == linux.SIGKILL),
        .None => assert(false),
    }
    cmd.Child.drop(move s2)
}

fn main() needs Alloc {
    verify_caps()
    verify_io_uring()
    verify_process()
    io.println("iouring-caps-proc-ok")
}
)"));

    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto compilers = StriaTest::detectCCompilers();
    ASSERT_FALSE(compilers.empty()) << "no C compiler found in PATH";

    const std::vector<StriaTest::EnvOverride> runEnv = {
        {"STRIA_STD_DIR", stdDir.string()},
        {"TMPDIR", tmpGuard.path().string()},
    };
    const std::vector<StriaTest::EnvOverride> nativeBuildEnv = {
        {"STRIA_STD_DIR", stdDir.string()},
        {"TMPDIR", tmpGuard.path().string()},
        {"PATH", std::string{}},
    };

    ProcResult bootEmit;
    std::vector<StriaSelfHost::MultiCompilerC11Result> bootRuns;
    ProcResult shEmit;
    std::vector<StriaSelfHost::MultiCompilerC11Result> shRuns;
    ProcResult bNat;
    ProcResult rNat;

    StriaTest::runInParallel(
        3U,
        [&](size_t lane) {
            if (lane == 0U) {
                const auto bootCPath = guard.path() / "boot.c";
                bootEmit = StriaTest::runCommandWithEnv(
                    {STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", bootCPath.string()}, runEnv);
                if (bootEmit.exitCode == 0) {
                    bootRuns = StriaSelfHost::buildAndRunStrictC11Parallel(bootCPath, guard.path(), "boot_c11",
                                                                           compilers, {"-pthread"}, runEnv);
                }
            } else if (lane == 1U) {
                const auto shCPath = guard.path() / "selfhost.c";
                shEmit = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "emit-c", guard.path().string(), "-o", shCPath.string()}, runEnv);
                if (shEmit.exitCode == 0) {
                    shRuns = StriaSelfHost::buildAndRunStrictC11Parallel(shCPath, guard.path(), "selfhost_c11",
                                                                         compilers, {"-pthread"}, runEnv);
                }
            } else {
                const auto nativeBin = guard.path() / "iouring_caps_proc_native";
                bNat = StriaTest::runCommandWithEnv(
                    {selfHost->native.string(), "build-native", guard.path().string(), "-o", nativeBin.string()},
                    nativeBuildEnv);
                if (bNat.exitCode == 0) {
                    rNat = StriaTest::runCommandWithEnv({nativeBin.string()}, runEnv);
                }
            }
        },
        3U);

    ASSERT_EQ(bootEmit.exitCode, 0) << bootEmit.stderrText;
    EXPECT_TRUE(bootEmit.stderrText.empty()) << bootEmit.stderrText;
    for (const auto& r : bootRuns) {
        SCOPED_TRACE("boot-c11-" + r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "iouring-caps-proc-ok\n") << r.compiler;
    }

    ASSERT_EQ(shEmit.exitCode, 0) << shEmit.stderrText;
    EXPECT_TRUE(shEmit.stderrText.empty()) << shEmit.stderrText;
    for (const auto& r : shRuns) {
        SCOPED_TRACE("selfhost-c11-" + r.compiler);
        EXPECT_TRUE(r.built) << r.compiler << ":\n" << r.buildErr;
        if (!r.built) {
            continue;
        }
        EXPECT_EQ(r.runRes.exitCode, 0) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_TRUE(r.runRes.stderrText.empty()) << r.compiler << ":\n" << r.runRes.stderrText;
        EXPECT_EQ(r.runRes.stdoutText, "iouring-caps-proc-ok\n") << r.compiler;
    }

    ASSERT_EQ(bNat.exitCode, 0) << bNat.stderrText;
    EXPECT_TRUE(bNat.stderrText.empty()) << bNat.stderrText;
    ASSERT_EQ(rNat.exitCode, 0) << rNat.stderrText;
    EXPECT_TRUE(rNat.stderrText.empty()) << rNat.stderrText;
    EXPECT_EQ(rNat.stdoutText, "iouring-caps-proc-ok\n");
}

TEST(StdSysIoUringProcTest, OsDlBootstrapAndSelfHostC11EndToEnd)
{
    const auto stdDir = std::filesystem::path(STRIA_SOURCE_DIR) / "std";
    const StriaTest::ScopedSetEnv setStd("STRIA_STD_DIR", stdDir.string());
    const auto dir = StriaTest::makeUniqueTempDir("stria_os_dl_e2e");
    ASSERT_FALSE(dir.empty());
    const StriaTest::TempDirGuard guard(dir);

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "stria.toml", R"(
[package]
name = "os_dl_e2e"
version = "0.1.0"
ffi_modules = ["main"]
)"));

    ASSERT_TRUE(StriaTest::writeTextFile(guard.path() / "src/main.stria", R"(
module main

import std/os/dl as dl

fn main() needs Alloc {
    var lib = dl.Library.open_self() catch |_| {
        assert(false)
        dl.Library.empty()
    }
    assert(dl.Library.is_open(in lib))

    let sym_strlen = dl.Library.symbol(in lib, "strlen") catch |_| {
        assert(false)
        CPtr.null.[u8]()
    }
    assert(!CPtr.is_null(sym_strlen))

    let sym_puts = dl.Library.symbol(in lib, "puts") catch |_| {
        assert(false)
        CPtr.null.[u8]()
    }
    assert(!CPtr.is_null(sym_puts))
    assert(CPtr.to_addr(sym_strlen) != CPtr.to_addr(sym_puts))

    // Missing symbol must return DlError with a message.
    var missing = false
    let _ = (dl.Library.symbol(in lib, "__stria_missing_symbol_987654__") catch |e| {
        assert(Slice.len(dl.DlError.message(in e)) > 0usize)
        missing = true
        CPtr.null.[u8]()
    })
    assert(missing)

    // Reject embedded NUL bytes in symbol name and library path cleanly.
    var bad_name = Vec.[u8].new()
    Vec.push(inout bad_name, 'a')
    Vec.push(inout bad_name, 0u8)
    Vec.push(inout bad_name, 'b')

    var nul_sym = false
    let _ = (dl.Library.symbol(in lib, Vec.as_slice(bad_name)) catch |e| {
        assert(Slice.len(dl.DlError.message(in e)) > 0usize)
        nul_sym = true
        CPtr.null.[u8]()
    })
    assert(nul_sym)

    var nul_path = false
    let _ = (dl.Library.open(Vec.as_slice(bad_name)) catch |e| {
        assert(Slice.len(dl.DlError.message(in e)) > 0usize)
        nul_path = true
        dl.Library.empty()
    })
    assert(nul_path)

    // Double close is safe.
    let _ = (dl.Library.close(inout lib) catch |_| {
        assert(false)
    })
    assert(!dl.Library.is_open(in lib))
    let _ = (dl.Library.close(inout lib) catch |_| {
        assert(false)
    })

    // Drop on both closed and open handles is safe.
    dl.Library.drop(move lib)
    let lib2 = dl.Library.open_self() catch |_| {
        assert(false)
        dl.Library.empty()
    }
    assert(dl.Library.is_open(in lib2))
    dl.Library.drop(move lib2)

    io.println("os-dl-ok")
}
)"));

    // 1. Bootstrap C11 emit + strict C11 compile/run linking -ldl.
    const auto bootCPath = guard.path() / "dl_boot.c";
    const ProcResult bootEmit = runCommand({STRIA_BIN_PATH, "emit-c", guard.path().string(), "-o", bootCPath.string()});
    ASSERT_EQ(bootEmit.exitCode, 0) << bootEmit.stderrText;
    EXPECT_TRUE(bootEmit.stderrText.empty()) << bootEmit.stderrText;
    compileAndRunStrictC11(bootCPath, guard.path(), "os-dl-ok\n", "dl_boot_c11", true);

    // 2. Self-hosted C11 emit + strict C11 compile/run linking -ldl.
    const auto selfHost = StriaTest::ensureSelfHostNative();
    ASSERT_TRUE(selfHost.has_value()) << selfHost.error();
    const auto shCPath = guard.path() / "dl_selfhost.c";
    const ProcResult shEmit =
        runCommand({selfHost->native.string(), "emit-c", guard.path().string(), "-o", shCPath.string()});
    ASSERT_EQ(shEmit.exitCode, 0) << shEmit.stderrText;
    EXPECT_TRUE(shEmit.stderrText.empty()) << shEmit.stderrText;
    compileAndRunStrictC11(shCPath, guard.path(), "os-dl-ok\n", "dl_selfhost_c11", true);
}

#endif

} // namespace StdSysIoUringProcDetail
