// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "EmitC.h"
#include "Lexer.h"
#include "McpServer.h"
#include "ModuleGraph.h"
#include "Parser.h"
#include "Query.h"
#include "Sema.h"
#include "Source.h"

#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

extern char** environ;

#ifndef STRIA_VERSION
#define STRIA_VERSION "0.1.0"
#endif

namespace {

class TempDirGuard
{
public:
    explicit TempDirGuard(std::filesystem::path dir)
        : m_dir(std::move(dir))
    {
    }
    ~TempDirGuard()
    {
        if (!m_dir.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(m_dir, ec);
        }
    }
    TempDirGuard(const TempDirGuard&) = delete;
    TempDirGuard& operator=(const TempDirGuard&) = delete;

    const std::filesystem::path& path() const
    {
        return m_dir;
    }

private:
    std::filesystem::path m_dir;
};

bool makeTempDir(std::filesystem::path& outDir, std::string& errOut)
{
    std::error_code ec;
    const auto base = std::filesystem::temp_directory_path(ec);
    if (ec || base.empty()) {
        errOut = "failed to resolve temporary directory";
        return false;
    }
    const std::string tmplStr = (base / "stria_build_XXXXXX").string();
    std::vector<char> tmpl(tmplStr.begin(), tmplStr.end());
    tmpl.push_back('\0');
    char* created = mkdtemp(tmpl.data());
    if (!created) {
        errOut = "failed to create temporary build directory";
        return false;
    }
    outDir = created;
    return true;
}

int spawnAndWait(const std::vector<std::string>& args, std::string& errOut)
{
    if (args.empty()) {
        errOut = "empty command";
        return -1;
    }
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const auto& s : args) {
        argv.push_back(const_cast<char*>(s.c_str()));
    }
    argv.push_back(nullptr);

    pid_t pid = 0;
    const int rc = posix_spawnp(&pid, argv[0], nullptr, nullptr, argv.data(), environ);
    if (rc != 0) {
        errOut = "failed to execute '" + args[0] + "'";
        return -1;
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            errOut = "waitpid failed for '" + args[0] + "'";
            return -1;
        }
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return 1;
}

void printUsage()
{
    std::cout << "Usage:\n"
              << "  stria check [--json] <file.stria | dir | stria.toml>...\n"
              << "  stria emit-c <file.stria | dir | stria.toml> [-o <out.c>] [--lib] [--emit-header <out.h>]\n"
              << "  stria build <file.stria | dir | stria.toml> [-o <output>] [--emit <exe|staticlib|cdylib>] "
                 "[--emit-header <out.h>] [--cc <compiler>] [--keep-c]\n"
              << "  stria run <file.stria | dir | stria.toml> [--cc <compiler>] [-- <args>...]\n"
              << "  stria test <file.stria | dir | stria.toml> [--filter <substr>] [--no-tests=error|ok|warn] [--cc "
                 "<compiler>] [--json]\n"
              << "  stria query symbols <path> [--module <mod>] [--filter <substr>] [--json]\n"
              << "  stria query type <path> <name> [--module <mod>] [--json]\n"
              << "  stria query layout <path> <TypeName> [--module <mod>] [--json]\n"
              << "  stria query cap-trace <path> <fn_name> [--cap <CapName>] [--module <mod>] [--json]\n"
              << "  stria query ir <path> [fn_name] [--module <mod>] [--json]\n"
              << "  stria query c <path_or_header> [--filter <substr>] [--include-dir <dir>] [--define <K=V>] "
                 "[--json]\n"
              << "  stria query cpp <path_or_header> [--std <c++23|c++20>] [--filter <substr>] [--include-dir <dir>] "
                 "[--define <K=V>] [--json]\n"
              << "  stria mcp\n"
              << "  stria dump-ast <file.stria>\n"
              << "  stria --version\n";
}

bool isSafeOutputStem(std::string_view name)
{
    if (name.empty() || name == "." || name == ".." || name.front() == '-') {
        return false;
    }
    return name.find('/') == std::string_view::npos && name.find('\\') == std::string_view::npos;
}

bool isSafeLinkLib(std::string_view lib)
{
    if (lib.empty() || lib.front() == '-') {
        return false;
    }
    for (char c : lib) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
            || c == '-' || c == '.' || c == '+';
        if (!ok) {
            return false;
        }
    }
    return true;
}

struct NativeBuildInfo
{
    std::vector<std::string> cIncludeDirs;
    std::vector<std::string> cDefines;
    std::vector<std::string> pkgConfigLibDirs;
    std::vector<std::string> extraCflags;
    std::vector<std::string> externLinkLibs;
    std::vector<Stria::ResolvedCSource> cSources;
    std::string cppBridgeSource;
    std::string cppStd = "c++23";
    std::vector<std::string> cppIncludeDirs;
    std::vector<std::string> cppDefines;
    std::vector<std::string> cppLinkLibs;
    bool usesConcurrency = false;

    static NativeBuildInfo fromSema(const Stria::SemaResult& sema)
    {
        NativeBuildInfo info;
        info.cIncludeDirs = sema.cIncludeDirs;
        info.cDefines = sema.cDefines;
        info.pkgConfigLibDirs = sema.pkgConfigLibDirs;
        info.extraCflags = sema.extraCflags;
        info.externLinkLibs = sema.externLinkLibs;
        info.cSources = sema.cSources;
        info.cppBridgeSource = sema.cppBridgeSource;
        info.cppStd = sema.cppStd;
        info.cppIncludeDirs = sema.cppIncludeDirs;
        info.cppDefines = sema.cppDefines;
        info.cppLinkLibs = sema.cppLinkLibs;
        info.usesConcurrency = sema.usesConcurrency;
        return info;
    }
};

std::string deriveCxxCompiler(const std::string& cc)
{
    if (cc == "clang") {
        return "clang++";
    }
    if (cc == "gcc") {
        return "g++";
    }
    if (cc.size() > 6 && cc.ends_with("/clang")) {
        return cc + "++";
    }
    if (cc.size() > 4 && cc.ends_with("/gcc")) {
        return cc.substr(0, cc.size() - 3) + "g++";
    }
    return "c++";
}

enum class EmitKind : uint8_t {
    Exe = 0,
    StaticLib,
    Cdylib,
};

bool compileAndLinkProgram(const std::string& cc, const std::filesystem::path& cPath,
                           const std::filesystem::path& binPath, const std::filesystem::path& tmpDir,
                           const NativeBuildInfo& info, std::string& errOut, EmitKind emitKind = EmitKind::Exe)
{
    std::vector<std::string> objFiles;
    const bool needsPic = (emitKind != EmitKind::Exe);
    const bool hideInternalSymbols = (emitKind == EmitKind::Cdylib);
    const bool needsPthread = info.usesConcurrency
        || std::find(info.extraCflags.begin(), info.extraCflags.end(), "-pthread") != info.extraCflags.end();

    // 1. Compile any `[[c_sources]]` C translation units.
    for (size_t i = 0; i < info.cSources.size(); ++i) {
        const auto& cs = info.cSources[i];
        const auto objPath = tmpDir / ("csrc_" + std::to_string(i) + ".o");
        std::vector<std::string> args = {cc, "-std=c11", "-O2", "-Wall", "-Wextra"};
        if (needsPic) {
            args.emplace_back("-fPIC");
        }
        if (hideInternalSymbols) {
            args.emplace_back("-fvisibility=hidden");
        }
        if (needsPthread) {
            args.emplace_back("-pthread");
        }
        args.emplace_back("-c");
        args.push_back(cs.filePath);
        for (const auto& d : cs.includeDirs) {
            args.push_back("-I" + d);
        }
        for (const auto& d : info.cIncludeDirs) {
            args.push_back("-I" + d);
        }
        for (const auto& def : info.cDefines) {
            args.push_back("-D" + def);
        }
        for (const auto& def : cs.defines) {
            args.push_back("-D" + def);
        }
        args.emplace_back("-o");
        args.push_back(objPath.string());
        if (spawnAndWait(args, errOut) != 0) {
            return false;
        }
        objFiles.push_back(objPath.string());
    }

    // 2. Compile generated C++23 bridge TU when `cppimport` is used.
    const bool hasCpp = !info.cppBridgeSource.empty();
    const std::string cxx = deriveCxxCompiler(cc);
    if (hasCpp) {
        const auto cppPath = tmpDir / "cpp_bridge.cpp";
        const auto cppObj = tmpDir / "cpp_bridge.o";
        {
            std::ofstream out(cppPath, std::ios::binary);
            out << info.cppBridgeSource;
            if (!out.good()) {
                errOut = "failed to write '" + cppPath.string() + "'";
                return false;
            }
        }
        std::vector<std::string> args = {
            cxx, "-std=" + (info.cppStd.empty() ? std::string("c++23") : info.cppStd), "-O2", "-Wall", "-Wextra",
        };
        if (needsPic) {
            args.emplace_back("-fPIC");
        }
        if (hideInternalSymbols) {
            args.emplace_back("-fvisibility=hidden");
        }
        if (needsPthread) {
            args.emplace_back("-pthread");
        }
        args.emplace_back("-c");
        args.push_back(cppPath.string());
        for (const auto& d : info.cppIncludeDirs) {
            args.push_back("-I" + d);
        }
        for (const auto& def : info.cppDefines) {
            args.push_back("-D" + def);
        }
        args.emplace_back("-o");
        args.push_back(cppObj.string());
        if (spawnAndWait(args, errOut) != 0) {
            return false;
        }
        objFiles.push_back(cppObj.string());
    }

    auto appendLinkFlags = [&](std::vector<std::string>& args) {
        if (needsPthread) {
            args.emplace_back("-pthread");
        }
        for (const auto& ldir : info.pkgConfigLibDirs) {
            args.push_back("-L" + ldir);
        }
        for (const auto& lib : info.externLinkLibs) {
            if (lib != "m" && isSafeLinkLib(lib)) {
                args.push_back("-l" + lib);
            }
        }
        for (const auto& lib : info.cppLinkLibs) {
            if (lib != "m" && isSafeLinkLib(lib)) {
                args.push_back("-l" + lib);
            }
        }
        args.emplace_back("-lm");
    };

    if (emitKind == EmitKind::Exe && objFiles.empty()) {
        std::vector<std::string> ccArgs = {
            cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror=implicit-function-declaration",
        };
        if (needsPthread) {
            ccArgs.emplace_back("-pthread");
        }
        for (const auto& d : info.cIncludeDirs) {
            ccArgs.push_back("-I" + d);
        }
        for (const auto& def : info.cDefines) {
            ccArgs.push_back("-D" + def);
        }
        ccArgs.push_back(cPath.string());
        ccArgs.emplace_back("-o");
        ccArgs.push_back(binPath.string());
        appendLinkFlags(ccArgs);
        return spawnAndWait(ccArgs, errOut) == 0;
    }

    // 3. Compile main generated C11 file to object, then link or archive.
    const auto mainObj = tmpDir / "stria_main.o";
    {
        std::vector<std::string> ccArgs = {
            cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror=implicit-function-declaration",
        };
        if (needsPic) {
            ccArgs.emplace_back("-fPIC");
        }
        if (hideInternalSymbols) {
            ccArgs.emplace_back("-fvisibility=hidden");
        }
        if (needsPthread) {
            ccArgs.emplace_back("-pthread");
        }
        ccArgs.emplace_back("-c");
        for (const auto& d : info.cIncludeDirs) {
            ccArgs.push_back("-I" + d);
        }
        for (const auto& def : info.cDefines) {
            ccArgs.push_back("-D" + def);
        }
        ccArgs.push_back(cPath.string());
        ccArgs.emplace_back("-o");
        ccArgs.push_back(mainObj.string());
        if (spawnAndWait(ccArgs, errOut) != 0) {
            return false;
        }
    }

    if (emitKind == EmitKind::StaticLib) {
        std::error_code rmEc;
        std::filesystem::remove(binPath, rmEc);
        std::vector<std::string> arArgs = {"ar", "rcs", binPath.string(), mainObj.string()};
        for (const auto& obj : objFiles) {
            arArgs.push_back(obj);
        }
        return spawnAndWait(arArgs, errOut) == 0;
    }

    std::vector<std::string> linkArgs = {hasCpp ? cxx : cc};
    if (emitKind == EmitKind::Cdylib) {
        linkArgs.emplace_back("-shared");
    }
    linkArgs.push_back(mainObj.string());
    for (const auto& obj : objFiles) {
        linkArgs.push_back(obj);
    }
    linkArgs.emplace_back("-o");
    linkArgs.push_back(binPath.string());
    appendLinkFlags(linkArgs);
    return spawnAndWait(linkArgs, errOut) == 0;
}

bool compileToC(const std::string& path, Stria::SourceManager& sources, Stria::StringPool& strings,
                Stria::DiagSink& diags, std::string& outC, std::string& defaultOutName, NativeBuildInfo& outBuildInfo,
                bool libraryMode = false, std::string* outHeader = nullptr)
{
    Stria::AstPool ast;
    Stria::Program program;
    if (!Stria::loadProgram(path, sources, strings, ast, diags, program)) {
        return false;
    }
    std::string exportPrefix;
    if (program.manifest && !program.manifest->packageName.empty()) {
        defaultOutName = program.manifest->packageName;
        exportPrefix = program.manifest->packageName;
    } else if (program.entryModuleId < program.modules.size()) {
        defaultOutName = program.modules[program.entryModuleId].filePath.stem().string();
        if (!program.modules[program.entryModuleId].pathStr.empty()) {
            exportPrefix = program.modules[program.entryModuleId].pathStr;
        } else {
            exportPrefix = defaultOutName;
        }
    }
    const Stria::SemaResult sema = Stria::checkProgram(ast, program, strings, diags);
    if (diags.hasErrors()) {
        return false;
    }
    outBuildInfo = NativeBuildInfo::fromSema(sema);
    Stria::EmitOptions emitOpts;
    emitOpts.libraryMode = libraryMode;
    emitOpts.exportPrefix = exportPrefix;
    outC = Stria::emitProgramC11(ast, strings, sema, diags, &sources, emitOpts);
    if (diags.hasErrors()) {
        return false;
    }
    if (outHeader != nullptr) {
        *outHeader = Stria::emitProgramCHeader(ast, strings, sema, exportPrefix);
    }
    return true;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) {
        printUsage();
        return 1;
    }

    const std::string_view cmd = argv[1];
    if (cmd == "--version" || cmd == "-V") {
        std::cout << "stria " << STRIA_VERSION << " (stage0)\n";
        return 0;
    }
    if (cmd == "--help" || cmd == "-h") {
        printUsage();
        return 0;
    }

    if (cmd == "check") {
        bool jsonMode = false;
        std::vector<std::string> files;
        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;

        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "--json") {
                jsonMode = true;
            } else if (arg.starts_with("-")) {
                diags.error("E_CLI_UNKNOWN_FLAG", Stria::Span{}, "unknown flag '" + std::string(arg) + "'");
            } else {
                files.emplace_back(arg);
            }
        }
        if (files.empty() && !diags.hasErrors()) {
            diags.error("E_CLI_NO_INPUT", Stria::Span{}, "expected at least one <file.stria | dir | stria.toml>");
        }

        const auto t0 = std::chrono::steady_clock::now();
        if (!diags.hasErrors()) {
            for (const auto& path : files) {
                const size_t errsBefore = diags.diagnostics().size();
                Stria::AstPool ast;
                Stria::Program program;
                if (!Stria::loadProgram(path, sources, strings, ast, diags, program)) {
                    continue;
                }
                bool inputHasErr = false;
                for (size_t d = errsBefore; d < diags.diagnostics().size(); ++d) {
                    if (diags.diagnostics()[d].severity == Stria::Severity::Error) {
                        inputHasErr = true;
                        break;
                    }
                }
                if (!inputHasErr) {
                    (void)Stria::checkProgram(ast, program, strings, diags);
                }
            }
        }

        const auto t1 = std::chrono::steady_clock::now();
        const double elapsedMs = std::chrono::duration<double, std::milli>(t1 - t0).count();

        if (jsonMode) {
            std::cout << diags.renderJson(sources, elapsedMs);
        } else if (!diags.diagnostics().empty()) {
            std::cerr << diags.renderHuman(sources);
        }
        return diags.hasErrors() ? 1 : 0;
    }

    if (cmd == "emit-c") {
        std::string inputPath;
        std::string outputPath;
        std::string emitCppPath;
        std::string emitHeaderPath;
        bool emitHeaderFlag = false;
        bool libMode = false;
        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "-o") {
                if (i + 1 >= argc) {
                    std::cerr << "stria emit-c: missing value for '-o'\n";
                    return 1;
                }
                outputPath = argv[++i];
            } else if (arg == "--emit-cpp") {
                if (i + 1 >= argc) {
                    std::cerr << "stria emit-c: missing value for '--emit-cpp'\n";
                    return 1;
                }
                emitCppPath = argv[++i];
            } else if (arg == "--lib") {
                libMode = true;
            } else if (arg == "--emit-header") {
                if (i + 1 >= argc) {
                    std::cerr << "stria emit-c: missing value for '--emit-header'\n";
                    return 1;
                }
                emitHeaderFlag = true;
                emitHeaderPath = argv[++i];
            } else if (arg.starts_with("--emit-header=")) {
                emitHeaderFlag = true;
                emitHeaderPath = std::string(arg.substr(14));
            } else if (arg.starts_with("-")) {
                std::cerr << "stria emit-c: unknown flag '" << arg << "'\n";
                return 1;
            } else if (inputPath.empty()) {
                inputPath = std::string(arg);
            } else {
                std::cerr << "stria emit-c: unexpected extra argument '" << arg << "'\n";
                return 1;
            }
        }
        if (emitHeaderFlag && emitHeaderPath.empty()) {
            std::cerr << "stria emit-c: '--emit-header' requires a non-empty path\n";
            return 1;
        }
        if (emitHeaderFlag && !libMode) {
            std::cerr << "stria emit-c: '--emit-header' requires '--lib'\n";
            return 1;
        }
        if (inputPath.empty()) {
            std::cerr << "stria emit-c: expected <file.stria | dir | stria.toml>\n";
            return 1;
        }
        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        std::string cCode;
        std::string headerCode;
        std::string defaultOutName;
        NativeBuildInfo buildInfo;
        if (!compileToC(inputPath, sources, strings, diags, cCode, defaultOutName, buildInfo, libMode,
                        emitHeaderPath.empty() ? nullptr : &headerCode)) {
            std::cerr << diags.renderHuman(sources);
            return 1;
        }
        if (!diags.diagnostics().empty()) {
            std::cerr << diags.renderHuman(sources);
        }
        if (outputPath.empty()) {
            std::cout << cCode;
        } else {
            std::ofstream out(outputPath, std::ios::binary);
            out << cCode;
            if (!out.good()) {
                std::cerr << "stria emit-c: failed to write '" << outputPath << "'\n";
                return 1;
            }
        }
        if (!emitCppPath.empty()) {
            std::ofstream cppOut(emitCppPath, std::ios::binary);
            cppOut << buildInfo.cppBridgeSource;
            if (!cppOut.good()) {
                std::cerr << "stria emit-c: failed to write '" << emitCppPath << "'\n";
                return 1;
            }
        }
        if (!emitHeaderPath.empty()) {
            std::ofstream hdrOut(emitHeaderPath, std::ios::binary);
            hdrOut << headerCode;
            if (!hdrOut.good()) {
                std::cerr << "stria emit-c: failed to write '" << emitHeaderPath << "'\n";
                return 1;
            }
        }
        return 0;
    }

    if (cmd == "build" || cmd == "run") {
        const bool isRun = (cmd == "run");
        std::string inputPath;
        std::string outputPath;
        std::string emitHeaderPath;
        bool emitHeaderFlag = false;
        std::string cc = "cc";
        EmitKind emitKind = EmitKind::Exe;
        bool keepC = false;
        std::vector<std::string> runArgs;

        auto parseEmitKind = [&](std::string_view mode) -> bool {
            if (mode == "exe") {
                emitKind = EmitKind::Exe;
                return true;
            }
            if (mode == "staticlib") {
                emitKind = EmitKind::StaticLib;
                return true;
            }
            if (mode == "cdylib") {
                emitKind = EmitKind::Cdylib;
                return true;
            }
            std::cerr << "stria " << cmd << ": invalid --emit value '" << mode
                      << "' (expected exe, staticlib, or cdylib)\n";
            return false;
        };

        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (isRun && arg == "--") {
                for (int j = i + 1; j < argc; ++j) {
                    runArgs.emplace_back(argv[j]);
                }
                break;
            }
            if (!isRun && arg == "-o") {
                if (i + 1 >= argc) {
                    std::cerr << "stria " << cmd << ": missing value for '-o'\n";
                    return 1;
                }
                outputPath = argv[++i];
            } else if (!isRun && arg == "--emit") {
                if (i + 1 >= argc) {
                    std::cerr << "stria " << cmd << ": missing value for '--emit'\n";
                    return 1;
                }
                if (!parseEmitKind(argv[++i])) {
                    return 1;
                }
            } else if (!isRun && arg.starts_with("--emit=")) {
                if (!parseEmitKind(arg.substr(7))) {
                    return 1;
                }
            } else if (!isRun && arg == "--emit-header") {
                if (i + 1 >= argc) {
                    std::cerr << "stria " << cmd << ": missing value for '--emit-header'\n";
                    return 1;
                }
                emitHeaderFlag = true;
                emitHeaderPath = argv[++i];
            } else if (!isRun && arg.starts_with("--emit-header=")) {
                emitHeaderFlag = true;
                emitHeaderPath = std::string(arg.substr(14));
            } else if (arg == "--cc") {
                if (i + 1 >= argc) {
                    std::cerr << "stria " << cmd << ": missing value for '--cc'\n";
                    return 1;
                }
                cc = argv[++i];
            } else if (!isRun && arg == "--keep-c") {
                keepC = true;
            } else if (arg.starts_with("-")) {
                std::cerr << "stria " << cmd << ": unknown flag '" << arg << "'\n";
                return 1;
            } else if (inputPath.empty()) {
                inputPath = std::string(arg);
            } else {
                std::cerr << "stria " << cmd << ": unexpected extra argument '" << arg << "'\n";
                return 1;
            }
        }
        if (emitHeaderFlag && emitHeaderPath.empty()) {
            std::cerr << "stria " << cmd << ": '--emit-header' requires a non-empty path\n";
            return 1;
        }
        if (emitHeaderFlag && emitKind == EmitKind::Exe) {
            std::cerr << "stria " << cmd << ": '--emit-header' requires '--emit staticlib' or '--emit cdylib'\n";
            return 1;
        }
        if (inputPath.empty()) {
            std::cerr << "stria " << cmd << ": expected <file.stria | dir | stria.toml>\n";
            return 1;
        }

        const bool libraryMode = (emitKind != EmitKind::Exe);
        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        std::string cCode;
        std::string headerCode;
        std::string defaultOutName;
        NativeBuildInfo buildInfo;
        if (!compileToC(inputPath, sources, strings, diags, cCode, defaultOutName, buildInfo, libraryMode,
                        emitHeaderPath.empty() ? nullptr : &headerCode)) {
            std::cerr << diags.renderHuman(sources);
            return 1;
        }
        if (!diags.diagnostics().empty()) {
            std::cerr << diags.renderHuman(sources);
        }

        std::filesystem::path tmpDir;
        std::string err;
        if (!makeTempDir(tmpDir, err)) {
            std::cerr << "stria " << cmd << ": " << err << '\n';
            return 1;
        }
        const TempDirGuard guard(tmpDir);

        std::filesystem::path binPath;
        if (isRun) {
            binPath = tmpDir / "program";
        } else if (!outputPath.empty()) {
            binPath = outputPath;
        } else {
            std::string baseStem;
            if (isSafeOutputStem(defaultOutName)) {
                baseStem = defaultOutName;
            } else {
                const std::string stem = std::filesystem::path(inputPath).stem().string();
                baseStem = isSafeOutputStem(stem) ? stem : "a.out";
            }
            if (emitKind == EmitKind::StaticLib) {
                binPath = "lib" + baseStem + ".a";
            } else if (emitKind == EmitKind::Cdylib) {
                binPath = "lib" + baseStem + ".so";
            } else {
                binPath = baseStem;
            }
        }
        const std::filesystem::path cPath = keepC ? std::filesystem::path(binPath.string() + ".c") : (tmpDir / "out.c");
        {
            std::ofstream out(cPath, std::ios::binary);
            out << cCode;
            if (!out.good()) {
                std::cerr << "stria " << cmd << ": failed to write '" << cPath.string() << "'\n";
                return 1;
            }
        }

        if (!compileAndLinkProgram(cc, cPath, binPath, tmpDir, buildInfo, err, emitKind)) {
            if (!err.empty()) {
                std::cerr << "stria " << cmd << ": " << err << '\n';
            }
            return 1;
        }

        if (!emitHeaderPath.empty()) {
            std::ofstream hdrOut(emitHeaderPath, std::ios::binary);
            hdrOut << headerCode;
            if (!hdrOut.good()) {
                std::cerr << "stria " << cmd << ": failed to write '" << emitHeaderPath << "'\n";
                return 1;
            }
        }

        if (isRun) {
            std::vector<std::string> execCmd;
            execCmd.reserve(1 + runArgs.size());
            execCmd.push_back(binPath.string());
            execCmd.insert(execCmd.end(), runArgs.begin(), runArgs.end());
            const int runRc = spawnAndWait(execCmd, err);
            if (runRc < 0) {
                std::cerr << "stria run: " << err << '\n';
                return 1;
            }
            return runRc;
        }
        return 0;
    }

    if (cmd == "test") {
        std::string inputPath;
        std::string filter;
        std::string noTestsCli;
        bool hasNoTestsCli = false;
        std::string cc = "cc";
        bool jsonMode = false;

        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;

        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "--json") {
                jsonMode = true;
            } else if (arg == "--filter") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--filter'");
                } else {
                    filter = argv[++i];
                }
            } else if (arg.starts_with("--filter=")) {
                filter = std::string(arg.substr(9));
            } else if (arg == "--no-tests") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--no-tests'");
                } else {
                    noTestsCli = argv[++i];
                    hasNoTestsCli = true;
                }
            } else if (arg.starts_with("--no-tests=")) {
                noTestsCli = std::string(arg.substr(11));
                hasNoTestsCli = true;
            } else if (arg == "--cc") {
                if (i + 1 >= argc) {
                    diags.error("E_CLI_MISSING_VALUE", Stria::Span{}, "missing value for '--cc'");
                } else {
                    cc = argv[++i];
                }
            } else if (arg.starts_with("-")) {
                diags.error("E_CLI_UNKNOWN_FLAG", Stria::Span{}, "unknown flag '" + std::string(arg) + "'");
            } else if (inputPath.empty()) {
                inputPath = std::string(arg);
            } else {
                diags.error("E_CLI_EXTRA_ARG", Stria::Span{}, "unexpected extra argument '" + std::string(arg) + "'");
            }
        }
        if (hasNoTestsCli && noTestsCli != "error" && noTestsCli != "ok" && noTestsCli != "warn") {
            diags.error("E_CLI_INVALID_VALUE", Stria::Span{},
                        "invalid value '" + noTestsCli + "' for '--no-tests' (expected 'error', 'ok', or 'warn')");
        }
        if (inputPath.empty() && !diags.hasErrors()) {
            diags.error("E_CLI_NO_INPUT", Stria::Span{}, "expected <file.stria | dir | stria.toml>");
        }

        const auto t0 = std::chrono::steady_clock::now();
        Stria::AstPool ast;
        Stria::Program program;
        Stria::SemaResult sema;
        if (!diags.hasErrors()) {
            if (Stria::loadProgram(inputPath, sources, strings, ast, diags, program) && !diags.hasErrors()) {
                sema = Stria::checkProgram(ast, program, strings, diags);
            }
        }

        if (diags.hasErrors()) {
            const auto t1 = std::chrono::steady_clock::now();
            const double elapsedMs = std::chrono::duration<double, std::milli>(t1 - t0).count();
            if (jsonMode) {
                std::cout << diags.renderJson(sources, elapsedMs);
            } else {
                std::cerr << diags.renderHuman(sources);
            }
            return 1;
        }

        const bool entryIsStd =
            (program.entryModuleId < program.modules.size() && program.modules[program.entryModuleId].isStd);
        std::vector<uint32_t> selected;
        for (uint32_t i = 0; i < sema.tests.size(); ++i) {
            const auto& ti = sema.tests[i];
            if (ti.isStd && !entryIsStd) {
                continue;
            }
            const std::string fullName = ti.modulePath.empty() ? ti.name : (ti.modulePath + "::" + ti.name);
            if (!filter.empty() && fullName.find(filter) == std::string::npos
                && ti.name.find(filter) == std::string::npos) {
                continue;
            }
            selected.push_back(i);
        }

        if (selected.empty()) {
            std::string policy = hasNoTestsCli
                ? noTestsCli
                : (program.manifest && !program.manifest->noTests.empty() ? program.manifest->noTests : "ok");
            if (policy == "error") {
                diags.error("E_TEST_NONE", Stria::Span{}, "no tests matched");
                const auto t1 = std::chrono::steady_clock::now();
                const double elapsedMs = std::chrono::duration<double, std::milli>(t1 - t0).count();
                if (jsonMode) {
                    std::cout << diags.renderJson(sources, elapsedMs);
                } else {
                    std::cerr << diags.renderHuman(sources);
                }
                return 1;
            }
            if (policy == "warn") {
                std::cerr << "warning: no tests matched\n";
            }
            std::cout << "test result: ok. 0 passed, 0 failed\n";
            return 0;
        }

        Stria::EmitOptions opts;
        opts.testRunner = true;
        opts.selectedTestIndices = selected;
        const std::string cCode = Stria::emitProgramC11(ast, strings, sema, diags, &sources, opts);
        if (diags.hasErrors()) {
            const auto t1 = std::chrono::steady_clock::now();
            const double elapsedMs = std::chrono::duration<double, std::milli>(t1 - t0).count();
            if (jsonMode) {
                std::cout << diags.renderJson(sources, elapsedMs);
            } else {
                std::cerr << diags.renderHuman(sources);
            }
            return 1;
        }

        std::filesystem::path tmpDir;
        std::string err;
        if (!makeTempDir(tmpDir, err)) {
            std::cerr << "stria test: " << err << '\n';
            return 1;
        }
        const TempDirGuard guard(tmpDir);
        const std::filesystem::path cPath = tmpDir / "tests.c";
        const std::filesystem::path binPath = tmpDir / "tests_bin";
        {
            std::ofstream out(cPath, std::ios::binary);
            out << cCode;
            if (!out.good()) {
                std::cerr << "stria test: failed to write '" << cPath.string() << "'\n";
                return 1;
            }
        }

        const NativeBuildInfo buildInfo = NativeBuildInfo::fromSema(sema);
        if (!compileAndLinkProgram(cc, cPath, binPath, tmpDir, buildInfo, err)) {
            if (!err.empty()) {
                std::cerr << "stria test: " << err << '\n';
            }
            return 1;
        }
        const int runRc = spawnAndWait({binPath.string()}, err);
        if (runRc < 0) {
            std::cerr << "stria test: " << err << '\n';
            return 1;
        }
        return runRc;
    }

    if (cmd == "query") {
        auto emitCliError = [](bool jsonMode, std::string_view msg) -> int {
            if (jsonMode) {
                std::string out = "{\"ok\":false,\"error\":";
                Stria::appendJsonString(out, msg);
                out += "}\n";
                std::cout << out;
            } else {
                std::cerr << "stria query: " << msg << '\n';
            }
            return 1;
        };

        bool anyJsonFlag = false;
        for (int i = 2; i < argc; ++i) {
            if (std::string_view(argv[i]) == "--json") {
                anyJsonFlag = true;
                break;
            }
        }
        if (argc < 3) {
            return emitCliError(anyJsonFlag, "expected subcommand (symbols, type, layout, cap-trace, ir, c, cpp)");
        }

        const std::string_view sub = argv[2];
        if (sub != "symbols" && sub != "type" && sub != "layout" && sub != "cap-trace" && sub != "ir" && sub != "c"
            && sub != "cpp") {
            return emitCliError(anyJsonFlag, "unknown query subcommand '" + std::string(sub) + "'");
        }

        const bool allowModule =
            (sub == "symbols" || sub == "type" || sub == "layout" || sub == "cap-trace" || sub == "ir");
        const bool allowFilter = (sub == "symbols" || sub == "c" || sub == "cpp");
        const bool allowCap = (sub == "cap-trace");
        const bool allowStd = (sub == "cpp");
        const bool allowHeaderFlags = (sub == "c" || sub == "cpp");

        bool jsonMode = false;
        std::string moduleFilter;
        std::string nameFilter;
        std::string capFilter;
        std::string cppStd = "c++23";
        std::vector<std::string> includeDirs;
        std::vector<std::string> defines;
        std::vector<std::string> positional;

        auto takeOptVal = [&](int& idx, std::string_view flag, std::string& dst) -> bool {
            if (idx + 1 >= argc) {
                return false;
            }
            dst = argv[++idx];
            (void)flag;
            return true;
        };

        auto rejectFlagForSub = [&](std::string_view flag) -> int {
            return emitCliError(anyJsonFlag,
                                "flag '" + std::string(flag) + "' is not valid for 'stria query " + std::string(sub)
                                    + "'");
        };

        for (int i = 3; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "--json") {
                jsonMode = true;
            } else if (arg == "--module") {
                if (!allowModule) {
                    return rejectFlagForSub("--module");
                }
                if (!takeOptVal(i, arg, moduleFilter)) {
                    return emitCliError(anyJsonFlag, "missing value for '--module'");
                }
            } else if (arg.starts_with("--module=")) {
                if (!allowModule) {
                    return rejectFlagForSub("--module");
                }
                moduleFilter = std::string(arg.substr(9));
            } else if (arg == "--filter") {
                if (!allowFilter) {
                    return rejectFlagForSub("--filter");
                }
                if (!takeOptVal(i, arg, nameFilter)) {
                    return emitCliError(anyJsonFlag, "missing value for '--filter'");
                }
            } else if (arg.starts_with("--filter=")) {
                if (!allowFilter) {
                    return rejectFlagForSub("--filter");
                }
                nameFilter = std::string(arg.substr(9));
            } else if (arg == "--cap") {
                if (!allowCap) {
                    return rejectFlagForSub("--cap");
                }
                if (!takeOptVal(i, arg, capFilter)) {
                    return emitCliError(anyJsonFlag, "missing value for '--cap'");
                }
            } else if (arg.starts_with("--cap=")) {
                if (!allowCap) {
                    return rejectFlagForSub("--cap");
                }
                capFilter = std::string(arg.substr(6));
            } else if (arg == "--std") {
                if (!allowStd) {
                    return rejectFlagForSub("--std");
                }
                if (!takeOptVal(i, arg, cppStd)) {
                    return emitCliError(anyJsonFlag, "missing value for '--std'");
                }
            } else if (arg.starts_with("--std=")) {
                if (!allowStd) {
                    return rejectFlagForSub("--std");
                }
                cppStd = std::string(arg.substr(6));
            } else if (arg == "--include-dir") {
                if (!allowHeaderFlags) {
                    return rejectFlagForSub("--include-dir");
                }
                std::string val;
                if (!takeOptVal(i, arg, val)) {
                    return emitCliError(anyJsonFlag, "missing value for '--include-dir'");
                }
                includeDirs.push_back(std::move(val));
            } else if (arg.starts_with("--include-dir=")) {
                if (!allowHeaderFlags) {
                    return rejectFlagForSub("--include-dir");
                }
                includeDirs.emplace_back(arg.substr(14));
            } else if (arg == "--define") {
                if (!allowHeaderFlags) {
                    return rejectFlagForSub("--define");
                }
                std::string val;
                if (!takeOptVal(i, arg, val)) {
                    return emitCliError(anyJsonFlag, "missing value for '--define'");
                }
                defines.push_back(std::move(val));
            } else if (arg.starts_with("--define=")) {
                if (!allowHeaderFlags) {
                    return rejectFlagForSub("--define");
                }
                defines.emplace_back(arg.substr(9));
            } else if (arg.starts_with("-")) {
                return emitCliError(anyJsonFlag, "unknown flag '" + std::string(arg) + "'");
            } else {
                positional.emplace_back(arg);
            }
        }

        auto finishQuery = [&](const Stria::QueryResult& res) -> int {
            if (jsonMode) {
                std::cout << res.json;
            } else if (res.ok) {
                std::cout << res.human;
            } else {
                std::cerr << res.human;
            }
            return res.ok ? 0 : 1;
        };

        if (sub == "symbols") {
            if (positional.size() != 1) {
                return emitCliError(anyJsonFlag, "expected: stria query symbols <path>");
            }
            return finishQuery(
                Stria::querySymbols(Stria::SymbolsQueryOptions{positional[0], moduleFilter, nameFilter}));
        }
        if (sub == "type") {
            if (positional.size() != 2) {
                return emitCliError(anyJsonFlag, "expected: stria query type <path> <name>");
            }
            return finishQuery(Stria::queryType(Stria::TypeQueryOptions{positional[0], positional[1], moduleFilter}));
        }
        if (sub == "layout") {
            if (positional.size() != 2) {
                return emitCliError(anyJsonFlag, "expected: stria query layout <path> <TypeName>");
            }
            return finishQuery(
                Stria::queryLayout(Stria::LayoutQueryOptions{positional[0], positional[1], moduleFilter}));
        }
        if (sub == "cap-trace") {
            if (positional.size() != 2) {
                return emitCliError(anyJsonFlag, "expected: stria query cap-trace <path> <fn_name>");
            }
            return finishQuery(Stria::queryCapTrace(
                Stria::CapTraceQueryOptions{positional[0], positional[1], capFilter, moduleFilter}));
        }
        if (sub == "ir") {
            if (positional.empty() || positional.size() > 2) {
                return emitCliError(anyJsonFlag, "expected: stria query ir <path> [fn_name]");
            }
            const std::string fnName = (positional.size() == 2) ? positional[1] : std::string{};
            return finishQuery(Stria::queryIr(Stria::IrQueryOptions{positional[0], fnName, moduleFilter}));
        }
        if (sub == "c" || sub == "cpp") {
            if (positional.size() != 1) {
                return emitCliError(anyJsonFlag, "expected: stria query " + std::string(sub) + " <path_or_header>");
            }
            Stria::HeaderQueryOptions hopts;
            hopts.lang = (sub == "cpp") ? Stria::CIndexLang::Cpp : Stria::CIndexLang::C;
            hopts.path = positional[0];
            hopts.cppStd = cppStd;
            hopts.filter = nameFilter;
            hopts.includeDirs = std::move(includeDirs);
            hopts.defines = std::move(defines);
            return finishQuery(Stria::queryHeader(hopts));
        }

        return emitCliError(anyJsonFlag, "unknown query subcommand '" + std::string(sub) + "'");
    }

    if (cmd == "mcp") {
        if (argc > 2) {
            std::cerr << "stria mcp: unexpected argument '" << argv[2] << "'\n";
            return 1;
        }
        return Stria::runMcpServer(std::cin, std::cout);
    }

    if (cmd == "dump-ast") {
        if (argc < 3) {
            std::cerr << "stria dump-ast: expected <file.stria>\n";
            return 1;
        }
        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        std::string ioErr;
        const auto fid = sources.loadFile(argv[2], ioErr);
        if (!fid) {
            std::cerr << ioErr << '\n';
            return 1;
        }
        const auto tokens = Stria::lexFile(*fid, sources, strings, diags);
        Stria::AstPool ast;
        const Stria::NodeId root = Stria::parseFile(tokens, sources, strings, ast, diags);
        std::cout << Stria::dumpAst(ast, root, strings);
        if (!diags.diagnostics().empty()) {
            std::cerr << diags.renderHuman(sources);
        }
        return diags.hasErrors() ? 1 : 0;
    }

    std::cerr << "stria: unknown command '" << cmd << "'\n";
    printUsage();
    return 1;
}
