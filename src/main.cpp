// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "EmitC.h"
#include "Lexer.h"
#include "ModuleGraph.h"
#include "Parser.h"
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
              << "  stria emit-c <file.stria | dir | stria.toml> [-o <out.c>]\n"
              << "  stria build <file.stria | dir | stria.toml> [-o <binary>] [--cc <compiler>] [--keep-c]\n"
              << "  stria run <file.stria | dir | stria.toml> [--cc <compiler>]\n"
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

bool compileToC(const std::string& path, Stria::SourceManager& sources, Stria::StringPool& strings,
                Stria::DiagSink& diags, std::string& outC, std::string& defaultOutName)
{
    Stria::AstPool ast;
    Stria::Program program;
    if (!Stria::loadProgram(path, sources, strings, ast, diags, program)) {
        return false;
    }
    if (program.manifest && !program.manifest->packageName.empty()) {
        defaultOutName = program.manifest->packageName;
    } else if (program.entryModuleId < program.modules.size()) {
        defaultOutName = program.modules[program.entryModuleId].filePath.stem().string();
    }
    const Stria::SemaResult sema = Stria::checkProgram(ast, program, strings, diags);
    if (diags.hasErrors()) {
        return false;
    }
    outC = Stria::emitProgramC11(ast, strings, sema, diags, &sources);
    return !diags.hasErrors();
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
        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (arg == "-o") {
                if (i + 1 >= argc) {
                    std::cerr << "stria emit-c: missing value for '-o'\n";
                    return 1;
                }
                outputPath = argv[++i];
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
        if (inputPath.empty()) {
            std::cerr << "stria emit-c: expected <file.stria | dir | stria.toml>\n";
            return 1;
        }
        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        std::string cCode;
        std::string defaultOutName;
        if (!compileToC(inputPath, sources, strings, diags, cCode, defaultOutName)) {
            std::cerr << diags.renderHuman(sources);
            return 1;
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
        return 0;
    }

    if (cmd == "build" || cmd == "run") {
        const bool isRun = (cmd == "run");
        std::string inputPath;
        std::string outputPath;
        std::string cc = "cc";
        bool keepC = false;

        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (!isRun && arg == "-o") {
                if (i + 1 >= argc) {
                    std::cerr << "stria " << cmd << ": missing value for '-o'\n";
                    return 1;
                }
                outputPath = argv[++i];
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
        if (inputPath.empty()) {
            std::cerr << "stria " << cmd << ": expected <file.stria | dir | stria.toml>\n";
            return 1;
        }

        Stria::SourceManager sources;
        Stria::StringPool strings;
        Stria::DiagSink diags;
        std::string cCode;
        std::string defaultOutName;
        if (!compileToC(inputPath, sources, strings, diags, cCode, defaultOutName)) {
            std::cerr << diags.renderHuman(sources);
            return 1;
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
        } else if (isSafeOutputStem(defaultOutName)) {
            binPath = defaultOutName;
        } else {
            const std::string stem = std::filesystem::path(inputPath).stem().string();
            binPath = isSafeOutputStem(stem) ? std::filesystem::path(stem) : std::filesystem::path("a.out");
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

        const std::vector<std::string> ccArgs = {
            cc,   "-std=c11",       "-O2", "-Wall", "-Wextra", "-Werror=implicit-function-declaration", cPath.string(),
            "-o", binPath.string(), "-lm",
        };
        const int ccRc = spawnAndWait(ccArgs, err);
        if (ccRc != 0) {
            if (!err.empty()) {
                std::cerr << "stria " << cmd << ": " << err << '\n';
            }
            return 1;
        }

        if (isRun) {
            const int runRc = spawnAndWait({binPath.string()}, err);
            if (runRc < 0) {
                std::cerr << "stria run: " << err << '\n';
                return 1;
            }
            return runRc;
        }
        return 0;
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
