// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ast.h"
#include "Diag.h"
#include "Lexer.h"
#include "Parser.h"
#include "Source.h"

#include <chrono>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#ifndef STRIA_VERSION
#define STRIA_VERSION "0.1.0"
#endif

namespace {

void printUsage()
{
    std::cout << "Usage:\n"
              << "  stria check [--json] <file.stria>...\n"
              << "  stria dump-ast <file.stria>\n"
              << "  stria --version\n";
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
            } else if (arg.starts_with("--")) {
                diags.error("E_CLI_UNKNOWN_FLAG", Stria::Span{}, "unknown flag '" + std::string(arg) + "'");
            } else {
                files.emplace_back(arg);
            }
        }
        if (files.empty() && !diags.hasErrors()) {
            diags.error("E_CLI_NO_INPUT", Stria::Span{}, "expected at least one .stria file");
        }

        const auto t0 = std::chrono::steady_clock::now();
        if (!diags.hasErrors()) {
            for (const auto& path : files) {
                std::string ioErr;
                const auto fid = sources.loadFile(path, ioErr);
                if (!fid) {
                    diags.error("E_IO_OPEN", Stria::Span{}, ioErr);
                    continue;
                }
                const auto tokens = Stria::lexFile(*fid, sources, strings, diags);
                Stria::AstPool ast;
                (void)Stria::parseFile(tokens, sources, strings, ast, diags);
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
