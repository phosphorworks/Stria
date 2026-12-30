// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "EmitC.h"

#include "EscapeAnalysis.h"
#include "Lexer.h"
#include "Manifest.h"
#include "RangeAnalysis.h"
#include "Rvsdg.h"
#include "SpirvEmit.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace Stria {

namespace {

std::string stripNumericLiteral(std::string_view raw, bool& isBinary, bool& isHex)
{
    isBinary = false;
    isHex = false;
    std::string out;
    if (raw.size() >= 2 && raw[0] == '0' && (raw[1] == 'b' || raw[1] == 'B')) {
        isBinary = true;
        uint64_t val = 0;
        for (size_t i = 2; i < raw.size(); ++i) {
            const char c = raw[i];
            if (c == '_') {
                continue;
            }
            if (c == '0' || c == '1') {
                val = (val << 1U) | static_cast<uint64_t>(c - '0');
            } else {
                break;
            }
        }
        std::ostringstream oss;
        oss << "0x" << std::hex << val;
        return oss.str();
    }
    if (raw.size() >= 2 && raw[0] == '0' && (raw[1] == 'x' || raw[1] == 'X')) {
        isHex = true;
        out = "0x";
        for (size_t i = 2; i < raw.size(); ++i) {
            const char c = raw[i];
            if (c == '_') {
                continue;
            }
            const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) {
                break;
            }
            out.push_back(c);
        }
        return out;
    }
    bool sawExp = false;
    for (size_t i = 0; i < raw.size(); ++i) {
        const char c = raw[i];
        if (c == '_') {
            continue;
        }
        if ((c >= '0' && c <= '9') || c == '.') {
            out.push_back(c);
        } else if ((c == 'e' || c == 'E') && !sawExp) {
            sawExp = true;
            out.push_back(c);
            if (i + 1 < raw.size() && (raw[i + 1] == '+' || raw[i + 1] == '-')) {
                out.push_back(raw[++i]);
            }
        } else {
            break;
        }
    }
    return out;
}

bool parseUnsignedMagnitude(std::string_view raw, uint64_t& out)
{
    bool isBin = false;
    bool isHex = false;
    const std::string num = stripNumericLiteral(raw, isBin, isHex);
    if (num.empty()) {
        return false;
    }
    int base = 10;
    std::string_view digits = num;
    if (digits.starts_with("0x")) {
        base = 16;
        digits.remove_prefix(2);
    }
    uint64_t val = 0;
    const auto [ptr, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), val, base);
    if (ec != std::errc{} || ptr != digits.data() + digits.size()) {
        return false;
    }
    out = val;
    return true;
}

const char* typeShortTag(TypeKind k)
{
    switch (k) {
    case TypeKind::I8:
        return "i8";
    case TypeKind::I16:
        return "i16";
    case TypeKind::I32:
        return "i32";
    case TypeKind::I64:
        return "i64";
    case TypeKind::ISize:
        return "isize";
    case TypeKind::I128:
        return "i128";
    case TypeKind::U8:
        return "u8";
    case TypeKind::U16:
        return "u16";
    case TypeKind::U32:
        return "u32";
    case TypeKind::U64:
        return "u64";
    case TypeKind::USize:
        return "usize";
    case TypeKind::U128:
        return "u128";
    case TypeKind::F32:
        return "f32";
    case TypeKind::F64:
        return "f64";
    default:
        return "i32";
    }
}

std::string cStringLiteral(std::string_view s)
{
    std::string out = "\"";
    for (unsigned char ch : s) {
        if (ch == '\\') {
            out += "\\\\";
        } else if (ch == '"') {
            out += "\\\"";
        } else if (ch == '?') {
            out += "\\?";
        } else if (ch == '\n') {
            out += "\\n";
        } else if (ch == '\r') {
            out += "\\r";
        } else if (ch == '\t') {
            out += "\\t";
        } else if (ch >= 0x20 && ch < 0x7f) {
            out.push_back(static_cast<char>(ch));
        } else {
            char esc[8];
            std::snprintf(esc, sizeof(esc), "\\%03o", static_cast<unsigned>(ch));
            out += esc;
        }
    }
    out.push_back('"');
    return out;
}

class CEmitter
{
public:
    CEmitter(const AstPool& ast, const StringPool& strings, const SemaResult& sema, DiagSink& diags,
             const SourceManager* sources, const EmitOptions& opts = {})
        : m_ast(ast)
        , m_strings(strings)
        , m_sema(sema)
        , m_diags(diags)
        , m_sources(sources)
        , m_opts(opts)
    {
    }

    std::string emit(NodeId fileRoot)
    {
        if (fileRoot == kInvalidNode || m_ast.kinds[fileRoot] != NodeKind::File) {
            return {};
        }
        return emitProgram();
    }

    std::string emitProgram()
    {
        m_rvsdg = buildAndOptimizeRvsdg(m_ast, m_strings, m_sema);
        emitPrelude();
        emitTypeDefs();
        emitDropHelpers();
        emitTableHelpers();
        emitContainerHelpers();
        emitEmbeddedAssets();
        emitConsts();
        emitKernelSpirvData();
        emitFnPrototypes();
        emitWithAllocTrampolines();
        emitConcurrencyHelpers();
        std::ostringstream savedOut;
        m_out.swap(savedOut);
        emitFnBodies();
        emitLambdaBodies();
        if (m_opts.libraryMode) {
            emitCLibraryExports();
        } else if (m_opts.testRunner) {
            emitTestRunner();
        } else {
            emitMainWrapper();
        }
        const std::string bodiesStr = m_out.str();
        m_out.swap(savedOut);
        m_out << m_parForProtos.str();
        m_out << bodiesStr;
        m_out << m_parForDefs.str();

        return m_out.str();
    }

    static void replaceExactLine(std::string& text, std::string_view from, std::string_view to)
    {
        size_t pos = 0;
        while ((pos = text.find(from, pos)) != std::string::npos) {
            text.replace(pos, from.size(), to);
            pos += to.size();
        }
    }

    static std::string transformSplitHeaderGlobals(std::string header)
    {
        replaceExactLine(header, "static _Thread_local const stria_loc* stria_tls_trace[STRIA_TRACE_MAX];\n",
                         "#ifdef STRIA_DEFINE_GLOBALS\n"
                         "_Thread_local const stria_loc* stria_tls_trace[STRIA_TRACE_MAX];\n"
                         "#else\n"
                         "extern _Thread_local const stria_loc* stria_tls_trace[STRIA_TRACE_MAX];\n"
                         "#endif\n");
        replaceExactLine(header, "static _Thread_local size_t stria_tls_trace_len = 0;\n",
                         "#ifdef STRIA_DEFINE_GLOBALS\n"
                         "_Thread_local size_t stria_tls_trace_len = 0;\n"
                         "#else\n"
                         "extern _Thread_local size_t stria_tls_trace_len;\n"
                         "#endif\n");
        replaceExactLine(header, "static _Thread_local uint64_t stria_default_rng_state = 0x9e3779b97f4a7c15ULL;\n",
                         "#ifdef STRIA_DEFINE_GLOBALS\n"
                         "_Thread_local uint64_t stria_default_rng_state = 0x9e3779b97f4a7c15ULL;\n"
                         "#else\n"
                         "extern _Thread_local uint64_t stria_default_rng_state;\n"
                         "#endif\n");
        replaceExactLine(header,
                         "STRIA_MAYBE_UNUSED static _Thread_local stria_alloc_hook stria_tls_alloc_hook = { NULL, "
                         "NULL, NULL, NULL };\n",
                         "#ifdef STRIA_DEFINE_GLOBALS\n"
                         "_Thread_local stria_alloc_hook stria_tls_alloc_hook = { NULL, NULL, NULL, NULL };\n"
                         "#else\n"
                         "extern _Thread_local stria_alloc_hook stria_tls_alloc_hook;\n"
                         "#endif\n");
        replaceExactLine(header,
                         "STRIA_MAYBE_UNUSED static _Thread_local const stria_cancel_node* stria_tls_cancel = NULL;\n",
                         "#ifdef STRIA_DEFINE_GLOBALS\n"
                         "_Thread_local const stria_cancel_node* stria_tls_cancel = NULL;\n"
                         "#else\n"
                         "extern _Thread_local const stria_cancel_node* stria_tls_cancel;\n"
                         "#endif\n");
        replaceExactLine(header, "static stria_tasks_pool_state stria_tasks_pool;\n",
                         "#ifdef STRIA_DEFINE_GLOBALS\n"
                         "stria_tasks_pool_state stria_tasks_pool;\n"
                         "#else\n"
                         "extern stria_tasks_pool_state stria_tasks_pool;\n"
                         "#endif\n");
        replaceExactLine(header, "static pthread_once_t stria_tasks_pool_once = PTHREAD_ONCE_INIT;\n",
                         "#ifdef STRIA_DEFINE_GLOBALS\n"
                         "pthread_once_t stria_tasks_pool_once = PTHREAD_ONCE_INIT;\n"
                         "#else\n"
                         "extern pthread_once_t stria_tasks_pool_once;\n"
                         "#endif\n");
        replaceExactLine(header, "static _Thread_local int stria_tls_worker_id = -1;\n",
                         "#ifdef STRIA_DEFINE_GLOBALS\n"
                         "_Thread_local int stria_tls_worker_id = -1;\n"
                         "#else\n"
                         "extern _Thread_local int stria_tls_worker_id;\n"
                         "#endif\n");
        replaceExactLine(header, "static _Thread_local size_t stria_tls_steal_cursor = 0u;\n",
                         "#ifdef STRIA_DEFINE_GLOBALS\n"
                         "_Thread_local size_t stria_tls_steal_cursor = 0u;\n"
                         "#else\n"
                         "extern _Thread_local size_t stria_tls_steal_cursor;\n"
                         "#endif\n");
        replaceExactLine(header, "static volatile sig_atomic_t stria_sig_flags[64];\n",
                         "#ifdef STRIA_DEFINE_GLOBALS\n"
                         "volatile sig_atomic_t stria_sig_flags[64];\n"
                         "#else\n"
                         "extern volatile sig_atomic_t stria_sig_flags[64];\n"
                         "#endif\n");
        replaceExactLine(header, "static uint32_t stria_sig_active[64];\n",
                         "#ifdef STRIA_DEFINE_GLOBALS\n"
                         "uint32_t stria_sig_active[64];\n"
                         "#else\n"
                         "extern uint32_t stria_sig_active[64];\n"
                         "#endif\n");
        replaceExactLine(header, "static jmp_buf stria_test_jmp;\n",
                         "#ifdef STRIA_DEFINE_GLOBALS\n"
                         "jmp_buf stria_test_jmp;\n"
                         "#else\n"
                         "extern jmp_buf stria_test_jmp;\n"
                         "#endif\n");
        replaceExactLine(header, "static _Thread_local int stria_test_active = 0;\n",
                         "#ifdef STRIA_DEFINE_GLOBALS\n"
                         "_Thread_local int stria_test_active = 0;\n"
                         "#else\n"
                         "extern _Thread_local int stria_test_active;\n"
                         "#endif\n");
        replaceExactLine(header, "static const char* stria_test_err = NULL;\n",
                         "#ifdef STRIA_DEFINE_GLOBALS\n"
                         "const char* stria_test_err = NULL;\n"
                         "#else\n"
                         "extern const char* stria_test_err;\n"
                         "#endif\n");
        return "#ifndef STRIA_DECLS_H\n#define STRIA_DECLS_H\n\n" + header + "\n#endif /* STRIA_DECLS_H */\n";
    }

    SplitCProgram emitProgramSplit()
    {
        m_splitMode = true;
        m_rvsdg = buildAndOptimizeRvsdg(m_ast, m_strings, m_sema);
        emitPrelude();
        emitTypeDefs();
        emitDropHelpers();
        emitTableHelpers();
        emitContainerHelpers();
        emitEmbeddedAssets();
        emitConsts();
        emitKernelSpirvData();
        emitFnPrototypes();
        emitWithAllocTrampolines();
        emitConcurrencyHelpers();

        SplitCProgram result;
        result.declsHeader = transformSplitHeaderGlobals(m_out.str());

        std::map<uint32_t, std::vector<uint32_t>> modBuckets;
        std::vector<uint32_t> sharedFns;
        for (uint32_t fnIdx = 0; fnIdx < m_sema.fns.size(); ++fnIdx) {
            const auto& fn = m_sema.fns[fnIdx];
            if (!fn.hasBody) {
                continue;
            }
            if (fn.isKernel && fn.kernelIdx < m_sema.kernels.size()
                && m_sema.kernels[fn.kernelIdx].stage != ShaderStage::Compute) {
                continue;
            }
            if (fn.isGenericInst || fn.isCppBridge || fn.isOverlayWrapper) {
                sharedFns.push_back(fnIdx);
            } else {
                modBuckets[fn.moduleId].push_back(fnIdx);
            }
        }

        for (const auto& [modId, fnIndices] : modBuckets) {
            m_out.str("");
            m_out.clear();
            m_parForProtos.str("");
            m_parForProtos.clear();
            m_parForDefs.str("");
            m_parForDefs.clear();
            m_indForNextId = 0;
            for (uint32_t fnIdx : fnIndices) {
                m_tmpCounter = 0;
                m_labelCounter = 0;
                m_fnLocalRemap.clear();
                m_nextFnLocalOrd = 0;
                emitFnBody(fnIdx);
            }
            SplitCModuleUnit unit;
            unit.moduleId = modId;
            unit.isShared = false;
            unit.unitName = "mod_" + std::to_string(modId);
            unit.cSource = "#include \"stria_decls.h\"\n\n" + m_parForProtos.str() + m_out.str() + m_parForDefs.str();
            result.units.push_back(std::move(unit));
        }

        m_out.str("");
        m_out.clear();
        m_parForProtos.str("");
        m_parForProtos.clear();
        m_parForDefs.str("");
        m_parForDefs.clear();
        m_indForNextId = 0;
        for (uint32_t fnIdx : sharedFns) {
            m_tmpCounter = 0;
            m_labelCounter = 0;
            m_fnLocalRemap.clear();
            m_nextFnLocalOrd = 0;
            emitFnBody(fnIdx);
        }
        emitLambdaBodies();
        if (m_opts.libraryMode) {
            emitCLibraryExports();
        } else if (m_opts.testRunner) {
            emitTestRunner();
        } else {
            emitMainWrapper();
        }

        SplitCModuleUnit sharedUnit;
        sharedUnit.moduleId = 0;
        sharedUnit.isShared = true;
        sharedUnit.unitName = "mod_shared";
        sharedUnit.cSource = "#define STRIA_DEFINE_GLOBALS 1\n#include \"stria_decls.h\"\n\n" + m_parForProtos.str()
            + m_out.str() + m_parForDefs.str();
        result.units.push_back(std::move(sharedUnit));
        return result;
    }

    std::string emitCHeader()
    {
        const std::string prefix = sanitizeCExportPrefix(m_opts.exportPrefix);
        const std::string guard = cExportHeaderGuard(prefix);
        CApiExportPlan plan = buildCApiExportPlan(prefix);

        std::ostringstream hdr;
        hdr << "/* Generated by Stria compiler. Do not edit. */\n"
            << "#pragma once\n"
            << "#ifndef " << guard << "\n"
            << "#define " << guard << "\n\n"
            << "#include <stdbool.h>\n"
            << "#include <stddef.h>\n"
            << "#include <stdint.h>\n\n"
            << "#ifdef __cplusplus\n"
            << "extern \"C\" {\n"
            << "#endif\n\n";

        emitCApiDeclsBody(hdr, prefix, plan);

        hdr << "#ifdef __cplusplus\n"
            << "}\n"
            << "#endif\n\n"
            << "#endif /* " << guard << " */\n";
        return hdr.str();
    }

    std::string emitCppHeader()
    {
        const std::string prefix = sanitizeCExportPrefix(m_opts.exportPrefix);
        const std::string cGuard = cExportHeaderGuard(prefix);
        const std::string cppGuard = cExportHeaderGuard(prefix) + "PP";
        const std::string nsName = escapeCApiIdent(prefix);
        CApiExportPlan plan = buildCApiExportPlan(prefix);

        std::ostringstream hdr;
        hdr << "/* Generated by Stria compiler. Do not edit. */\n"
            << "#pragma once\n"
            << "#ifndef " << cppGuard << "\n"
            << "#define " << cppGuard << "\n\n"
            << "#include <concepts>\n"
            << "#include <cstddef>\n"
            << "#include <cstdint>\n"
            << "#include <expected>\n"
            << "#include <memory>\n"
            << "#include <span>\n"
            << "#include <stddef.h>\n"
            << "#include <stdint.h>\n"
            << "#include <string_view>\n"
            << "#include <type_traits>\n"
            << "#include <utility>\n\n"
            << "#ifndef " << cGuard << "\n"
            << "#define " << cGuard << "\n\n"
            << "extern \"C\" {\n\n";

        emitCApiDeclsBody(hdr, prefix, plan);

        hdr << "}\n\n"
            << "#endif /* " << cGuard << " */\n\n"
            << "namespace " << nsName << " {\n\n";

        emitCppApiNamespaceBody(hdr, prefix, plan);

        hdr << "} // namespace " << nsName << "\n\n"
            << "#endif /* " << cppGuard << " */\n";
        return hdr.str();
    }

private:
    struct CleanupItem
    {
        bool isDefer = false;
        bool isErrOnly = false;
        bool isDropEnv = false;
        NodeId deferExpr = kInvalidNode;
        uint32_t dropLocalId = 0;
        uint32_t dropEnvLamId = 0;
        TypeId dropType = kErrorType;
        std::string dropTmpName;
        std::string traceResetVar;
        std::string unlockMutexPtr;
        std::string scopeFinishVar;
        std::string arenaRestorePtr;
        std::string arenaRestoreMark;
        std::string allocRestoreVar;
        std::unordered_map<CapId, std::string> capVarNames;

        static CleanupItem makeDefer(NodeId expr, std::unordered_map<CapId, std::string> caps)
        {
            CleanupItem item;
            item.isDefer = true;
            item.deferExpr = expr;
            item.capVarNames = std::move(caps);
            return item;
        }
        static CleanupItem makeErrDefer(NodeId expr, std::unordered_map<CapId, std::string> caps)
        {
            CleanupItem item;
            item.isDefer = true;
            item.isErrOnly = true;
            item.deferExpr = expr;
            item.capVarNames = std::move(caps);
            return item;
        }
        static CleanupItem makeDropLocal(uint32_t lid, TypeId ty)
        {
            CleanupItem item;
            item.dropLocalId = lid;
            item.dropType = ty;
            return item;
        }
        static CleanupItem makeDropTmp(std::string name, TypeId ty)
        {
            CleanupItem item;
            item.dropType = ty;
            item.dropTmpName = std::move(name);
            return item;
        }
        static CleanupItem makeDropEnv(std::string envName, uint32_t lamId)
        {
            CleanupItem item;
            item.isDropEnv = true;
            item.dropTmpName = std::move(envName);
            item.dropEnvLamId = lamId;
            return item;
        }
        static CleanupItem makeTraceReset(std::string wmVar)
        {
            CleanupItem item;
            item.traceResetVar = std::move(wmVar);
            return item;
        }
        static CleanupItem makeUnlockMutex(std::string muPtr)
        {
            CleanupItem item;
            item.unlockMutexPtr = std::move(muPtr);
            return item;
        }
        static CleanupItem makeScopeFinish(std::string scVar)
        {
            CleanupItem item;
            item.scopeFinishVar = std::move(scVar);
            return item;
        }
        static CleanupItem makeArenaRestore(std::string arenaPtr, std::string markVar)
        {
            CleanupItem item;
            item.arenaRestorePtr = std::move(arenaPtr);
            item.arenaRestoreMark = std::move(markVar);
            return item;
        }
        static CleanupItem makeAllocRestore(std::string savedHookVar)
        {
            CleanupItem item;
            item.allocRestoreVar = std::move(savedHookVar);
            return item;
        }
    };

    struct LoopTarget
    {
        SymId label = kInvalidSym;
        std::string breakLabel;
        std::string continueLabel;
        size_t scopeDepth = 0;
        bool usedBreak = false;
        bool usedContinue = false;
    };

    const AstPool& m_ast;
    const StringPool& m_strings;
    const SemaResult& m_sema;
    DiagSink& m_diags;
    const SourceManager* m_sources = nullptr;
    EmitOptions m_opts;

    std::ostringstream m_out;
    std::ostringstream m_fnEnvDecls;
    uint32_t m_tmpCounter = 0;
    uint32_t m_labelCounter = 0;
    std::vector<std::vector<CleanupItem>> m_scopes;
    std::vector<LoopTarget> m_loops;
    std::unordered_map<CapId, std::string> m_capVarNames;
    std::unordered_map<uint32_t, CaptureMode> m_curLambdaCaptures;
    std::unordered_map<uint32_t, uint32_t> m_curIndForCaptures;
    std::ostringstream m_parForProtos;
    std::ostringstream m_parForDefs;
    uint32_t m_indForNextId = 0;
    EscapeAnalysisResult m_escape;
    TypeId m_curReturnType = kUnitType;
    TypeId m_curErrorType = kErrorType;
    std::string m_curFnName;
    size_t m_cleanupFloor = 0;
    size_t m_envDropFloor = 0;
    RvsdgModule m_rvsdg;
    std::vector<uint32_t> m_kernelSpirvWordCounts;
    bool m_inKernel = false;
    uint32_t m_curFnIdx = std::numeric_limits<uint32_t>::max();
    uint32_t m_curTailCallFnIdx = std::numeric_limits<uint32_t>::max();
    struct HoistedContainer
    {
        uint32_t rootLid = 0;
        SymId fieldSym = kInvalidSym;
        TypeId containerTy = kErrorType;
        TypeId elemTy = kErrorType;
        bool isVec = false;
        bool isMutAccess = false;
        bool needRangeGuard = false;
        std::string dataVar;
        std::string lenVar;
    };

    RangeState m_range;
    std::vector<HoistedContainer> m_hoistedContainers;
    std::unordered_set<NodeId> m_fastProvenIdxNodes;
    FileId m_lastLineFile = kInvalidFile;
    uint32_t m_lastLineNo = 0;
    bool m_splitMode = false;
    mutable std::unordered_map<uint32_t, uint32_t> m_fnLocalRemap;
    mutable uint32_t m_nextFnLocalOrd = 0;

    void resetLineDirectiveState()
    {
        m_lastLineFile = kInvalidFile;
        m_lastLineNo = 0;
    }

    void emitLineDirective(Span sp, std::ostringstream& out)
    {
        if (!m_opts.emitLineDirectives || m_sources == nullptr || sp.file == kInvalidFile
            || sp.file > m_sources->fileCount()) {
            return;
        }
        const LineCol lc = m_sources->lineCol(sp);
        if (lc.line == 0 || (sp.file == m_lastLineFile && lc.line == m_lastLineNo)) {
            return;
        }
        const std::string& path = m_sources->file(sp.file).path;
        if (path.empty()) {
            return;
        }
        m_lastLineFile = sp.file;
        m_lastLineNo = lc.line;
        out << "#line " << lc.line << " \"";
        for (char ch : path) {
            const unsigned char uch = static_cast<unsigned char>(ch);
            if (ch == '\\') {
                out << "\\\\";
            } else if (ch == '"') {
                out << "\\\"";
            } else if (ch == '?') {
                out << "\\?";
            } else if (uch < 0x20U || uch == 0x7FU) {
                char oct[8];
                std::snprintf(oct, sizeof(oct), "\\%03o", static_cast<unsigned>(uch));
                out << oct;
            } else {
                out << ch;
            }
        }
        out << "\"\n";
    }

    bool isProvenInBounds(NodeId idxExprNode) const
    {
        return idxExprNode != kInvalidNode && m_rvsdg.provenInBoundsAstNodes.contains(idxExprNode);
    }

    NodeId listItem(uint32_t start, uint32_t idx) const
    {
        const uint64_t pos = static_cast<uint64_t>(start) + static_cast<uint64_t>(idx);
        if (pos >= m_ast.listPool.size()) {
            return kInvalidNode;
        }
        return m_ast.listPool[static_cast<size_t>(pos)];
    }

    std::string freshTmp()
    {
        return "_t" + std::to_string(++m_tmpCounter);
    }
    std::string freshLabel(const char* prefix)
    {
        return std::string(prefix) + "_" + std::to_string(++m_labelCounter);
    }

    std::string localCName(uint32_t lid) const
    {
        uint32_t idNum = lid;
        if (m_splitMode) {
            const auto it = m_fnLocalRemap.find(lid);
            if (it != m_fnLocalRemap.end()) {
                idNum = it->second;
            } else {
                idNum = ++m_nextFnLocalOrd;
                m_fnLocalRemap.emplace(lid, idNum);
            }
        }
        return "l_" + std::to_string(idNum) + "_" + std::string(m_strings.view(m_sema.locals[lid].name));
    }

    std::string localSbufName(uint32_t lid) const
    {
        return localCName(lid) + "_sbuf";
    }

    const PromotedLocalInfo* promotedLocalInfo(uint32_t lid) const
    {
        const auto it = m_escape.promoted.find(lid);
        return (it != m_escape.promoted.end()) ? &it->second : nullptr;
    }

    uint32_t promotedLocalOfNode(NodeId n) const
    {
        if (n == kInvalidNode || n >= m_ast.kinds.size() || m_ast.kinds[n] != NodeKind::IdentExpr) {
            return 0U;
        }
        if (m_sema.nodeTargetKinds[n] != TargetKind::Local) {
            return 0U;
        }
        const uint32_t lid = m_sema.nodeTargets[n];
        return m_escape.promoted.contains(lid) ? lid : 0U;
    }

    bool passParamByPtr(TypeId ty, ParamMode mode) const
    {
        return isParamPassedByPtr(m_sema.types, ty, mode);
    }

    bool containsCPtrImpl(TypeId ty, std::vector<TypeId>& active) const
    {
        if (ty == kErrorType || ty == kNeverType || active.size() >= 64U) {
            return false;
        }
        if (std::ranges::contains(active, ty)) {
            return false;
        }
        active.push_back(ty);
        bool found = false;
        switch (m_sema.types.kindOf(ty)) {
        case TypeKind::CPtr:
        case TypeKind::CFn:
            found = true;
            break;
        case TypeKind::Distinct:
            found = containsCPtrImpl(m_sema.types.distinctInfo(ty).underlying, active);
            break;
        case TypeKind::Struct:
            for (const auto& f : m_sema.types.structInfo(ty).fields) {
                if (containsCPtrImpl(f.type, active)) {
                    found = true;
                    break;
                }
            }
            break;
        case TypeKind::Enum:
            for (const auto& v : m_sema.types.enumInfo(ty).variants) {
                for (TypeId pt : v.payloads) {
                    if (containsCPtrImpl(pt, active)) {
                        found = true;
                        break;
                    }
                }
                if (found) {
                    break;
                }
            }
            break;
        case TypeKind::Tuple:
            for (TypeId elem : m_sema.types.tupleInfo(ty).elems) {
                if (containsCPtrImpl(elem, active)) {
                    found = true;
                    break;
                }
            }
            break;
        case TypeKind::Array:
            found = containsCPtrImpl(m_sema.types.arrayInfo(ty).elem, active);
            break;
        case TypeKind::Vec:
            found = containsCPtrImpl(m_sema.types.vecInfo(ty).elem, active);
            break;
        case TypeKind::TempVec:
            found = containsCPtrImpl(m_sema.types.tempVecInfo(ty).elem, active);
            break;
        case TypeKind::ViewSlice:
            found = containsCPtrImpl(m_sema.types.viewSliceInfo(ty).elem, active);
            break;
        case TypeKind::Option:
            found = containsCPtrImpl(m_sema.types.optionInfo(ty).inner, active);
            break;
        case TypeKind::ErrorUnion:
            for (TypeId v : m_sema.types.errorUnionInfo(ty).variants) {
                if (containsCPtrImpl(v, active)) {
                    found = true;
                    break;
                }
            }
            break;
        case TypeKind::Table:
            for (const auto& c : m_sema.types.tableInfo(ty).cols) {
                if (containsCPtrImpl(c.type, active)) {
                    found = true;
                    break;
                }
            }
            break;
        case TypeKind::TableRow:
            for (const auto& c : m_sema.types.tableInfo(m_sema.types.tableRowTarget(ty)).cols) {
                if (containsCPtrImpl(c.type, active)) {
                    found = true;
                    break;
                }
            }
            break;
        default:
            break;
        }
        active.pop_back();
        return found;
    }

    bool isCPtrType(TypeId ty) const
    {
        std::vector<TypeId> active;
        return containsCPtrImpl(ty, active);
    }

    bool passParamConstPtr(TypeId ty, ParamMode mode) const
    {
        return mode == ParamMode::InBorrow && !m_sema.types.isInteriorMut(ty) && passParamByPtr(ty, mode);
    }

    void emitParamCType(TypeId ty, ParamMode mode, std::ostringstream& dst, bool allowRestrict) const
    {
        if (passParamConstPtr(ty, mode)) {
            dst << "const ";
        }
        dst << cType(ty);
        if (passParamByPtr(ty, mode)) {
            dst << '*';
            if (allowRestrict && (mode == ParamMode::Inout || mode == ParamMode::InBorrow)
                && !m_sema.types.isInteriorMut(ty) && !isCPtrType(ty)) {
                dst << " restrict";
            }
        }
    }

    static const char* cMemoryOrder(AtomicOrder ord)
    {
        switch (ord) {
        case AtomicOrder::Relaxed:
            return "memory_order_relaxed";
        case AtomicOrder::Acquire:
            return "memory_order_acquire";
        case AtomicOrder::Release:
            return "memory_order_release";
        case AtomicOrder::AcqRel:
            return "memory_order_acq_rel";
        case AtomicOrder::SeqCst:
            return "memory_order_seq_cst";
        }
        return "memory_order_seq_cst";
    }

    std::string localRef(uint32_t lid) const
    {
        if (const auto it = m_curIndForCaptures.find(lid); it != m_curIndForCaptures.end()) {
            return "(*_par->l_" + std::to_string(it->second) + ")";
        }
        if (const auto it = m_curLambdaCaptures.find(lid); it != m_curLambdaCaptures.end()) {
            if (it->second == CaptureMode::Move) {
                return localCName(lid);
            }
            return "(*_env->c_" + std::to_string(lid) + ")";
        }
        if (m_sema.locals[lid].isPassedByPtr) {
            return "(*" + localCName(lid) + ")";
        }
        return localCName(lid);
    }

    bool lambdaHasDropMove(const LambdaInfo& lam) const
    {
        for (const auto& cap : lam.captures) {
            if (cap.mode == CaptureMode::Move && m_sema.types.needsDrop(m_sema.locals[cap.localId].type)) {
                return true;
            }
        }
        return false;
    }

    std::string fnCName(uint32_t fnIdx) const
    {
        const auto& fn = m_sema.fns[fnIdx];
        if (fn.isExternC) {
            return fn.externSymbol;
        }
        if (fn.isGenericInst) {
            return "stria_m" + std::to_string(fn.moduleId) + "_gfn_" + std::to_string(fnIdx) + "_"
                + std::string(m_strings.view(fn.name));
        }
        if (fn.isImplMethod) {
            return "stria_m" + std::to_string(fn.moduleId) + "_ifn_" + std::to_string(fnIdx) + "_"
                + std::string(m_strings.view(fn.name));
        }
        return "stria_m" + std::to_string(fn.moduleId) + "_fn_" + std::string(m_strings.view(fn.name));
    }

    std::string constCName(uint32_t cid) const
    {
        const auto& ci = m_sema.consts[cid];
        return "stria_m" + std::to_string(ci.moduleId) + "_const_" + std::string(m_strings.view(ci.name));
    }

    // Value C type (Unit is represented as `stria_unit`, never `void`, so locals/fields/tuples/options work).
    std::string cType(TypeId tid) const
    {
        switch (m_sema.types.kindOf(tid)) {
        case TypeKind::Error:
        case TypeKind::Unit:
        case TypeKind::Never:
            return "stria_unit";
        case TypeKind::Bool:
            return "bool";
        case TypeKind::I8:
            return "int8_t";
        case TypeKind::I16:
            return "int16_t";
        case TypeKind::I32:
            return "int32_t";
        case TypeKind::I64:
            return "int64_t";
        case TypeKind::ISize:
            return "ptrdiff_t";
        case TypeKind::I128:
            return "stria_i128";
        case TypeKind::U8:
            return "uint8_t";
        case TypeKind::U16:
            return "uint16_t";
        case TypeKind::U32:
            return "uint32_t";
        case TypeKind::U64:
            return "uint64_t";
        case TypeKind::USize:
            return "size_t";
        case TypeKind::U128:
            return "stria_u128";
        case TypeKind::F32:
            return "float";
        case TypeKind::F64:
            return "double";
        case TypeKind::Str:
            return "stria_str";
        case TypeKind::U16Le:
            return "stria_u16_le";
        case TypeKind::U32Le:
            return "stria_u32_le";
        case TypeKind::U64Le:
            return "stria_u64_le";
        case TypeKind::U16Be:
            return "stria_u16_be";
        case TypeKind::U32Be:
            return "stria_u32_be";
        case TypeKind::U64Be:
            return "stria_u64_be";
        case TypeKind::I16Le:
            return "stria_i16_le";
        case TypeKind::I32Le:
            return "stria_i32_le";
        case TypeKind::I64Le:
            return "stria_i64_le";
        case TypeKind::I16Be:
            return "stria_i16_be";
        case TypeKind::I32Be:
            return "stria_i32_be";
        case TypeKind::I64Be:
            return "stria_i64_be";
        case TypeKind::Struct: {
            const auto& si = m_sema.types.structInfo(tid);
            if (si.isExternC && !si.isOpaque && !si.isCppOpaque && !si.externCName.empty()) {
                return si.externCName;
            }
            if (si.isGenericInst) {
                return "stria_m" + std::to_string(si.moduleId) + "_gs_" + std::to_string(tid) + "_"
                    + std::string(m_strings.view(si.name));
            }
            return "stria_m" + std::to_string(si.moduleId) + "_s_" + std::to_string(tid) + "_"
                + std::string(m_strings.view(si.name));
        }
        case TypeKind::Table: {
            const auto& ti = m_sema.types.tableInfo(tid);
            return "stria_m" + std::to_string(ti.moduleId) + "_tbl_" + std::string(m_strings.view(ti.name));
        }
        case TypeKind::TableRow:
            return cType(m_sema.types.tableRowTarget(tid)) + "_row";
        case TypeKind::Enum: {
            const auto& ei = m_sema.types.enumInfo(tid);
            if (ei.isOpenExternC) {
                return !ei.externCName.empty() ? ei.externCName : "int32_t";
            }
            if (ei.isGenericInst) {
                return "stria_m" + std::to_string(ei.moduleId) + "_ge_" + std::to_string(tid) + "_"
                    + std::string(m_strings.view(ei.name));
            }
            return "stria_m" + std::to_string(ei.moduleId) + "_e_" + std::string(m_strings.view(ei.name));
        }
        case TypeKind::Distinct: {
            const auto& di = m_sema.types.distinctInfo(tid);
            return "stria_m" + std::to_string(di.moduleId) + "_d_" + std::to_string(tid) + "_"
                + std::string(m_strings.view(di.name));
        }
        case TypeKind::Tuple:
            return "stria_tup_" + std::to_string(tid);
        case TypeKind::Option:
            return "stria_opt_" + std::to_string(tid);
        case TypeKind::Array:
            return "stria_arr_" + std::to_string(tid);
        case TypeKind::ViewSlice:
            return "stria_slice_" + std::to_string(tid);
        case TypeKind::ErrorTrace:
            return "stria_error_trace";
        case TypeKind::CStr:
            return "stria_cstr";
        case TypeKind::ErrorUnion:
            return "stria_eu_" + std::to_string(tid);
        case TypeKind::CapHandler:
            return capCType(m_sema.types.capHandlerInfo(tid).capId);
        case TypeKind::FnType:
            return "stria_fn_" + std::to_string(tid);
        case TypeKind::BitUInt: {
            const uint8_t bits = m_sema.types.bitUIntBits(tid);
            if (bits <= 8) {
                return "uint8_t";
            }
            if (bits <= 16) {
                return "uint16_t";
            }
            if (bits <= 32) {
                return "uint32_t";
            }
            return "uint64_t";
        }
        case TypeKind::SimdVec:
            return "stria_vec_" + std::to_string(tid);
        case TypeKind::Atomic:
            return "stria_atomic_" + std::to_string(tid);
        case TypeKind::WeakLock:
            return "stria_wlock_" + std::to_string(tid);
        case TypeKind::ScopeHandle:
            return "stria_scope";
        case TypeKind::Task:
            return "stria_task_" + std::to_string(tid);
        case TypeKind::JoinHandle:
            return "stria_jhandle_" + std::to_string(tid);
        case TypeKind::ArcBox:
            return "stria_arc_" + std::to_string(tid);
        case TypeKind::WeakBox:
            return "stria_weak_" + std::to_string(tid);
        case TypeKind::CPtr: {
            const auto& cp = m_sema.types.cPtrInfo(tid);
            if (cp.pointee == kUnitType) {
                return cp.isMut ? "void*" : "void const*";
            }
            std::string inner;
            if (m_sema.types.kindOf(cp.pointee) == TypeKind::Struct && m_sema.types.structInfo(cp.pointee).isExternC
                && !m_sema.types.structInfo(cp.pointee).externCName.empty()) {
                inner = m_sema.types.structInfo(cp.pointee).externCName;
            } else {
                inner = cType(cp.pointee);
            }
            return inner + (cp.isMut ? "*" : " const*");
        }
        case TypeKind::CFn:
            return "stria_cfn_" + std::to_string(tid);
        case TypeKind::String:
            return "stria_string";
        case TypeKind::BumpArena:
            return "stria_bump_arena";
        case TypeKind::TempStr:
            return "stria_temp_str";
        case TypeKind::Vec:
            return "stria_vec_" + std::to_string(tid);
        case TypeKind::TempVec:
            return "stria_tvec_" + std::to_string(tid);
        case TypeKind::Id:
            return "stria_id_" + std::to_string(m_sema.types.idInfo(tid).tableType);
        case TypeKind::Sampler2D:
        case TypeKind::Sampler2DArray:
        case TypeKind::StorageImage2D:
        case TypeKind::Texture2D:
        case TypeKind::Sampler:
        case TypeKind::Sampler3D:
        case TypeKind::SamplerCube:
        case TypeKind::Sampler2DShadow:
        case TypeKind::Uniform:
            return "stria_unit";
        }
        return "stria_unit";
    }

    const char* structFieldPrefix(TypeId tid) const
    {
        if (m_sema.types.kindOf(tid) == TypeKind::TableRow) {
            return "c_";
        }
        if (m_sema.types.kindOf(tid) == TypeKind::Struct) {
            const auto& si = m_sema.types.structInfo(tid);
            if (si.isExternC && !si.isOpaque && !si.isCppOpaque) {
                return "";
            }
        }
        return "f_";
    }

    bool capHasHandler(CapId cid) const
    {
        return cid == kCapScratch || (cid < m_sema.caps.size() && !m_sema.caps[cid].methods.empty());
    }

    static std::string capCType(CapId cid)
    {
        if (cid == kCapScratch) {
            return "stria_bump_arena";
        }
        return "stria_cap_" + std::to_string(cid);
    }

    static std::string capPtrCType(CapId cid)
    {
        if (cid == kCapScratch) {
            return "stria_bump_arena*";
        }
        return "const " + capCType(cid) + "*";
    }

    static TypeId normOkType(TypeId okTy)
    {
        if (okTy == kUnitType || okTy == kNeverType || okTy == kErrorType) {
            return kUnitType;
        }
        return okTy;
    }

    static std::string resultCType(TypeId okTy, TypeId errTy)
    {
        return "stria_res_" + std::to_string(normOkType(okTy)) + "_" + std::to_string(errTy);
    }

    std::string cFnReturnType(TypeId tid, TypeId errTy = kErrorType) const
    {
        if (errTy != kErrorType) {
            return resultCType(tid, errTy);
        }
        if (tid == kUnitType || tid == kNeverType || tid == kErrorType) {
            return "void";
        }
        return cType(tid);
    }

    std::string dropFnName(TypeId tid) const
    {
        return "stria_drop_t" + std::to_string(tid);
    }

    bool needTasksPool() const
    {
        return m_sema.usesTasksPool || (m_opts.testRunner && m_sema.testsUseTasksPool);
    }

    void emitPrelude()
    {
        m_out << "/* Generated by Stria compiler (ISO C11). */\n";
        if (m_sema.usesSyscall) {
            m_out << "#if defined(__linux__)\n"
                  << "#ifndef _GNU_SOURCE\n"
                  << "#define _GNU_SOURCE\n"
                  << "#endif\n"
                  << "#elif defined(__FreeBSD__)\n"
                  << "#ifndef _POSIX_C_SOURCE\n"
                  << "#define _POSIX_C_SOURCE 200809L\n"
                  << "#endif\n"
                  << "#ifndef _ISOC11_SOURCE\n"
                  << "#define _ISOC11_SOURCE\n"
                  << "#endif\n"
                  << "#elif defined(__APPLE__)\n"
                  << "#ifndef _DARWIN_C_SOURCE\n"
                  << "#define _DARWIN_C_SOURCE\n"
                  << "#endif\n"
                  << "#elif defined(__OpenBSD__)\n"
                  << "#ifndef _BSD_SOURCE\n"
                  << "#define _BSD_SOURCE\n"
                  << "#endif\n"
                  << "#elif defined(__NetBSD__)\n"
                  << "#ifndef _NETBSD_SOURCE\n"
                  << "#define _NETBSD_SOURCE\n"
                  << "#endif\n"
                  << "#endif\n";
        }
        if (m_sema.usesConcurrency) {
            m_out << "#if !defined(__APPLE__) && !defined(__FreeBSD__) && !defined(_WIN32)\n"
                  << "#ifndef _POSIX_C_SOURCE\n"
                  << "#define _POSIX_C_SOURCE 200809L\n"
                  << "#endif\n"
                  << "#endif\n";
        }
        m_out << "#if defined(__clang__) || !defined(__GNUC__)\n"
              << "#pragma STDC FP_CONTRACT OFF\n"
              << "#endif\n"
              << "#include <float.h>\n"
              << "#include <inttypes.h>\n"
              << "#include <limits.h>\n"
              << "#include <math.h>\n"
              << "#include <stdbool.h>\n"
              << "#include <stddef.h>\n"
              << "#include <stdint.h>\n"
              << "#include <stdio.h>\n"
              << "#include <stdlib.h>\n"
              << "#ifdef _WIN32\n"
              << "#include <malloc.h>\n"
              << "#endif\n"
              << "#include <string.h>\n"
              << "#include <time.h>\n";
        if (m_opts.testRunner) {
            m_out << "#include <errno.h>\n"
                  << "#include <setjmp.h>\n";
        }
        if (m_sema.usesAtomics || m_sema.usesConcurrency) {
            m_out << "#include <stdatomic.h>\n";
        }
        if (needTasksPool()) {
            m_out << "#if !defined(__wasi__)\n"
                  << "#include <pthread.h>\n"
                  << "#if defined(_WIN32)\n"
                  << "#ifndef WIN32_LEAN_AND_MEAN\n"
                  << "#define WIN32_LEAN_AND_MEAN\n"
                  << "#endif\n"
                  << "#include <windows.h>\n"
                  << "#else\n"
                  << "#include <signal.h>\n"
                  << "#include <unistd.h>\n"
                  << "#endif\n"
                  << "#endif\n";
        } else if (m_sema.usesConcurrency) {
            m_out << "#if !defined(__wasi__)\n"
                  << "#include <pthread.h>\n"
                  << "#if !defined(_WIN32)\n"
                  << "#include <unistd.h>\n"
                  << "#endif\n"
                  << "#endif\n";
        }
        if (m_sema.usesSyscall) {
            m_out << "#if defined(__linux__)\n"
                  << "#include <errno.h>\n"
                  << "#include <fcntl.h>\n"
                  << "#include <signal.h>\n"
                  << "#include <sys/syscall.h>\n"
                  << "#include <unistd.h>\n"
                  << "#elif defined(__FreeBSD__)\n"
                  << "#include <errno.h>\n"
                  << "#include <signal.h>\n"
                  << "#include <sys/syscall.h>\n"
                  << "#include <sys/types.h>\n"
                  << "#include <unistd.h>\n"
                  << "#elif defined(_WIN32)\n"
                  << "#ifndef WIN32_LEAN_AND_MEAN\n"
                  << "#define WIN32_LEAN_AND_MEAN\n"
                  << "#endif\n"
                  << "#include <windows.h>\n"
                  << "#endif\n";
        }
        if (m_sema.usesBacktrace) {
            m_out << "#if (defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)) && (defined(__GNUC__) || "
                     "defined(__clang__))\n"
                  << "#include <unwind.h>\n"
                  << "#elif defined(__GLIBC__) || defined(__APPLE__)\n"
                  << "#include <execinfo.h>\n"
                  << "#elif defined(_WIN32)\n"
                  << "#ifndef WIN32_LEAN_AND_MEAN\n"
                  << "#define WIN32_LEAN_AND_MEAN\n"
                  << "#endif\n"
                  << "#include <windows.h>\n"
                  << "#endif\n";
        }
        if (!m_sema.types.allSimdVecTypes().empty() || !m_sema.kernels.empty()) {
            m_out << "#if defined(__SSE2__)\n"
                  << "#include <emmintrin.h>\n"
                  << "#endif\n";
        }
        for (const auto& hdr : m_sema.cIncludeHeaders) {
            if (!isSafeHeaderIncludePath(hdr)) {
                continue;
            }
            m_out << "#include \"" << hdr << "\"\n";
        }
        m_out << "\n"
              << "#if defined(__GNUC__) || defined(__clang__)\n"
              << "#define STRIA_MAYBE_UNUSED __attribute__((unused))\n"
              << "#define STRIA_NOINLINE __attribute__((noinline))\n"
              << "#define STRIA_COLD __attribute__((cold))\n"
              << "#define STRIA_LIKELY(x) __builtin_expect(!!(x), 1)\n"
              << "#define STRIA_UNLIKELY(x) __builtin_expect(!!(x), 0)\n"
              << "#elif defined(_MSC_VER)\n"
              << "#define STRIA_MAYBE_UNUSED\n"
              << "#define STRIA_NOINLINE __declspec(noinline)\n"
              << "#define STRIA_COLD\n"
              << "#define STRIA_LIKELY(x) (x)\n"
              << "#define STRIA_UNLIKELY(x) (x)\n"
              << "#else\n"
              << "#define STRIA_MAYBE_UNUSED\n"
              << "#define STRIA_NOINLINE\n"
              << "#define STRIA_COLD\n"
              << "#define STRIA_LIKELY(x) (x)\n"
              << "#define STRIA_UNLIKELY(x) (x)\n"
              << "#endif\n\n"
              << "typedef struct { uint8_t _unit; } stria_unit;\n"
              << "__extension__ typedef __int128 stria_i128;\n"
              << "__extension__ typedef unsigned __int128 stria_u128;\n"
              << "#define STRIA_U128_MAX ((stria_u128)(~(stria_u128)0u))\n"
              << "#define STRIA_I128_MAX ((stria_i128)(STRIA_U128_MAX >> 1u))\n"
              << "#define STRIA_I128_MIN (-STRIA_I128_MAX - (stria_i128)1)\n"
              << "typedef struct { const char* data; size_t len; } stria_str;\n"
              << "typedef const char* stria_cstr;\n"
              << "typedef struct { const char* file; const char* fn_name; uint32_t line; uint32_t col; } stria_loc;\n"
              << "typedef struct { size_t start; size_t end; } stria_error_trace;\n\n"
              << "#define STRIA_TRACE_MAX 64u\n"
              << "static _Thread_local const stria_loc* stria_tls_trace[STRIA_TRACE_MAX];\n"
              << "static _Thread_local size_t stria_tls_trace_len = 0;\n\n"
              << "STRIA_MAYBE_UNUSED static inline size_t stria_trace_mark(void) { return stria_tls_trace_len; }\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_trace_reset(size_t mark) {\n"
              << "    if (mark <= stria_tls_trace_len) { stria_tls_trace_len = mark; }\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_trace_push(const stria_loc* loc) {\n"
              << "    if (stria_tls_trace_len < STRIA_TRACE_MAX) { stria_tls_trace[stria_tls_trace_len++] = loc; }\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline size_t stria_error_trace_len(stria_error_trace t) {\n"
              << "    return (t.end >= t.start) ? (t.end - t.start) : 0u;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_error_trace_print(stria_error_trace t) {\n"
              << "    for (size_t i = t.start; i < t.end && i < STRIA_TRACE_MAX; ++i) {\n"
              << "        const stria_loc* loc = stria_tls_trace[i];\n"
              << "        fprintf(stderr, \"  at %s (%s:%\" PRIu32 \":%\" PRIu32 \")\\n\", loc->fn_name, loc->file, "
                 "loc->line, loc->col);\n"
              << "    }\n"
              << "}\n\n"
              << "STRIA_MAYBE_UNUSED static uint64_t stria_default_clock_now_ns(void) {\n"
              << "    struct timespec ts;\n"
              << "    if (timespec_get(&ts, TIME_UTC) == TIME_UTC) {\n"
              << "        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;\n"
              << "    }\n"
              << "    return 0ULL;\n"
              << "}\n"
              << "static _Thread_local uint64_t stria_default_rng_state = 0x9e3779b97f4a7c15ULL;\n"
              << "STRIA_MAYBE_UNUSED static uint64_t stria_default_rng_next_u64(void) {\n"
              << "    uint64_t z = (stria_default_rng_state += 0x9e3779b97f4a7c15ULL);\n"
              << "    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;\n"
              << "    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;\n"
              << "    return z ^ (z >> 31);\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static uint64_t stria_default_clock_now_ns_cap(void* _env) {\n"
              << "    (void)_env;\n"
              << "    return stria_default_clock_now_ns();\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static uint64_t stria_default_rng_next_u64_cap(void* _env) {\n"
              << "    (void)_env;\n"
              << "    return stria_default_rng_next_u64();\n"
              << "}\n\n";
        if (m_opts.testRunner) {
            m_out << "static jmp_buf stria_test_jmp;\n"
                  << "static _Thread_local int stria_test_active = 0;\n"
                  << "static const char* stria_test_err = NULL;\n\n"
                  << "STRIA_MAYBE_UNUSED STRIA_COLD static inline _Noreturn void stria_trap(const char* msg) {\n"
                  << "    if (stria_test_active) {\n"
                  << "        stria_test_err = msg;\n"
                  << "        longjmp(stria_test_jmp, 1);\n"
                  << "    }\n"
                  << "    fflush(stdout);\n"
                  << "    fprintf(stderr, \"stria trap: %s\\n\", msg);\n"
                  << "    abort();\n"
                  << "}\n\n";
        } else {
            m_out << "STRIA_MAYBE_UNUSED STRIA_COLD static inline _Noreturn void stria_trap(const char* msg) {\n"
                  << "    fflush(stdout);\n"
                  << "    fprintf(stderr, \"stria trap: %s\\n\", msg);\n"
                  << "    abort();\n"
                  << "}\n\n";
        }
        m_out << "STRIA_MAYBE_UNUSED static inline size_t stria_sys_raw_copy_from(void* dst_data, size_t "
                 "dst_len, uint64_t src_addr, size_t len) {\n"
              << "    if (len == 0u) { return 0u; }\n"
              << "    if (src_addr == 0u || dst_data == NULL || len > dst_len || src_addr > (uint64_t)UINTPTR_MAX "
                 "|| (uint64_t)len > (uint64_t)UINTPTR_MAX - src_addr) { return 0u; }\n"
              << "    memmove(dst_data, (const void*)(uintptr_t)src_addr, len);\n"
              << "    return len;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline size_t stria_sys_raw_copy_to(uint64_t dst_addr, const void* "
                 "src_data, size_t src_len, size_t len) {\n"
              << "    if (len == 0u) { return 0u; }\n"
              << "    if (dst_addr == 0u || src_data == NULL || len > src_len || dst_addr > (uint64_t)UINTPTR_MAX "
                 "|| (uint64_t)len > (uint64_t)UINTPTR_MAX - dst_addr) { return 0u; }\n"
              << "    memmove((void*)(uintptr_t)dst_addr, src_data, len);\n"
              << "    return len;\n"
              << "}\n";
        if (m_sema.usesAtomics || m_sema.usesSyscall) {
            m_out << "STRIA_MAYBE_UNUSED static inline uint32_t stria_sys_atomic_load_u32_acq(uint64_t addr) {\n"
                  << "    if (STRIA_UNLIKELY(addr == 0u || (addr & 3u) != 0u || addr > (uint64_t)UINTPTR_MAX)) {\n"
                  << "        stria_trap(\"Sys.atomic_load_u32_acq: null or unaligned address\");\n"
                  << "    }\n"
                  << "    return __atomic_load_n((const volatile uint32_t*)(uintptr_t)addr, __ATOMIC_ACQUIRE);\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline void stria_sys_atomic_store_u32_rel(uint64_t addr, uint32_t "
                     "val) {\n"
                  << "    if (STRIA_UNLIKELY(addr == 0u || (addr & 3u) != 0u || addr > (uint64_t)UINTPTR_MAX)) {\n"
                  << "        stria_trap(\"Sys.atomic_store_u32_rel: null or unaligned address\");\n"
                  << "    }\n"
                  << "    __atomic_store_n((volatile uint32_t*)(uintptr_t)addr, val, __ATOMIC_RELEASE);\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline uint32_t stria_sys_atomic_fetch_add_u32_seq_cst(uint64_t addr, "
                     "uint32_t delta) {\n"
                  << "    if (STRIA_UNLIKELY(addr == 0u || (addr & 3u) != 0u || addr > (uint64_t)UINTPTR_MAX)) {\n"
                  << "        stria_trap(\"Sys.atomic_fetch_add_u32_seq_cst: null or unaligned address\");\n"
                  << "    }\n"
                  << "    return __atomic_fetch_add((volatile uint32_t*)(uintptr_t)addr, delta, __ATOMIC_SEQ_CST);\n"
                  << "}\n";
        }
        if (m_sema.usesSyscall) {
            m_out
                << "#if (defined(__FreeBSD__) || defined(__DragonFly__)) && (!defined(__BSD_VISIBLE) || "
                   "!__BSD_VISIBLE)\n"
                << "extern void arc4random_buf(void*, size_t);\n"
                << "#endif\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_os_entropy(uint8_t* ptr, size_t len) {\n"
                << "    if (len == 0u) { return 0; }\n"
                << "    if (ptr == NULL) { return -1; }\n"
                << "    size_t target = len;\n"
                << "#if SIZE_MAX > INT64_MAX\n"
                << "    if (target > (size_t)INT64_MAX) { target = (size_t)INT64_MAX; }\n"
                << "#endif\n"
                << "#if defined(__linux__)\n"
                << "    size_t done = 0u;\n"
                << "    bool use_urandom = false;\n"
                << "    while (done < target) {\n"
                << "#if defined(SYS_getrandom)\n"
                << "        if (!use_urandom) {\n"
                << "            size_t rem = target - done;\n"
                << "            if (rem > 256u) { rem = 256u; }\n"
                << "            errno = 0;\n"
                << "            long r = syscall((long)SYS_getrandom, (void*)(ptr + done), rem, 0u);\n"
                << "            if (r > 0) { done += (size_t)r; continue; }\n"
                << "            if (r == -1L && errno == EINTR) { continue; }\n"
                << "            if (r == -1L && errno == ENOSYS) { use_urandom = true; }\n"
                << "            else { return (done > 0u) ? (int64_t)done : ((r == -1L && errno != 0) ? "
                   "-(int64_t)errno : -1); }\n"
                << "        }\n"
                << "#else\n"
                << "        use_urandom = true;\n"
                << "#endif\n"
                << "        if (use_urandom) {\n"
                << "            int fd;\n"
                << "            do { fd = open(\"/dev/urandom\", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == "
                   "EINTR);\n"
                << "            if (fd < 0) { return (done > 0u) ? (int64_t)done : (errno ? -(int64_t)errno : "
                   "-(int64_t)EIO); }\n"
                << "            while (done < target) {\n"
                << "                size_t urem = target - done;\n"
                << "                if (urem > 4096u) { urem = 4096u; }\n"
                << "                ssize_t nr = read(fd, (void*)(ptr + done), urem);\n"
                << "                if (nr > 0) { done += (size_t)nr; }\n"
                << "                else if (nr < 0 && errno == EINTR) { continue; }\n"
                << "                else { int err = (nr < 0 && errno != 0) ? errno : EIO; close(fd); return "
                   "(done > 0u) ? (int64_t)done : -(int64_t)err; }\n"
                << "            }\n"
                << "            close(fd);\n"
                << "        }\n"
                << "    }\n"
                << "    return (int64_t)done;\n"
                << "#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) "
                   "|| defined(__DragonFly__)\n"
                << "    arc4random_buf(ptr, target);\n"
                << "    return (int64_t)target;\n"
                << "#elif defined(_WIN32)\n"
                << "    typedef BOOLEAN (WINAPI *stria_rtl_gen_random_fn)(PVOID, ULONG);\n"
                << "    HMODULE adv = GetModuleHandleA(\"advapi32.dll\");\n"
                << "    if (!adv) { adv = LoadLibraryA(\"advapi32.dll\"); }\n"
                << "    if (!adv) { return -1; }\n"
                << "    FARPROC proc = GetProcAddress(adv, \"SystemFunction036\");\n"
                << "    if (!proc) { return -1; }\n"
                << "    stria_rtl_gen_random_fn fn = (stria_rtl_gen_random_fn)(void (*)(void))proc;\n"
                << "    size_t done = 0u;\n"
                << "    while (done < target) {\n"
                << "        size_t rem = target - done;\n"
                << "        ULONG chunk = (rem > 0x7FFFFFFFu) ? 0x7FFFFFFFu : (ULONG)rem;\n"
                << "        if (!fn(ptr + done, chunk)) { return (done > 0u) ? (int64_t)done : -1; }\n"
                << "        done += (size_t)chunk;\n"
                << "    }\n"
                << "    return (int64_t)done;\n"
                << "#else\n"
                << "    (void)ptr;\n"
                << "    (void)target;\n"
                << "    return -1;\n"
                << "#endif\n"
                << "}\n"
                << "#if defined(__linux__)\n"
                << "static volatile sig_atomic_t stria_sig_flags[64];\n"
                << "static uint32_t stria_sig_active[64];\n"
                << "STRIA_MAYBE_UNUSED static void stria_sig_flag_handler(int sig) {\n"
                << "    if (sig > 0 && sig < 64) {\n"
                << "        __atomic_store_n(&stria_sig_flags[sig], 1, __ATOMIC_RELEASE);\n"
                << "    }\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int32_t stria_sys_signal_flag_install(int32_t signum) {\n"
                << "    if (signum < 1 || signum >= 64 || signum == 9 || signum == 19) { return -EINVAL; }\n"
                << "    uint32_t expected = 0u;\n"
                << "    if (!__atomic_compare_exchange_n(&stria_sig_active[signum], &expected, 1u, false, "
                   "__ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {\n"
                << "        return -EBUSY;\n"
                << "    }\n"
                << "    __atomic_store_n(&stria_sig_flags[signum], 0, __ATOMIC_RELEASE);\n"
                << "    struct sigaction sa;\n"
                << "    memset(&sa, 0, sizeof(sa));\n"
                << "    sa.sa_handler = stria_sig_flag_handler;\n"
                << "    sigemptyset(&sa.sa_mask);\n"
                << "    sa.sa_flags = 0;\n"
                << "    if (sigaction(signum, &sa, NULL) != 0) {\n"
                << "        int32_t err = -errno;\n"
                << "        __atomic_store_n(&stria_sig_active[signum], 0u, __ATOMIC_RELEASE);\n"
                << "        return err;\n"
                << "    }\n"
                << "    return 0;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static bool stria_sys_signal_flag_check(int32_t signum) {\n"
                << "    if (signum < 1 || signum >= 64) { return false; }\n"
                << "    return __atomic_load_n(&stria_sig_flags[signum], __ATOMIC_ACQUIRE) != 0;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static bool stria_sys_signal_flag_take(int32_t signum) {\n"
                << "    if (signum < 1 || signum >= 64) { return false; }\n"
                << "    return __atomic_exchange_n(&stria_sig_flags[signum], 0, __ATOMIC_ACQ_REL) != 0;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int32_t stria_sys_signal_flag_restore(int32_t signum) {\n"
                << "    if (signum < 1 || signum >= 64 || signum == 9 || signum == 19) { return -EINVAL; }\n"
                << "    struct sigaction sa;\n"
                << "    memset(&sa, 0, sizeof(sa));\n"
                << "    sa.sa_handler = SIG_DFL;\n"
                << "    sigemptyset(&sa.sa_mask);\n"
                << "    sa.sa_flags = 0;\n"
                << "    if (sigaction(signum, &sa, NULL) != 0) { return -errno; }\n"
                << "    __atomic_store_n(&stria_sig_flags[signum], 0, __ATOMIC_RELEASE);\n"
                << "    __atomic_store_n(&stria_sig_active[signum], 0u, __ATOMIC_RELEASE);\n"
                << "    return 0;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall0(int64_t nr) {\n"
                << "    errno = 0; long r = syscall((long)nr);\n"
                << "    return (r == -1L && errno != 0) ? -(int64_t)errno : (int64_t)r;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall1(int64_t nr, int64_t a0) {\n"
                << "    errno = 0; long r = syscall((long)nr, (long)a0);\n"
                << "    return (r == -1L && errno != 0) ? -(int64_t)errno : (int64_t)r;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall2(int64_t nr, int64_t a0, int64_t a1) {\n"
                << "    errno = 0; long r = syscall((long)nr, (long)a0, (long)a1);\n"
                << "    return (r == -1L && errno != 0) ? -(int64_t)errno : (int64_t)r;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall3(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2) {\n"
                << "    errno = 0; long r = syscall((long)nr, (long)a0, (long)a1, (long)a2);\n"
                << "    return (r == -1L && errno != 0) ? -(int64_t)errno : (int64_t)r;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall4(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2, int64_t a3) {\n"
                << "    errno = 0; long r = syscall((long)nr, (long)a0, (long)a1, (long)a2, (long)a3);\n"
                << "    return (r == -1L && errno != 0) ? -(int64_t)errno : (int64_t)r;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall5(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2, int64_t a3, int64_t a4) {\n"
                << "    errno = 0; long r = syscall((long)nr, (long)a0, (long)a1, (long)a2, (long)a3, (long)a4);\n"
                << "    return (r == -1L && errno != 0) ? -(int64_t)errno : (int64_t)r;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall6(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2, int64_t a3, int64_t a4, int64_t a5) {\n"
                << "    errno = 0; long r = syscall((long)nr, (long)a0, (long)a1, (long)a2, (long)a3, (long)a4, "
                   "(long)a5);\n"
                << "    return (r == -1L && errno != 0) ? -(int64_t)errno : (int64_t)r;\n"
                << "}\n"
                << "#elif defined(__FreeBSD__)\n"
                << "static volatile sig_atomic_t stria_sig_flags[64];\n"
                << "static uint32_t stria_sig_active[64];\n"
                << "STRIA_MAYBE_UNUSED static void stria_sig_flag_handler(int sig) {\n"
                << "    if (sig > 0 && sig < 64) {\n"
                << "        __atomic_store_n(&stria_sig_flags[sig], 1, __ATOMIC_RELEASE);\n"
                << "    }\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int32_t stria_sys_signal_flag_install(int32_t signum) {\n"
                << "    if (signum < 1 || signum >= 64 || signum == SIGKILL || signum == SIGSTOP) { return -EINVAL; }\n"
                << "    uint32_t expected = 0u;\n"
                << "    if (!__atomic_compare_exchange_n(&stria_sig_active[signum], &expected, 1u, false, "
                   "__ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {\n"
                << "        return -EBUSY;\n"
                << "    }\n"
                << "    __atomic_store_n(&stria_sig_flags[signum], 0, __ATOMIC_RELEASE);\n"
                << "    struct sigaction sa;\n"
                << "    memset(&sa, 0, sizeof(sa));\n"
                << "    sa.sa_handler = stria_sig_flag_handler;\n"
                << "    sigemptyset(&sa.sa_mask);\n"
                << "    sa.sa_flags = 0;\n"
                << "    if (sigaction(signum, &sa, NULL) != 0) {\n"
                << "        int32_t err = -errno;\n"
                << "        __atomic_store_n(&stria_sig_active[signum], 0u, __ATOMIC_RELEASE);\n"
                << "        return err;\n"
                << "    }\n"
                << "    return 0;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static bool stria_sys_signal_flag_check(int32_t signum) {\n"
                << "    if (signum < 1 || signum >= 64) { return false; }\n"
                << "    return __atomic_load_n(&stria_sig_flags[signum], __ATOMIC_ACQUIRE) != 0;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static bool stria_sys_signal_flag_take(int32_t signum) {\n"
                << "    if (signum < 1 || signum >= 64) { return false; }\n"
                << "    return __atomic_exchange_n(&stria_sig_flags[signum], 0, __ATOMIC_ACQ_REL) != 0;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int32_t stria_sys_signal_flag_restore(int32_t signum) {\n"
                << "    if (signum < 1 || signum >= 64 || signum == SIGKILL || signum == SIGSTOP) { return -EINVAL; }\n"
                << "    struct sigaction sa;\n"
                << "    memset(&sa, 0, sizeof(sa));\n"
                << "    sa.sa_handler = SIG_DFL;\n"
                << "    sigemptyset(&sa.sa_mask);\n"
                << "    sa.sa_flags = 0;\n"
                << "    if (sigaction(signum, &sa, NULL) != 0) { return -errno; }\n"
                << "    __atomic_store_n(&stria_sig_flags[signum], 0, __ATOMIC_RELEASE);\n"
                << "    __atomic_store_n(&stria_sig_active[signum], 0u, __ATOMIC_RELEASE);\n"
                << "    return 0;\n"
                << "}\n"
                << "#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall0(int64_t nr) {\n"
                << "    int64_t ret = nr;\n"
                << "    __asm__ __volatile__(\"syscall\\n\\tjnc 1f\\n\\tnegq %0\\n\\t1:\" : \"+a\"(ret) : : \"rcx\", "
                   "\"rdx\", \"r11\", \"cc\", \"memory\");\n"
                << "    return ret;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall1(int64_t nr, int64_t a0) {\n"
                << "    int64_t ret = nr;\n"
                << "    __asm__ __volatile__(\"syscall\\n\\tjnc 1f\\n\\tnegq %0\\n\\t1:\" : \"+a\"(ret) : \"D\"(a0) "
                   ": \"rcx\", \"rdx\", \"r11\", \"cc\", \"memory\");\n"
                << "    return ret;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall2(int64_t nr, int64_t a0, int64_t a1) {\n"
                << "    int64_t ret = nr;\n"
                << "    __asm__ __volatile__(\"syscall\\n\\tjnc 1f\\n\\tnegq %0\\n\\t1:\" : \"+a\"(ret) : \"D\"(a0), "
                   "\"S\"(a1) : \"rcx\", \"rdx\", \"r11\", \"cc\", \"memory\");\n"
                << "    return ret;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall3(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2) {\n"
                << "    int64_t ret = nr;\n"
                << "    __asm__ __volatile__(\"syscall\\n\\tjnc 1f\\n\\tnegq %0\\n\\t1:\" : \"+a\"(ret), \"+d\"(a2) "
                   ": \"D\"(a0), \"S\"(a1) : \"rcx\", \"r11\", \"cc\", \"memory\");\n"
                << "    return ret;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall4(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2, int64_t a3) {\n"
                << "    int64_t ret = nr;\n"
                << "    register int64_t r_a3 __asm__(\"r10\") = a3;\n"
                << "    __asm__ __volatile__(\"syscall\\n\\tjnc 1f\\n\\tnegq %0\\n\\t1:\" : \"+a\"(ret), \"+d\"(a2) "
                   ": \"D\"(a0), \"S\"(a1), \"r\"(r_a3) : \"rcx\", \"r11\", \"cc\", \"memory\");\n"
                << "    return ret;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall5(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2, int64_t a3, int64_t a4) {\n"
                << "    int64_t ret = nr;\n"
                << "    register int64_t r_a3 __asm__(\"r10\") = a3;\n"
                << "    register int64_t r_a4 __asm__(\"r8\") = a4;\n"
                << "    __asm__ __volatile__(\"syscall\\n\\tjnc 1f\\n\\tnegq %0\\n\\t1:\" : \"+a\"(ret), \"+d\"(a2) "
                   ": \"D\"(a0), \"S\"(a1), \"r\"(r_a3), \"r\"(r_a4) : \"rcx\", \"r11\", \"cc\", \"memory\");\n"
                << "    return ret;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall6(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2, int64_t a3, int64_t a4, int64_t a5) {\n"
                << "    int64_t ret = nr;\n"
                << "    register int64_t r_a3 __asm__(\"r10\") = a3;\n"
                << "    register int64_t r_a4 __asm__(\"r8\") = a4;\n"
                << "    register int64_t r_a5 __asm__(\"r9\") = a5;\n"
                << "    __asm__ __volatile__(\"syscall\\n\\tjnc 1f\\n\\tnegq %0\\n\\t1:\" : \"+a\"(ret), \"+d\"(a2) "
                   ": \"D\"(a0), \"S\"(a1), \"r\"(r_a3), \"r\"(r_a4), \"r\"(r_a5) : \"rcx\", \"r11\", \"cc\", "
                   "\"memory\");\n"
                << "    return ret;\n"
                << "}\n"
                << "#else\n"
                << "extern off_t __syscall(int64_t number, ...);\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall0(int64_t nr) {\n"
                << "    errno = 0; off_t r = __syscall(nr);\n"
                << "    return (r == (off_t)-1 && errno != 0) ? -(int64_t)errno : (int64_t)r;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall1(int64_t nr, int64_t a0) {\n"
                << "    errno = 0; off_t r = __syscall(nr, a0);\n"
                << "    return (r == (off_t)-1 && errno != 0) ? -(int64_t)errno : (int64_t)r;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall2(int64_t nr, int64_t a0, int64_t a1) {\n"
                << "    errno = 0; off_t r = __syscall(nr, a0, a1);\n"
                << "    return (r == (off_t)-1 && errno != 0) ? -(int64_t)errno : (int64_t)r;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall3(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2) {\n"
                << "    errno = 0; off_t r = __syscall(nr, a0, a1, a2);\n"
                << "    return (r == (off_t)-1 && errno != 0) ? -(int64_t)errno : (int64_t)r;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall4(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2, int64_t a3) {\n"
                << "    errno = 0; off_t r = __syscall(nr, a0, a1, a2, a3);\n"
                << "    return (r == (off_t)-1 && errno != 0) ? -(int64_t)errno : (int64_t)r;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall5(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2, int64_t a3, int64_t a4) {\n"
                << "    errno = 0; off_t r = __syscall(nr, a0, a1, a2, a3, a4);\n"
                << "    return (r == (off_t)-1 && errno != 0) ? -(int64_t)errno : (int64_t)r;\n"
                << "}\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall6(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2, int64_t a3, int64_t a4, int64_t a5) {\n"
                << "    errno = 0; off_t r = __syscall(nr, a0, a1, a2, a3, a4, a5);\n"
                << "    return (r == (off_t)-1 && errno != 0) ? -(int64_t)errno : (int64_t)r;\n"
                << "}\n"
                << "#endif\n"
                << "#else\n"
                << "STRIA_MAYBE_UNUSED static int32_t stria_sys_signal_flag_install(int32_t signum) { (void)signum; "
                   "stria_trap(\"Sys.signal_flag requires Linux or FreeBSD\"); }\n"
                << "STRIA_MAYBE_UNUSED static bool stria_sys_signal_flag_check(int32_t signum) { (void)signum; "
                   "stria_trap(\"Sys.signal_flag requires Linux or FreeBSD\"); }\n"
                << "STRIA_MAYBE_UNUSED static bool stria_sys_signal_flag_take(int32_t signum) { (void)signum; "
                   "stria_trap(\"Sys.signal_flag requires Linux or FreeBSD\"); }\n"
                << "STRIA_MAYBE_UNUSED static int32_t stria_sys_signal_flag_restore(int32_t signum) { (void)signum; "
                   "stria_trap(\"Sys.signal_flag requires Linux or FreeBSD\"); }\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall0(int64_t nr) { (void)nr; "
                   "stria_trap(\"Sys.syscall requires Linux or FreeBSD\"); }\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall1(int64_t nr, int64_t a0) { (void)nr; "
                   "(void)a0; stria_trap(\"Sys.syscall requires Linux or FreeBSD\"); }\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall2(int64_t nr, int64_t a0, int64_t a1) { "
                   "(void)nr; (void)a0; (void)a1; stria_trap(\"Sys.syscall requires Linux or FreeBSD\"); }\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall3(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2) { (void)nr; (void)a0; (void)a1; (void)a2; stria_trap(\"Sys.syscall requires Linux or "
                   "FreeBSD\"); }\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall4(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2, int64_t a3) { (void)nr; (void)a0; (void)a1; (void)a2; (void)a3; stria_trap(\"Sys.syscall "
                   "requires Linux or FreeBSD\"); }\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall5(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2, int64_t a3, int64_t a4) { (void)nr; (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; "
                   "stria_trap(\"Sys.syscall requires Linux or FreeBSD\"); }\n"
                << "STRIA_MAYBE_UNUSED static int64_t stria_sys_syscall6(int64_t nr, int64_t a0, int64_t a1, int64_t "
                   "a2, int64_t a3, int64_t a4, int64_t a5) { (void)nr; (void)a0; (void)a1; (void)a2; (void)a3; "
                   "(void)a4; (void)a5; stria_trap(\"Sys.syscall requires Linux or FreeBSD\"); }\n"
                << "#endif\n\n";
        }
        if (m_sema.usesBacktrace) {
            m_out << "#if (defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)) && (defined(__GNUC__) || "
                     "defined(__clang__))\n"
                  << "typedef struct stria_bt_unwind_state {\n"
                  << "    uint64_t* out;\n"
                  << "    size_t limit;\n"
                  << "    size_t skip;\n"
                  << "    size_t count;\n"
                  << "} stria_bt_unwind_state;\n"
                  << "STRIA_MAYBE_UNUSED static _Unwind_Reason_Code stria_bt_unwind_cb(struct _Unwind_Context* ctx, "
                     "void* arg) {\n"
                  << "    stria_bt_unwind_state* st = (stria_bt_unwind_state*)arg;\n"
                  << "    uintptr_t ip = _Unwind_GetIP(ctx);\n"
                  << "    if (ip == 0u) { return _URC_END_OF_STACK; }\n"
                  << "    if (st->skip > 0u) { st->skip -= 1u; return _URC_NO_REASON; }\n"
                  << "    if (st->count < st->limit) { st->out[st->count++] = (uint64_t)ip; }\n"
                  << "    if (st->count >= st->limit) { return _URC_END_OF_STACK; }\n"
                  << "    return _URC_NO_REASON;\n"
                  << "}\n"
                  << "#endif\n"
                  << "STRIA_MAYBE_UNUSED STRIA_NOINLINE static size_t stria_rt_capture_backtrace(uint64_t* out, "
                     "size_t cap) {\n"
                  << "    if (out == NULL || cap == 0u) { return 0u; }\n"
                  << "    size_t limit = (cap > 128u) ? 128u : cap;\n"
                  << "#if (defined(__linux__) || defined(__FreeBSD__) || defined(__APPLE__)) && (defined(__GNUC__) || "
                     "defined(__clang__))\n"
                  << "    stria_bt_unwind_state st = { out, limit, 2u, 0u };\n"
                  << "    _Unwind_Backtrace(stria_bt_unwind_cb, &st);\n"
                  << "    return st.count;\n"
                  << "#elif defined(__GLIBC__) || defined(__APPLE__)\n"
                  << "    void* raw[130];\n"
                  << "    size_t want = limit + 2u;\n"
                  << "    int n = backtrace(raw, (int)want);\n"
                  << "    if (n <= 0) { return 0u; }\n"
                  << "    size_t total = ((size_t)n > want) ? want : (size_t)n;\n"
                  << "    if (total <= 2u) { return 0u; }\n"
                  << "    size_t count = total - 2u;\n"
                  << "    if (count > limit) { count = limit; }\n"
                  << "    for (size_t i = 0u; i < count; ++i) {\n"
                  << "        out[i] = (uint64_t)(uintptr_t)raw[i + 2u];\n"
                  << "    }\n"
                  << "    return count;\n"
                  << "#elif defined(_WIN32)\n"
                  << "    void* raw[128];\n"
                  << "    USHORT n = CaptureStackBackTrace(2u, (DWORD)limit, raw, NULL);\n"
                  << "    size_t count = ((size_t)n > limit) ? limit : (size_t)n;\n"
                  << "    for (size_t i = 0u; i < count; ++i) {\n"
                  << "        out[i] = (uint64_t)(uintptr_t)raw[i];\n"
                  << "    }\n"
                  << "    return count;\n"
                  << "#else\n"
                  << "    (void)limit;\n"
                  << "    return 0u;\n"
                  << "#endif\n"
                  << "}\n\n";
        }
        if (m_sema.usesAtomics || m_sema.usesConcurrency) {
            m_out << "STRIA_MAYBE_UNUSED static inline void stria_spin_loop_hint(void) {\n"
                  << "#if (defined(__x86_64__) || defined(__i386__)) && (defined(__GNUC__) || defined(__clang__))\n"
                  << "    __builtin_ia32_pause();\n"
                  << "#elif defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))\n"
                  << "    __asm__ volatile(\"yield\" ::: \"memory\");\n"
                  << "#else\n"
                  << "    atomic_signal_fence(memory_order_seq_cst);\n"
                  << "#endif\n"
                  << "}\n\n";
        }
        m_out << "STRIA_MAYBE_UNUSED static inline void stria_assert(bool cond) {\n"
              << "    if (STRIA_UNLIKELY(!cond)) { stria_trap(\"assertion failed\"); }\n"
              << "}\n\n"
              << "STRIA_MAYBE_UNUSED static inline size_t stria_bounds_check(size_t idx, size_t len) {\n"
              << "    if (STRIA_UNLIKELY(idx >= len)) { stria_trap(\"index out of bounds\"); }\n"
              << "    return idx;\n"
              << "}\n\n"
              << "STRIA_MAYBE_UNUSED static inline size_t stria_checked_mul_size(size_t a, size_t b) {\n"
              << "    size_t r;\n"
              << "    if (STRIA_UNLIKELY(__builtin_mul_overflow(a, b, &r))) { stria_trap(\"out of memory\"); }\n"
              << "    return r;\n"
              << "}\n\n"
              << "typedef struct stria_alloc_hook {\n"
              << "    void* ctx;\n"
              << "    void* (*alloc_fn)(void* ctx, size_t size, size_t align);\n"
              << "    void* (*realloc_fn)(void* ctx, void* ptr, size_t old_size, size_t new_size, size_t align);\n"
              << "    void (*free_fn)(void* ctx, void* ptr, size_t size, size_t align);\n"
              << "} stria_alloc_hook;\n"
              << "STRIA_MAYBE_UNUSED static _Thread_local stria_alloc_hook stria_tls_alloc_hook = { NULL, NULL, NULL, "
                 "NULL };\n\n";
        if (m_sema.usesConcurrency || needTasksPool()) {
            m_out << "typedef struct stria_cancel_node stria_cancel_node;\n"
                  << "struct stria_cancel_node {\n"
                  << "    _Atomic bool cancelled;\n"
                  << "    const stria_cancel_node* parent;\n"
                  << "};\n"
                  << "STRIA_MAYBE_UNUSED static _Thread_local const stria_cancel_node* stria_tls_cancel = NULL;\n"
                  << "STRIA_MAYBE_UNUSED static inline void stria_scope_cancel(stria_cancel_node* c) {\n"
                  << "    if (c) { atomic_store_explicit(&c->cancelled, true, memory_order_release); }\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline bool stria_scope_is_cancelled(const stria_cancel_node* c) {\n"
                  << "    while (c) {\n"
                  << "        if (atomic_load_explicit(&c->cancelled, memory_order_acquire)) { return true; }\n"
                  << "        c = c->parent;\n"
                  << "    }\n"
                  << "    return false;\n"
                  << "}\n"
                  << "typedef struct stria_scope_node stria_scope_node;\n"
                  << "struct stria_scope_node {\n"
                  << "    stria_scope_node* next;\n"
                  << "    stria_scope_node* q_next;\n"
                  << "    void (*run_task)(stria_scope_node* node);\n"
                  << "    void (*cleanup)(stria_scope_node* node, bool drop_result);\n"
                  << "    const stria_cancel_node* parent_cancel;\n"
                  << "    stria_alloc_hook parent_alloc;\n"
                  << "    _Atomic(uint8_t) done;\n"
                  << "    bool joined;\n"
                  << "};\n"
                  << "typedef struct stria_scope {\n"
                  << "    stria_scope_node* head;\n"
                  << "    stria_cancel_node* cancel;\n"
                  << "    const stria_cancel_node* prev_cancel;\n"
                  << "} stria_scope;\n";
            if (needTasksPool()) {
                m_out
                    << "#define STRIA_POOL_DEQUE_CAP 256u\n"
                    << "#define STRIA_POOL_DEQUE_MASK 255u\n"
                    << "#define STRIA_POOL_MAX_WORKERS 63u\n"
                    << "#if !defined(__wasi__)\n"
                    << "typedef struct stria_ws_deque {\n"
                    << "    _Atomic(int64_t) top;\n"
                    << "    _Atomic(int64_t) bottom;\n"
                    << "    _Atomic(uintptr_t) buf[STRIA_POOL_DEQUE_CAP];\n"
                    << "} stria_ws_deque;\n"
                    << "typedef struct stria_tasks_pool_state {\n"
                    << "    pthread_mutex_t mu;\n"
                    << "    pthread_cond_t work_cv;\n"
                    << "    pthread_cond_t done_cv;\n"
                    << "    stria_scope_node* g_head;\n"
                    << "    stria_scope_node* g_tail;\n"
                    << "    _Atomic(size_t) g_pending;\n"
                    << "    _Atomic(uint64_t) work_seq;\n"
                    << "    _Atomic(uint32_t) sleeping;\n"
                    << "    _Atomic(uint32_t) done_waiters;\n"
                    << "    stria_ws_deque* deques;\n"
                    << "    pthread_t* workers;\n"
                    << "    size_t* worker_ids;\n"
                    << "    size_t nworkers;\n"
                    << "    size_t spawned_workers;\n"
                    << "    bool shutdown;\n"
                    << "} stria_tasks_pool_state;\n"
                    << "static stria_tasks_pool_state stria_tasks_pool;\n"
                    << "static pthread_once_t stria_tasks_pool_once = PTHREAD_ONCE_INIT;\n"
                    << "static _Thread_local int stria_tls_worker_id = -1;\n"
                    << "static _Thread_local size_t stria_tls_steal_cursor = 0u;\n"
                    << "STRIA_MAYBE_UNUSED static size_t stria_pool_cpu_count(void) {\n"
                    << "#if defined(_WIN32)\n"
                    << "    SYSTEM_INFO si;\n"
                    << "    GetSystemInfo(&si);\n"
                    << "    return (si.dwNumberOfProcessors > 0u) ? (size_t)si.dwNumberOfProcessors : 1u;\n"
                    << "#elif defined(_SC_NPROCESSORS_ONLN)\n"
                    << "    long n = sysconf(_SC_NPROCESSORS_ONLN);\n"
                    << "    return (n > 0L) ? (size_t)n : 1u;\n"
                    << "#else\n"
                    << "    return 1u;\n"
                    << "#endif\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static bool stria_ws_deque_push(stria_ws_deque* d, stria_scope_node* item) "
                       "{\n"
                    << "    int64_t b = atomic_load_explicit(&d->bottom, memory_order_relaxed);\n"
                    << "    int64_t t = atomic_load_explicit(&d->top, memory_order_acquire);\n"
                    << "    if (b - t >= (int64_t)STRIA_POOL_DEQUE_CAP) { return false; }\n"
                    << "    atomic_store_explicit(&d->buf[(size_t)b & STRIA_POOL_DEQUE_MASK], (uintptr_t)item, "
                       "memory_order_relaxed);\n"
                    << "    atomic_store_explicit(&d->bottom, b + 1, memory_order_release);\n"
                    << "    return true;\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static stria_scope_node* stria_ws_deque_pop(stria_ws_deque* d) {\n"
                    << "    int64_t b = atomic_load_explicit(&d->bottom, memory_order_relaxed) - 1;\n"
                    << "    atomic_store_explicit(&d->bottom, b, memory_order_relaxed);\n"
                    << "    atomic_thread_fence(memory_order_seq_cst);\n"
                    << "    int64_t t = atomic_load_explicit(&d->top, memory_order_relaxed);\n"
                    << "    stria_scope_node* item = NULL;\n"
                    << "    if (t <= b) {\n"
                    << "        item = (stria_scope_node*)atomic_load_explicit(&d->buf[(size_t)b & "
                       "STRIA_POOL_DEQUE_MASK], memory_order_relaxed);\n"
                    << "        if (t == b) {\n"
                    << "            if (!atomic_compare_exchange_strong_explicit(&d->top, &t, t + 1, "
                       "memory_order_seq_cst, memory_order_relaxed)) { item = NULL; }\n"
                    << "            atomic_store_explicit(&d->bottom, b + 1, memory_order_relaxed);\n"
                    << "        }\n"
                    << "    } else {\n"
                    << "        atomic_store_explicit(&d->bottom, b + 1, memory_order_relaxed);\n"
                    << "    }\n"
                    << "    return item;\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static stria_scope_node* stria_ws_deque_steal(stria_ws_deque* d) {\n"
                    << "    for (;;) {\n"
                    << "        int64_t t = atomic_load_explicit(&d->top, memory_order_acquire);\n"
                    << "        atomic_thread_fence(memory_order_seq_cst);\n"
                    << "        int64_t b = atomic_load_explicit(&d->bottom, memory_order_acquire);\n"
                    << "        if (t >= b) { return NULL; }\n"
                    << "        stria_scope_node* item = (stria_scope_node*)atomic_load_explicit(&d->buf[(size_t)t & "
                       "STRIA_POOL_DEQUE_MASK], memory_order_relaxed);\n"
                    << "        if (atomic_compare_exchange_strong_explicit(&d->top, &t, t + 1, memory_order_seq_cst, "
                       "memory_order_relaxed)) { return item; }\n"
                    << "        stria_spin_loop_hint();\n"
                    << "    }\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static stria_scope_node* stria_pool_pop_global(void) {\n"
                    << "    if (atomic_load_explicit(&stria_tasks_pool.g_pending, memory_order_acquire) == 0u) { "
                       "return "
                       "NULL; }\n"
                    << "    pthread_mutex_lock(&stria_tasks_pool.mu);\n"
                    << "    stria_scope_node* n = stria_tasks_pool.g_head;\n"
                    << "    if (n) {\n"
                    << "        stria_tasks_pool.g_head = n->q_next;\n"
                    << "        if (!stria_tasks_pool.g_head) { stria_tasks_pool.g_tail = NULL; }\n"
                    << "        n->q_next = NULL;\n"
                    << "        atomic_fetch_sub_explicit(&stria_tasks_pool.g_pending, 1u, memory_order_release);\n"
                    << "    }\n"
                    << "    pthread_mutex_unlock(&stria_tasks_pool.mu);\n"
                    << "    return n;\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static stria_scope_node* stria_pool_try_take(void) {\n"
                    << "    int wid = stria_tls_worker_id;\n"
                    << "    size_t nw = stria_tasks_pool.nworkers;\n"
                    << "    if (wid >= 0 && (size_t)wid < nw) {\n"
                    << "        stria_scope_node* loc = stria_ws_deque_pop(&stria_tasks_pool.deques[wid]);\n"
                    << "        if (loc) { return loc; }\n"
                    << "    }\n"
                    << "    stria_scope_node* gl = stria_pool_pop_global();\n"
                    << "    if (gl) { return gl; }\n"
                    << "    if (nw > 0u) {\n"
                    << "        size_t start = stria_tls_steal_cursor++;\n"
                    << "        for (size_t i = 0u; i < nw; ++i) {\n"
                    << "            size_t victim = (start + i) % nw;\n"
                    << "            if ((int)victim == wid) { continue; }\n"
                    << "            stria_scope_node* st = stria_ws_deque_steal(&stria_tasks_pool.deques[victim]);\n"
                    << "            if (st) { return st; }\n"
                    << "        }\n"
                    << "    }\n"
                    << "    return NULL;\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static void stria_pool_run_node(stria_scope_node* node) {\n"
                    << "    const stria_cancel_node* prev_cancel = stria_tls_cancel;\n"
                    << "    stria_alloc_hook prev_alloc = stria_tls_alloc_hook;\n"
                    << "    size_t prev_trace = stria_tls_trace_len;\n"
                    << "    stria_tls_cancel = node->parent_cancel;\n"
                    << "    stria_tls_alloc_hook = node->parent_alloc;\n"
                    << "    node->run_task(node);\n"
                    << "    stria_tls_trace_len = prev_trace;\n"
                    << "    stria_tls_alloc_hook = prev_alloc;\n"
                    << "    stria_tls_cancel = prev_cancel;\n"
                    << "    atomic_store_explicit(&node->done, (uint8_t)1u, memory_order_seq_cst);\n"
                    << "    if (atomic_load_explicit(&stria_tasks_pool.done_waiters, memory_order_seq_cst) > 0u) {\n"
                    << "        pthread_mutex_lock(&stria_tasks_pool.mu);\n"
                    << "        pthread_cond_broadcast(&stria_tasks_pool.done_cv);\n"
                    << "        pthread_mutex_unlock(&stria_tasks_pool.mu);\n"
                    << "    }\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static bool stria_pool_help_one(void) {\n"
                    << "    stria_scope_node* n = stria_pool_try_take();\n"
                    << "    if (!n) { return false; }\n"
                    << "    stria_pool_run_node(n);\n"
                    << "    return true;\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static void* stria_pool_worker_main(void* arg) {\n"
                    << "    size_t wid = *(size_t*)arg;\n"
                    << "    stria_tls_worker_id = (int)wid;\n"
                    << "    stria_tls_steal_cursor = wid + 1u;\n"
                    << "    for (;;) {\n"
                    << "        uint64_t seq = atomic_load_explicit(&stria_tasks_pool.work_seq, "
                       "memory_order_acquire);\n"
                    << "        stria_scope_node* n = stria_pool_try_take();\n"
                    << "        if (n) { stria_pool_run_node(n); continue; }\n"
                    << "        bool woke = false;\n"
                    << "        for (int sp = 0; sp < 256; ++sp) {\n"
                    << "            if (atomic_load_explicit(&stria_tasks_pool.work_seq, memory_order_acquire) != seq) "
                       "{ woke = true; break; }\n"
                    << "            stria_spin_loop_hint();\n"
                    << "        }\n"
                    << "        if (woke) { continue; }\n"
                    << "        pthread_mutex_lock(&stria_tasks_pool.mu);\n"
                    << "        if (stria_tasks_pool.shutdown) {\n"
                    << "            pthread_mutex_unlock(&stria_tasks_pool.mu);\n"
                    << "            break;\n"
                    << "        }\n"
                    << "        if (stria_tasks_pool.g_head != NULL) {\n"
                    << "            n = stria_tasks_pool.g_head;\n"
                    << "            stria_tasks_pool.g_head = n->q_next;\n"
                    << "            if (!stria_tasks_pool.g_head) { stria_tasks_pool.g_tail = NULL; }\n"
                    << "            n->q_next = NULL;\n"
                    << "            atomic_fetch_sub_explicit(&stria_tasks_pool.g_pending, 1u, memory_order_release);\n"
                    << "            pthread_mutex_unlock(&stria_tasks_pool.mu);\n"
                    << "            stria_pool_run_node(n);\n"
                    << "            continue;\n"
                    << "        }\n"
                    << "        atomic_fetch_add_explicit(&stria_tasks_pool.sleeping, 1u, memory_order_seq_cst);\n"
                    << "        if (atomic_load_explicit(&stria_tasks_pool.work_seq, memory_order_seq_cst) == seq && "
                       "!stria_tasks_pool.shutdown) {\n"
                    << "            pthread_cond_wait(&stria_tasks_pool.work_cv, &stria_tasks_pool.mu);\n"
                    << "        }\n"
                    << "        atomic_fetch_sub_explicit(&stria_tasks_pool.sleeping, 1u, memory_order_seq_cst);\n"
                    << "        pthread_mutex_unlock(&stria_tasks_pool.mu);\n"
                    << "    }\n"
                    << "    return NULL;\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static void stria_pool_shutdown(void) {\n"
                    << "    pthread_mutex_lock(&stria_tasks_pool.mu);\n"
                    << "    stria_tasks_pool.shutdown = true;\n"
                    << "    atomic_fetch_add_explicit(&stria_tasks_pool.work_seq, 1u, memory_order_seq_cst);\n"
                    << "    pthread_cond_broadcast(&stria_tasks_pool.work_cv);\n"
                    << "    pthread_cond_broadcast(&stria_tasks_pool.done_cv);\n"
                    << "    pthread_mutex_unlock(&stria_tasks_pool.mu);\n"
                    << "    if (stria_tls_worker_id >= 0) { return; }\n"
                    << "    for (size_t i = 0u; i < stria_tasks_pool.spawned_workers; ++i) {\n"
                    << "        pthread_join(stria_tasks_pool.workers[i], NULL);\n"
                    << "    }\n"
                    << "    free(stria_tasks_pool.workers);\n"
                    << "    free(stria_tasks_pool.deques);\n"
                    << "    free(stria_tasks_pool.worker_ids);\n"
                    << "    stria_tasks_pool.workers = NULL;\n"
                    << "    stria_tasks_pool.deques = NULL;\n"
                    << "    stria_tasks_pool.worker_ids = NULL;\n"
                    << "    stria_tasks_pool.nworkers = 0u;\n"
                    << "    stria_tasks_pool.spawned_workers = 0u;\n"
                    << "    pthread_cond_destroy(&stria_tasks_pool.done_cv);\n"
                    << "    pthread_cond_destroy(&stria_tasks_pool.work_cv);\n"
                    << "    pthread_mutex_destroy(&stria_tasks_pool.mu);\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static void stria_pool_init_once(void) {\n"
                    << "    if (pthread_mutex_init(&stria_tasks_pool.mu, NULL) != 0) { stria_trap(\"pool mutex init "
                       "failed\"); }\n"
                    << "    if (pthread_cond_init(&stria_tasks_pool.work_cv, NULL) != 0) { stria_trap(\"pool cond init "
                       "failed\"); }\n"
                    << "    if (pthread_cond_init(&stria_tasks_pool.done_cv, NULL) != 0) { stria_trap(\"pool cond init "
                       "failed\"); }\n"
                    << "    stria_tasks_pool.g_head = NULL;\n"
                    << "    stria_tasks_pool.g_tail = NULL;\n"
                    << "    stria_tasks_pool.shutdown = false;\n"
                    << "    atomic_init(&stria_tasks_pool.g_pending, (size_t)0u);\n"
                    << "    atomic_init(&stria_tasks_pool.work_seq, (uint64_t)0u);\n"
                    << "    atomic_init(&stria_tasks_pool.sleeping, (uint32_t)0u);\n"
                    << "    atomic_init(&stria_tasks_pool.done_waiters, (uint32_t)0u);\n"
                    << "    size_t cpus = stria_pool_cpu_count();\n"
                    << "    size_t target = (cpus <= 4u) ? 4u : (cpus - 1u);\n"
                    << "    if (target > STRIA_POOL_MAX_WORKERS) { target = STRIA_POOL_MAX_WORKERS; }\n"
                    << "    stria_tasks_pool.workers = (pthread_t*)calloc(target, sizeof(pthread_t));\n"
                    << "    stria_tasks_pool.deques = (stria_ws_deque*)calloc(target, sizeof(stria_ws_deque));\n"
                    << "    stria_tasks_pool.worker_ids = (size_t*)calloc(target, sizeof(size_t));\n"
                    << "    if (!stria_tasks_pool.workers || !stria_tasks_pool.deques || !stria_tasks_pool.worker_ids) "
                       "{\n"
                    << "        free(stria_tasks_pool.workers);\n"
                    << "        free(stria_tasks_pool.deques);\n"
                    << "        free(stria_tasks_pool.worker_ids);\n"
                    << "        stria_tasks_pool.workers = NULL;\n"
                    << "        stria_tasks_pool.deques = NULL;\n"
                    << "        stria_tasks_pool.worker_ids = NULL;\n"
                    << "        stria_tasks_pool.nworkers = 0u;\n"
                    << "        stria_tasks_pool.spawned_workers = 0u;\n"
                    << "        atexit(stria_pool_shutdown);\n"
                    << "        return;\n"
                    << "    }\n"
                    << "    for (size_t i = 0u; i < target; ++i) {\n"
                    << "        atomic_init(&stria_tasks_pool.deques[i].top, (int64_t)0);\n"
                    << "        atomic_init(&stria_tasks_pool.deques[i].bottom, (int64_t)0);\n"
                    << "        stria_tasks_pool.worker_ids[i] = i;\n"
                    << "    }\n"
                    << "    stria_tasks_pool.nworkers = target;\n"
                    << "#if !defined(_WIN32)\n"
                    << "    sigset_t all_mask;\n"
                    << "    sigset_t old_mask;\n"
                    << "    sigfillset(&all_mask);\n"
                    << "#ifdef SIGSEGV\n"
                    << "    sigdelset(&all_mask, SIGSEGV);\n"
                    << "#endif\n"
                    << "#ifdef SIGBUS\n"
                    << "    sigdelset(&all_mask, SIGBUS);\n"
                    << "#endif\n"
                    << "#ifdef SIGFPE\n"
                    << "    sigdelset(&all_mask, SIGFPE);\n"
                    << "#endif\n"
                    << "#ifdef SIGILL\n"
                    << "    sigdelset(&all_mask, SIGILL);\n"
                    << "#endif\n"
                    << "#ifdef SIGABRT\n"
                    << "    sigdelset(&all_mask, SIGABRT);\n"
                    << "#endif\n"
                    << "#ifdef SIGTRAP\n"
                    << "    sigdelset(&all_mask, SIGTRAP);\n"
                    << "#endif\n"
                    << "#ifdef SIGSYS\n"
                    << "    sigdelset(&all_mask, SIGSYS);\n"
                    << "#endif\n"
                    << "    bool sig_masked = (pthread_sigmask(SIG_SETMASK, &all_mask, &old_mask) == 0);\n"
                    << "#endif\n"
                    << "    size_t spawned = 0u;\n"
                    << "    for (size_t i = 0u; i < target; ++i) {\n"
                    << "        if (pthread_create(&stria_tasks_pool.workers[i], NULL, stria_pool_worker_main, "
                       "&stria_tasks_pool.worker_ids[i]) != 0) { break; }\n"
                    << "        spawned = i + 1u;\n"
                    << "    }\n"
                    << "#if !defined(_WIN32)\n"
                    << "    if (sig_masked) { pthread_sigmask(SIG_SETMASK, &old_mask, NULL); }\n"
                    << "#endif\n"
                    << "    stria_tasks_pool.spawned_workers = spawned;\n"
                    << "    atexit(stria_pool_shutdown);\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static inline void stria_pool_ensure_init(void) {\n"
                    << "    pthread_once(&stria_tasks_pool_once, stria_pool_init_once);\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static void stria_pool_submit(stria_scope_node* node) {\n"
                    << "    stria_pool_ensure_init();\n"
                    << "    node->q_next = NULL;\n"
                    << "    if (stria_tasks_pool.spawned_workers == 0u) {\n"
                    << "        stria_pool_run_node(node);\n"
                    << "        return;\n"
                    << "    }\n"
                    << "    int wid = stria_tls_worker_id;\n"
                    << "    bool pushed = false;\n"
                    << "    if (wid >= 0 && (size_t)wid < stria_tasks_pool.nworkers) {\n"
                    << "        pushed = stria_ws_deque_push(&stria_tasks_pool.deques[wid], node);\n"
                    << "    }\n"
                    << "    if (!pushed) {\n"
                    << "        pthread_mutex_lock(&stria_tasks_pool.mu);\n"
                    << "        if (stria_tasks_pool.g_tail) { stria_tasks_pool.g_tail->q_next = node; } else { "
                       "stria_tasks_pool.g_head = node; }\n"
                    << "        stria_tasks_pool.g_tail = node;\n"
                    << "        atomic_fetch_add_explicit(&stria_tasks_pool.g_pending, 1u, memory_order_release);\n"
                    << "        pthread_mutex_unlock(&stria_tasks_pool.mu);\n"
                    << "    }\n"
                    << "    atomic_fetch_add_explicit(&stria_tasks_pool.work_seq, 1u, memory_order_seq_cst);\n"
                    << "    uint32_t slp = atomic_load_explicit(&stria_tasks_pool.sleeping, memory_order_seq_cst);\n"
                    << "    uint32_t dw = atomic_load_explicit(&stria_tasks_pool.done_waiters, memory_order_seq_cst);\n"
                    << "    if (slp > 0u || dw > 0u) {\n"
                    << "        pthread_mutex_lock(&stria_tasks_pool.mu);\n"
                    << "        if (slp > 0u) { pthread_cond_signal(&stria_tasks_pool.work_cv); }\n"
                    << "        if (dw > 0u) { pthread_cond_broadcast(&stria_tasks_pool.done_cv); }\n"
                    << "        pthread_mutex_unlock(&stria_tasks_pool.mu);\n"
                    << "    }\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static void stria_pool_wait_node(stria_scope_node* node) {\n"
                    << "    while (atomic_load_explicit(&node->done, memory_order_acquire) == 0u) {\n"
                    << "        uint64_t seq = atomic_load_explicit(&stria_tasks_pool.work_seq, "
                       "memory_order_acquire);\n"
                    << "        if (stria_pool_help_one()) { continue; }\n"
                    << "        for (int sp = 0; sp < 64; ++sp) {\n"
                    << "            if (atomic_load_explicit(&node->done, memory_order_acquire) != 0u) { return; }\n"
                    << "            if (atomic_load_explicit(&stria_tasks_pool.work_seq, memory_order_acquire) != seq) "
                       "{ break; }\n"
                    << "            stria_spin_loop_hint();\n"
                    << "        }\n"
                    << "        if (atomic_load_explicit(&node->done, memory_order_acquire) != 0u) { return; }\n"
                    << "        if (stria_pool_help_one()) { continue; }\n"
                    << "        pthread_mutex_lock(&stria_tasks_pool.mu);\n"
                    << "        atomic_fetch_add_explicit(&stria_tasks_pool.done_waiters, 1u, memory_order_seq_cst);\n"
                    << "        if (atomic_load_explicit(&node->done, memory_order_seq_cst) == 0u && "
                       "stria_tasks_pool.g_head == NULL && atomic_load_explicit(&stria_tasks_pool.work_seq, "
                       "memory_order_seq_cst) == seq && !stria_tasks_pool.shutdown) {\n"
                    << "            pthread_cond_wait(&stria_tasks_pool.done_cv, &stria_tasks_pool.mu);\n"
                    << "        }\n"
                    << "        atomic_fetch_sub_explicit(&stria_tasks_pool.done_waiters, 1u, memory_order_seq_cst);\n"
                    << "        pthread_mutex_unlock(&stria_tasks_pool.mu);\n"
                    << "    }\n"
                    << "}\n"
                    << "typedef struct stria_par_job {\n"
                    << "    void (*fn)(void*, size_t, size_t);\n"
                    << "    void* ctx;\n"
                    << "    size_t total;\n"
                    << "    size_t chunk;\n"
                    << "    _Atomic(size_t) next_idx;\n"
                    << "} stria_par_job;\n"
                    << "typedef struct stria_par_helper {\n"
                    << "    stria_scope_node base;\n"
                    << "    stria_par_job* job;\n"
                    << "} stria_par_helper;\n"
                    << "STRIA_MAYBE_UNUSED static void stria_par_steal_chunks(stria_par_job* job) {\n"
                    << "    size_t total = job->total;\n"
                    << "    size_t chunk = job->chunk;\n"
                    << "    for (;;) {\n"
                    << "        size_t cur = atomic_load_explicit(&job->next_idx, memory_order_relaxed);\n"
                    << "        if (cur >= total) { break; }\n"
                    << "        size_t start = atomic_fetch_add_explicit(&job->next_idx, chunk, "
                       "memory_order_relaxed);\n"
                    << "        if (start >= total) { break; }\n"
                    << "        size_t end = start + chunk;\n"
                    << "        if (end < start || end > total) { end = total; }\n"
                    << "        job->fn(job->ctx, start, end);\n"
                    << "    }\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static void stria_par_helper_run(stria_scope_node* node) {\n"
                    << "    stria_par_helper* h = (stria_par_helper*)node;\n"
                    << "    stria_par_steal_chunks(h->job);\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static void stria_pool_par_for(void (*fn)(void*, size_t, size_t), void* "
                       "ctx, "
                       "size_t total, size_t min_iters) {\n"
                    << "    if (total == 0u) { return; }\n"
                    << "    if (total < min_iters || total <= 1u || total > (SIZE_MAX / 2u)) { fn(ctx, 0u, total); "
                       "return; }\n"
                    << "    stria_pool_ensure_init();\n"
                    << "    size_t nw = stria_tasks_pool.spawned_workers;\n"
                    << "    if (nw == 0u) { fn(ctx, 0u, total); return; }\n"
                    << "    size_t threads = nw + 1u;\n"
                    << "    size_t chunk = total / (16u * threads);\n"
                    << "    if (chunk == 0u) { chunk = 1u; }\n"
                    << "    if (min_iters >= 64u && chunk < 16u) { chunk = 16u; }\n"
                    << "    size_t n_chunks = (total - 1u) / chunk + 1u;\n"
                    << "    size_t n_helpers = (n_chunks > 1u) ? (n_chunks - 1u) : 0u;\n"
                    << "    if (n_helpers > nw) { n_helpers = nw; }\n"
                    << "    if (n_helpers > STRIA_POOL_MAX_WORKERS) { n_helpers = STRIA_POOL_MAX_WORKERS; }\n"
                    << "    if (n_helpers == 0u) { fn(ctx, 0u, total); return; }\n"
                    << "    stria_par_job job;\n"
                    << "    job.fn = fn;\n"
                    << "    job.ctx = ctx;\n"
                    << "    job.total = total;\n"
                    << "    job.chunk = chunk;\n"
                    << "    atomic_init(&job.next_idx, (size_t)0u);\n"
                    << "    stria_par_helper helpers[STRIA_POOL_MAX_WORKERS];\n"
                    << "    for (size_t i = 0u; i < n_helpers; ++i) {\n"
                    << "        helpers[i].base.next = NULL;\n"
                    << "        helpers[i].base.q_next = (i + 1u < n_helpers) ? &helpers[i + 1u].base : NULL;\n"
                    << "        helpers[i].base.run_task = stria_par_helper_run;\n"
                    << "        helpers[i].base.cleanup = NULL;\n"
                    << "        helpers[i].base.parent_cancel = stria_tls_cancel;\n"
                    << "        helpers[i].base.parent_alloc = stria_tls_alloc_hook;\n"
                    << "        atomic_init(&helpers[i].base.done, (uint8_t)0u);\n"
                    << "        helpers[i].base.joined = false;\n"
                    << "        helpers[i].job = &job;\n"
                    << "    }\n"
                    << "    pthread_mutex_lock(&stria_tasks_pool.mu);\n"
                    << "    if (stria_tasks_pool.g_tail) { stria_tasks_pool.g_tail->q_next = &helpers[0].base; } else "
                       "{ "
                       "stria_tasks_pool.g_head = &helpers[0].base; }\n"
                    << "    stria_tasks_pool.g_tail = &helpers[n_helpers - 1u].base;\n"
                    << "    atomic_fetch_add_explicit(&stria_tasks_pool.g_pending, n_helpers, memory_order_release);\n"
                    << "    pthread_mutex_unlock(&stria_tasks_pool.mu);\n"
                    << "    atomic_fetch_add_explicit(&stria_tasks_pool.work_seq, 1u, memory_order_seq_cst);\n"
                    << "    uint32_t slp = atomic_load_explicit(&stria_tasks_pool.sleeping, memory_order_seq_cst);\n"
                    << "    uint32_t dw = atomic_load_explicit(&stria_tasks_pool.done_waiters, memory_order_seq_cst);\n"
                    << "    if (slp > 0u || dw > 0u) {\n"
                    << "        pthread_mutex_lock(&stria_tasks_pool.mu);\n"
                    << "        if (slp > 0u) { pthread_cond_broadcast(&stria_tasks_pool.work_cv); }\n"
                    << "        if (dw > 0u) { pthread_cond_broadcast(&stria_tasks_pool.done_cv); }\n"
                    << "        pthread_mutex_unlock(&stria_tasks_pool.mu);\n"
                    << "    }\n"
                    << "    stria_par_steal_chunks(&job);\n"
                    << "    for (size_t i = 0u; i < n_helpers; ++i) {\n"
                    << "        stria_pool_wait_node(&helpers[i].base);\n"
                    << "    }\n"
                    << "}\n"
                    << "#else\n"
                    << "STRIA_MAYBE_UNUSED static void stria_pool_submit(stria_scope_node* node) {\n"
                    << "    const stria_cancel_node* prev_cancel = stria_tls_cancel;\n"
                    << "    stria_alloc_hook prev_alloc = stria_tls_alloc_hook;\n"
                    << "    size_t prev_trace = stria_tls_trace_len;\n"
                    << "    stria_tls_cancel = node->parent_cancel;\n"
                    << "    stria_tls_alloc_hook = node->parent_alloc;\n"
                    << "    node->run_task(node);\n"
                    << "    stria_tls_trace_len = prev_trace;\n"
                    << "    stria_tls_alloc_hook = prev_alloc;\n"
                    << "    stria_tls_cancel = prev_cancel;\n"
                    << "    atomic_store_explicit(&node->done, (uint8_t)1u, memory_order_release);\n"
                    << "}\n"
                    << "STRIA_MAYBE_UNUSED static inline void stria_pool_wait_node(stria_scope_node* node) { "
                       "(void)node; }\n"
                    << "STRIA_MAYBE_UNUSED static void stria_pool_par_for(void (*fn)(void*, size_t, size_t), void* "
                       "ctx, "
                       "size_t total, size_t min_iters) {\n"
                    << "    (void)min_iters;\n"
                    << "    if (total > 0u) { fn(ctx, 0u, total); }\n"
                    << "}\n"
                    << "#endif\n"
                    << "STRIA_MAYBE_UNUSED static inline void stria_scope_finish(stria_scope* sc) {\n"
                    << "    if (!sc) return;\n"
                    << "    stria_scope_node* cur = sc->head;\n"
                    << "    sc->head = NULL;\n"
                    << "    while (cur) {\n"
                    << "        stria_scope_node* next = cur->next;\n"
                    << "        if (!cur->joined) {\n"
                    << "            stria_pool_wait_node(cur);\n"
                    << "            cur->joined = true;\n"
                    << "            cur->cleanup(cur, true);\n"
                    << "        } else {\n"
                    << "            cur->cleanup(cur, false);\n"
                    << "        }\n"
                    << "        free(cur);\n"
                    << "        cur = next;\n"
                    << "    }\n"
                    << "    stria_tls_cancel = sc->prev_cancel;\n"
                    << "    (void)stria_tls_cancel;\n"
                    << "}\n\n";
            } else {
                m_out << "STRIA_MAYBE_UNUSED static inline void stria_scope_finish(stria_scope* sc) {\n"
                      << "    if (!sc) return;\n"
                      << "    stria_tls_cancel = sc->prev_cancel;\n"
                      << "    (void)stria_tls_cancel;\n"
                      << "}\n\n";
            }
        }
        m_out << "STRIA_MAYBE_UNUSED static inline void* stria_aligned_alloc_default(size_t bytes, size_t align) {\n"
              << "    if (align < 64u) align = 64u;\n"
              << "    size_t mask = align - 1u;\n"
              << "    if (STRIA_UNLIKELY(bytes > SIZE_MAX - mask)) { stria_trap(\"out of memory\"); }\n"
              << "    size_t sz = (bytes == 0u) ? align : ((bytes + mask) & ~mask);\n"
              << "#ifdef _WIN32\n"
              << "    void* p = _aligned_malloc(sz, align);\n"
              << "#else\n"
              << "    void* p = aligned_alloc(align, sz);\n"
              << "#endif\n"
              << "    if (STRIA_UNLIKELY(!p)) { stria_trap(\"out of memory\"); }\n"
              << "    return p;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void* stria_alloc(size_t size, size_t align) {\n"
              << "    if (size == 0u) return NULL;\n"
              << "    if (align == 0u) align = 1u;\n"
              << "    if (STRIA_UNLIKELY(stria_tls_alloc_hook.alloc_fn != NULL)) {\n"
              << "        void* p = stria_tls_alloc_hook.alloc_fn(stria_tls_alloc_hook.ctx, size, align);\n"
              << "        if (STRIA_UNLIKELY(!p)) { stria_trap(\"out of memory\"); }\n"
              << "        return p;\n"
              << "    }\n"
              << "    if (align > _Alignof(max_align_t)) {\n"
              << "        return stria_aligned_alloc_default(size, align);\n"
              << "    }\n"
              << "    void* p = malloc(size);\n"
              << "    if (STRIA_UNLIKELY(!p)) { stria_trap(\"out of memory\"); }\n"
              << "    return p;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_free(void* ptr, size_t size, size_t align) {\n"
              << "    if (!ptr) return;\n"
              << "    if (align == 0u) align = 1u;\n"
              << "    if (STRIA_UNLIKELY(stria_tls_alloc_hook.free_fn != NULL)) {\n"
              << "        stria_tls_alloc_hook.free_fn(stria_tls_alloc_hook.ctx, ptr, size, align);\n"
              << "        return;\n"
              << "    }\n"
              << "    (void)size;\n"
              << "#ifdef _WIN32\n"
              << "    if (align > _Alignof(max_align_t)) {\n"
              << "        _aligned_free(ptr);\n"
              << "        return;\n"
              << "    }\n"
              << "#endif\n"
              << "    free(ptr);\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void* stria_realloc(void* ptr, size_t old_size, size_t new_size, "
                 "size_t align) {\n"
              << "    if (!ptr) return stria_alloc(new_size, align);\n"
              << "    if (new_size == 0u) {\n"
              << "        stria_free(ptr, old_size, align);\n"
              << "        return NULL;\n"
              << "    }\n"
              << "    if (align == 0u) align = 1u;\n"
              << "    if (STRIA_UNLIKELY(stria_tls_alloc_hook.realloc_fn != NULL)) {\n"
              << "        void* np = stria_tls_alloc_hook.realloc_fn(stria_tls_alloc_hook.ctx, ptr, old_size, "
                 "new_size, align);\n"
              << "        if (STRIA_UNLIKELY(!np)) { stria_trap(\"out of memory\"); }\n"
              << "        return np;\n"
              << "    }\n"
              << "    if (align > _Alignof(max_align_t)) {\n"
              << "        void* np = stria_aligned_alloc_default(new_size, align);\n"
              << "        size_t copy_n = (old_size < new_size) ? old_size : new_size;\n"
              << "        if (copy_n > 0u) { memcpy(np, ptr, copy_n); }\n"
              << "#ifdef _WIN32\n"
              << "        _aligned_free(ptr);\n"
              << "#else\n"
              << "        free(ptr);\n"
              << "#endif\n"
              << "        return np;\n"
              << "    }\n"
              << "    (void)old_size;\n"
              << "    void* np = realloc(ptr, new_size);\n"
              << "    if (STRIA_UNLIKELY(!np)) { stria_trap(\"out of memory\"); }\n"
              << "    return np;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void* stria_try_alloc(size_t size, size_t align) {\n"
              << "    if (size == 0u) return NULL;\n"
              << "    if (align == 0u) align = 1u;\n"
              << "    if (STRIA_UNLIKELY(stria_tls_alloc_hook.alloc_fn != NULL)) {\n"
              << "        return stria_tls_alloc_hook.alloc_fn(stria_tls_alloc_hook.ctx, size, align);\n"
              << "    }\n"
              << "    if (align > _Alignof(max_align_t)) {\n"
              << "        size_t mask = align - 1u;\n"
              << "        if (size > SIZE_MAX - mask) return NULL;\n"
              << "        size_t sz = (size + mask) & ~mask;\n"
              << "#ifdef _WIN32\n"
              << "        return _aligned_malloc(sz, align);\n"
              << "#else\n"
              << "        return aligned_alloc(align, sz);\n"
              << "#endif\n"
              << "    }\n"
              << "    return malloc(size);\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void* stria_try_realloc(void* ptr, size_t old_size, size_t "
                 "new_size, size_t align) {\n"
              << "    if (!ptr) return stria_try_alloc(new_size, align);\n"
              << "    if (new_size == 0u) { stria_free(ptr, old_size, align); return NULL; }\n"
              << "    if (align == 0u) align = 1u;\n"
              << "    if (STRIA_UNLIKELY(stria_tls_alloc_hook.realloc_fn != NULL)) {\n"
              << "        return stria_tls_alloc_hook.realloc_fn(stria_tls_alloc_hook.ctx, ptr, old_size, new_size, "
                 "align);\n"
              << "    }\n"
              << "    if (align > _Alignof(max_align_t)) {\n"
              << "        void* np = stria_try_alloc(new_size, align);\n"
              << "        if (!np) return NULL;\n"
              << "        size_t copy_n = (old_size < new_size) ? old_size : new_size;\n"
              << "        if (copy_n > 0u) { memcpy(np, ptr, copy_n); }\n"
              << "#ifdef _WIN32\n"
              << "        _aligned_free(ptr);\n"
              << "#else\n"
              << "        free(ptr);\n"
              << "#endif\n"
              << "        return np;\n"
              << "    }\n"
              << "    (void)old_size;\n"
              << "    return realloc(ptr, new_size);\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void* stria_aligned_alloc64(size_t bytes) {\n"
              << "    if (STRIA_UNLIKELY(bytes > SIZE_MAX - 63u)) { stria_trap(\"out of memory\"); }\n"
              << "    size_t sz = (bytes == 0u) ? 64u : ((bytes + 63u) & ~(size_t)63u);\n"
              << "    void* p = stria_alloc(sz, 64u);\n"
              << "    memset(p, 0, sz);\n"
              << "    return p;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_aligned_free64(void* ptr, size_t orig_bytes) {\n"
              << "    if (!ptr) return;\n"
              << "    size_t sz = (orig_bytes == 0u) ? 64u : ((orig_bytes + 63u) & ~(size_t)63u);\n"
              << "    stria_free(ptr, sz, 64u);\n"
              << "}\n\n"
              << "STRIA_MAYBE_UNUSED static inline bool stria_str_eq(stria_str a, stria_str b) {\n"
              << "    return a.len == b.len && (a.len == 0 || memcmp(a.data, b.data, a.len) == 0);\n"
              << "}\n\n"
              << "typedef struct { uint8_t* data; size_t len; size_t cap; } stria_string;\n"
              << "typedef struct { uint8_t* data; size_t len; size_t cap; } stria_bump_arena;\n"
              << "typedef struct { uint8_t* data; size_t len; size_t cap; } stria_temp_str;\n\n"
              << "STRIA_MAYBE_UNUSED static inline stria_string stria_string_new(void) {\n"
              << "    return (stria_string){ NULL, 0u, 0u };\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline stria_string stria_string_with_capacity(size_t cap) {\n"
              << "    if (cap == 0u) return (stria_string){ NULL, 0u, 0u };\n"
              << "    uint8_t* p = (uint8_t*)stria_alloc(cap, 1u);\n"
              << "    return (stria_string){ p, 0u, cap };\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_string_reserve(stria_string* s, size_t extra) {\n"
              << "    if (STRIA_UNLIKELY(extra > SIZE_MAX - s->len)) { stria_trap(\"out of memory\"); }\n"
              << "    size_t need = s->len + extra;\n"
              << "    if (need <= s->cap) return;\n"
              << "    size_t next_cap = (s->cap == 0u) ? 16u : s->cap;\n"
              << "    while (next_cap < need) {\n"
              << "        if (next_cap > SIZE_MAX / 2u) { next_cap = need; break; }\n"
              << "        next_cap *= 2u;\n"
              << "    }\n"
              << "    uint8_t* np = (uint8_t*)stria_realloc(s->data, s->cap, next_cap, 1u);\n"
              << "    s->data = np;\n"
              << "    s->cap = next_cap;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_string_push_bytes(stria_string* s, const void* src, "
                 "size_t n) {\n"
              << "    if (n == 0u) return;\n"
              << "    stria_string_reserve(s, n);\n"
              << "    memcpy(s->data + s->len, src, n);\n"
              << "    s->len += n;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline stria_string stria_string_from_str(stria_str src) {\n"
              << "    stria_string s = stria_string_with_capacity(src.len);\n"
              << "    if (src.len > 0u) { memcpy(s.data, src.data, src.len); s.len = src.len; }\n"
              << "    return s;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline stria_str stria_string_as_str(stria_string s) {\n"
              << "    return s.data ? (stria_str){ (const char*)s.data, s.len } : (stria_str){ \"\", 0u };\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline bool stria_string_eq(stria_string a, stria_string b) {\n"
              << "    return a.len == b.len && (a.len == 0u || memcmp(a.data, b.data, a.len) == 0);\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_string_drop(stria_string* s) {\n"
              << "    if (!s) return;\n"
              << "    stria_free(s->data, s->cap, 1u); s->data = NULL; s->len = 0u; s->cap = 0u;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline stria_string stria_string_with_capacity_stack(size_t cap, "
                 "uint8_t* sbuf, size_t scap) {\n"
              << "    if (cap <= scap) return (stria_string){ sbuf, 0u, scap };\n"
              << "    return stria_string_with_capacity(cap);\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_string_reserve_stack(stria_string* s, size_t extra, "
                 "uint8_t* sbuf) {\n"
              << "    if (STRIA_UNLIKELY(extra > SIZE_MAX - s->len)) { stria_trap(\"out of memory\"); }\n"
              << "    size_t need = s->len + extra;\n"
              << "    if (need <= s->cap) return;\n"
              << "    size_t next_cap = (s->cap == 0u) ? 16u : s->cap;\n"
              << "    while (next_cap < need) {\n"
              << "        if (next_cap > SIZE_MAX / 2u) { next_cap = need; break; }\n"
              << "        next_cap *= 2u;\n"
              << "    }\n"
              << "    uint8_t* np = NULL;\n"
              << "    if (s->data == sbuf) {\n"
              << "        np = (uint8_t*)stria_alloc(next_cap, 1u);\n"
              << "        if (s->len > 0u) { memcpy(np, sbuf, s->len); }\n"
              << "    } else {\n"
              << "        np = (uint8_t*)stria_realloc(s->data, s->cap, next_cap, 1u);\n"
              << "    }\n"
              << "    s->data = np;\n"
              << "    s->cap = next_cap;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_string_push_bytes_stack(stria_string* s, const void* "
                 "src, size_t n, uint8_t* sbuf) {\n"
              << "    if (n == 0u) return;\n"
              << "    stria_string_reserve_stack(s, n, sbuf);\n"
              << "    memcpy(s->data + s->len, src, n);\n"
              << "    s->len += n;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline stria_string stria_string_from_str_stack(stria_str src, uint8_t* "
                 "sbuf, size_t scap) {\n"
              << "    if (src.len <= scap) {\n"
              << "        if (src.len > 0u) { memcpy(sbuf, src.data, src.len); }\n"
              << "        return (stria_string){ sbuf, src.len, scap };\n"
              << "    }\n"
              << "    return stria_string_from_str(src);\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_string_drop_stack(stria_string* s, uint8_t* sbuf) {\n"
              << "    if (!s) return;\n"
              << "    if (s->data != sbuf) { stria_free(s->data, s->cap, 1u); }\n"
              << "    s->data = NULL; s->len = 0u; s->cap = 0u;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline bool stria_utf8_validate(const uint8_t* b, size_t n) {\n"
              << "    size_t i = 0u;\n"
              << "    while (i < n) {\n"
              << "        uint8_t c0 = b[i];\n"
              << "        if (c0 <= 0x7Fu) { i += 1u; continue; }\n"
              << "        if (c0 >= 0xC2u && c0 <= 0xDFu) {\n"
              << "            if (i + 1u >= n) return false;\n"
              << "            if ((b[i + 1u] & 0xC0u) != 0x80u) return false;\n"
              << "            i += 2u; continue;\n"
              << "        }\n"
              << "        if (c0 >= 0xE0u && c0 <= 0xEFu) {\n"
              << "            if (i + 2u >= n) return false;\n"
              << "            uint8_t c1 = b[i + 1u], c2 = b[i + 2u];\n"
              << "            if ((c2 & 0xC0u) != 0x80u) return false;\n"
              << "            if (c0 == 0xE0u) { if (c1 < 0xA0u || c1 > 0xBFu) return false; }\n"
              << "            else if (c0 == 0xEDu) { if (c1 < 0x80u || c1 > 0x9Fu) return false; }\n"
              << "            else { if ((c1 & 0xC0u) != 0x80u) return false; }\n"
              << "            i += 3u; continue;\n"
              << "        }\n"
              << "        if (c0 >= 0xF0u && c0 <= 0xF4u) {\n"
              << "            if (i + 3u >= n) return false;\n"
              << "            uint8_t c1 = b[i + 1u], c2 = b[i + 2u], c3 = b[i + 3u];\n"
              << "            if ((c2 & 0xC0u) != 0x80u || (c3 & 0xC0u) != 0x80u) return false;\n"
              << "            if (c0 == 0xF0u) { if (c1 < 0x90u || c1 > 0xBFu) return false; }\n"
              << "            else if (c0 == 0xF4u) { if (c1 < 0x80u || c1 > 0x8Fu) return false; }\n"
              << "            else { if ((c1 & 0xC0u) != 0x80u) return false; }\n"
              << "            i += 4u; continue;\n"
              << "        }\n"
              << "        return false;\n"
              << "    }\n"
              << "    return true;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline size_t stria_utf8_encode_cp(uint32_t cp, uint8_t out[4]) {\n"
              << "    if (STRIA_UNLIKELY((cp >= 0xD800u && cp <= 0xDFFFu) || cp > 0x10FFFFu)) {\n"
              << "        stria_trap(\"invalid Unicode scalar value\");\n"
              << "    }\n"
              << "    if (cp <= 0x7Fu) { out[0] = (uint8_t)cp; return 1u; }\n"
              << "    if (cp <= 0x7FFu) {\n"
              << "        out[0] = (uint8_t)(0xC0u | (cp >> 6u));\n"
              << "        out[1] = (uint8_t)(0x80u | (cp & 0x3Fu));\n"
              << "        return 2u;\n"
              << "    }\n"
              << "    if (cp <= 0xFFFFu) {\n"
              << "        out[0] = (uint8_t)(0xE0u | (cp >> 12u));\n"
              << "        out[1] = (uint8_t)(0x80u | ((cp >> 6u) & 0x3Fu));\n"
              << "        out[2] = (uint8_t)(0x80u | (cp & 0x3Fu));\n"
              << "        return 3u;\n"
              << "    }\n"
              << "    out[0] = (uint8_t)(0xF0u | (cp >> 18u));\n"
              << "    out[1] = (uint8_t)(0x80u | ((cp >> 12u) & 0x3Fu));\n"
              << "    out[2] = (uint8_t)(0x80u | ((cp >> 6u) & 0x3Fu));\n"
              << "    out[3] = (uint8_t)(0x80u | (cp & 0x3Fu));\n"
              << "    return 4u;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_string_push_char(stria_string* s, uint32_t cp) {\n"
              << "    uint8_t buf[4];\n"
              << "    size_t n = stria_utf8_encode_cp(cp, buf);\n"
              << "    stria_string_push_bytes(s, buf, n);\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_string_shrink_to_fit(stria_string* s) {\n"
              << "    if (s->cap == s->len) return;\n"
              << "    if (s->len == 0u) {\n"
              << "        stria_free(s->data, s->cap, 1u);\n"
              << "        s->data = NULL; s->cap = 0u;\n"
              << "        return;\n"
              << "    }\n"
              << "    uint8_t* np = (uint8_t*)stria_realloc(s->data, s->cap, s->len, 1u);\n"
              << "    s->data = np; s->cap = s->len;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_utf8_truncate_raw(const uint8_t* data, size_t* len_ptr, "
                 "size_t new_len) {\n"
              << "    if (new_len >= *len_ptr) return;\n"
              << "    if (STRIA_UNLIKELY(data && (data[new_len] & 0xC0u) == 0x80u)) {\n"
              << "        stria_trap(\"String.truncate not on UTF-8 boundary\");\n"
              << "    }\n"
              << "    *len_ptr = new_len;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline bool stria_utf8_pop_raw(const uint8_t* data, size_t* len_ptr, "
                 "uint32_t* cp_out) {\n"
              << "    size_t n = *len_ptr;\n"
              << "    if (n == 0u) return false;\n"
              << "    size_t i = n - 1u;\n"
              << "    while (i > 0u && (data[i] & 0xC0u) == 0x80u) { --i; }\n"
              << "    size_t seq = n - i;\n"
              << "    uint32_t cp = 0u;\n"
              << "    if (seq == 1u) { cp = (uint32_t)data[i]; }\n"
              << "    else if (seq == 2u) { cp = (((uint32_t)(data[i] & 0x1Fu)) << 6u) | (uint32_t)(data[i + 1u] & "
                 "0x3Fu); }\n"
              << "    else if (seq == 3u) { cp = (((uint32_t)(data[i] & 0x0Fu)) << 12u) | (((uint32_t)(data[i + 1u] "
                 "& 0x3Fu)) << 6u) | (uint32_t)(data[i + 2u] & 0x3Fu); }\n"
              << "    else { cp = (((uint32_t)(data[i] & 0x07u)) << 18u) | (((uint32_t)(data[i + 1u] & 0x3Fu)) << "
                 "12u) | (((uint32_t)(data[i + 2u] & 0x3Fu)) << 6u) | (uint32_t)(data[i + 3u] & 0x3Fu); }\n"
              << "    *len_ptr = i;\n"
              << "    *cp_out = cp;\n"
              << "    return true;\n"
              << "}\n\n"
              << "STRIA_MAYBE_UNUSED static inline stria_bump_arena stria_bump_arena_new(size_t cap) {\n"
              << "    if (cap == 0u) return (stria_bump_arena){ NULL, 0u, 0u };\n"
              << "    uint8_t* p = (uint8_t*)stria_aligned_alloc64(cap);\n"
              << "    return (stria_bump_arena){ p, 0u, cap };\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_bump_arena_drop(stria_bump_arena* a) {\n"
              << "    if (!a) return;\n"
              << "    stria_aligned_free64(a->data, a->cap); a->data = NULL; a->len = 0u; a->cap = 0u;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void* stria_arena_alloc(stria_bump_arena* a, size_t size, size_t "
                 "align) {\n"
              << "    if (STRIA_UNLIKELY(!a)) { stria_trap(\"null bump arena\"); }\n"
              << "    if (size == 0u) return NULL;\n"
              << "    if (STRIA_UNLIKELY(!a->data || a->len > a->cap)) { stria_trap(\"bump arena out of memory\"); }\n"
              << "    if (align == 0u) align = 1u;\n"
              << "    size_t mask = align - 1u;\n"
              << "    uintptr_t cur = (uintptr_t)a->data + (uintptr_t)a->len;\n"
              << "    size_t pad = (size_t)((align - (cur & (uintptr_t)mask)) & (uintptr_t)mask);\n"
              << "    if (STRIA_UNLIKELY(pad > a->cap - a->len)) { stria_trap(\"bump arena out of memory\"); }\n"
              << "    size_t off = a->len + pad;\n"
              << "    if (STRIA_UNLIKELY(size > a->cap - off)) { stria_trap(\"bump arena out of memory\"); }\n"
              << "    a->len = off + size;\n"
              << "    return a->data + off;\n"
              << "}\n\n"
              << "STRIA_MAYBE_UNUSED static inline stria_temp_str stria_temp_str_new(void) {\n"
              << "    return (stria_temp_str){ NULL, 0u, 0u };\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_temp_str_push_bytes(stria_bump_arena* a, "
                 "stria_temp_str* s, const void* src, size_t n) {\n"
              << "    if (n == 0u) return;\n"
              << "    if (STRIA_UNLIKELY(n > SIZE_MAX - s->len)) { stria_trap(\"bump arena out of memory\"); }\n"
              << "    size_t need = s->len + n;\n"
              << "    if (need > s->cap) {\n"
              << "        size_t next_cap = (s->cap == 0u) ? 32u : s->cap;\n"
              << "        while (next_cap < need) {\n"
              << "            if (next_cap > SIZE_MAX / 2u) { next_cap = need; break; }\n"
              << "            next_cap *= 2u;\n"
              << "        }\n"
              << "        uint8_t* np = (uint8_t*)stria_arena_alloc(a, next_cap, 1u);\n"
              << "        if (s->len > 0u) memcpy(np, s->data, s->len);\n"
              << "        s->data = np;\n"
              << "        s->cap = next_cap;\n"
              << "    }\n"
              << "    memcpy(s->data + s->len, src, n);\n"
              << "    s->len += n;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline stria_temp_str stria_temp_str_from_str(stria_bump_arena* a, "
                 "stria_str src) {\n"
              << "    stria_temp_str s = { NULL, 0u, 0u };\n"
              << "    if (src.len > 0u) {\n"
              << "        s.data = (uint8_t*)stria_arena_alloc(a, src.len, 1u);\n"
              << "        memcpy(s.data, src.data, src.len);\n"
              << "        s.len = src.len;\n"
              << "        s.cap = src.len;\n"
              << "    }\n"
              << "    return s;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline stria_str stria_temp_str_as_str(stria_temp_str s) {\n"
              << "    return s.data ? (stria_str){ (const char*)s.data, s.len } : (stria_str){ \"\", 0u };\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline bool stria_temp_str_eq(stria_temp_str a, stria_temp_str b) {\n"
              << "    return a.len == b.len && (a.len == 0u || memcmp(a.data, b.data, a.len) == 0);\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_temp_str_push_char(stria_bump_arena* a, stria_temp_str* "
                 "s, uint32_t cp) {\n"
              << "    uint8_t buf[4];\n"
              << "    size_t n = stria_utf8_encode_cp(cp, buf);\n"
              << "    stria_temp_str_push_bytes(a, s, buf, n);\n"
              << "}\n\n"
              << "STRIA_MAYBE_UNUSED static inline size_t stria_fmt_i64(int64_t v, char* buf, size_t cap) {\n"
              << "    if (cap == 0u) return 0u;\n"
              << "    int n = snprintf(buf, cap, \"%\" PRId64, v);\n"
              << "    if (n <= 0) return 0u;\n"
              << "    return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline size_t stria_fmt_u64(uint64_t v, char* buf, size_t cap) {\n"
              << "    if (cap == 0u) return 0u;\n"
              << "    int n = snprintf(buf, cap, \"%\" PRIu64, v);\n"
              << "    if (n <= 0) return 0u;\n"
              << "    return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline size_t stria_fmt_f64(double v, char* buf, size_t cap) {\n"
              << "    if (cap == 0u) return 0u;\n"
              << "    int n = snprintf(buf, cap, \"%.6g\", v);\n"
              << "    if (n <= 0) return 0u;\n"
              << "    return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;\n"
              << "}\n\n"
              << "STRIA_MAYBE_UNUSED static inline uint64_t stria_bits_read(const uint8_t* bytes, size_t bit_off, "
                 "size_t bit_len) {\n"
              << "    uint64_t out = 0u;\n"
              << "    for (size_t i = 0; i < bit_len; ++i) {\n"
              << "        size_t pos = bit_off + i;\n"
              << "        uint64_t bit = (uint64_t)((bytes[pos >> 3u] >> (pos & 7u)) & 1u);\n"
              << "        out |= (bit << i);\n"
              << "    }\n"
              << "    return out;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_bits_write(uint8_t* bytes, size_t bit_off, size_t "
                 "bit_len, uint64_t val) {\n"
              << "    for (size_t i = 0; i < bit_len; ++i) {\n"
              << "        size_t pos = bit_off + i;\n"
              << "        uint8_t mask = (uint8_t)(1u << (pos & 7u));\n"
              << "        if ((val >> i) & 1u) {\n"
              << "            bytes[pos >> 3u] |= mask;\n"
              << "        } else {\n"
              << "            bytes[pos >> 3u] &= (uint8_t)(~mask);\n"
              << "        }\n"
              << "    }\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_bits_copy(uint8_t* dst, size_t dst_off, const uint8_t* "
                 "src, size_t src_off, size_t bit_len) {\n"
              << "    for (size_t i = 0; i < bit_len; ++i) {\n"
              << "        size_t sp = src_off + i;\n"
              << "        size_t dp = dst_off + i;\n"
              << "        uint8_t mask = (uint8_t)(1u << (dp & 7u));\n"
              << "        if ((src[sp >> 3u] >> (sp & 7u)) & 1u) {\n"
              << "            dst[dp >> 3u] |= mask;\n"
              << "        } else {\n"
              << "            dst[dp >> 3u] &= (uint8_t)(~mask);\n"
              << "        }\n"
              << "    }\n"
              << "}\n\n";

        struct EndianSpec
        {
            const char* cname;
            const char* nativeCty;
            const char* unsignedCty;
            unsigned bytes;
            bool bigEndian;
            bool isSigned;
        };
        static constexpr EndianSpec kEndians[] = {
            {"stria_u16_le", "uint16_t", "uint16_t", 2, false, false},
            {"stria_u32_le", "uint32_t", "uint32_t", 4, false, false},
            {"stria_u64_le", "uint64_t", "uint64_t", 8, false, false},
            {"stria_u16_be", "uint16_t", "uint16_t", 2, true, false},
            {"stria_u32_be", "uint32_t", "uint32_t", 4, true, false},
            {"stria_u64_be", "uint64_t", "uint64_t", 8, true, false},
            {"stria_i16_le", "int16_t", "uint16_t", 2, false, true},
            {"stria_i32_le", "int32_t", "uint32_t", 4, false, true},
            {"stria_i64_le", "int64_t", "uint64_t", 8, false, true},
            {"stria_i16_be", "int16_t", "uint16_t", 2, true, true},
            {"stria_i32_be", "int32_t", "uint32_t", 4, true, true},
            {"stria_i64_be", "int64_t", "uint64_t", 8, true, true},
        };
        for (const auto& es : kEndians) {
            m_out << "typedef struct { uint8_t bytes[" << es.bytes << "]; } " << es.cname << ";\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << es.cname << " " << es.cname << "_from(" << es.nativeCty
                  << " v) {\n"
                  << "    " << es.unsignedCty << " u = 0; memcpy(&u, &v, sizeof(u));\n"
                  << "    " << es.cname << " r;\n";
            for (unsigned b = 0; b < es.bytes; ++b) {
                const unsigned shift = (es.bigEndian ? (es.bytes - 1u - b) : b) * 8u;
                m_out << "    r.bytes[" << b << "] = (uint8_t)((u >> " << shift << "u) & 0xFFu);\n";
            }
            m_out << "    return r;\n}\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << es.nativeCty << " " << es.cname << "_to_native(" << es.cname
                  << " x) {\n"
                  << "    " << es.unsignedCty << " u = 0;\n";
            for (unsigned b = 0; b < es.bytes; ++b) {
                const unsigned shift = (es.bigEndian ? (es.bytes - 1u - b) : b) * 8u;
                m_out << "    u |= ((" << es.unsignedCty << ")x.bytes[" << b << "]) << " << shift << "u;\n";
            }
            if (es.isSigned) {
                m_out << "    " << es.nativeCty << " s = 0; memcpy(&s, &u, sizeof(s)); return s;\n}\n";
            } else {
                m_out << "    return u;\n}\n";
            }
        }
        m_out << "\n";

        struct IntSpec
        {
            const char* tag;
            const char* cty;
            const char* uty;
            const char* mulUty; // >= 32-bit unsigned type to avoid C11 int-promotion signed multiply UB
            const char* minExpr;
            const char* maxExpr;
            bool isSigned;
            unsigned bits;
        };
        static constexpr IntSpec kInts[] = {
            {"i8", "int8_t", "uint8_t", "uint32_t", "INT8_MIN", "INT8_MAX", true, 8},
            {"i16", "int16_t", "uint16_t", "uint32_t", "INT16_MIN", "INT16_MAX", true, 16},
            {"i32", "int32_t", "uint32_t", "uint32_t", "INT32_MIN", "INT32_MAX", true, 32},
            {"i64", "int64_t", "uint64_t", "uint64_t", "INT64_MIN", "INT64_MAX", true, 64},
            {"isize", "ptrdiff_t", "size_t", "size_t", "PTRDIFF_MIN", "PTRDIFF_MAX", true, 64},
            {"i128", "stria_i128", "stria_u128", "stria_u128", "STRIA_I128_MIN", "STRIA_I128_MAX", true, 128},
            {"u8", "uint8_t", "uint8_t", "uint32_t", "0u", "UINT8_MAX", false, 8},
            {"u16", "uint16_t", "uint16_t", "uint32_t", "0u", "UINT16_MAX", false, 16},
            {"u32", "uint32_t", "uint32_t", "uint32_t", "0u", "UINT32_MAX", false, 32},
            {"u64", "uint64_t", "uint64_t", "uint64_t", "0u", "UINT64_MAX", false, 64},
            {"usize", "size_t", "size_t", "size_t", "0u", "SIZE_MAX", false, 64},
            {"u128", "stria_u128", "stria_u128", "stria_u128", "((stria_u128)0u)", "STRIA_U128_MAX", false, 128},
        };

        m_out << "STRIA_MAYBE_UNUSED static inline uint64_t stria_revbits64(uint64_t v) {\n"
              << "    v = ((v >> 1u) & 0x5555555555555555ULL) | ((v & 0x5555555555555555ULL) << 1u);\n"
              << "    v = ((v >> 2u) & 0x3333333333333333ULL) | ((v & 0x3333333333333333ULL) << 2u);\n"
              << "    v = ((v >> 4u) & 0x0F0F0F0F0F0F0F0FULL) | ((v & 0x0F0F0F0F0F0F0F0FULL) << 4u);\n"
              << "    return __builtin_bswap64(v);\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline bool stria_mul_ovf_i128(stria_i128 a, stria_i128 b, stria_i128* "
                 "out) {\n"
              << "    if (a == 0 || b == 0) { *out = 0; return false; }\n"
              << "    if ((a == STRIA_I128_MIN && b == -1) || (b == STRIA_I128_MIN && a == -1)) { return true; }\n"
              << "    stria_i128 r = (stria_i128)((stria_u128)a * (stria_u128)b);\n"
              << "    if (r / a != b) { return true; }\n"
              << "    *out = r; return false;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline bool stria_mul_ovf_u128(stria_u128 a, stria_u128 b, stria_u128* "
                 "out) {\n"
              << "    if (a == 0u || b == 0u) { *out = 0u; return false; }\n"
              << "    if (a > STRIA_U128_MAX / b) { return true; }\n"
              << "    *out = a * b; return false;\n"
              << "}\n";

        for (const auto& s : kInts) {
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_add_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { " << s.cty
                  << " r; if (STRIA_UNLIKELY(__builtin_add_overflow(a, b, &r))) stria_trap(\"integer addition "
                     "overflow\"); "
                  << "return r; }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_sub_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { " << s.cty
                  << " r; if (STRIA_UNLIKELY(__builtin_sub_overflow(a, b, &r))) stria_trap(\"integer subtraction "
                     "overflow\"); "
                  << "return r; }\n";
            if (s.bits == 128U) {
                m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_mul_" << s.tag << "(" << s.cty
                      << " a, " << s.cty << " b) { " << s.cty << " r; if (STRIA_UNLIKELY(stria_mul_ovf_" << s.tag
                      << "(a, b, &r))) stria_trap(\"integer multiplication overflow\"); return r; }\n";
            } else {
                m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_mul_" << s.tag << "(" << s.cty
                      << " a, " << s.cty << " b) { " << s.cty
                      << " r; if (STRIA_UNLIKELY(__builtin_mul_overflow(a, b, &r))) stria_trap(\"integer "
                         "multiplication overflow\"); "
                      << "return r; }\n";
            }
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_div_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { if (STRIA_UNLIKELY(b == 0)) stria_trap(\"division by zero\"); ";
            if (s.isSigned) {
                m_out << "if (STRIA_UNLIKELY(a == " << s.minExpr
                      << " && b == -1)) stria_trap(\"integer division overflow\"); ";
            }
            m_out << "return (" << s.cty << ")(a / b); }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_mod_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { if (STRIA_UNLIKELY(b == 0)) stria_trap(\"modulo by zero\"); ";
            if (s.isSigned) {
                m_out << "if (STRIA_UNLIKELY(a == " << s.minExpr
                      << " && b == -1)) stria_trap(\"integer modulo overflow\"); ";
            }
            m_out << "return (" << s.cty << ")(a % b); }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_div_or_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b, " << s.cty << " fb) { if (b == 0";
            if (s.isSigned) {
                m_out << " || (a == " << s.minExpr << " && b == -1)";
            }
            m_out << ") return fb; return (" << s.cty << ")(a / b); }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_rem_or_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b, " << s.cty << " fb) { if (b == 0";
            if (s.isSigned) {
                m_out << " || (a == " << s.minExpr << " && b == -1)";
            }
            m_out << ") return fb; return (" << s.cty << ")(a % b); }\n";
            if (s.isSigned) {
                m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_neg_" << s.tag << "(" << s.cty
                      << " a) { if (STRIA_UNLIKELY(a == " << s.minExpr
                      << ")) stria_trap(\"integer negation overflow\"); "
                      << "return (" << s.cty << ")(-a); }\n";
            }
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_wadd_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { return (" << s.cty << ")((" << s.mulUty << ")(" << s.uty << ")a + (" << s.mulUty
                  << ")(" << s.uty << ")b); }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_wsub_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { return (" << s.cty << ")((" << s.mulUty << ")(" << s.uty << ")a - (" << s.mulUty
                  << ")(" << s.uty << ")b); }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_wmul_" << s.tag << "(" << s.cty << " a, "
                  << s.cty << " b) { return (" << s.cty << ")((" << s.mulUty << ")(" << s.uty << ")a * (" << s.mulUty
                  << ")(" << s.uty << ")b); }\n";
            if (s.isSigned) {
                m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_sadd_" << s.tag << "(" << s.cty
                      << " a, " << s.cty << " b) { " << s.cty << " r; if (__builtin_add_overflow(a, b, &r)) return "
                      << "(b < 0 ? " << s.minExpr << " : " << s.maxExpr << "); return r; }\n";
                m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_ssub_" << s.tag << "(" << s.cty
                      << " a, " << s.cty << " b) { " << s.cty << " r; if (__builtin_sub_overflow(a, b, &r)) return "
                      << "(b > 0 ? " << s.minExpr << " : " << s.maxExpr << "); return r; }\n";
            } else {
                m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_sadd_" << s.tag << "(" << s.cty
                      << " a, " << s.cty << " b) { " << s.cty << " r = (" << s.cty << ")((" << s.mulUty << ")a + ("
                      << s.mulUty << ")b); return (r < a) ? (" << s.cty << ")" << s.maxExpr << " : r; }\n";
                m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_ssub_" << s.tag << "(" << s.cty
                      << " a, " << s.cty << " b) { return (a > b) ? (" << s.cty << ")((" << s.mulUty << ")a - ("
                      << s.mulUty << ")b) : (" << s.cty << ")0; }\n";
            }
            const unsigned mask = s.bits - 1U;
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_shl_" << s.tag << "(" << s.cty
                  << " a, uint64_t sh) { return (" << s.cty << ")((" << s.mulUty << ")(" << s.uty << ")a << (sh & "
                  << mask << "u)); }\n";
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_shr_" << s.tag << "(" << s.cty
                  << " a, uint64_t sh) { return (" << s.cty << ")(a >> (sh & " << mask << "u)); }\n";
            if (s.bits == 128U) {
                m_out << "STRIA_MAYBE_UNUSED static inline uint32_t stria_clz_" << s.tag << "(" << s.cty
                      << " x) { stria_u128 u = (stria_u128)x; uint64_t hi = (uint64_t)(u >> 64u); uint64_t lo = "
                         "(uint64_t)u; if (hi != 0u) return (uint32_t)__builtin_clzll(hi); if (lo != 0u) return 64u + "
                         "(uint32_t)__builtin_clzll(lo); return 128u; }\n"
                      << "STRIA_MAYBE_UNUSED static inline uint32_t stria_ctz_" << s.tag << "(" << s.cty
                      << " x) { stria_u128 u = (stria_u128)x; uint64_t lo = (uint64_t)u; uint64_t hi = (uint64_t)(u >> "
                         "64u); if (lo != 0u) return (uint32_t)__builtin_ctzll(lo); if (hi != 0u) return 64u + "
                         "(uint32_t)__builtin_ctzll(hi); return 128u; }\n"
                      << "STRIA_MAYBE_UNUSED static inline uint32_t stria_popcnt_" << s.tag << "(" << s.cty
                      << " x) { stria_u128 u = (stria_u128)x; return (uint32_t)(__builtin_popcountll((uint64_t)u) + "
                         "__builtin_popcountll((uint64_t)(u >> 64u))); }\n"
                      << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_bswap_" << s.tag << "(" << s.cty
                      << " x) { stria_u128 u = (stria_u128)x; uint64_t lo = __builtin_bswap64((uint64_t)(u >> 64u)); "
                         "uint64_t hi = __builtin_bswap64((uint64_t)u); return ("
                      << s.cty << ")(((stria_u128)hi << 64u) | (stria_u128)lo); }\n"
                      << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_revbits_" << s.tag << "(" << s.cty
                      << " x) { stria_u128 u = (stria_u128)x; uint64_t lo = stria_revbits64((uint64_t)(u >> 64u)); "
                         "uint64_t hi = stria_revbits64((uint64_t)u); return ("
                      << s.cty << ")(((stria_u128)hi << 64u) | (stria_u128)lo); }\n";
            } else {
                const bool isPtrSized = (std::string_view(s.tag) == "usize" || std::string_view(s.tag) == "isize");
                const std::string bitsExpr =
                    isPtrSized ? "((uint32_t)(sizeof(size_t) * 8u))" : (std::to_string(s.bits) + "u");
                m_out << "STRIA_MAYBE_UNUSED static inline uint32_t stria_clz_" << s.tag << "(" << s.cty
                      << " x) { uint64_t u = (uint64_t)(" << s.uty << ")x; if (u == 0u) return " << bitsExpr
                      << "; return (uint32_t)__builtin_clzll(u) - (64u - " << bitsExpr << "); }\n"
                      << "STRIA_MAYBE_UNUSED static inline uint32_t stria_ctz_" << s.tag << "(" << s.cty
                      << " x) { uint64_t u = (uint64_t)(" << s.uty << ")x; if (u == 0u) return " << bitsExpr
                      << "; return (uint32_t)__builtin_ctzll(u); }\n"
                      << "STRIA_MAYBE_UNUSED static inline uint32_t stria_popcnt_" << s.tag << "(" << s.cty
                      << " x) { return (uint32_t)__builtin_popcountll((uint64_t)(" << s.uty << ")x); }\n";
                if (s.bits == 8U) {
                    m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_bswap_" << s.tag << "(" << s.cty
                          << " x) { return x; }\n"
                          << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_revbits_" << s.tag << "(" << s.cty
                          << " x) { return (" << s.cty << ")(stria_revbits64((uint64_t)(uint8_t)x) >> 56u); }\n";
                } else if (s.bits == 16U) {
                    m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_bswap_" << s.tag << "(" << s.cty
                          << " x) { uint16_t u = (uint16_t)x; return (" << s.cty
                          << ")((uint16_t)((u >> 8u) | (u << 8u))); }\n"
                          << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_revbits_" << s.tag << "(" << s.cty
                          << " x) { return (" << s.cty << ")(stria_revbits64((uint64_t)(uint16_t)x) >> 48u); }\n";
                } else if (s.bits == 32U) {
                    m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_bswap_" << s.tag << "(" << s.cty
                          << " x) { return (" << s.cty << ")__builtin_bswap32((uint32_t)x); }\n"
                          << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_revbits_" << s.tag << "(" << s.cty
                          << " x) { return (" << s.cty << ")(stria_revbits64((uint64_t)(uint32_t)x) >> 32u); }\n";
                } else if (isPtrSized) {
                    m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_bswap_" << s.tag << "(" << s.cty
                          << " x) { return (sizeof(size_t) == 4u) ? (" << s.cty << ")__builtin_bswap32((uint32_t)x) : ("
                          << s.cty << ")__builtin_bswap64((uint64_t)x); }\n"
                          << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_revbits_" << s.tag << "(" << s.cty
                          << " x) { return (sizeof(size_t) == 4u) ? (" << s.cty
                          << ")(stria_revbits64((uint64_t)(uint32_t)x) >> 32u) : (" << s.cty
                          << ")stria_revbits64((uint64_t)x); }\n";
                } else {
                    m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_bswap_" << s.tag << "(" << s.cty
                          << " x) { return (" << s.cty << ")__builtin_bswap64((uint64_t)x); }\n"
                          << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_revbits_" << s.tag << "(" << s.cty
                          << " x) { return (" << s.cty << ")stria_revbits64((uint64_t)x); }\n";
                }
            }
            const bool isPtrSized2 = (std::string_view(s.tag) == "usize" || std::string_view(s.tag) == "isize");
            const std::string bExpr =
                isPtrSized2 ? "((uint32_t)(sizeof(size_t) * 8u))" : (std::to_string(s.bits) + "u");
            const std::string mExpr =
                isPtrSized2 ? "((uint32_t)(sizeof(size_t) * 8u - 1u))" : (std::to_string(mask) + "u");
            m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_rotl_" << s.tag << "(" << s.cty
                  << " x, uint32_t n) { uint32_t k = n & " << mExpr << "; if (k == 0u) return x; " << s.mulUty
                  << " u = (" << s.mulUty << ")(" << s.uty << ")x; return (" << s.cty << ")((u << k) | (u >> (" << bExpr
                  << " - k))); }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_rotr_" << s.tag << "(" << s.cty
                  << " x, uint32_t n) { uint32_t k = n & " << mExpr << "; if (k == 0u) return x; " << s.mulUty
                  << " u = (" << s.mulUty << ")(" << s.uty << ")x; return (" << s.cty << ")((u >> k) | (u << (" << bExpr
                  << " - k))); }\n"
                  << "STRIA_MAYBE_UNUSED static inline uint32_t stria_ilog2_" << s.tag << "(" << s.cty
                  << " x) { if (STRIA_UNLIKELY(" << (s.isSigned ? "x <= 0" : "x == 0")
                  << ")) stria_trap(\"ilog2 of non-positive integer\"); return (" << bExpr << " - 1u) - stria_clz_"
                  << s.tag << "(x); }\n";
            if (!s.isSigned) {
                m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_next_pow2_" << s.tag << "(" << s.cty
                      << " x) { if (x <= (" << s.cty << ")1u) return (" << s.cty << ")1u; uint32_t lz = stria_clz_"
                      << s.tag << "((" << s.cty << ")(x - (" << s.cty
                      << ")1u)); if (STRIA_UNLIKELY(lz == 0u)) stria_trap(\"next_power_of_two overflow\"); return ("
                      << s.cty << ")((" << s.mulUty << ")1u << (" << bExpr << " - lz)); }\n";
            }
            if (s.isSigned) {
                m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_div_ceil_" << s.tag << "(" << s.cty
                      << " a, " << s.cty << " b) { if (STRIA_UNLIKELY(b == 0)) stria_trap(\"division by zero\"); "
                      << "if (STRIA_UNLIKELY(a == " << s.minExpr
                      << " && b == -1)) stria_trap(\"integer division overflow\"); " << s.cty << " q = (" << s.cty
                      << ")(a / b); " << s.cty << " r = (" << s.cty
                      << ")(a % b); if (r != 0 && ((a > 0 && b > 0) || (a < 0 && b < 0))) return (" << s.cty
                      << ")(q + 1); return q; }\n"
                      << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_div_euclid_" << s.tag << "(" << s.cty
                      << " a, " << s.cty << " b) { if (STRIA_UNLIKELY(b == 0)) stria_trap(\"division by zero\"); "
                      << "if (STRIA_UNLIKELY(a == " << s.minExpr
                      << " && b == -1)) stria_trap(\"integer division overflow\"); " << s.cty << " q = (" << s.cty
                      << ")(a / b); " << s.cty << " r = (" << s.cty << ")(a % b); if (r < 0) return (b > 0) ? ("
                      << s.cty << ")(q - 1) : (" << s.cty << ")(q + 1); return q; }\n"
                      << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_rem_euclid_" << s.tag << "(" << s.cty
                      << " a, " << s.cty << " b) { if (STRIA_UNLIKELY(b == 0)) stria_trap(\"modulo by zero\"); "
                      << "if (STRIA_UNLIKELY(b == -1)) return 0; " << s.cty << " r = (" << s.cty
                      << ")(a % b); if (r < 0) return (b > 0) ? (" << s.cty << ")((" << s.mulUty << ")(" << s.uty
                      << ")r + (" << s.mulUty << ")(" << s.uty << ")b) : (" << s.cty << ")((" << s.mulUty << ")("
                      << s.uty << ")r - (" << s.mulUty << ")(" << s.uty << ")b); return r; }\n";
            } else {
                m_out << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_div_ceil_" << s.tag << "(" << s.cty
                      << " a, " << s.cty << " b) { if (STRIA_UNLIKELY(b == 0)) stria_trap(\"division by zero\"); "
                      << s.cty << " q = (" << s.cty << ")(a / b); " << s.cty << " r = (" << s.cty
                      << ")(a % b); return (r != 0) ? (" << s.cty << ")(q + 1) : q; }\n"
                      << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_div_euclid_" << s.tag << "(" << s.cty
                      << " a, " << s.cty << " b) { return stria_div_" << s.tag << "(a, b); }\n"
                      << "STRIA_MAYBE_UNUSED static inline " << s.cty << " stria_rem_euclid_" << s.tag << "(" << s.cty
                      << " a, " << s.cty << " b) { return stria_mod_" << s.tag << "(a, b); }\n";
            }
        }

        if (!m_sema.kernels.empty()) {
            m_out << "\n#if defined(__SSE2__)\n"
                  << "STRIA_MAYBE_UNUSED static inline uint64_t stria_fp_exact_enter(void) {\n"
                  << "    uint32_t saved = _mm_getcsr();\n"
                  << "    uint32_t exact = (saved & ~0x6000u) | 0x8040u;\n"
                  << "    _mm_setcsr(exact);\n"
                  << "    __asm__ __volatile__(\"\" ::: \"memory\");\n"
                  << "    return (uint64_t)saved;\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline void stria_fp_exact_leave(uint64_t saved) {\n"
                  << "    __asm__ __volatile__(\"\" ::: \"memory\");\n"
                  << "    _mm_setcsr((uint32_t)saved);\n"
                  << "}\n"
                  << "#elif defined(__aarch64__)\n"
                  << "STRIA_MAYBE_UNUSED static inline uint64_t stria_fp_exact_enter(void) {\n"
                  << "    uint64_t fpcr = 0;\n"
                  << "    __asm__ __volatile__(\"mrs %0, fpcr\" : \"=r\"(fpcr) :: \"memory\");\n"
                  << "    uint64_t exact = (fpcr & ~(3ULL << 22)) | (1ULL << 24);\n"
                  << "    __asm__ __volatile__(\"msr fpcr, %0\" :: \"r\"(exact) : \"memory\");\n"
                  << "    return fpcr;\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline void stria_fp_exact_leave(uint64_t saved) {\n"
                  << "    __asm__ __volatile__(\"msr fpcr, %0\" :: \"r\"(saved) : \"memory\");\n"
                  << "}\n"
                  << "#else\n"
                  << "STRIA_MAYBE_UNUSED static inline uint64_t stria_fp_exact_enter(void) { return 0u; }\n"
                  << "STRIA_MAYBE_UNUSED static inline void stria_fp_exact_leave(uint64_t saved) { (void)saved; }\n"
                  << "#endif\n";
        }

        m_out << "\nSTRIA_MAYBE_UNUSED static inline int32_t stria_f32_to_i32_sat(float x) {\n"
              << "    if (isnan(x)) return 0;\n"
              << "    if (x >= 2147483648.0f) return INT32_MAX;\n"
              << "    if (x <= -2147483648.0f) return INT32_MIN;\n"
              << "    return (int32_t)x;\n"
              << "}\n"
              << "STRIA_MAYBE_UNUSED static inline int64_t stria_f64_to_i64_sat(double x) {\n"
              << "    if (isnan(x)) return 0;\n"
              << "    if (x >= 9223372036854775808.0) return INT64_MAX;\n"
              << "    if (x <= -9223372036854775808.0) return INT64_MIN;\n"
              << "    return (int64_t)x;\n"
              << "}\n\n";

        m_out << "STRIA_MAYBE_UNUSED static inline void stria_print_str(stria_str s, bool nl) { "
              << "if (s.len > 0) fwrite(s.data, 1, s.len, stdout); if (nl) putchar('\\n'); }\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_print_bool(bool b, bool nl) { "
              << "fputs(b ? \"true\" : \"false\", stdout); if (nl) putchar('\\n'); }\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_print_i64(int64_t v, bool nl) { "
              << "printf(\"%\" PRId64 \"%s\", v, nl ? \"\\n\" : \"\"); }\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_print_u64(uint64_t v, bool nl) { "
              << "printf(\"%\" PRIu64 \"%s\", v, nl ? \"\\n\" : \"\"); }\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_print_f64(double v, bool nl) { "
              << "printf(\"%.6g%s\", v, nl ? \"\\n\" : \"\"); }\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_eprint_str(stria_str s, bool nl) { "
              << "if (s.len > 0) fwrite(s.data, 1, s.len, stderr); if (nl) fputc('\\n', stderr); }\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_eprint_bool(bool b, bool nl) { "
              << "fputs(b ? \"true\" : \"false\", stderr); if (nl) fputc('\\n', stderr); }\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_eprint_i64(int64_t v, bool nl) { "
              << "fprintf(stderr, \"%\" PRId64 \"%s\", v, nl ? \"\\n\" : \"\"); }\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_eprint_u64(uint64_t v, bool nl) { "
              << "fprintf(stderr, \"%\" PRIu64 \"%s\", v, nl ? \"\\n\" : \"\"); }\n"
              << "STRIA_MAYBE_UNUSED static inline void stria_eprint_f64(double v, bool nl) { "
              << "fprintf(stderr, \"%.6g%s\", v, nl ? \"\\n\" : \"\"); }\n\n";
    }

    static const char* unsignedCTypeForIntKind(TypeKind k)
    {
        switch (k) {
        case TypeKind::I8:
        case TypeKind::U8:
            return "uint8_t";
        case TypeKind::I16:
        case TypeKind::U16:
            return "uint16_t";
        case TypeKind::I32:
        case TypeKind::U32:
            return "uint32_t";
        case TypeKind::I64:
        case TypeKind::U64:
            return "uint64_t";
        default:
            return "uint64_t";
        }
    }

    static const char* signedMinMacroForKind(TypeKind k)
    {
        switch (k) {
        case TypeKind::I8:
            return "INT8_MIN";
        case TypeKind::I16:
            return "INT16_MIN";
        case TypeKind::I32:
            return "INT32_MIN";
        case TypeKind::I64:
            return "INT64_MIN";
        default:
            return "INT64_MIN";
        }
    }

    static const char* signedMaxMacroForKind(TypeKind k)
    {
        switch (k) {
        case TypeKind::I8:
            return "INT8_MAX";
        case TypeKind::I16:
            return "INT16_MAX";
        case TypeKind::I32:
            return "INT32_MAX";
        case TypeKind::I64:
            return "INT64_MAX";
        default:
            return "INT64_MAX";
        }
    }

    static uint32_t elemBitsForSimdKind(TypeKind k)
    {
        switch (k) {
        case TypeKind::I8:
        case TypeKind::U8:
            return 8;
        case TypeKind::I16:
        case TypeKind::U16:
            return 16;
        case TypeKind::I32:
        case TypeKind::U32:
        case TypeKind::F32:
            return 32;
        case TypeKind::I64:
        case TypeKind::U64:
        case TypeKind::F64:
            return 64;
        default:
            return 32;
        }
    }

    bool isStridedStd140Field(TypeId structTy, SymId fieldSym, FieldLayout* outFl = nullptr) const
    {
        if (m_sema.types.kindOf(structTy) != TypeKind::Struct) {
            return false;
        }
        const auto& si = m_sema.types.structInfo(structTy);
        if (si.layoutKind != StructLayoutKind::Std140 && si.layoutKind != StructLayoutKind::Std430) {
            return false;
        }
        const StructLayout sl = m_sema.types.structLayoutOf(structTy);
        if (!sl.valid) {
            return false;
        }
        for (size_t i = 0; i < si.fields.size() && i < sl.fields.size(); ++i) {
            if (si.fields[i].name == fieldSym) {
                if (outFl != nullptr) {
                    *outFl = sl.fields[i];
                }
                return sl.fields[i].isStridedStd140Array;
            }
        }
        return false;
    }

    void emitValueEqCheck(const std::string& aExpr, const std::string& bExpr, TypeId tid, uint32_t ind,
                          uint32_t depth = 0)
    {
        const TypeKind k = m_sema.types.kindOf(tid);
        if (k == TypeKind::Unit || k == TypeKind::Error || k == TypeKind::Never) {
            return;
        }
        if (k == TypeKind::Distinct) {
            emitValueEqCheck("(" + aExpr + ").v", "(" + bExpr + ").v", m_sema.types.distinctInfo(tid).underlying, ind,
                             depth);
            return;
        }
        if (k == TypeKind::SimdVec) {
            indent(m_out, ind);
            m_out << "if (!" << cType(tid) << "_eq(" << aExpr << ", " << bExpr << ")) return false;\n";
            return;
        }
        if (k == TypeKind::Id) {
            indent(m_out, ind);
            m_out << "if ((" << aExpr << ").slot != (" << bExpr << ").slot || (" << aExpr << ").gen != (" << bExpr
                  << ").gen) return false;\n";
            return;
        }
        if (m_sema.types.isEndianInt(tid)) {
            const std::string ct = cType(tid);
            const std::string ea = "_ea" + std::to_string(depth);
            const std::string eb = "_eb" + std::to_string(depth);
            indent(m_out, ind);
            m_out << "{ " << ct << " " << ea << " = (" << aExpr << "); " << ct << " " << eb << " = (" << bExpr
                  << "); if (memcmp(&" << ea << ", &" << eb << ", sizeof(" << ea << ")) != 0) return false; }\n";
            return;
        }
        if (k == TypeKind::Enum) {
            const auto& ei = m_sema.types.enumInfo(tid);
            if (ei.isOpenExternC) {
                indent(m_out, ind);
                m_out << "if ((int64_t)(" << aExpr << ") != (int64_t)(" << bExpr << ")) return false;\n";
                return;
            }
            bool hasPayload = false;
            for (const auto& v : ei.variants) {
                if (!v.payloads.empty()) {
                    hasPayload = true;
                    break;
                }
            }
            if (!hasPayload) {
                indent(m_out, ind);
                m_out << "if ((" << aExpr << ").tag != (" << bExpr << ").tag) return false;\n";
                return;
            }
            const std::string ct = cType(tid);
            const std::string ea = "_eua" + std::to_string(depth);
            const std::string eb = "_eub" + std::to_string(depth);
            indent(m_out, ind);
            m_out << "{\n";
            indent(m_out, ind + 1);
            m_out << "const " << ct << " " << ea << " = (" << aExpr << ");\n";
            indent(m_out, ind + 1);
            m_out << "const " << ct << " " << eb << " = (" << bExpr << ");\n";
            indent(m_out, ind + 1);
            m_out << "if (" << ea << ".tag != " << eb << ".tag) return false;\n";
            indent(m_out, ind + 1);
            m_out << "switch (" << ea << ".tag) {\n";
            for (size_t vi = 0; vi < ei.variants.size(); ++vi) {
                if (ei.variants[vi].payloads.empty()) {
                    continue;
                }
                indent(m_out, ind + 1);
                m_out << "case " << vi << "u:\n";
                for (size_t pi = 0; pi < ei.variants[vi].payloads.size(); ++pi) {
                    emitValueEqCheck(ea + ".u.v" + std::to_string(vi) + ".p" + std::to_string(pi),
                                     eb + ".u.v" + std::to_string(vi) + ".p" + std::to_string(pi),
                                     ei.variants[vi].payloads[pi], ind + 2, depth + 1);
                }
                indent(m_out, ind + 2);
                m_out << "break;\n";
            }
            indent(m_out, ind + 1);
            m_out << "default:\n";
            indent(m_out, ind + 2);
            m_out << "break;\n";
            indent(m_out, ind + 1);
            m_out << "}\n";
            indent(m_out, ind);
            m_out << "}\n";
            return;
        }
        if (k == TypeKind::Array) {
            const auto& ai = m_sema.types.arrayInfo(tid);
            const std::string iv = "_i" + std::to_string(depth);
            indent(m_out, ind);
            m_out << "for (size_t " << iv << " = 0; " << iv << " < " << ai.length << "u; ++" << iv << ") {\n";
            emitValueEqCheck("(" + aExpr + ").data[" + iv + "]", "(" + bExpr + ").data[" + iv + "]", ai.elem, ind + 1,
                             depth + 1);
            indent(m_out, ind);
            m_out << "}\n";
            return;
        }
        if (k == TypeKind::Tuple) {
            const auto& ti = m_sema.types.tupleInfo(tid);
            for (size_t i = 0; i < ti.elems.size(); ++i) {
                emitValueEqCheck("(" + aExpr + ").f" + std::to_string(i), "(" + bExpr + ").f" + std::to_string(i),
                                 ti.elems[i], ind, depth + 1);
            }
            return;
        }
        if (k == TypeKind::Option) {
            const TypeId inner = m_sema.types.optionInfo(tid).inner;
            indent(m_out, ind);
            m_out << "if ((" << aExpr << ").has_value != (" << bExpr << ").has_value) return false;\n";
            indent(m_out, ind);
            m_out << "if ((" << aExpr << ").has_value) {\n";
            emitValueEqCheck("(" + aExpr + ").value", "(" + bExpr + ").value", inner, ind + 1, depth + 1);
            indent(m_out, ind);
            m_out << "}\n";
            return;
        }
        if (k == TypeKind::Struct) {
            const auto& si = m_sema.types.structInfo(tid);
            const std::string ct = cType(tid);
            if (si.layoutKind == StructLayoutKind::Packed) {
                for (const auto& f : si.fields) {
                    const std::string fn(m_strings.view(f.name));
                    emitValueEqCheck(ct + "_get_" + fn + "(" + aExpr + ")", ct + "_get_" + fn + "(" + bExpr + ")",
                                     f.type, ind, depth + 1);
                }
                return;
            }
            const StructLayout sl = m_sema.types.structLayoutOf(tid);
            for (size_t i = 0; i < si.fields.size(); ++i) {
                const std::string fn(m_strings.view(si.fields[i].name));
                if (sl.valid && i < sl.fields.size() && sl.fields[i].isStridedStd140Array) {
                    TypeId ft = si.fields[i].type;
                    while (m_sema.types.kindOf(ft) == TypeKind::Distinct) {
                        ft = m_sema.types.distinctInfo(ft).underlying;
                    }
                    const auto& ai = m_sema.types.arrayInfo(ft);
                    const std::string iv = "_i" + std::to_string(depth);
                    indent(m_out, ind);
                    m_out << "for (size_t " << iv << " = 0; " << iv << " < " << ai.length << "u; ++" << iv << ") {\n";
                    emitValueEqCheck("(" + aExpr + ").f_" + fn + "[" + iv + "].v",
                                     "(" + bExpr + ").f_" + fn + "[" + iv + "].v", ai.elem, ind + 1, depth + 1);
                    indent(m_out, ind);
                    m_out << "}\n";
                } else {
                    emitValueEqCheck("(" + aExpr + ").f_" + fn, "(" + bExpr + ").f_" + fn, si.fields[i].type, ind,
                                     depth + 1);
                }
            }
            return;
        }
        indent(m_out, ind);
        m_out << "if ((" << aExpr << ") != (" << bExpr << ")) return false;\n";
    }

    void emitPackedFieldHelpers(TypeId tid, const StructInfo& s, const StructLayout& sl)
    {
        const std::string ct = cType(tid);
        for (size_t i = 0; i < s.fields.size() && i < sl.fields.size(); ++i) {
            const auto& f = s.fields[i];
            const auto& fl = sl.fields[i];
            const std::string fn(m_strings.view(f.name));
            const std::string fty = cType(f.type);
            const TypeKind fk = m_sema.types.kindOf(f.type);

            // Getter
            m_out << "STRIA_MAYBE_UNUSED static inline " << fty << " " << ct << "_get_" << fn << "(" << ct << " s) {\n";
            if (fk == TypeKind::Bool) {
                m_out << "    return stria_bits_read(s._bytes, " << fl.bitOffset << "u, 1u) != 0u;\n";
            } else if (fk == TypeKind::BitUInt || m_sema.types.isUnsignedInt(f.type)) {
                m_out << "    return (" << fty << ")stria_bits_read(s._bytes, " << fl.bitOffset << "u, " << fl.bitWidth
                      << "u);\n";
            } else if (m_sema.types.isSignedInt(f.type)) {
                const char* uty = unsignedCTypeForIntKind(fk);
                m_out << "    " << uty << " u = (" << uty << ")stria_bits_read(s._bytes, " << fl.bitOffset << "u, "
                      << fl.bitWidth << "u);\n"
                      << "    " << fty << " out = 0;\n"
                      << "    memcpy(&out, &u, sizeof(out));\n"
                      << "    return out;\n";
            } else if (fk == TypeKind::F32) {
                m_out << "    uint32_t u = (uint32_t)stria_bits_read(s._bytes, " << fl.bitOffset << "u, 32u);\n"
                      << "    float out = 0.0f;\n"
                      << "    memcpy(&out, &u, 4u);\n"
                      << "    return out;\n";
            } else if (fk == TypeKind::F64) {
                m_out << "    uint64_t u = stria_bits_read(s._bytes, " << fl.bitOffset << "u, 64u);\n"
                      << "    double out = 0.0;\n"
                      << "    memcpy(&out, &u, 8u);\n"
                      << "    return out;\n";
            } else if (m_sema.types.isEndianInt(f.type)) {
                m_out << "    " << fty << " out = {0};\n"
                      << "    stria_bits_copy(out.bytes, 0u, s._bytes, " << fl.bitOffset << "u, " << fl.bitWidth
                      << "u);\n"
                      << "    return out;\n";
            } else if (fk == TypeKind::Struct) {
                m_out << "    " << fty << " out = {0};\n"
                      << "    stria_bits_copy(out._bytes, 0u, s._bytes, " << fl.bitOffset << "u, " << fl.bitWidth
                      << "u);\n"
                      << "    return out;\n";
            }
            m_out << "}\n";

            // Setter
            m_out << "STRIA_MAYBE_UNUSED static inline void " << ct << "_set_" << fn << "(" << ct << "* s, " << fty
                  << " val) {\n";
            if (fk == TypeKind::Bool) {
                m_out << "    stria_bits_write(s->_bytes, " << fl.bitOffset << "u, 1u, val ? 1ULL : 0ULL);\n";
            } else if (fk == TypeKind::BitUInt || m_sema.types.isUnsignedInt(f.type)) {
                m_out << "    stria_bits_write(s->_bytes, " << fl.bitOffset << "u, " << fl.bitWidth
                      << "u, (uint64_t)val);\n";
            } else if (m_sema.types.isSignedInt(f.type)) {
                const char* uty = unsignedCTypeForIntKind(fk);
                m_out << "    " << uty << " u = 0;\n"
                      << "    memcpy(&u, &val, sizeof(u));\n"
                      << "    stria_bits_write(s->_bytes, " << fl.bitOffset << "u, " << fl.bitWidth
                      << "u, (uint64_t)u);\n";
            } else if (fk == TypeKind::F32) {
                m_out << "    uint32_t u = 0;\n"
                      << "    memcpy(&u, &val, 4u);\n"
                      << "    stria_bits_write(s->_bytes, " << fl.bitOffset << "u, 32u, (uint64_t)u);\n";
            } else if (fk == TypeKind::F64) {
                m_out << "    uint64_t u = 0;\n"
                      << "    memcpy(&u, &val, 8u);\n"
                      << "    stria_bits_write(s->_bytes, " << fl.bitOffset << "u, 64u, u);\n";
            } else if (m_sema.types.isEndianInt(f.type)) {
                m_out << "    stria_bits_copy(s->_bytes, " << fl.bitOffset << "u, val.bytes, 0u, " << fl.bitWidth
                      << "u);\n";
            } else if (fk == TypeKind::Struct) {
                m_out << "    stria_bits_copy(s->_bytes, " << fl.bitOffset << "u, val._bytes, 0u, " << fl.bitWidth
                      << "u);\n";
            }
            m_out << "}\n";
        }
        m_out << "\n";
    }

    void emitSimdHelpers(TypeId tid)
    {
        const auto& sv = m_sema.types.simdVecInfo(tid);
        const std::string vt = cType(tid);
        const std::string et = cType(sv.elem);
        const TypeKind ek = m_sema.types.kindOf(sv.elem);
        const uint32_t n = sv.lanes;
        const bool isFlt = m_sema.types.isFloat(sv.elem);
        const bool isF32 = (ek == TypeKind::F32);
        const bool isSigned = m_sema.types.isSignedInt(sv.elem);

        m_out << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_splat(" << et << " x) {\n"
              << "    " << vt << " r;\n"
              << "    for (size_t i = 0; i < " << n << "u; ++i) { r.v[i] = x; }\n"
              << "    return r;\n"
              << "}\n";
        m_out << "STRIA_MAYBE_UNUSED static inline bool " << vt << "_eq(" << vt << " a, " << vt << " b) {\n"
              << "    for (size_t i = 0; i < " << n << "u; ++i) { if (a.v[i] != b.v[i]) return false; }\n"
              << "    return true;\n"
              << "}\n";
        if (isFlt) {
            const char* fminFn = isF32 ? "fminf" : "fmin";
            const char* fmaxFn = isF32 ? "fmaxf" : "fmax";
            const char* fabsFn = isF32 ? "fabsf" : "fabs";
            const char* fmaFn = isF32 ? "fmaf" : "fma";
            m_out << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_add(" << vt << " a, " << vt << " b) { "
                  << vt << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = a.v[i] + b.v[i]; return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_sub(" << vt << " a, " << vt << " b) { "
                  << vt << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = a.v[i] - b.v[i]; return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_mul(" << vt << " a, " << vt << " b) { "
                  << vt << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = a.v[i] * b.v[i]; return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_div(" << vt << " a, " << vt << " b) { "
                  << vt << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = a.v[i] / b.v[i]; return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_scale(" << vt << " a, " << et
                  << " s) { " << vt << " r; for (size_t i = 0; i < " << n
                  << "u; ++i) r.v[i] = a.v[i] * s; return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_neg(" << vt << " a) { " << vt
                  << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = -a.v[i]; return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_min(" << vt << " a, " << vt << " b) { "
                  << vt << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = " << fminFn
                  << "(a.v[i], b.v[i]); return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_max(" << vt << " a, " << vt << " b) { "
                  << vt << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = " << fmaxFn
                  << "(a.v[i], b.v[i]); return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_abs(" << vt << " a) { " << vt
                  << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = " << fabsFn << "(a.v[i]); return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_fma(" << vt << " a, " << vt << " b, "
                  << vt << " c) { " << vt << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = " << fmaFn
                  << "(a.v[i], b.v[i], c.v[i]); return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << et << " " << vt << "_dot(" << vt << " a, " << vt << " b) { "
                  << et << " acc = " << (isF32 ? "0.0f" : "0.0") << "; for (size_t i = 0; i < " << n
                  << "u; ++i) acc += a.v[i] * b.v[i]; return acc; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << et << " " << vt << "_sum(" << vt << " a) { " << et
                  << " acc = " << (isF32 ? "0.0f" : "0.0") << "; for (size_t i = 0; i < " << n
                  << "u; ++i) acc += a.v[i]; return acc; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << et << " " << vt << "_extract(" << vt
                  << " a, size_t lane) { if (STRIA_UNLIKELY(lane >= " << n
                  << "u)) { stria_trap(\"vec.extract lane out of bounds\"); } return a.v[lane]; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_insert(" << vt << " a, size_t lane, "
                  << et << " val) { if (STRIA_UNLIKELY(lane >= " << n
                  << "u)) { stria_trap(\"vec.insert lane out of bounds\"); } a.v[lane] = val; return a; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << et << " " << vt << "_reduce_min(" << vt << " a) { " << et
                  << " acc = a.v[0]; for (size_t i = 1u; i < " << n << "u; ++i) acc = " << fminFn
                  << "(acc, a.v[i]); return acc; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << et << " " << vt << "_reduce_max(" << vt << " a) { " << et
                  << " acc = a.v[0]; for (size_t i = 1u; i < " << n << "u; ++i) acc = " << fmaxFn
                  << "(acc, a.v[i]); return acc; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_sqrt(" << vt << " a) { " << vt
                  << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = " << (isF32 ? "sqrtf" : "sqrt")
                  << "(a.v[i]); return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_floor(" << vt << " a) { " << vt
                  << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = " << (isF32 ? "floorf" : "floor")
                  << "(a.v[i]); return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_ceil(" << vt << " a) { " << vt
                  << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = " << (isF32 ? "ceilf" : "ceil")
                  << "(a.v[i]); return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_round(" << vt << " a) { " << vt
                  << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = " << (isF32 ? "roundf" : "round")
                  << "(a.v[i]); return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_trunc(" << vt << " a) { " << vt
                  << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = " << (isF32 ? "truncf" : "trunc")
                  << "(a.v[i]); return r; }\n\n";
        } else {
            const char* tag = typeShortTag(ek);
            const char* uty = unsignedCTypeForIntKind(ek);
            const uint32_t bits = elemBitsForSimdKind(ek);
            const uint32_t totalBytes = n * (bits / 8U);
            const bool isPow2Bytes = (totalBytes > 0U) && ((totalBytes & (totalBytes - 1U)) == 0U);
            const bool hasSse2Sat =
                isPow2Bytes && (bits == 8U || bits == 16U) && totalBytes >= 16U && (totalBytes % 16U == 0U);
            const char* signedMaxLit = (bits == 8U) ? "0x7fu"
                : (bits == 16U)                     ? "0x7fffu"
                : (bits == 32U)                     ? "0x7fffffffu"
                                                    : "0x7fffffffffffffffULL";
            auto emitSatFn = [&](bool isSub) {
                const char* opName = isSub ? "_ssub" : "_sadd";
                const char* scalarFn = isSub ? "stria_ssub_" : "stria_sadd_";
                m_out << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << opName << "(" << vt << " a, " << vt
                      << " b) {\n"
                      << "    " << vt << " r;\n";
                if (!isPow2Bytes) {
                    m_out << "    for (size_t i = 0; i < " << n << "u; ++i) { r.v[i] = " << scalarFn << tag
                          << "(a.v[i], b.v[i]); }\n"
                          << "    return r;\n"
                          << "}\n";
                    return;
                }
                if (hasSse2Sat) {
                    const char* sseFn = nullptr;
                    if (bits == 8U) {
                        sseFn = isSigned ? (isSub ? "_mm_subs_epi8" : "_mm_adds_epi8")
                                         : (isSub ? "_mm_subs_epu8" : "_mm_adds_epu8");
                    } else {
                        sseFn = isSigned ? (isSub ? "_mm_subs_epi16" : "_mm_adds_epi16")
                                         : (isSub ? "_mm_subs_epu16" : "_mm_adds_epu16");
                    }
                    const uint32_t chunks = totalBytes / 16U;
                    const uint32_t elemsPerChunk = 16U / (bits / 8U);
                    m_out << "#if defined(__SSE2__)\n";
                    for (uint32_t ci = 0; ci < chunks; ++ci) {
                        const uint32_t off = ci * elemsPerChunk;
                        m_out << "    {\n"
                              << "        __m128i va, vb, vr;\n"
                              << "        memcpy(&va, a.v + " << off << "u, 16u);\n"
                              << "        memcpy(&vb, b.v + " << off << "u, 16u);\n"
                              << "        vr = " << sseFn << "(va, vb);\n"
                              << "        memcpy(r.v + " << off << "u, &vr, 16u);\n"
                              << "    }\n";
                    }
                    m_out << "#elif defined(__GNUC__) || defined(__clang__)\n";
                } else {
                    m_out << "#if defined(__GNUC__) || defined(__clang__)\n";
                }
                m_out << "    __extension__ typedef " << uty << " stria_gvu __attribute__((vector_size(" << totalBytes
                      << ")));\n";
                if (!isSigned) {
                    m_out << "    stria_gvu va, vb, vr;\n"
                          << "    memcpy(&va, a.v, sizeof(va));\n"
                          << "    memcpy(&vb, b.v, sizeof(vb));\n";
                    if (isSub) {
                        m_out << "    vr = (va - vb) & (stria_gvu)(va > vb);\n";
                    } else {
                        m_out << "    vr = va + vb;\n"
                              << "    vr |= (stria_gvu)(vr < va);\n";
                    }
                    m_out << "    memcpy(r.v, &vr, sizeof(vr));\n";
                } else {
                    m_out << "    __extension__ typedef " << et << " stria_gvs __attribute__((vector_size("
                          << totalBytes << ")));\n"
                          << "    stria_gvu ua, ub, ur, sat, ov;\n"
                          << "    stria_gvs sa, sb, sr;\n"
                          << "    stria_gvs zero = {0};\n"
                          << "    memcpy(&ua, a.v, sizeof(ua));\n"
                          << "    memcpy(&ub, b.v, sizeof(ub));\n"
                          << "    ur = " << (isSub ? "ua - ub" : "ua + ub") << ";\n"
                          << "    memcpy(&sa, &ua, sizeof(sa));\n"
                          << "    memcpy(&sb, &ub, sizeof(sb));\n"
                          << "    memcpy(&sr, &ur, sizeof(sr));\n"
                          << "    ov = (stria_gvu)(" << (isSub ? "((sa ^ sb) & (sa ^ sr))" : "((sa ^ sr) & (sb ^ sr))")
                          << " < zero);\n"
                          << "    sat = (" << uty << ")" << signedMaxLit << " + (ua >> " << (bits - 1U) << "u);\n"
                          << "    ur = (ur & ~ov) | (sat & ov);\n"
                          << "    memcpy(r.v, &ur, sizeof(ur));\n";
                }
                m_out << "#else\n"
                      << "    for (size_t i = 0; i < " << n << "u; ++i) { r.v[i] = " << scalarFn << tag
                      << "(a.v[i], b.v[i]); }\n"
                      << "#endif\n"
                      << "    return r;\n"
                      << "}\n";
            };
            m_out << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_wadd(" << vt << " a, " << vt
                  << " b) { " << vt << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = stria_wadd_" << tag
                  << "(a.v[i], b.v[i]); return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_wsub(" << vt << " a, " << vt
                  << " b) { " << vt << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = stria_wsub_" << tag
                  << "(a.v[i], b.v[i]); return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_wmul(" << vt << " a, " << vt
                  << " b) { " << vt << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = stria_wmul_" << tag
                  << "(a.v[i], b.v[i]); return r; }\n";
            emitSatFn(/*isSub=*/false);
            emitSatFn(/*isSub=*/true);
            m_out << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_bitand(" << vt << " a, " << vt
                  << " b) { " << vt << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = (" << et << ")((" << uty
                  << ")a.v[i] & (" << uty << ")b.v[i]); return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_bitor(" << vt << " a, " << vt
                  << " b) { " << vt << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = (" << et << ")((" << uty
                  << ")a.v[i] | (" << uty << ")b.v[i]); return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_bitxor(" << vt << " a, " << vt
                  << " b) { " << vt << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = (" << et << ")((" << uty
                  << ")a.v[i] ^ (" << uty << ")b.v[i]); return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_bitnot(" << vt << " a) { " << vt
                  << " r; for (size_t i = 0; i < " << n << "u; ++i) r.v[i] = (" << et << ")(~(" << uty
                  << ")a.v[i]); return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_min(" << vt << " a, " << vt << " b) { "
                  << vt << " r; for (size_t i = 0; i < " << n
                  << "u; ++i) r.v[i] = (a.v[i] < b.v[i]) ? a.v[i] : b.v[i]; return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_max(" << vt << " a, " << vt << " b) { "
                  << vt << " r; for (size_t i = 0; i < " << n
                  << "u; ++i) r.v[i] = (a.v[i] > b.v[i]) ? a.v[i] : b.v[i]; return r; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << et << " " << vt << "_sum(" << vt << " a) { " << et
                  << " acc = 0; for (size_t i = 0; i < " << n << "u; ++i) acc = stria_wadd_" << tag
                  << "(acc, a.v[i]); return acc; }\n"
                  << "STRIA_MAYBE_UNUSED static inline uint32_t " << vt << "_bitmask(" << vt
                  << " a) { uint32_t m = 0u; for (size_t i = 0; i < " << n << "u; ++i) { " << uty << " u = 0; "
                  << "memcpy(&u, &a.v[i], sizeof(u)); m |= ((uint32_t)((u >> " << (bits - 1U)
                  << "u) & 1u)) << i; } return m; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << et << " " << vt << "_extract(" << vt
                  << " a, size_t lane) { if (STRIA_UNLIKELY(lane >= " << n
                  << "u)) { stria_trap(\"vec.extract lane out of bounds\"); } return a.v[lane]; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_insert(" << vt << " a, size_t lane, "
                  << et << " val) { if (STRIA_UNLIKELY(lane >= " << n
                  << "u)) { stria_trap(\"vec.insert lane out of bounds\"); } a.v[lane] = val; return a; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << et << " " << vt << "_reduce_min(" << vt << " a) { " << et
                  << " acc = a.v[0]; for (size_t i = 1u; i < " << n
                  << "u; ++i) { if (a.v[i] < acc) acc = a.v[i]; } return acc; }\n"
                  << "STRIA_MAYBE_UNUSED static inline " << et << " " << vt << "_reduce_max(" << vt << " a) { " << et
                  << " acc = a.v[0]; for (size_t i = 1u; i < " << n
                  << "u; ++i) { if (a.v[i] > acc) acc = a.v[i]; } return acc; }\n"
                  << "STRIA_MAYBE_UNUSED static inline bool " << vt << "_any(" << vt << " a) { for (size_t i = 0u; i < "
                  << n << "u; ++i) { if (a.v[i] != 0) return true; } return false; }\n"
                  << "STRIA_MAYBE_UNUSED static inline bool " << vt << "_all(" << vt << " a) { for (size_t i = 0u; i < "
                  << n << "u; ++i) { if (a.v[i] == 0) return false; } return true; }\n";
            if (isSigned) {
                m_out << "STRIA_MAYBE_UNUSED static inline " << vt << " " << vt << "_abs(" << vt << " a) { " << vt
                      << " r; for (size_t i = 0; i < " << n << "u; ++i) { if (a.v[i] == " << signedMinMacroForKind(ek)
                      << ") { r.v[i] = " << signedMaxMacroForKind(ek) << "; } else if (a.v[i] < 0) { r.v[i] = (" << et
                      << ")(-a.v[i]); } else { r.v[i] = a.v[i]; } } return r; }\n";
            }
            m_out << "\n";
        }
    }

    void emitTypeDefRecursive(TypeId tid, std::unordered_set<TypeId>& emitted)
    {
        if (tid == kErrorType || emitted.contains(tid)) {
            return;
        }
        const TypeKind k = m_sema.types.kindOf(tid);
        if (k == TypeKind::SimdVec) {
            emitted.insert(tid);
            const auto& sv = m_sema.types.simdVecInfo(tid);
            const TypeLayout lay = m_sema.types.layoutOf(tid);
            const std::string vt = cType(tid);
            m_out << "struct " << vt << " {\n"
                  << "    _Alignas(" << lay.align << ") " << cType(sv.elem) << " v[" << sv.lanes << "];\n"
                  << "};\n"
                  << "_Static_assert(sizeof(" << vt << ") == " << lay.size << "u, \"simd size mismatch\");\n"
                  << "_Static_assert(_Alignof(" << vt << ") == " << lay.align << "u, \"simd align mismatch\");\n\n";
            emitSimdHelpers(tid);
        } else if (k == TypeKind::Struct) {
            emitted.insert(tid);
            const auto& s = m_sema.types.structInfo(tid);
            if (s.isExternC && !s.isOpaque && !s.isCppOpaque) {
                return;
            }
            if (s.isOpaque || s.isCppOpaque) {
                const std::string ct = cType(tid);
                m_out << "struct " << ct << " {\n"
                      << "    void* ptr;\n"
                      << "};\n\n";
                return;
            }
            for (const auto& f : s.fields) {
                emitTypeDefRecursive(f.type, emitted);
            }
            const std::string ct = cType(tid);
            const StructLayout sl = m_sema.types.structLayoutOf(tid);
            if (s.layoutKind == StructLayoutKind::Packed && sl.valid) {
                m_out << "struct " << ct << " {\n"
                      << "    uint8_t _bytes[" << sl.size << "];\n"
                      << "};\n"
                      << "_Static_assert(sizeof(" << ct << ") == " << sl.size << "u, \"packed size mismatch\");\n"
                      << "_Static_assert(_Alignof(" << ct << ") == 1u, \"packed align mismatch\");\n\n";
                emitPackedFieldHelpers(tid, s, sl);
            } else {
                const bool explicitLayout = (s.isZeroPad || s.layoutKind == StructLayoutKind::Std140
                                             || s.layoutKind == StructLayoutKind::Std430 || s.explicitAlign != 0);
                m_out << "struct " << ct << " {\n";
                if (s.fields.empty()) {
                    if (explicitLayout && sl.valid && sl.align > 1ULL) {
                        m_out << "    _Alignas(" << sl.align << ") uint8_t _empty;\n";
                    } else {
                        m_out << "    uint8_t _empty;\n";
                    }
                    if (explicitLayout && sl.valid && sl.size > 1ULL) {
                        m_out << "    uint8_t _pad0[" << (sl.size - 1ULL) << "];\n";
                    }
                } else if (explicitLayout && sl.valid && sl.fields.size() == s.fields.size()) {
                    uint64_t cursor = 0;
                    uint32_t padIdx = 0;
                    const bool hasOrder = (sl.physicalOrder.size() == s.fields.size());
                    for (size_t pi = 0; pi < s.fields.size(); ++pi) {
                        const size_t i = hasOrder ? static_cast<size_t>(sl.physicalOrder[pi]) : pi;
                        const auto& f = s.fields[i];
                        const auto& fl = sl.fields[i];
                        if (fl.byteOffset > cursor) {
                            m_out << "    uint8_t _pad" << padIdx++ << "[" << (fl.byteOffset - cursor) << "];\n";
                            cursor = fl.byteOffset;
                        }
                        const std::string alignPrefix =
                            (pi == 0 && sl.align > 1ULL) ? ("_Alignas(" + std::to_string(sl.align) + ") ") : "";
                        if (fl.isStridedStd140Array) {
                            TypeId ft = f.type;
                            while (m_sema.types.kindOf(ft) == TypeKind::Distinct) {
                                ft = m_sema.types.distinctInfo(ft).underlying;
                            }
                            const auto& ai = m_sema.types.arrayInfo(ft);
                            const uint64_t elemSz = m_sema.types.layoutOf(ai.elem).size;
                            m_out << "    " << alignPrefix << "struct { _Alignas(" << fl.align << ") " << cType(ai.elem)
                                  << " v; uint8_t _pad[" << (fl.arrayStride - elemSz) << "]; } f_"
                                  << m_strings.view(f.name) << "[" << ai.length << "];\n";
                            cursor += fl.byteSize;
                        } else {
                            m_out << "    " << alignPrefix << cType(f.type) << " f_" << m_strings.view(f.name) << ";\n";
                            const TypeLayout cfl = m_sema.types.layoutOf(f.type);
                            cursor += cfl.valid ? cfl.size : fl.byteSize;
                        }
                    }
                    if (sl.size > cursor) {
                        m_out << "    uint8_t _pad" << padIdx++ << "[" << (sl.size - cursor) << "];\n";
                    }
                } else if (sl.valid && sl.physicalOrder.size() == s.fields.size()) {
                    for (uint32_t idx : sl.physicalOrder) {
                        const auto& f = s.fields[idx];
                        m_out << "    " << cType(f.type) << " f_" << m_strings.view(f.name) << ";\n";
                    }
                } else {
                    for (const auto& f : s.fields) {
                        m_out << "    " << cType(f.type) << " f_" << m_strings.view(f.name) << ";\n";
                    }
                }
                m_out << "};\n";
                if (explicitLayout && sl.valid) {
                    m_out << "_Static_assert(sizeof(" << ct << ") == " << sl.size << "u, \"layout size mismatch\");\n"
                          << "_Static_assert(_Alignof(" << ct << ") == " << sl.align
                          << "u, \"layout align mismatch\");\n";
                    for (size_t i = 0; i < s.fields.size() && i < sl.fields.size(); ++i) {
                        m_out << "_Static_assert(offsetof(" << ct << ", f_" << m_strings.view(s.fields[i].name)
                              << ") == " << sl.fields[i].byteOffset << "u, \"layout offset mismatch\");\n";
                    }
                }
                m_out << "\n";
                if ((s.layoutKind == StructLayoutKind::Std140 || s.layoutKind == StructLayoutKind::Std430)
                    && sl.valid) {
                    for (size_t i = 0; i < s.fields.size() && i < sl.fields.size(); ++i) {
                        if (!sl.fields[i].isStridedStd140Array) {
                            continue;
                        }
                        const auto& f = s.fields[i];
                        const std::string fn(m_strings.view(f.name));
                        TypeId ft = f.type;
                        std::string unwrapSuffix;
                        while (m_sema.types.kindOf(ft) == TypeKind::Distinct) {
                            unwrapSuffix += ".v";
                            ft = m_sema.types.distinctInfo(ft).underlying;
                        }
                        const auto& ai = m_sema.types.arrayInfo(ft);
                        const std::string fieldCt = cType(f.type);
                        m_out << "STRIA_MAYBE_UNUSED static inline " << fieldCt << " " << ct << "_get_" << fn << "("
                              << ct << " s) {\n"
                              << "    " << fieldCt << " out = {0};\n"
                              << "    for (size_t i = 0; i < " << ai.length << "u; ++i) { out" << unwrapSuffix
                              << ".data[i] = s.f_" << fn << "[i].v; }\n"
                              << "    return out;\n"
                              << "}\n"
                              << "STRIA_MAYBE_UNUSED static inline void " << ct << "_set_" << fn << "(" << ct << "* s, "
                              << fieldCt << " val) {\n"
                              << "    for (size_t i = 0; i < " << ai.length << "u; ++i) {\n"
                              << "        memset(&s->f_" << fn << "[i], 0, sizeof(s->f_" << fn << "[i]));\n"
                              << "        s->f_" << fn << "[i].v = val" << unwrapSuffix << ".data[i];\n"
                              << "    }\n"
                              << "}\n\n";
                    }
                }
            }
            if (s.isFlat && s.isZeroPad) {
                m_out << "STRIA_MAYBE_UNUSED static inline bool " << ct << "_eq(" << ct << " a, " << ct << " b) {\n"
                      << "    (void)a; (void)b;\n";
                emitValueEqCheck("a", "b", tid, 1);
                m_out << "    return true;\n"
                      << "}\n\n";
            }
        } else if (k == TypeKind::Table) {
            emitted.insert(tid);
            const auto& t = m_sema.types.tableInfo(tid);
            for (const auto& c : t.cols) {
                emitTypeDefRecursive(c.type, emitted);
            }
            m_out << "struct " << cType(tid) << "_row {\n";
            if (t.cols.empty()) {
                m_out << "    uint8_t _empty;\n";
            } else {
                for (const auto& c : t.cols) {
                    m_out << "    " << cType(c.type) << " c_" << m_strings.view(c.name) << ";\n";
                }
            }
            m_out << "};\n\n";
            m_out << "struct " << cType(tid) << " {\n"
                  << "    size_t len;\n"
                  << "    size_t cap;\n"
                  << "    uint64_t epoch;\n"
                  << "    size_t _alive_count;\n"
                  << "    uint32_t* _gen;\n"
                  << "    uint8_t* _alive;\n"
                  << "    uint32_t* _free;\n"
                  << "    size_t _free_len;\n"
                  << "    size_t _free_cap;\n";
            for (const auto& c : t.cols) {
                m_out << "    " << cType(c.type) << "* c_" << m_strings.view(c.name) << ";\n";
            }
            m_out << "};\n\n";
            m_out << "struct stria_id_" << tid << " {\n"
                  << "    uint32_t slot;\n"
                  << "    uint32_t gen;\n"
                  << "};\n\n";
        } else if (k == TypeKind::TableRow) {
            emitted.insert(tid);
            emitTypeDefRecursive(m_sema.types.tableRowTarget(tid), emitted);
        } else if (k == TypeKind::Id) {
            emitted.insert(tid);
            emitTypeDefRecursive(m_sema.types.idInfo(tid).tableType, emitted);
        } else if (k == TypeKind::Vec) {
            emitted.insert(tid);
            const TypeId elem = m_sema.types.vecInfo(tid).elem;
            emitTypeDefRecursive(elem, emitted);
            m_out << "struct " << cType(tid) << " {\n"
                  << "    " << cType(elem) << "* data;\n"
                  << "    size_t len;\n"
                  << "    size_t cap;\n"
                  << "};\n\n";
        } else if (k == TypeKind::TempVec) {
            emitted.insert(tid);
            const TypeId elem = m_sema.types.tempVecInfo(tid).elem;
            emitTypeDefRecursive(elem, emitted);
            m_out << "struct " << cType(tid) << " {\n"
                  << "    " << cType(elem) << "* data;\n"
                  << "    size_t len;\n"
                  << "    size_t cap;\n"
                  << "};\n\n";
        } else if (k == TypeKind::Enum) {
            emitted.insert(tid);
            const auto& e = m_sema.types.enumInfo(tid);
            if (e.isOpenExternC) {
                return;
            }
            bool hasAnyPayload = false;
            for (const auto& v : e.variants) {
                for (TypeId pt : v.payloads) {
                    emitTypeDefRecursive(pt, emitted);
                    hasAnyPayload = true;
                }
            }
            m_out << "struct " << cType(tid) << " {\n"
                  << "    uint32_t tag;\n";
            if (hasAnyPayload) {
                m_out << "    union {\n";
                for (size_t i = 0; i < e.variants.size(); ++i) {
                    if (e.variants[i].payloads.empty()) {
                        continue;
                    }
                    m_out << "        struct { ";
                    for (size_t j = 0; j < e.variants[i].payloads.size(); ++j) {
                        m_out << cType(e.variants[i].payloads[j]) << " p" << j << "; ";
                    }
                    m_out << "} v" << i << ";\n";
                }
                m_out << "    } u;\n";
            }
            m_out << "};\n\n";
        } else if (k == TypeKind::Distinct) {
            emitted.insert(tid);
            const TypeId inner = m_sema.types.distinctInfo(tid).underlying;
            emitTypeDefRecursive(inner, emitted);
            m_out << "struct " << cType(tid) << " {\n"
                  << "    " << cType(inner) << " v;\n"
                  << "};\n\n";
        } else if (k == TypeKind::Tuple) {
            emitted.insert(tid);
            const auto& t = m_sema.types.tupleInfo(tid);
            for (TypeId elem : t.elems) {
                emitTypeDefRecursive(elem, emitted);
            }
            m_out << "struct " << cType(tid) << " {\n";
            for (size_t i = 0; i < t.elems.size(); ++i) {
                m_out << "    " << cType(t.elems[i]) << " f" << i << ";\n";
            }
            m_out << "};\n\n";
        } else if (k == TypeKind::Option) {
            emitted.insert(tid);
            const TypeId inner = m_sema.types.optionInfo(tid).inner;
            emitTypeDefRecursive(inner, emitted);
            m_out << "struct " << cType(tid) << " {\n"
                  << "    bool has_value;\n"
                  << "    " << cType(inner) << " value;\n"
                  << "};\n\n";
        } else if (k == TypeKind::Array) {
            emitted.insert(tid);
            const auto& a = m_sema.types.arrayInfo(tid);
            emitTypeDefRecursive(a.elem, emitted);
            m_out << "struct " << cType(tid) << " {\n"
                  << "    " << cType(a.elem) << " data[" << (a.length == 0 ? 1ULL : a.length) << "];\n"
                  << "};\n\n";
        } else if (k == TypeKind::ViewSlice) {
            emitted.insert(tid);
            const auto& v = m_sema.types.viewSliceInfo(tid);
            const bool nonConst = v.isMut || m_sema.types.isInteriorMut(v.elem);
            m_out << "struct " << cType(tid) << " {\n"
                  << "    " << (nonConst ? "" : "const ") << cType(v.elem) << "* data;\n"
                  << "    size_t len;\n"
                  << "};\n\n";
        } else if (k == TypeKind::Atomic) {
            emitted.insert(tid);
            const TypeId elem = m_sema.types.atomicInfo(tid).elem;
            const std::string ct = cType(tid);
            const std::string ce = cType(elem);
            m_out << "struct " << ct << " {\n"
                  << "    _Atomic(" << ce << ") v;\n"
                  << "};\n"
                  << "STRIA_MAYBE_UNUSED static inline " << ct << " " << ct << "_new(" << ce << " val) {\n"
                  << "    " << ct << " a;\n"
                  << "    atomic_init(&a.v, val);\n"
                  << "    return a;\n"
                  << "}\n\n";
        } else if (k == TypeKind::WeakLock) {
            emitted.insert(tid);
            const TypeId inner = m_sema.types.weakLockInfo(tid).inner;
            emitTypeDefRecursive(inner, emitted);
            const std::string ct = cType(tid);
            const std::string ci = cType(inner);
            m_out << "struct " << ct << "_inner {\n"
                  << "    pthread_mutex_t mu;\n"
                  << "    " << ci << " val;\n"
                  << "};\n"
                  << "struct " << ct << " {\n"
                  << "    " << ct << "_inner* inner;\n"
                  << "};\n"
                  << "STRIA_MAYBE_UNUSED static inline " << ct << " " << ct << "_new(" << ci << " val) {\n"
                  << "    " << ct << "_inner* in = (" << ct << "_inner*)stria_alloc(sizeof(" << ct
                  << "_inner), _Alignof(" << ct << "_inner));\n"
                  << "    memset(in, 0, sizeof(" << ct << "_inner));\n"
                  << "    pthread_mutexattr_t attr;\n"
                  << "    if (pthread_mutexattr_init(&attr) != 0) { stria_free(in, sizeof(" << ct
                  << "_inner), _Alignof(" << ct << "_inner)); stria_trap(\"WeakLock init failed\"); }\n"
                  << "    if (pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK) != 0\n"
                  << "        || pthread_mutex_init(&in->mu, &attr) != 0) {\n"
                  << "        pthread_mutexattr_destroy(&attr);\n"
                  << "        stria_free(in, sizeof(" << ct << "_inner), _Alignof(" << ct << "_inner));\n"
                  << "        stria_trap(\"WeakLock init failed\");\n"
                  << "    }\n"
                  << "    pthread_mutexattr_destroy(&attr);\n"
                  << "    in->val = val;\n"
                  << "    " << ct << " w;\n"
                  << "    w.inner = in;\n"
                  << "    return w;\n"
                  << "}\n\n";
        } else if (k == TypeKind::Task) {
            emitted.insert(tid);
            const auto& ti = m_sema.types.taskInfo(tid);
            emitTypeDefRecursive(ti.ret, emitted);
            if (ti.err != kErrorType) {
                emitTypeDefRecursive(ti.err, emitted);
            }
            m_out << "struct " << cType(tid) << " {\n"
                  << "    struct stria_task_node_" << tid << "* node;\n"
                  << "};\n\n";
        } else if (k == TypeKind::JoinHandle) {
            emitted.insert(tid);
            const auto& jh = m_sema.types.joinHandleInfo(tid);
            emitTypeDefRecursive(jh.ret, emitted);
            if (jh.err != kErrorType) {
                emitTypeDefRecursive(jh.err, emitted);
            }
            m_out << "struct " << cType(tid) << " {\n"
                  << "    struct stria_thread_node_" << tid << "* node;\n"
                  << "};\n"
                  << "STRIA_MAYBE_UNUSED static void stria_thread_drop_node_" << tid << "(struct stria_thread_node_"
                  << tid << "* _n);\n\n";
        } else if (k == TypeKind::ArcBox) {
            emitted.insert(tid);
            const TypeId inner = m_sema.types.arcBoxInfo(tid).inner;
            emitTypeDefRecursive(inner, emitted);
            m_out << "struct " << cType(tid) << " {\n"
                  << "    struct stria_arc_cb_" << inner << "* cb;\n"
                  << "};\n\n";
        } else if (k == TypeKind::WeakBox) {
            emitted.insert(tid);
            const TypeId inner = m_sema.types.weakBoxInfo(tid).inner;
            emitTypeDefRecursive(inner, emitted);
            m_out << "struct " << cType(tid) << " {\n"
                  << "    struct stria_arc_cb_" << inner << "* cb;\n"
                  << "};\n\n";
        } else if (k == TypeKind::ErrorUnion) {
            emitted.insert(tid);
            const auto& eu = m_sema.types.errorUnionInfo(tid);
            for (TypeId vt : eu.variants) {
                emitTypeDefRecursive(vt, emitted);
            }
            m_out << "struct " << cType(tid) << " {\n"
                  << "    uint32_t tag;\n"
                  << "    union {\n";
            for (size_t i = 0; i < eu.variants.size(); ++i) {
                m_out << "        " << cType(eu.variants[i]) << " v" << i << ";\n";
            }
            m_out << "    } u;\n"
                  << "};\n\n";
        }
    }

    void emitTypeDefs()
    {
        // Collect deduplicated tagged result structs for all fallible functions, capability methods, and FnTypes.
        std::set<std::pair<TypeId, TypeId>> resPairs;
        for (const auto& fn : m_sema.fns) {
            if (fn.errorType != kErrorType) {
                resPairs.insert({normOkType(fn.returnType), fn.errorType});
            }
        }
        for (const auto& cap : m_sema.caps) {
            for (const auto& m : cap.methods) {
                if (m.errorType != kErrorType) {
                    resPairs.insert({normOkType(m.returnType), m.errorType});
                }
            }
        }
        for (TypeId tid : m_sema.types.allFnTypes()) {
            const auto& fti = m_sema.types.fnTypeInfo(tid);
            if (fti.errorType != kErrorType) {
                resPairs.insert({normOkType(fti.retType), fti.errorType});
            }
        }
        for (TypeId tid : m_sema.types.allTaskTypes()) {
            const auto& ti = m_sema.types.taskInfo(tid);
            if (ti.err != kErrorType) {
                resPairs.insert({normOkType(ti.ret), ti.err});
            }
        }

        // Canonicalize FnType structs by C call signature (ignoring ClosureKind) so subtyping is a zero-cost C typedef
        // alias under strict ISO C11 `-Wall -Wextra -Wpedantic -Werror`.
        std::vector<TypeId> canonFnTypes;
        std::unordered_map<TypeId, TypeId> fnTypeCanon;
        for (TypeId tid : m_sema.types.allFnTypes()) {
            const auto& f = m_sema.types.fnTypeInfo(tid);
            TypeId found = kErrorType;
            auto paramModesAbiMatch = [&](const FnTypeInfo& a, const FnTypeInfo& b) {
                if (a.paramModes.size() != b.paramModes.size() || a.paramModes.size() != a.paramTypes.size()) {
                    return false;
                }
                for (size_t i = 0; i < a.paramModes.size(); ++i) {
                    const ParamMode m1 = a.paramModes[i];
                    const ParamMode m2 = b.paramModes[i];
                    if (m1 == m2) {
                        continue;
                    }
                    const bool bothIn = (m1 == ParamMode::In || m1 == ParamMode::InBorrow)
                        && (m2 == ParamMode::In || m2 == ParamMode::InBorrow);
                    const TypeId pty = a.paramTypes[i];
                    const bool plainInMove = m_sema.types.isPlain(pty) && (m1 == ParamMode::In || m1 == ParamMode::Move)
                        && (m2 == ParamMode::In || m2 == ParamMode::Move);
                    if ((!bothIn && !plainInMove) || passParamByPtr(pty, m1) != passParamByPtr(pty, m2)
                        || passParamConstPtr(pty, m1) != passParamConstPtr(pty, m2)) {
                        return false;
                    }
                }
                return true;
            };
            for (TypeId cid : canonFnTypes) {
                const auto& cf = m_sema.types.fnTypeInfo(cid);
                if (f.paramTypes == cf.paramTypes && paramModesAbiMatch(f, cf) && f.retType == cf.retType
                    && f.needsCaps == cf.needsCaps && f.errorType == cf.errorType) {
                    found = cid;
                    break;
                }
            }
            if (found != kErrorType) {
                fnTypeCanon[tid] = found;
            } else {
                canonFnTypes.push_back(tid);
                fnTypeCanon[tid] = tid;
            }
        }

        bool anyFwd = false;
        for (TypeId tid = 1; tid < m_sema.types.count(); ++tid) {
            const TypeKind k = m_sema.types.kindOf(tid);
            if (k == TypeKind::Table) {
                m_out << "typedef struct " << cType(tid) << "_row " << cType(tid) << "_row;\n";
                m_out << "typedef struct " << cType(tid) << " " << cType(tid) << ";\n";
                m_out << "typedef struct stria_id_" << tid << " stria_id_" << tid << ";\n";
                anyFwd = true;
            } else if (k == TypeKind::Struct) {
                const auto& si = m_sema.types.structInfo(tid);
                if (!(si.isExternC && !si.isOpaque && !si.isCppOpaque)) {
                    m_out << "typedef struct " << cType(tid) << " " << cType(tid) << ";\n";
                    anyFwd = true;
                }
            } else if (k == TypeKind::Enum) {
                if (!m_sema.types.enumInfo(tid).isOpenExternC) {
                    m_out << "typedef struct " << cType(tid) << " " << cType(tid) << ";\n";
                    anyFwd = true;
                }
            } else if (k == TypeKind::Distinct || k == TypeKind::Tuple || k == TypeKind::Option || k == TypeKind::Array
                       || k == TypeKind::ViewSlice || k == TypeKind::ErrorUnion || k == TypeKind::SimdVec
                       || k == TypeKind::Atomic || k == TypeKind::Vec || k == TypeKind::TempVec) {
                m_out << "typedef struct " << cType(tid) << " " << cType(tid) << ";\n";
                anyFwd = true;
            } else if (k == TypeKind::WeakLock) {
                m_out << "typedef struct " << cType(tid) << "_inner " << cType(tid) << "_inner;\n";
                m_out << "typedef struct " << cType(tid) << " " << cType(tid) << ";\n";
                anyFwd = true;
            } else if (k == TypeKind::Task) {
                m_out << "typedef struct stria_task_node_" << tid << " stria_task_node_" << tid << ";\n";
                m_out << "typedef struct " << cType(tid) << " " << cType(tid) << ";\n";
                anyFwd = true;
            } else if (k == TypeKind::JoinHandle) {
                m_out << "typedef struct stria_thread_node_" << tid << " stria_thread_node_" << tid << ";\n";
                m_out << "typedef struct " << cType(tid) << " " << cType(tid) << ";\n";
                anyFwd = true;
            } else if (k == TypeKind::ArcBox || k == TypeKind::WeakBox) {
                m_out << "typedef struct " << cType(tid) << " " << cType(tid) << ";\n";
                anyFwd = true;
            } else if (k == TypeKind::FnType) {
                const TypeId cid = fnTypeCanon[tid];
                if (cid == tid) {
                    m_out << "typedef struct " << cType(tid) << " " << cType(tid) << ";\n";
                } else {
                    m_out << "typedef " << cType(cid) << " " << cType(tid) << ";\n";
                }
                anyFwd = true;
            }
        }
        for (const auto& pair : resPairs) {
            const std::string rn = resultCType(pair.first, pair.second);
            m_out << "typedef struct " << rn << " " << rn << ";\n";
            anyFwd = true;
        }
        for (const auto& cap : m_sema.caps) {
            if (cap.id == kCapScratch) {
                continue;
            }
            const std::string cn = capCType(cap.id);
            m_out << "typedef struct " << cn << " " << cn << ";\n";
            anyFwd = true;
        }
        if (anyFwd) {
            m_out << "\n";
        }

        // Emit raw C-ABI function pointer typedefs (parameters and returns only need forward-declared structs in C11).
        {
            std::unordered_set<TypeId> emittedCFns;
            auto emitCFnRec = [&](auto&& self, TypeId cfnId) -> void {
                if (!emittedCFns.insert(cfnId).second) {
                    return;
                }
                const auto& fti = m_sema.types.fnTypeInfo(m_sema.types.cFnInfo(cfnId).fnType);
                auto visitDep = [&](auto&& vself, TypeId depTy) -> void {
                    if (m_sema.types.kindOf(depTy) == TypeKind::CFn) {
                        self(self, depTy);
                    } else if (m_sema.types.kindOf(depTy) == TypeKind::CPtr) {
                        vself(vself, m_sema.types.cPtrInfo(depTy).pointee);
                    }
                };
                for (TypeId pt : fti.paramTypes) {
                    visitDep(visitDep, pt);
                }
                visitDep(visitDep, fti.retType);
                m_out << "typedef " << cFnReturnType(fti.retType) << " (*" << cType(cfnId) << ")(";
                if (fti.paramTypes.empty()) {
                    m_out << "void";
                } else {
                    for (size_t i = 0; i < fti.paramTypes.size(); ++i) {
                        if (i > 0) {
                            m_out << ", ";
                        }
                        m_out << cType(fti.paramTypes[i]);
                    }
                }
                m_out << ");\n";
            };
            for (TypeId tid : m_sema.types.allCFnTypes()) {
                emitCFnRec(emitCFnRec, tid);
            }
            if (!m_sema.types.allCFnTypes().empty()) {
                m_out << "\n";
            }
        }

        // Emit canonical closure fat-pointer struct definitions (function pointers only require forward-declared
        // parameter/return structs in ISO C11).
        for (TypeId cid : canonFnTypes) {
            const auto& fti = m_sema.types.fnTypeInfo(cid);
            m_out << "struct " << cType(cid) << " {\n"
                  << "    " << cFnReturnType(fti.retType, fti.errorType) << " (*call)(void* _env";
            for (size_t i = 0; i < fti.paramTypes.size(); ++i) {
                m_out << ", ";
                const ParamMode pm = (i < fti.paramModes.size()) ? fti.paramModes[i] : ParamMode::In;
                emitParamCType(fti.paramTypes[i], pm, m_out, /*allowRestrict=*/false);
            }
            for (CapId capId : fti.needsCaps) {
                if (capHasHandler(capId)) {
                    m_out << ", " << capPtrCType(capId);
                }
            }
            m_out << ");\n"
                  << "    void* env;\n"
                  << "};\n\n";
        }

        std::unordered_set<TypeId> emitted;
        for (TypeId tid = 1; tid < m_sema.types.count(); ++tid) {
            emitTypeDefRecursive(tid, emitted);
        }

        // Emit deduplicated ArcBox/WeakBox control block definitions after all inner types exist.
        {
            std::unordered_set<TypeId> arcInnerEmitted;
            auto emitArcCb = [&](TypeId inner) {
                if (!arcInnerEmitted.insert(inner).second) {
                    return;
                }
                m_out << "typedef struct stria_arc_cb_" << inner << " {\n"
                      << "    _Atomic(size_t) strong;\n"
                      << "    _Atomic(size_t) weak;\n"
                      << "    " << cType(inner) << " val;\n"
                      << "} stria_arc_cb_" << inner << ";\n\n";
            };
            for (TypeId aid : m_sema.types.allArcBoxTypes()) {
                emitArcCb(m_sema.types.arcBoxInfo(aid).inner);
            }
            for (TypeId wid : m_sema.types.allWeakBoxTypes()) {
                emitArcCb(m_sema.types.weakBoxInfo(wid).inner);
            }
        }

        for (const auto& pair : resPairs) {
            const std::string rn = resultCType(pair.first, pair.second);
            m_out << "struct " << rn << " {\n"
                  << "    bool is_err;\n"
                  << "    union {\n"
                  << "        " << cType(pair.first) << " ok;\n"
                  << "        " << cType(pair.second) << " err;\n"
                  << "    } u;\n"
                  << "};\n\n";
        }

        // Emit capability handler vtable structs and built-in default handlers.
        for (const auto& cap : m_sema.caps) {
            if (cap.id == kCapScratch) {
                continue;
            }
            const std::string cn = capCType(cap.id);
            m_out << "struct " << cn << " {\n";
            if (cap.methods.empty()) {
                m_out << "    uint8_t _empty;\n";
            } else {
                for (const auto& m : cap.methods) {
                    m_out << "    " << cFnReturnType(m.returnType, m.errorType) << " (*m_" << m.nameStr
                          << ")(void* _env";
                    for (size_t i = 0; i < m.params.size(); ++i) {
                        m_out << ", ";
                        emitParamCType(m.params[i].type, m.params[i].mode, m_out, /*allowRestrict=*/false);
                    }
                    m_out << ");\n"
                          << "    void* m_" << m.nameStr << "_env;\n";
                }
            }
            m_out << "};\n\n";
        }
        if (capHasHandler(kCapClock)) {
            m_out << "STRIA_MAYBE_UNUSED static const " << capCType(kCapClock)
                  << " stria_default_clock = { stria_default_clock_now_ns_cap, NULL };\n";
        }
        if (capHasHandler(kCapRng)) {
            const std::string rngCt = capCType(kCapRng);
            m_out << "STRIA_MAYBE_UNUSED static const " << rngCt
                  << " stria_default_rng = { stria_default_rng_next_u64_cap, NULL };\n"
                  << "STRIA_MAYBE_UNUSED static inline uint64_t stria_rng_mul_wide_hi(uint64_t a, uint64_t b, "
                     "uint64_t* out_lo) {\n"
                  << "    uint64_t a0 = a & 0xFFFFFFFFULL, a1 = a >> 32;\n"
                  << "    uint64_t b0 = b & 0xFFFFFFFFULL, b1 = b >> 32;\n"
                  << "    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;\n"
                  << "    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFULL) + (p10 & 0xFFFFFFFFULL);\n"
                  << "    *out_lo = (p00 & 0xFFFFFFFFULL) | (mid << 32);\n"
                  << "    return p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline uint64_t stria_rng_range_u64(const " << rngCt
                  << "* h, uint64_t bound) {\n"
                  << "    if (STRIA_UNLIKELY(bound == 0ULL)) { stria_trap(\"Rng.range_u64: bound must be positive\"); "
                     "}\n"
                  << "    uint64_t lo = 0ULL;\n"
                  << "    uint64_t hi = stria_rng_mul_wide_hi(h->m_next_u64(h->m_next_u64_env), bound, &lo);\n"
                  << "    if (lo < bound) {\n"
                  << "        uint64_t threshold = (0ULL - bound) % bound;\n"
                  << "        while (lo < threshold) {\n"
                  << "            hi = stria_rng_mul_wide_hi(h->m_next_u64(h->m_next_u64_env), bound, &lo);\n"
                  << "        }\n"
                  << "    }\n"
                  << "    return hi;\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline uint64_t stria_rng_uniform_u64(const " << rngCt
                  << "* h, uint64_t lo, uint64_t hi) {\n"
                  << "    if (STRIA_UNLIKELY(lo >= hi)) { stria_trap(\"Rng.uniform_u64: expected lo < hi\"); }\n"
                  << "    return lo + stria_rng_range_u64(h, hi - lo);\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline int64_t stria_rng_uniform_i64(const " << rngCt
                  << "* h, int64_t lo, int64_t hi) {\n"
                  << "    if (STRIA_UNLIKELY(lo >= hi)) { stria_trap(\"Rng.uniform_i64: expected lo < hi\"); }\n"
                  << "    uint64_t lo_u = (uint64_t)lo;\n"
                  << "    uint64_t hi_u = (uint64_t)hi;\n"
                  << "    return (int64_t)(lo_u + stria_rng_range_u64(h, hi_u - lo_u));\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline double stria_rng_next_f64(const " << rngCt << "* h) {\n"
                  << "    return (double)(h->m_next_u64(h->m_next_u64_env) >> 11) * (1.0 / 9007199254740992.0);\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline bool stria_rng_next_bool(const " << rngCt << "* h) {\n"
                  << "    return (h->m_next_u64(h->m_next_u64_env) >> 63) != 0ULL;\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline void stria_rng_fill_bytes(const " << rngCt
                  << "* h, uint8_t* dst, size_t len) {\n"
                  << "    size_t i = 0u;\n"
                  << "    while (len - i >= 8u) {\n"
                  << "        uint64_t w = h->m_next_u64(h->m_next_u64_env);\n"
                  << "        for (size_t b = 0u; b < 8u; ++b) { dst[i + b] = (uint8_t)(w >> (b * 8u)); }\n"
                  << "        i += 8u;\n"
                  << "    }\n"
                  << "    if (i < len) {\n"
                  << "        uint64_t w = h->m_next_u64(h->m_next_u64_env);\n"
                  << "        for (size_t b = 0u; i + b < len; ++b) { dst[i + b] = (uint8_t)(w >> (b * 8u)); }\n"
                  << "    }\n"
                  << "}\n\n";
        }

        // Emit lifted closure environment structs.
        for (const auto& lam : m_sema.lambdas) {
            const bool hasDropMove = lambdaHasDropMove(lam);
            bool hasAnyField = hasDropMove || !lam.captures.empty();
            if (!hasAnyField) {
                for (CapId cid : lam.capturedCaps) {
                    if (capHasHandler(cid)) {
                        hasAnyField = true;
                        break;
                    }
                }
            }
            m_out << "typedef struct stria_env_" << lam.id << " {\n";
            if (!hasAnyField) {
                m_out << "    uint8_t _empty;\n";
            } else {
                if (hasDropMove) {
                    m_out << "    bool _consumed;\n";
                }
                for (const auto& cap : lam.captures) {
                    const TypeId cty = m_sema.locals[cap.localId].type;
                    if (cap.mode == CaptureMode::In) {
                        const bool nonConst = m_sema.types.isInteriorMut(cty);
                        m_out << "    " << (nonConst ? "" : "const ") << cType(cty) << "* c_" << cap.localId << ";\n";
                    } else if (cap.mode == CaptureMode::Inout) {
                        m_out << "    " << cType(cty) << "* c_" << cap.localId << ";\n";
                    } else {
                        m_out << "    " << cType(cty) << " c_" << cap.localId << ";\n";
                    }
                }
                for (CapId cid : lam.capturedCaps) {
                    if (capHasHandler(cid)) {
                        m_out << "    " << capPtrCType(cid) << " cap_" << cid << ";\n";
                    }
                }
            }
            m_out << "} stria_env_" << lam.id << ";\n\n";
        }
    }

    void emitDropHelperRecursive(TypeId tid, std::unordered_set<TypeId>& emitted)
    {
        if (tid == kErrorType || emitted.contains(tid) || !m_sema.types.needsDrop(tid)) {
            return;
        }
        emitted.insert(tid);
        const TypeKind k = m_sema.types.kindOf(tid);
        if (k == TypeKind::Table) {
            const auto& ti = m_sema.types.tableInfo(tid);
            for (const auto& c : ti.cols) {
                emitDropHelperRecursive(c.type, emitted);
            }
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* t) {\n"
                  << "    if (!t) return;\n";
            for (const auto& c : ti.cols) {
                const std::string cn = "c_" + std::string(m_strings.view(c.name));
                if (m_sema.types.needsDrop(c.type)) {
                    m_out << "    if (t->" << cn << " && t->_alive) { for (size_t i = 0; i < t->len; ++i) { "
                          << "if (t->_alive[i]) { " << dropFnName(c.type) << "(&t->" << cn << "[i]); } } }\n";
                }
                m_out << "    stria_aligned_free64(t->" << cn << ", stria_checked_mul_size(t->cap, sizeof("
                      << cType(c.type) << "))); t->" << cn << " = NULL;\n";
            }
            m_out << "    stria_aligned_free64(t->_gen, stria_checked_mul_size(t->cap, sizeof(uint32_t))); t->_gen = "
                     "NULL;\n"
                  << "    stria_aligned_free64(t->_alive, t->cap); t->_alive = NULL;\n"
                  << "    stria_free(t->_free, stria_checked_mul_size(t->_free_cap, sizeof(uint32_t)), "
                     "_Alignof(uint32_t)); t->_free = NULL;\n"
                  << "    t->len = 0u; t->cap = 0u; t->_alive_count = 0u; t->_free_len = 0u; t->_free_cap = 0u;\n}\n\n";
        } else if (k == TypeKind::String) {
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(stria_string* s) {\n"
                  << "    stria_string_drop(s);\n}\n\n";
        } else if (k == TypeKind::BumpArena) {
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(stria_bump_arena* a) {\n"
                  << "    stria_bump_arena_drop(a);\n}\n\n";
        } else if (k == TypeKind::Vec) {
            const TypeId elem = m_sema.types.vecInfo(tid).elem;
            emitDropHelperRecursive(elem, emitted);
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* v) {\n"
                  << "    if (!v) return;\n";
            if (m_sema.types.needsDrop(elem)) {
                m_out << "    if (v->data) { for (size_t i = v->len; i-- > 0;) { " << dropFnName(elem)
                      << "(&v->data[i]); } }\n";
            }
            m_out << "    stria_free(v->data, stria_checked_mul_size(v->cap, sizeof(" << cType(elem) << ")), "
                  << "_Alignof(" << cType(elem) << ")); v->data = NULL; v->len = 0u; v->cap = 0u;\n}\n"
                  << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "_stack(" << cType(tid) << "* v, "
                  << cType(elem) << "* sbuf) {\n"
                  << "    if (!v) return;\n";
            if (m_sema.types.needsDrop(elem)) {
                m_out << "    if (v->data) { for (size_t i = v->len; i-- > 0;) { " << dropFnName(elem)
                      << "(&v->data[i]); } }\n";
            }
            m_out << "    if (v->data != sbuf) { stria_free(v->data, stria_checked_mul_size(v->cap, sizeof("
                  << cType(elem) << ")), _Alignof(" << cType(elem) << ")); }\n"
                  << "    v->data = NULL; v->len = 0u; v->cap = 0u;\n}\n\n";
        } else if (k == TypeKind::TableRow) {
            const auto& ti = m_sema.types.tableInfo(m_sema.types.tableRowTarget(tid));
            for (const auto& c : ti.cols) {
                emitDropHelperRecursive(c.type, emitted);
            }
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* r) {\n"
                  << "    if (!r) return;\n";
            for (const auto& c : ti.cols) {
                if (m_sema.types.needsDrop(c.type)) {
                    m_out << "    " << dropFnName(c.type) << "(&r->c_" << m_strings.view(c.name) << ");\n";
                }
            }
            m_out << "}\n\n";
        } else if (k == TypeKind::Struct) {
            const auto& si = m_sema.types.structInfo(tid);
            if (si.isCppOpaque) {
                m_out << "extern void " << si.cppDestroySymbol << "(void* raw);\n"
                      << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* s) {\n"
                      << "    if (!s || !s->ptr) return;\n"
                      << "    " << si.cppDestroySymbol << "(s->ptr);\n"
                      << "    s->ptr = NULL;\n"
                      << "}\n\n";
                return;
            }
            for (const auto& f : si.fields) {
                emitDropHelperRecursive(f.type, emitted);
            }
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* s) {\n"
                  << "    if (!s) return;\n";
            for (size_t i = si.fields.size(); i-- > 0;) {
                if (m_sema.types.needsDrop(si.fields[i].type)) {
                    m_out << "    " << dropFnName(si.fields[i].type) << "(&s->" << structFieldPrefix(tid)
                          << m_strings.view(si.fields[i].name) << ");\n";
                }
            }
            m_out << "}\n\n";
        } else if (k == TypeKind::Tuple) {
            const auto& t = m_sema.types.tupleInfo(tid);
            for (TypeId elem : t.elems) {
                emitDropHelperRecursive(elem, emitted);
            }
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* t) {\n"
                  << "    if (!t) return;\n";
            for (size_t i = t.elems.size(); i-- > 0;) {
                if (m_sema.types.needsDrop(t.elems[i])) {
                    m_out << "    " << dropFnName(t.elems[i]) << "(&t->f" << i << ");\n";
                }
            }
            m_out << "}\n\n";
        } else if (k == TypeKind::Array) {
            const auto& a = m_sema.types.arrayInfo(tid);
            emitDropHelperRecursive(a.elem, emitted);
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* a) {\n"
                  << "    if (!a) return;\n"
                  << "    for (size_t i = " << a.length << "u; i-- > 0;) { " << dropFnName(a.elem)
                  << "(&a->data[i]); }\n"
                  << "}\n\n";
        } else if (k == TypeKind::Option) {
            const TypeId inner = m_sema.types.optionInfo(tid).inner;
            emitDropHelperRecursive(inner, emitted);
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* o) {\n"
                  << "    if (!o || !o->has_value) return;\n"
                  << "    " << dropFnName(inner) << "(&o->value);\n"
                  << "    o->has_value = false;\n"
                  << "}\n\n";
        } else if (k == TypeKind::Enum) {
            const auto& ei = m_sema.types.enumInfo(tid);
            for (const auto& v : ei.variants) {
                for (TypeId pt : v.payloads) {
                    emitDropHelperRecursive(pt, emitted);
                }
            }
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* e) {\n"
                  << "    if (!e) return;\n"
                  << "    switch (e->tag) {\n";
            for (size_t i = 0; i < ei.variants.size(); ++i) {
                bool anyDrop = false;
                for (TypeId pt : ei.variants[i].payloads) {
                    if (m_sema.types.needsDrop(pt)) {
                        anyDrop = true;
                        break;
                    }
                }
                if (!anyDrop) {
                    continue;
                }
                m_out << "    case " << i << "u:\n";
                for (size_t j = ei.variants[i].payloads.size(); j-- > 0;) {
                    if (m_sema.types.needsDrop(ei.variants[i].payloads[j])) {
                        m_out << "        " << dropFnName(ei.variants[i].payloads[j]) << "(&e->u.v" << i << ".p" << j
                              << ");\n";
                    }
                }
                m_out << "        break;\n";
            }
            m_out << "    default: break;\n    }\n}\n\n";
        } else if (k == TypeKind::Distinct) {
            const TypeId inner = m_sema.types.distinctInfo(tid).underlying;
            emitDropHelperRecursive(inner, emitted);
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* d) {\n"
                  << "    if (!d) return;\n";
            if (m_sema.types.needsDrop(inner)) {
                m_out << "    " << dropFnName(inner) << "(&d->v);\n";
            }
            m_out << "}\n\n";
        } else if (k == TypeKind::WeakLock) {
            const TypeId inner = m_sema.types.weakLockInfo(tid).inner;
            emitDropHelperRecursive(inner, emitted);
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* w) {\n"
                  << "    if (!w || !w->inner) return;\n"
                  << "    " << cType(tid) << "_inner* in = w->inner;\n"
                  << "    w->inner = NULL;\n";
            if (m_sema.types.needsDrop(inner)) {
                m_out << "    " << dropFnName(inner) << "(&in->val);\n";
            }
            m_out << "    pthread_mutex_destroy(&in->mu);\n"
                  << "    stria_free(in, sizeof(" << cType(tid) << "_inner), _Alignof(" << cType(tid)
                  << "_inner));\n}\n\n";
        } else if (k == TypeKind::JoinHandle) {
            const auto& jh = m_sema.types.joinHandleInfo(tid);
            emitDropHelperRecursive(jh.ret, emitted);
            if (jh.err != kErrorType) {
                emitDropHelperRecursive(jh.err, emitted);
            }
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* _h) {\n"
                  << "    if (!_h || !_h->node) return;\n"
                  << "    stria_thread_node_" << tid << "* _n = _h->node;\n"
                  << "    _h->node = NULL;\n"
                  << "    stria_thread_drop_node_" << tid << "(_n);\n"
                  << "}\n\n";
        } else if (k == TypeKind::ArcBox) {
            const TypeId inner = m_sema.types.arcBoxInfo(tid).inner;
            emitDropHelperRecursive(inner, emitted);
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* _a) {\n"
                  << "    if (!_a || !_a->cb) return;\n"
                  << "    stria_arc_cb_" << inner << "* _cb = _a->cb;\n"
                  << "    _a->cb = NULL;\n"
                  << "    if (atomic_fetch_sub_explicit(&_cb->strong, (size_t)1u, memory_order_release) == 1u) {\n"
                  << "        atomic_thread_fence(memory_order_acquire);\n";
            if (m_sema.types.needsDrop(inner)) {
                m_out << "        " << dropFnName(inner) << "(&_cb->val);\n";
            }
            m_out << "        if (atomic_fetch_sub_explicit(&_cb->weak, (size_t)1u, memory_order_release) == 1u) {\n"
                  << "            atomic_thread_fence(memory_order_acquire);\n"
                  << "            stria_free(_cb, sizeof(stria_arc_cb_" << inner << "), _Alignof(stria_arc_cb_" << inner
                  << "));\n"
                  << "        }\n"
                  << "    }\n"
                  << "}\n\n";
        } else if (k == TypeKind::WeakBox) {
            const TypeId inner = m_sema.types.weakBoxInfo(tid).inner;
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* _w) {\n"
                  << "    if (!_w || !_w->cb) return;\n"
                  << "    stria_arc_cb_" << inner << "* _cb = _w->cb;\n"
                  << "    _w->cb = NULL;\n"
                  << "    if (atomic_fetch_sub_explicit(&_cb->weak, (size_t)1u, memory_order_release) == 1u) {\n"
                  << "        atomic_thread_fence(memory_order_acquire);\n"
                  << "        stria_free(_cb, sizeof(stria_arc_cb_" << inner << "), _Alignof(stria_arc_cb_" << inner
                  << "));\n"
                  << "    }\n"
                  << "}\n\n";
        } else if (k == TypeKind::ErrorUnion) {
            const auto& eu = m_sema.types.errorUnionInfo(tid);
            for (TypeId vt : eu.variants) {
                emitDropHelperRecursive(vt, emitted);
            }
            m_out << "STRIA_MAYBE_UNUSED static inline void " << dropFnName(tid) << "(" << cType(tid) << "* e) {\n"
                  << "    if (!e) return;\n"
                  << "    switch (e->tag) {\n";
            for (size_t i = 0; i < eu.variants.size(); ++i) {
                if (m_sema.types.needsDrop(eu.variants[i])) {
                    m_out << "    case " << i << "u: " << dropFnName(eu.variants[i]) << "(&e->u.v" << i
                          << "); break;\n";
                }
            }
            m_out << "    default: break;\n    }\n}\n\n";
        }
    }

    void emitDropHelpers()
    {
        std::unordered_set<TypeId> emitted;
        for (TypeId tid = 1; tid < m_sema.types.count(); ++tid) {
            emitDropHelperRecursive(tid, emitted);
        }
        for (const auto& lam : m_sema.lambdas) {
            if (!lambdaHasDropMove(lam)) {
                continue;
            }
            m_out << "STRIA_MAYBE_UNUSED static inline void stria_env_drop_" << lam.id << "(stria_env_" << lam.id
                  << "* e) {\n"
                  << "    if (!e || e->_consumed) return;\n"
                  << "    e->_consumed = true;\n";
            for (size_t i = lam.captures.size(); i-- > 0;) {
                const auto& cap = lam.captures[i];
                const TypeId cty = m_sema.locals[cap.localId].type;
                if (cap.mode == CaptureMode::Move && m_sema.types.needsDrop(cty)) {
                    m_out << "    " << dropFnName(cty) << "(&e->c_" << cap.localId << ");\n";
                }
            }
            m_out << "}\n\n";
        }
    }

    TypeId findInternedOption(TypeId inner) const
    {
        for (TypeId oid : m_sema.types.allOptionTypes()) {
            if (m_sema.types.optionInfo(oid).inner == inner) {
                return oid;
            }
        }
        return kErrorType;
    }

    TypeId findInternedTableRow(TypeId tblTid) const
    {
        for (TypeId oid : m_sema.types.allOptionTypes()) {
            const TypeId inner = m_sema.types.optionInfo(oid).inner;
            if (m_sema.types.kindOf(inner) == TypeKind::TableRow && m_sema.types.tableRowTarget(inner) == tblTid) {
                return inner;
            }
        }
        return kErrorType;
    }

    void emitTableHelpers()
    {
        for (TypeId tid : m_sema.types.allTableTypes()) {
            const auto& ti = m_sema.types.tableInfo(tid);
            const std::string tn = cType(tid);
            const std::string idTn = "stria_id_" + std::to_string(tid);

            m_out << "STRIA_MAYBE_UNUSED static inline " << tn << " " << tn << "_new(size_t cap) {\n"
                  << "    " << tn << " t;\n"
                  << "    t.len = 0u;\n"
                  << "    t.cap = (cap == 0u) ? 16u : cap;\n"
                  << "    t.epoch = 0u;\n"
                  << "    t._alive_count = 0u;\n"
                  << "    t._gen = (uint32_t*)stria_aligned_alloc64(stria_checked_mul_size(t.cap, sizeof(uint32_t)));\n"
                  << "    t._alive = (uint8_t*)stria_aligned_alloc64(t.cap);\n"
                  << "    t._free = NULL;\n"
                  << "    t._free_len = 0u;\n"
                  << "    t._free_cap = 0u;\n";
            for (const auto& c : ti.cols) {
                const std::string cn = "c_" + std::string(m_strings.view(c.name));
                m_out << "    t." << cn << " = (" << cType(c.type)
                      << "*)stria_aligned_alloc64(stria_checked_mul_size(t.cap, sizeof(" << cType(c.type) << ")));\n";
            }
            m_out << "    return t;\n}\n\n";

            m_out << "STRIA_MAYBE_UNUSED static inline void " << tn << "_grow(" << tn << "* t) {\n"
                  << "    if (t->cap > SIZE_MAX / 2u) { stria_trap(\"out of memory\"); }\n"
                  << "    size_t next_cap = (t->cap == 0u) ? 16u : t->cap * 2u;\n"
                  << "    uint32_t* ng = (uint32_t*)stria_aligned_alloc64(stria_checked_mul_size(next_cap, "
                     "sizeof(uint32_t)));\n"
                  << "    if (t->len > 0u && t->_gen) memcpy(ng, t->_gen, stria_checked_mul_size(t->len, "
                     "sizeof(uint32_t)));\n"
                  << "    stria_aligned_free64(t->_gen, stria_checked_mul_size(t->cap, sizeof(uint32_t))); t->_gen = "
                     "ng;\n"
                  << "    uint8_t* na = (uint8_t*)stria_aligned_alloc64(next_cap);\n"
                  << "    if (t->len > 0u && t->_alive) memcpy(na, t->_alive, t->len);\n"
                  << "    stria_aligned_free64(t->_alive, t->cap); t->_alive = na;\n";
            for (const auto& c : ti.cols) {
                const std::string cn = "c_" + std::string(m_strings.view(c.name));
                m_out << "    " << cType(c.type) << "* nc_" << m_strings.view(c.name) << " = (" << cType(c.type)
                      << "*)stria_aligned_alloc64(stria_checked_mul_size(next_cap, sizeof(" << cType(c.type) << ")));\n"
                      << "    if (t->len > 0u && t->" << cn << ") memcpy(nc_" << m_strings.view(c.name) << ", t->" << cn
                      << ", stria_checked_mul_size(t->len, sizeof(" << cType(c.type) << ")));\n"
                      << "    stria_aligned_free64(t->" << cn << ", stria_checked_mul_size(t->cap, sizeof("
                      << cType(c.type) << ")));\n"
                      << "    t->" << cn << " = nc_" << m_strings.view(c.name) << ";\n";
            }
            m_out << "    t->cap = next_cap;\n}\n\n";

            m_out << "STRIA_MAYBE_UNUSED static inline void " << tn << "_reserve(" << tn << "* t, size_t extra) {\n"
                  << "    if (STRIA_UNLIKELY(extra > SIZE_MAX - t->len)) { stria_trap(\"out of memory\"); }\n"
                  << "    size_t need = t->len + extra;\n"
                  << "    if (need <= t->cap) return;\n"
                  << "    size_t next_cap = (t->cap == 0u) ? 16u : t->cap;\n"
                  << "    while (next_cap < need) {\n"
                  << "        if (next_cap > SIZE_MAX / 2u) { next_cap = need; break; }\n"
                  << "        next_cap *= 2u;\n"
                  << "    }\n"
                  << "    uint32_t* ng = (uint32_t*)stria_aligned_alloc64(stria_checked_mul_size(next_cap, "
                     "sizeof(uint32_t)));\n"
                  << "    if (t->len > 0u && t->_gen) memcpy(ng, t->_gen, stria_checked_mul_size(t->len, "
                     "sizeof(uint32_t)));\n"
                  << "    stria_aligned_free64(t->_gen, stria_checked_mul_size(t->cap, sizeof(uint32_t))); t->_gen = "
                     "ng;\n"
                  << "    uint8_t* na = (uint8_t*)stria_aligned_alloc64(next_cap);\n"
                  << "    if (t->len > 0u && t->_alive) memcpy(na, t->_alive, t->len);\n"
                  << "    stria_aligned_free64(t->_alive, t->cap); t->_alive = na;\n";
            for (const auto& c : ti.cols) {
                const std::string cn = "c_" + std::string(m_strings.view(c.name));
                m_out << "    " << cType(c.type) << "* nc_" << m_strings.view(c.name) << " = (" << cType(c.type)
                      << "*)stria_aligned_alloc64(stria_checked_mul_size(next_cap, sizeof(" << cType(c.type) << ")));\n"
                      << "    if (t->len > 0u && t->" << cn << ") memcpy(nc_" << m_strings.view(c.name) << ", t->" << cn
                      << ", stria_checked_mul_size(t->len, sizeof(" << cType(c.type) << ")));\n"
                      << "    stria_aligned_free64(t->" << cn << ", stria_checked_mul_size(t->cap, sizeof("
                      << cType(c.type) << ")));\n"
                      << "    t->" << cn << " = nc_" << m_strings.view(c.name) << ";\n";
            }
            m_out << "    t->cap = next_cap;\n}\n\n";

            m_out << "STRIA_MAYBE_UNUSED static inline void " << tn << "_clear(" << tn << "* t) {\n"
                  << "    if (t->_alive && t->_gen) {\n"
                  << "        for (size_t i = 0u; i < t->len; ++i) {\n"
                  << "            if (t->_alive[i] != 0u) {\n";
            for (const auto& c : ti.cols) {
                if (m_sema.types.needsDrop(c.type)) {
                    const std::string cn = "c_" + std::string(m_strings.view(c.name));
                    m_out << "                " << dropFnName(c.type) << "(&t->" << cn << "[i]);\n";
                }
            }
            m_out << "                t->_alive[i] = 0u;\n"
                  << "                if (t->_gen[i] < UINT32_MAX) {\n"
                  << "                    t->_gen[i] += 1u;\n"
                  << "                    if (t->_free_len == t->_free_cap) {\n"
                  << "                        if (t->_free_cap > SIZE_MAX / 2u) { stria_trap(\"out of memory\"); }\n"
                  << "                        size_t nc = (t->_free_cap == 0u) ? 16u : t->_free_cap * 2u;\n"
                  << "                        uint32_t* nf = (uint32_t*)stria_realloc(t->_free, "
                     "stria_checked_mul_size(t->_free_cap, sizeof(uint32_t)), stria_checked_mul_size(nc, "
                     "sizeof(uint32_t)), _Alignof(uint32_t));\n"
                  << "                        t->_free = nf;\n"
                  << "                        t->_free_cap = nc;\n"
                  << "                    }\n"
                  << "                    t->_free[t->_free_len++] = (uint32_t)i;\n"
                  << "                }\n"
                  << "            }\n"
                  << "        }\n"
                  << "    }\n"
                  << "    t->_alive_count = 0u;\n"
                  << "    t->epoch++;\n}\n\n";

            m_out << "STRIA_MAYBE_UNUSED static inline size_t " << tn << "_push(" << tn << "* t, " << tn
                  << "_row row) {\n"
                  << "    if (t->len == t->cap) { " << tn << "_grow(t); }\n"
                  << "    size_t idx = t->len++;\n"
                  << "    t->_gen[idx] = 1u;\n"
                  << "    t->_alive[idx] = 1u;\n"
                  << "    t->_alive_count++;\n"
                  << "    t->epoch++;\n";
            if (ti.cols.empty()) {
                m_out << "    (void)row;\n";
            }
            for (const auto& c : ti.cols) {
                const std::string cn = "c_" + std::string(m_strings.view(c.name));
                m_out << "    t->" << cn << "[idx] = row." << cn << ";\n";
            }
            m_out << "    return idx;\n}\n\n";

            m_out << "STRIA_MAYBE_UNUSED static inline " << idTn << " " << tn << "_insert(" << tn << "* t, " << tn
                  << "_row row) {\n"
                  << "    size_t idx = 0u;\n"
                  << "    uint32_t gen = 1u;\n"
                  << "    if (t->_free_len > 0u) {\n"
                  << "        idx = (size_t)t->_free[--t->_free_len];\n"
                  << "        gen = t->_gen[idx];\n"
                  << "    } else {\n"
                  << "        if (STRIA_UNLIKELY(t->len >= (size_t)UINT32_MAX)) { stria_trap(\"table slot limit "
                     "exceeded\"); }\n"
                  << "        if (t->len == t->cap) { " << tn << "_grow(t); }\n"
                  << "        idx = t->len++;\n"
                  << "        t->_gen[idx] = 1u;\n"
                  << "        gen = 1u;\n"
                  << "    }\n"
                  << "    t->_alive[idx] = 1u;\n"
                  << "    t->_alive_count++;\n"
                  << "    t->epoch++;\n";
            if (ti.cols.empty()) {
                m_out << "    (void)row;\n";
            }
            for (const auto& c : ti.cols) {
                const std::string cn = "c_" + std::string(m_strings.view(c.name));
                m_out << "    t->" << cn << "[idx] = row." << cn << ";\n";
            }
            m_out << "    return (" << idTn << "){ (uint32_t)idx, gen };\n}\n\n";

            m_out << "STRIA_MAYBE_UNUSED static inline bool " << tn << "_is_alive(const " << tn << "* t, " << idTn
                  << " id) {\n"
                  << "    if (!t || id.gen == 0u || (size_t)id.slot >= t->len || !t->_alive || !t->_gen) return "
                     "false;\n"
                  << "    return t->_alive[id.slot] != 0u && t->_gen[id.slot] == id.gen;\n"
                  << "}\n\n";

            m_out << "STRIA_MAYBE_UNUSED static inline bool " << tn << "_remove(" << tn << "* t, " << idTn << " id) {\n"
                  << "    if (!" << tn << "_is_alive(t, id)) return false;\n"
                  << "    size_t idx = (size_t)id.slot;\n";
            for (const auto& c : ti.cols) {
                const std::string cn = "c_" + std::string(m_strings.view(c.name));
                if (m_sema.types.needsDrop(c.type)) {
                    m_out << "    " << dropFnName(c.type) << "(&t->" << cn << "[idx]);\n";
                }
            }
            m_out
                << "    t->_alive[idx] = 0u;\n"
                << "    if (t->_alive_count > 0u) t->_alive_count--;\n"
                << "    t->epoch++;\n"
                << "    if (t->_gen[idx] < UINT32_MAX) {\n"
                << "        t->_gen[idx] += 1u;\n"
                << "        if (t->_free_len == t->_free_cap) {\n"
                << "            if (t->_free_cap > SIZE_MAX / 2u) { stria_trap(\"out of memory\"); }\n"
                << "            size_t nc = (t->_free_cap == 0u) ? 16u : t->_free_cap * 2u;\n"
                << "            uint32_t* nf = (uint32_t*)stria_realloc(t->_free, stria_checked_mul_size(t->_free_cap, "
                   "sizeof(uint32_t)), stria_checked_mul_size(nc, sizeof(uint32_t)), _Alignof(uint32_t));\n"
                << "            t->_free = nf;\n"
                << "            t->_free_cap = nc;\n"
                << "        }\n"
                << "        t->_free[t->_free_len++] = (uint32_t)idx;\n"
                << "    }\n"
                << "    return true;\n}\n\n";

            const TypeId rowTy = findInternedTableRow(tid);
            const TypeId optRowTy = (rowTy != kErrorType) ? findInternedOption(rowTy) : kErrorType;
            if (optRowTy != kErrorType) {
                const std::string optCn = cType(optRowTy);
                m_out << "STRIA_MAYBE_UNUSED static inline " << optCn << " " << tn << "_get(const " << tn << "* t, "
                      << idTn << " id) {\n"
                      << "    " << optCn << " res;\n"
                      << "    memset(&res, 0, sizeof(res));\n"
                      << "    if (!" << tn << "_is_alive(t, id)) return res;\n"
                      << "    res.has_value = true;\n";
                for (const auto& c : ti.cols) {
                    const std::string cn = "c_" + std::string(m_strings.view(c.name));
                    m_out << "    res.value." << cn << " = t->" << cn << "[id.slot];\n";
                }
                m_out << "    return res;\n}\n\n";
            }
        }
    }

    void emitContainerHelpers()
    {
        for (TypeId tid : m_sema.types.allVecTypes()) {
            const TypeId elem = m_sema.types.vecInfo(tid).elem;
            const std::string vn = cType(tid);
            const std::string en = cType(elem);
            m_out << "STRIA_MAYBE_UNUSED static inline " << vn << " " << vn << "_new(void) {\n"
                  << "    return (" << vn << "){ NULL, 0u, 0u };\n}\n"
                  << "STRIA_MAYBE_UNUSED static inline " << vn << " " << vn << "_with_capacity(size_t cap) {\n"
                  << "    if (cap == 0u) return (" << vn << "){ NULL, 0u, 0u };\n"
                  << "    " << en << "* p = (" << en << "*)stria_alloc(stria_checked_mul_size(cap, sizeof(" << en
                  << ")), _Alignof(" << en << "));\n"
                  << "    return (" << vn << "){ p, 0u, cap };\n}\n"
                  << "STRIA_MAYBE_UNUSED static inline void " << vn << "_reserve(" << vn << "* v, size_t extra) {\n"
                  << "    if (STRIA_UNLIKELY(extra > SIZE_MAX - v->len)) { stria_trap(\"out of memory\"); }\n"
                  << "    size_t need = v->len + extra;\n"
                  << "    if (need <= v->cap) return;\n"
                  << "    size_t next_cap = (v->cap == 0u) ? 8u : v->cap;\n"
                  << "    while (next_cap < need) {\n"
                  << "        if (next_cap > SIZE_MAX / 2u) { next_cap = need; break; }\n"
                  << "        next_cap *= 2u;\n"
                  << "    }\n"
                  << "    " << en << "* np = (" << en << "*)stria_realloc(v->data, stria_checked_mul_size(v->cap, "
                  << "sizeof(" << en << ")), stria_checked_mul_size(next_cap, sizeof(" << en << ")), _Alignof(" << en
                  << "));\n"
                  << "    v->data = np;\n"
                  << "    v->cap = next_cap;\n}\n"
                  << "STRIA_MAYBE_UNUSED static inline void " << vn << "_push(" << vn << "* v, " << en << " val) {\n"
                  << "    if (v->len == v->cap) { " << vn << "_reserve(v, 1u); }\n"
                  << "    v->data[v->len++] = val;\n}\n"
                  << "STRIA_MAYBE_UNUSED static inline void " << vn << "_clear(" << vn << "* v) {\n";
            if (m_sema.types.needsDrop(elem)) {
                m_out << "    if (v->data) { for (size_t i = v->len; i-- > 0;) { " << dropFnName(elem)
                      << "(&v->data[i]); } }\n";
            }
            m_out << "    v->len = 0u;\n}\n"
                  << "STRIA_MAYBE_UNUSED static inline void " << vn << "_truncate(" << vn << "* v, size_t new_len) {\n"
                  << "    if (new_len >= v->len) return;\n";
            if (m_sema.types.needsDrop(elem)) {
                m_out << "    if (v->data) { for (size_t i = v->len; i-- > new_len;) { " << dropFnName(elem)
                      << "(&v->data[i]); } }\n";
            }
            m_out << "    v->len = new_len;\n}\n"
                  << "STRIA_MAYBE_UNUSED static inline void " << vn << "_insert(" << vn << "* v, size_t idx, " << en
                  << " val) {\n"
                  << "    if (STRIA_UNLIKELY(idx > v->len)) { stria_trap(\"Vec.insert out of bounds\"); }\n"
                  << "    if (v->len == v->cap) { " << vn << "_reserve(v, 1u); }\n"
                  << "    if (idx < v->len) { memmove(v->data + idx + 1u, v->data + idx, (v->len - idx) * sizeof(" << en
                  << ")); }\n"
                  << "    v->data[idx] = val;\n"
                  << "    v->len += 1u;\n}\n"
                  << "STRIA_MAYBE_UNUSED static inline " << en << " " << vn << "_remove(" << vn
                  << "* v, size_t idx) {\n"
                  << "    if (STRIA_UNLIKELY(idx >= v->len)) { stria_trap(\"Vec.remove out of bounds\"); }\n"
                  << "    " << en << " res = v->data[idx];\n"
                  << "    size_t tail = v->len - idx - 1u;\n"
                  << "    if (tail > 0u) { memmove(v->data + idx, v->data + idx + 1u, tail * sizeof(" << en << ")); }\n"
                  << "    v->len -= 1u;\n"
                  << "    return res;\n}\n"
                  << "STRIA_MAYBE_UNUSED static inline " << en << " " << vn << "_swap_remove(" << vn
                  << "* v, size_t idx) {\n"
                  << "    if (STRIA_UNLIKELY(idx >= v->len)) { stria_trap(\"Vec.swap_remove out of bounds\"); }\n"
                  << "    " << en << " res = v->data[idx];\n"
                  << "    v->len -= 1u;\n"
                  << "    if (idx < v->len) { v->data[idx] = v->data[v->len]; }\n"
                  << "    return res;\n}\n"
                  << "STRIA_MAYBE_UNUSED static inline void " << vn << "_shrink_to_fit(" << vn << "* v) {\n"
                  << "    if (v->cap == v->len) return;\n"
                  << "    if (v->len == 0u) {\n"
                  << "        stria_free(v->data, stria_checked_mul_size(v->cap, sizeof(" << en << ")), _Alignof(" << en
                  << "));\n"
                  << "        v->data = NULL; v->cap = 0u;\n"
                  << "        return;\n"
                  << "    }\n"
                  << "    " << en << "* np = (" << en << "*)stria_realloc(v->data, stria_checked_mul_size(v->cap, "
                  << "sizeof(" << en << ")), stria_checked_mul_size(v->len, sizeof(" << en << ")), _Alignof(" << en
                  << "));\n"
                  << "    v->data = np; v->cap = v->len;\n}\n"
                  << "STRIA_MAYBE_UNUSED static inline bool " << vn << "_try_push(" << vn << "* v, " << en
                  << " val) {\n"
                  << "    if (v->len == v->cap) {\n"
                  << "        size_t next_cap = (v->cap == 0u) ? 4u : (v->cap <= SIZE_MAX / 2u ? v->cap * 2u : 0u);\n"
                  << "        if (next_cap == 0u || next_cap > SIZE_MAX / sizeof(" << en << ")) {\n";
            if (m_sema.types.needsDrop(elem)) {
                m_out << "            " << dropFnName(elem) << "(&val);\n";
            }
            m_out << "            return false;\n"
                  << "        }\n"
                  << "        " << en << "* np = (" << en << "*)stria_try_realloc(v->data, v->cap * sizeof(" << en
                  << "), next_cap * sizeof(" << en << "), _Alignof(" << en << "));\n"
                  << "        if (!np) {\n";
            if (m_sema.types.needsDrop(elem)) {
                m_out << "            " << dropFnName(elem) << "(&val);\n";
            }
            m_out << "            return false;\n"
                  << "        }\n"
                  << "        v->data = np; v->cap = next_cap;\n"
                  << "    }\n"
                  << "    v->data[v->len++] = val;\n"
                  << "    return true;\n}\n";
            const TypeId optElem = findInternedOption(elem);
            if (optElem != kErrorType) {
                const std::string optCn = cType(optElem);
                m_out << "STRIA_MAYBE_UNUSED static inline " << optCn << " " << vn << "_pop(" << vn << "* v) {\n"
                      << "    " << optCn << " res;\n"
                      << "    memset(&res, 0, sizeof(res));\n"
                      << "    if (v->len == 0u) return res;\n"
                      << "    res.has_value = true;\n"
                      << "    res.value = v->data[--v->len];\n"
                      << "    return res;\n}\n";
            }
            m_out << "STRIA_MAYBE_UNUSED static inline " << vn << " " << vn << "_with_capacity_stack(size_t cap, " << en
                  << "* sbuf, size_t scap) {\n"
                  << "    if (cap <= scap) return (" << vn << "){ sbuf, 0u, scap };\n"
                  << "    return " << vn << "_with_capacity(cap);\n}\n"
                  << "STRIA_MAYBE_UNUSED static inline void " << vn << "_reserve_stack(" << vn << "* v, size_t extra, "
                  << en << "* sbuf) {\n"
                  << "    if (STRIA_UNLIKELY(extra > SIZE_MAX - v->len)) { stria_trap(\"out of memory\"); }\n"
                  << "    size_t need = v->len + extra;\n"
                  << "    if (need <= v->cap) return;\n"
                  << "    size_t next_cap = (v->cap == 0u) ? 8u : v->cap;\n"
                  << "    while (next_cap < need) {\n"
                  << "        if (next_cap > SIZE_MAX / 2u) { next_cap = need; break; }\n"
                  << "        next_cap *= 2u;\n"
                  << "    }\n"
                  << "    " << en << "* np = NULL;\n"
                  << "    if (v->data == sbuf) {\n"
                  << "        np = (" << en << "*)stria_alloc(stria_checked_mul_size(next_cap, sizeof(" << en
                  << ")), _Alignof(" << en << "));\n"
                  << "        if (v->len > 0u) { memcpy(np, sbuf, stria_checked_mul_size(v->len, sizeof(" << en
                  << "))); }\n"
                  << "    } else {\n"
                  << "        np = (" << en << "*)stria_realloc(v->data, stria_checked_mul_size(v->cap, sizeof(" << en
                  << ")), stria_checked_mul_size(next_cap, sizeof(" << en << ")), _Alignof(" << en << "));\n"
                  << "    }\n"
                  << "    v->data = np;\n"
                  << "    v->cap = next_cap;\n}\n"
                  << "STRIA_MAYBE_UNUSED static inline void " << vn << "_push_stack(" << vn << "* v, " << en << " val, "
                  << en << "* sbuf) {\n"
                  << "    if (v->len == v->cap) { " << vn << "_reserve_stack(v, 1u, sbuf); }\n"
                  << "    v->data[v->len++] = val;\n}\n";
            if (m_sema.types.isPlain(elem)) {
                m_out << "STRIA_MAYBE_UNUSED static inline void " << vn << "_resize(" << vn << "* v, size_t new_len, "
                      << en << " fill) {\n"
                      << "    if (new_len > v->len) {\n"
                      << "        " << vn << "_reserve(v, new_len - v->len);\n"
                      << "        for (size_t i = v->len; i < new_len; ++i) { v->data[i] = fill; }\n"
                      << "    }\n"
                      << "    v->len = new_len;\n}\n"
                      << "STRIA_MAYBE_UNUSED static inline void " << vn << "_resize_stack(" << vn
                      << "* v, size_t new_len, " << en << " fill, " << en << "* sbuf) {\n"
                      << "    if (new_len > v->len) {\n"
                      << "        " << vn << "_reserve_stack(v, new_len - v->len, sbuf);\n"
                      << "        for (size_t i = v->len; i < new_len; ++i) { v->data[i] = fill; }\n"
                      << "    }\n"
                      << "    v->len = new_len;\n}\n"
                      << "STRIA_MAYBE_UNUSED static inline void " << vn << "_extend_from_ptr(" << vn << "* v, const "
                      << en << "* src, size_t n) {\n"
                      << "    if (n == 0u) return;\n"
                      << "    " << vn << "_reserve(v, n);\n"
                      << "    memcpy(v->data + v->len, src, stria_checked_mul_size(n, sizeof(" << en << ")));\n"
                      << "    v->len += n;\n}\n"
                      << "STRIA_MAYBE_UNUSED static inline void " << vn << "_extend_from_ptr_stack(" << vn
                      << "* v, const " << en << "* src, size_t n, " << en << "* sbuf) {\n"
                      << "    if (n == 0u) return;\n"
                      << "    " << vn << "_reserve_stack(v, n, sbuf);\n"
                      << "    memcpy(v->data + v->len, src, stria_checked_mul_size(n, sizeof(" << en << ")));\n"
                      << "    v->len += n;\n}\n";
            }
            m_out << "\n";
        }
        for (TypeId tid : m_sema.types.allTempVecTypes()) {
            const TypeId elem = m_sema.types.tempVecInfo(tid).elem;
            const std::string vn = cType(tid);
            const std::string en = cType(elem);
            m_out
                << "STRIA_MAYBE_UNUSED static inline " << vn << " " << vn << "_new(void) {\n"
                << "    return (" << vn << "){ NULL, 0u, 0u };\n}\n"
                << "STRIA_MAYBE_UNUSED static inline " << vn << " " << vn
                << "_with_capacity(stria_bump_arena* a, size_t cap) {\n"
                << "    if (cap == 0u) return (" << vn << "){ NULL, 0u, 0u };\n"
                << "    " << en << "* p = (" << en << "*)stria_arena_alloc(a, stria_checked_mul_size(cap, sizeof(" << en
                << ")), _Alignof(" << en << "));\n"
                << "    return (" << vn << "){ p, 0u, cap };\n}\n"
                << "STRIA_MAYBE_UNUSED static inline void " << vn << "_reserve(stria_bump_arena* a, " << vn
                << "* v, size_t extra) {\n"
                << "    if (STRIA_UNLIKELY(extra > SIZE_MAX - v->len)) { stria_trap(\"bump arena out of memory\"); }\n"
                << "    size_t need = v->len + extra;\n"
                << "    if (need <= v->cap) return;\n"
                << "    size_t next_cap = (v->cap == 0u) ? 8u : v->cap;\n"
                << "    while (next_cap < need) {\n"
                << "        if (next_cap > SIZE_MAX / 2u) { next_cap = need; break; }\n"
                << "        next_cap *= 2u;\n"
                << "    }\n"
                << "    " << en << "* np = (" << en << "*)stria_arena_alloc(a, stria_checked_mul_size(next_cap, sizeof("
                << en << ")), _Alignof(" << en << "));\n"
                << "    if (v->len > 0u) memcpy(np, v->data, stria_checked_mul_size(v->len, sizeof(" << en << ")));\n"
                << "    v->data = np;\n"
                << "    v->cap = next_cap;\n}\n"
                << "STRIA_MAYBE_UNUSED static inline void " << vn << "_push(stria_bump_arena* a, " << vn << "* v, "
                << en << " val) {\n"
                << "    if (v->len == v->cap) { " << vn << "_reserve(a, v, 1u); }\n"
                << "    v->data[v->len++] = val;\n}\n"
                << "STRIA_MAYBE_UNUSED static inline void " << vn << "_clear(" << vn << "* v) {\n"
                << "    v->len = 0u;\n}\n"
                << "STRIA_MAYBE_UNUSED static inline void " << vn << "_truncate(" << vn << "* v, size_t new_len) {\n"
                << "    if (new_len < v->len) { v->len = new_len; }\n}\n"
                << "STRIA_MAYBE_UNUSED static inline void " << vn << "_insert(stria_bump_arena* a, " << vn
                << "* v, size_t idx, " << en << " val) {\n"
                << "    if (STRIA_UNLIKELY(idx > v->len)) { stria_trap(\"TempVec.insert index out of bounds\"); }\n"
                << "    if (v->len == v->cap) { " << vn << "_reserve(a, v, 1u); }\n"
                << "    if (idx < v->len) { memmove(&v->data[idx + 1u], &v->data[idx], (v->len - idx) * sizeof(" << en
                << ")); }\n"
                << "    v->data[idx] = val;\n"
                << "    v->len++;\n}\n"
                << "STRIA_MAYBE_UNUSED static inline " << en << " " << vn << "_remove(" << vn << "* v, size_t idx) {\n"
                << "    if (STRIA_UNLIKELY(idx >= v->len)) { stria_trap(\"TempVec.remove index out of bounds\"); }\n"
                << "    " << en << " out = v->data[idx];\n"
                << "    v->len--;\n"
                << "    if (idx < v->len) { memmove(&v->data[idx], &v->data[idx + 1u], (v->len - idx) * sizeof(" << en
                << ")); }\n"
                << "    return out;\n}\n"
                << "STRIA_MAYBE_UNUSED static inline " << en << " " << vn << "_swap_remove(" << vn
                << "* v, size_t idx) {\n"
                << "    if (STRIA_UNLIKELY(idx >= v->len)) { stria_trap(\"TempVec.swap_remove index out of "
                   "bounds\"); }\n"
                << "    " << en << " out = v->data[idx];\n"
                << "    v->len--;\n"
                << "    if (idx < v->len) { v->data[idx] = v->data[v->len]; }\n"
                << "    return out;\n}\n";
            const TypeId optElem = findInternedOption(elem);
            if (optElem != kErrorType) {
                const std::string optCn = cType(optElem);
                m_out << "STRIA_MAYBE_UNUSED static inline " << optCn << " " << vn << "_pop(" << vn << "* v) {\n"
                      << "    " << optCn << " res;\n"
                      << "    memset(&res, 0, sizeof(res));\n"
                      << "    if (v->len == 0u) return res;\n"
                      << "    res.has_value = true;\n"
                      << "    res.value = v->data[--v->len];\n"
                      << "    return res;\n}\n";
            }
            if (m_sema.types.isPlain(elem)) {
                m_out << "STRIA_MAYBE_UNUSED static inline void " << vn << "_resize(stria_bump_arena* a, " << vn
                      << "* v, size_t new_len, " << en << " fill) {\n"
                      << "    if (new_len > v->len) {\n"
                      << "        " << vn << "_reserve(a, v, new_len - v->len);\n"
                      << "        for (size_t i = v->len; i < new_len; ++i) { v->data[i] = fill; }\n"
                      << "    }\n"
                      << "    v->len = new_len;\n}\n"
                      << "STRIA_MAYBE_UNUSED static inline void " << vn << "_extend_from_ptr(stria_bump_arena* a, "
                      << vn << "* v, const " << en << "* src, size_t n) {\n"
                      << "    if (n == 0u) return;\n"
                      << "    " << vn << "_reserve(a, v, n);\n"
                      << "    memcpy(v->data + v->len, src, stria_checked_mul_size(n, sizeof(" << en << ")));\n"
                      << "    v->len += n;\n}\n";
            }
            m_out << "\n";
        }
    }

    std::string formatFloatConstLiteral(double val, TypeId ty) const
    {
        if (std::isnan(val)) {
            return (ty == kF32Type) ? "((float)NAN)" : "((double)NAN)";
        }
        if (std::isinf(val)) {
            if (val < 0.0) {
                return (ty == kF32Type) ? "((float)(-INFINITY))" : "((double)(-INFINITY))";
            }
            return (ty == kF32Type) ? "((float)INFINITY)" : "((double)INFINITY)";
        }
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%.17g", val);
        std::string s(buf);
        if (s.find('.') == std::string::npos && s.find('e') == std::string::npos && s.find('E') == std::string::npos) {
            s += ".0";
        }
        if (ty == kF32Type) {
            return "((float)(" + s + "))";
        }
        return "((double)(" + s + "))";
    }

    std::string formatFoldedConst(const ConstValue& cv, TypeId ty) const
    {
        switch (cv.kind) {
        case ConstValue::Kind::Bool:
            return cv.boolVal ? "true" : "false";
        case ConstValue::Kind::Signed:
            if (m_sema.types.isEndianInt(ty)) {
                const uint32_t bytes = m_sema.types.endianByteWidth(ty);
                const bool big = m_sema.types.isEndianBig(ty);
                const uint64_t u = static_cast<uint64_t>(cv.signedVal);
                std::string out = "{ { ";
                for (uint32_t b = 0; b < bytes; ++b) {
                    if (b > 0) {
                        out += ", ";
                    }
                    const unsigned shift = (big ? (bytes - 1u - b) : b) * 8u;
                    out += std::to_string((u >> shift) & 0xFFu) + "u";
                }
                out += " } }";
                return out;
            }
            return formatSignedConstLiteral(cv.signedVal, ty);
        case ConstValue::Kind::Unsigned: {
            if (m_sema.types.isEndianInt(ty)) {
                const uint32_t bytes = m_sema.types.endianByteWidth(ty);
                const bool big = m_sema.types.isEndianBig(ty);
                const uint64_t u = cv.unsignedVal;
                std::string out = "{ { ";
                for (uint32_t b = 0; b < bytes; ++b) {
                    if (b > 0) {
                        out += ", ";
                    }
                    const unsigned shift = (big ? (bytes - 1u - b) : b) * 8u;
                    out += std::to_string((u >> shift) & 0xFFu) + "u";
                }
                out += " } }";
                return out;
            }
            uint64_t val = cv.unsignedVal;
            if (m_sema.types.isBitUInt(ty)) {
                val &= (1ULL << m_sema.types.bitUIntBits(ty)) - 1ULL;
            }
            return "((" + cType(ty) + ")" + std::to_string(val) + "ULL)";
        }
        case ConstValue::Kind::Float:
            return formatFloatConstLiteral(cv.floatVal, ty);
        case ConstValue::Kind::Str:
            if (ty == kCStrType) {
                return cStringLiteral(cv.strVal);
            }
            return "{ " + cStringLiteral(cv.strVal) + ", " + std::to_string(cv.strVal.size()) + "u }";
        case ConstValue::Kind::IdNull:
            return "{ .slot = 0u, .gen = 0u }";
        case ConstValue::Kind::Zeroed: {
            if (ty == kUnitType) {
                return "{ 0 }";
            }
            if (ty == kBoolType) {
                return "false";
            }
            if (m_sema.types.isFloat(ty)) {
                return (ty == kF32Type) ? "0.0f" : "0.0";
            }
            if (m_sema.types.isInt(ty) || m_sema.types.isBitUInt(ty) || m_sema.types.kindOf(ty) == TypeKind::CPtr
                || m_sema.types.kindOf(ty) == TypeKind::CFn) {
                return "((" + cType(ty) + ")0)";
            }
            if (m_sema.types.kindOf(ty) == TypeKind::Enum && m_sema.types.enumInfo(ty).isOpenExternC) {
                return "((" + cType(ty) + ")0)";
            }
            return "{ 0 }";
        }
        case ConstValue::Kind::Distinct: {
            const TypeId und = m_sema.types.distinctInfo(ty).underlying;
            if (cv.elements.empty()) {
                return "{ 0 }";
            }
            return "{ .v = " + formatFoldedConst(cv.elements[0], und) + " }";
        }
        case ConstValue::Kind::Option: {
            const TypeId inner = m_sema.types.optionInfo(ty).inner;
            if (!cv.boolVal || cv.elements.empty()) {
                return "{ .has_value = false }";
            }
            return "{ .has_value = true, .value = " + formatFoldedConst(cv.elements[0], inner) + " }";
        }
        case ConstValue::Kind::Enum: {
            const auto& ei = m_sema.types.enumInfo(ty);
            if (ei.isOpenExternC) {
                const int64_t val =
                    (cv.unsignedVal < ei.variants.size()) ? ei.variants[static_cast<size_t>(cv.unsignedVal)].value : 0;
                return "((" + cType(ty) + ")(" + std::to_string(val) + "LL))";
            }
            std::string out = "{ .tag = " + std::to_string(cv.unsignedVal) + "u";
            if (!cv.elements.empty() && cv.unsignedVal < ei.variants.size()) {
                const auto& var = ei.variants[static_cast<size_t>(cv.unsignedVal)];
                out += ", .u = { .v" + std::to_string(cv.unsignedVal) + " = { ";
                for (size_t j = 0; j < cv.elements.size() && j < var.payloads.size(); ++j) {
                    if (j > 0) {
                        out += ", ";
                    }
                    out += ".p" + std::to_string(j) + " = " + formatFoldedConst(cv.elements[j], var.payloads[j]);
                }
                out += " } }";
            }
            out += " }";
            return out;
        }
        case ConstValue::Kind::Array: {
            const auto& ai = m_sema.types.arrayInfo(ty);
            if (cv.elements.empty()) {
                return "{ .data = { 0 } }";
            }
            std::string out = "{ .data = { ";
            for (size_t i = 0; i < cv.elements.size(); ++i) {
                if (i > 0) {
                    out += ", ";
                }
                out += formatFoldedConst(cv.elements[i], ai.elem);
            }
            out += " } }";
            return out;
        }
        case ConstValue::Kind::Tuple: {
            if (ty == kUnitType) {
                return "{ 0 }";
            }
            const auto& ti = m_sema.types.tupleInfo(ty);
            if (cv.elements.empty()) {
                return "{ 0 }";
            }
            std::string out = "{ ";
            for (size_t i = 0; i < cv.elements.size() && i < ti.elems.size(); ++i) {
                if (i > 0) {
                    out += ", ";
                }
                out += ".f" + std::to_string(i) + " = " + formatFoldedConst(cv.elements[i], ti.elems[i]);
            }
            out += " }";
            return out;
        }
        case ConstValue::Kind::Struct: {
            const auto& si = m_sema.types.structInfo(ty);
            if (si.fields.empty()) {
                return "{ ._empty = 0u }";
            }
            const StructLayout sl = m_sema.types.structLayoutOf(ty);
            const bool hasOrder = (sl.valid && sl.physicalOrder.size() == si.fields.size());
            const std::string pfx = structFieldPrefix(ty);
            std::string out = "{ ";
            bool wroteAny = false;
            for (size_t pi = 0; pi < si.fields.size(); ++pi) {
                const size_t i = hasOrder ? static_cast<size_t>(sl.physicalOrder[pi]) : pi;
                if (i >= cv.elements.size()) {
                    continue;
                }
                if (wroteAny) {
                    out += ", ";
                }
                wroteAny = true;
                out += "." + pfx + std::string(m_strings.view(si.fields[i].name)) + " = ";
                if (isStridedStd140Field(ty, si.fields[i].name)) {
                    TypeId arrTy = si.fields[i].type;
                    const ConstValue* arrCv = &cv.elements[i];
                    while (m_sema.types.kindOf(arrTy) == TypeKind::Distinct) {
                        arrTy = m_sema.types.distinctInfo(arrTy).underlying;
                        if (arrCv->kind == ConstValue::Kind::Distinct && !arrCv->elements.empty()) {
                            arrCv = &arrCv->elements[0];
                        }
                    }
                    const TypeId elemTy = m_sema.types.arrayInfo(arrTy).elem;
                    if (arrCv->kind == ConstValue::Kind::Zeroed || arrCv->elements.empty()) {
                        out += "{ { 0 } }";
                    } else {
                        out += "{ ";
                        for (size_t j = 0; j < arrCv->elements.size(); ++j) {
                            if (j > 0) {
                                out += ", ";
                            }
                            out += "{ .v = " + formatFoldedConst(arrCv->elements[j], elemTy) + " }";
                        }
                        out += " }";
                    }
                } else {
                    out += formatFoldedConst(cv.elements[i], si.fields[i].type);
                }
            }
            if (!wroteAny) {
                return "{ 0 }";
            }
            out += " }";
            return out;
        }
        case ConstValue::Kind::Embed: {
            const size_t eid = static_cast<size_t>(cv.unsignedVal);
            if (eid < m_sema.embeddedAssets.size()) {
                return "{(const char*)stria_embed_" + std::to_string(eid) + ", "
                    + std::to_string(m_sema.embeddedAssets[eid].bytes.size()) + "u}";
            }
            return "{(const char*)\"\", 0u}";
        }
        default:
            return "0";
        }
    }

    void emitEmbeddedAssets()
    {
        if (m_sema.embeddedAssets.empty()) {
            return;
        }
        static constexpr char kHex[] = "0123456789abcdef";
        for (size_t i = 0; i < m_sema.embeddedAssets.size(); ++i) {
            const auto& bytes = m_sema.embeddedAssets[i].bytes;
            const size_t total = bytes.size() + 1U;
            m_out << "STRIA_MAYBE_UNUSED static const uint8_t stria_embed_" << i << "[" << total << "] = {\n";
            for (size_t j = 0; j < total; ++j) {
                const uint8_t b = (j < bytes.size()) ? bytes[j] : 0U;
                if ((j % 16U) == 0U) {
                    m_out << "    ";
                }
                char lit[6] = {'0', 'x', kHex[b >> 4U], kHex[b & 0x0FU], 'u', '\0'};
                m_out << lit;
                if (j + 1U < total) {
                    m_out << ((j % 16U) == 15U ? ",\n" : ", ");
                } else {
                    m_out << "\n";
                }
            }
            m_out << "};\n";
        }
        m_out << '\n';
    }

    void emitConsts()
    {
        for (uint32_t cid = 0; cid < m_sema.consts.size(); ++cid) {
            const auto& ci = m_sema.consts[cid];
            const std::string cname = constCName(cid);
            const std::string cty = cType(ci.type);
            if (ci.isSynthetic) {
                if (ci.type == kStrType) {
                    m_out << "STRIA_MAYBE_UNUSED static const stria_str " << cname << " = {"
                          << cStringLiteral(ci.stringVal) << ", " << ci.stringVal.size() << "u};\n";
                } else if (ci.type == kCStrType) {
                    m_out << "STRIA_MAYBE_UNUSED static const stria_cstr " << cname << " = "
                          << cStringLiteral(ci.stringVal) << ";\n";
                } else if (m_sema.types.kindOf(ci.type) == TypeKind::Enum
                           && m_sema.types.enumInfo(ci.type).isOpenExternC) {
                    m_out << "STRIA_MAYBE_UNUSED static const " << cty << " " << cname << " = ((" << cty << ")("
                          << ci.foldedValue.signedVal << "LL));\n";
                } else if (ci.foldedValue.kind != ConstValue::Kind::Invalid) {
                    m_out << "STRIA_MAYBE_UNUSED static const " << cty << " " << cname << " = "
                          << formatFoldedConst(ci.foldedValue, ci.type) << ";\n";
                }
                continue;
            }
            const NodeId init = m_ast.b[ci.declNode];
            if (ci.foldedValue.kind != ConstValue::Kind::Invalid) {
                m_out << "STRIA_MAYBE_UNUSED static const " << cty << " " << cname << " = "
                      << formatFoldedConst(ci.foldedValue, ci.type) << ";\n";
            } else {
                std::unordered_set<uint32_t> visiting{cid};
                m_out << "STRIA_MAYBE_UNUSED static const " << cty << " " << cname << " = "
                      << emitConstExpr(init, visiting) << ";\n";
            }
        }
        if (!m_sema.consts.empty()) {
            m_out << '\n';
        }
    }

    bool evalConstSignedInt(NodeId id, TypeId ty, std::unordered_set<uint32_t>& visiting, int64_t& out, bool& hadError)
    {
        if (id == kInvalidNode || !m_sema.types.isSignedInt(ty)) {
            return false;
        }
        if (m_ast.kinds[id] == NodeKind::LiteralExpr && static_cast<TokenKind>(m_ast.c[id]) == TokenKind::IntLit) {
            uint64_t mag = 0;
            if (parseUnsignedMagnitude(m_strings.view(m_ast.names[id]), mag)
                && mag <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                out = static_cast<int64_t>(mag);
                return true;
            }
            return false;
        }
        if ((m_ast.kinds[id] == NodeKind::IdentExpr || m_ast.kinds[id] == NodeKind::FieldExpr)
            && m_sema.nodeTargetKinds[id] == TargetKind::Const) {
            const uint32_t targetCid = m_sema.nodeTargets[id];
            if (!visiting.insert(targetCid).second) {
                m_diags.error("E_CODEGEN_CONST_CYCLE", m_ast.spans[id], "cyclic constant initializer");
                hadError = true;
                return false;
            }
            const bool ok = evalConstSignedInt(m_ast.b[m_sema.consts[targetCid].declNode],
                                               m_sema.consts[targetCid].type, visiting, out, hadError);
            visiting.erase(targetCid);
            return ok;
        }
        if (m_ast.kinds[id] == NodeKind::UnaryExpr) {
            const auto op = static_cast<TokenKind>(m_ast.c[id]);
            const NodeId inner = m_ast.a[id];
            if (op == TokenKind::Minus) {
                if (inner != kInvalidNode && m_ast.kinds[inner] == NodeKind::LiteralExpr
                    && static_cast<TokenKind>(m_ast.c[inner]) == TokenKind::IntLit) {
                    uint64_t mag = 0;
                    if (!parseUnsignedMagnitude(m_strings.view(m_ast.names[inner]), mag)) {
                        return false;
                    }
                    if (mag == 9223372036854775808ULL) {
                        out = std::numeric_limits<int64_t>::min();
                        return true;
                    }
                    if (mag <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                        out = -static_cast<int64_t>(mag);
                        return true;
                    }
                    return false;
                }
                int64_t innerVal = 0;
                if (!evalConstSignedInt(inner, ty, visiting, innerVal, hadError)) {
                    return false;
                }
                int64_t minVal = std::numeric_limits<int64_t>::min();
                switch (m_sema.types.kindOf(ty)) {
                case TypeKind::I8:
                    minVal = -128;
                    break;
                case TypeKind::I16:
                    minVal = -32768;
                    break;
                case TypeKind::I32:
                    minVal = -2147483648LL;
                    break;
                default:
                    break;
                }
                if (innerVal <= minVal) {
                    m_diags.error("E_CODEGEN_CONST_OVERFLOW", m_ast.spans[id],
                                  "signed constant negation overflows target integer type");
                    hadError = true;
                    return false;
                }
                out = -innerVal;
                return true;
            }
        }
        return false;
    }

    std::string formatSignedConstLiteral(int64_t val, TypeId ty) const
    {
        switch (m_sema.types.kindOf(ty)) {
        case TypeKind::I8:
            return (val == -128) ? "((int8_t)INT8_MIN)" : ("((int8_t)(" + std::to_string(val) + "))");
        case TypeKind::I16:
            return (val == -32768) ? "((int16_t)INT16_MIN)" : ("((int16_t)(" + std::to_string(val) + "))");
        case TypeKind::I32:
            return (val == -2147483648LL) ? "((int32_t)INT32_MIN)" : ("((int32_t)(" + std::to_string(val) + "))");
        case TypeKind::I64:
            return (val == std::numeric_limits<int64_t>::min()) ? "((int64_t)INT64_MIN)"
                                                                : ("((int64_t)(" + std::to_string(val) + "LL))");
        case TypeKind::ISize:
            return (val == std::numeric_limits<int64_t>::min()) ? "((ptrdiff_t)PTRDIFF_MIN)"
                                                                : ("((ptrdiff_t)(" + std::to_string(val) + "LL))");
        default:
            return std::to_string(val);
        }
    }

    std::string emitNumericConstExpr(TypeId primTy, std::string_view cname) const
    {
        const TypeKind k = m_sema.types.kindOf(primTy);
        if (cname == "BITS") {
            switch (k) {
            case TypeKind::I8:
            case TypeKind::U8:
                return "((uint32_t)8u)";
            case TypeKind::I16:
            case TypeKind::U16:
                return "((uint32_t)16u)";
            case TypeKind::I32:
            case TypeKind::U32:
            case TypeKind::F32:
                return "((uint32_t)32u)";
            case TypeKind::I64:
            case TypeKind::U64:
            case TypeKind::F64:
                return "((uint32_t)64u)";
            case TypeKind::ISize:
            case TypeKind::USize:
                return "((uint32_t)(sizeof(size_t) * 8u))";
            case TypeKind::I128:
            case TypeKind::U128:
                return "((uint32_t)128u)";
            default:
                return "((uint32_t)0u)";
            }
        }
        if (k == TypeKind::F32) {
            if (cname == "MIN")
                return "((float)(-FLT_MAX))";
            if (cname == "MAX")
                return "((float)(FLT_MAX))";
            if (cname == "EPSILON")
                return "((float)(FLT_EPSILON))";
            if (cname == "INFINITY")
                return "((float)(INFINITY))";
            if (cname == "NEG_INFINITY")
                return "((float)(-(float)INFINITY))";
            if (cname == "NAN")
                return "((float)(NAN))";
        }
        if (k == TypeKind::F64) {
            if (cname == "MIN")
                return "((double)(-DBL_MAX))";
            if (cname == "MAX")
                return "((double)(DBL_MAX))";
            if (cname == "EPSILON")
                return "((double)(DBL_EPSILON))";
            if (cname == "INFINITY")
                return "((double)(INFINITY))";
            if (cname == "NEG_INFINITY")
                return "((double)(-(double)INFINITY))";
            if (cname == "NAN")
                return "((double)(NAN))";
        }
        if (cname == "MIN") {
            switch (k) {
            case TypeKind::I8:
                return "((int8_t)INT8_MIN)";
            case TypeKind::I16:
                return "((int16_t)INT16_MIN)";
            case TypeKind::I32:
                return "((int32_t)INT32_MIN)";
            case TypeKind::I64:
                return "((int64_t)INT64_MIN)";
            case TypeKind::ISize:
                return "((ptrdiff_t)PTRDIFF_MIN)";
            case TypeKind::I128:
                return "STRIA_I128_MIN";
            default:
                return "((" + cType(primTy) + ")0u)";
            }
        }
        switch (k) {
        case TypeKind::I8:
            return "((int8_t)INT8_MAX)";
        case TypeKind::I16:
            return "((int16_t)INT16_MAX)";
        case TypeKind::I32:
            return "((int32_t)INT32_MAX)";
        case TypeKind::I64:
            return "((int64_t)INT64_MAX)";
        case TypeKind::ISize:
            return "((ptrdiff_t)PTRDIFF_MAX)";
        case TypeKind::I128:
            return "STRIA_I128_MAX";
        case TypeKind::U8:
            return "((uint8_t)UINT8_MAX)";
        case TypeKind::U16:
            return "((uint16_t)UINT16_MAX)";
        case TypeKind::U32:
            return "((uint32_t)UINT32_MAX)";
        case TypeKind::U64:
            return "((uint64_t)UINT64_MAX)";
        case TypeKind::USize:
            return "((size_t)SIZE_MAX)";
        case TypeKind::U128:
            return "STRIA_U128_MAX";
        default:
            return "0";
        }
    }

    std::string emitConstExpr(NodeId id, std::unordered_set<uint32_t>& visiting)
    {
        if (id == kInvalidNode) {
            return "{0}";
        }
        const TypeId ty = m_sema.nodeTypes[id];
        if (m_ast.kinds[id] == NodeKind::LiteralExpr) {
            const auto tk = static_cast<TokenKind>(m_ast.c[id]);
            if (tk == TokenKind::StringLit) {
                std::string decoded;
                if (unquoteStringLit(m_strings.view(m_ast.names[id]), decoded)) {
                    const std::string clit = cStringLiteral(decoded);
                    if (ty == kCStrType) {
                        return clit;
                    }
                    return "{" + clit + ", " + std::to_string(decoded.size()) + "u}";
                }
                const std::string raw(m_strings.view(m_ast.names[id]));
                if (ty == kCStrType) {
                    return raw;
                }
                return "{" + raw + ", sizeof(" + raw + ") - 1u}";
            }
            return emitLiteral(id, ty);
        }
        if (m_ast.kinds[id] == NodeKind::EmbedExpr && m_sema.nodeTargetKinds[id] == TargetKind::EmbedAsset) {
            const size_t eid = static_cast<size_t>(m_sema.nodeTargets[id]);
            if (eid < m_sema.embeddedAssets.size()) {
                return "{(const char*)stria_embed_" + std::to_string(eid) + ", "
                    + std::to_string(m_sema.embeddedAssets[eid].bytes.size()) + "u}";
            }
            return "{(const char*)\"\", 0u}";
        }
        if ((m_ast.kinds[id] == NodeKind::IdentExpr || m_ast.kinds[id] == NodeKind::FieldExpr)
            && m_sema.nodeTargetKinds[id] == TargetKind::Const) {
            const uint32_t targetCid = m_sema.nodeTargets[id];
            if (m_sema.consts[targetCid].isSynthetic && m_sema.consts[targetCid].type == kStrType) {
                return "{" + cStringLiteral(m_sema.consts[targetCid].stringVal) + ", "
                    + std::to_string(m_sema.consts[targetCid].stringVal.size()) + "u}";
            }
            if (m_sema.consts[targetCid].foldedValue.kind != ConstValue::Kind::Invalid) {
                return formatFoldedConst(m_sema.consts[targetCid].foldedValue, m_sema.consts[targetCid].type);
            }
            if (!visiting.insert(targetCid).second) {
                m_diags.error("E_CODEGEN_CONST_CYCLE", m_ast.spans[id], "cyclic constant initializer");
                return "0";
            }
            const std::string val = emitConstExpr(m_ast.b[m_sema.consts[targetCid].declNode], visiting);
            visiting.erase(targetCid);
            return val;
        }
        if (m_ast.kinds[id] == NodeKind::IdentExpr && m_sema.nodeTargetKinds[id] == TargetKind::ConstParam) {
            return "((size_t)" + std::to_string(m_sema.constParamValues[m_sema.nodeTargets[id]]) + "ULL)";
        }
        if (m_ast.kinds[id] == NodeKind::FieldExpr && m_sema.nodeTargetKinds[id] == TargetKind::NumericConst) {
            return emitNumericConstExpr(static_cast<TypeId>(m_sema.nodeTargets[id]), m_strings.view(m_ast.names[id]));
        }
        if (m_ast.kinds[id] == NodeKind::CallExpr) {
            const TargetKind tk = m_sema.nodeTargetKinds[id];
            const uint32_t target = m_sema.nodeTargets[id];
            if (tk == TargetKind::BuiltinSizeOf) {
                return "((size_t)sizeof(" + cType(static_cast<TypeId>(target)) + "))";
            }
            if (tk == TargetKind::BuiltinAlignOf) {
                return "((size_t)_Alignof(" + cType(static_cast<TypeId>(target)) + "))";
            }
            if (tk == TargetKind::BuiltinOffsetOf) {
                return "((size_t)" + std::to_string(m_sema.constBuiltinValues[target]) + "ULL)";
            }
            if (tk == TargetKind::BuiltinAbiHash) {
                return "((uint64_t)" + std::to_string(m_sema.constBuiltinValues[target]) + "ULL)";
            }
            if ((tk == TargetKind::BuiltinCastFrom || tk == TargetKind::BuiltinCastTrunc) && m_ast.b[id] == 1) {
                const std::string inner = emitConstExpr(m_ast.a[listItem(m_ast.a[id], 0)], visiting);
                if (m_sema.types.isBitUInt(ty)) {
                    const uint64_t mask = (1ULL << m_sema.types.bitUIntBits(ty)) - 1ULL;
                    return "((" + cType(ty) + ")(((uint64_t)(" + inner + ")) & " + std::to_string(mask) + "ULL))";
                }
                return "((" + cType(ty) + ")(" + inner + "))";
            }
        }
        if (m_ast.kinds[id] == NodeKind::BinaryExpr) {
            const auto op = static_cast<TokenKind>(m_ast.c[id]);
            const std::string lv = emitConstExpr(m_ast.a[id], visiting);
            const std::string rv = emitConstExpr(m_ast.b[id], visiting);
            const char* cop = nullptr;
            switch (op) {
            case TokenKind::Plus:
            case TokenKind::PlusPercent:
                cop = "+";
                break;
            case TokenKind::Minus:
            case TokenKind::MinusPercent:
                cop = "-";
                break;
            case TokenKind::Star:
            case TokenKind::StarPercent:
                cop = "*";
                break;
            case TokenKind::Slash:
                cop = "/";
                break;
            case TokenKind::Percent:
                cop = "%";
                break;
            case TokenKind::Amp:
                cop = "&";
                break;
            case TokenKind::Pipe:
                cop = "|";
                break;
            case TokenKind::Caret:
                cop = "^";
                break;
            case TokenKind::Shl:
                cop = "<<";
                break;
            case TokenKind::Shr:
                cop = ">>";
                break;
            case TokenKind::EqEq:
                cop = "==";
                break;
            case TokenKind::BangEq:
                cop = "!=";
                break;
            case TokenKind::Lt:
                cop = "<";
                break;
            case TokenKind::LtEq:
                cop = "<=";
                break;
            case TokenKind::Gt:
                cop = ">";
                break;
            case TokenKind::GtEq:
                cop = ">=";
                break;
            case TokenKind::KwAnd:
                cop = "&&";
                break;
            case TokenKind::KwOr:
                cop = "||";
                break;
            default:
                break;
            }
            if (cop != nullptr) {
                if (m_sema.types.isInt(ty)) {
                    return "((" + cType(ty) + ")(" + lv + " " + cop + " " + rv + "))";
                }
                return "(" + lv + " " + cop + " " + rv + ")";
            }
        }
        if (m_ast.kinds[id] == NodeKind::IfExpr) {
            const std::string cv = emitConstExpr(m_ast.a[id], visiting);
            const std::string tv = emitConstExpr(m_ast.b[id], visiting);
            const std::string ev = emitConstExpr(m_ast.c[id], visiting);
            return "(" + cv + " ? " + tv + " : " + ev + ")";
        }
        if (m_ast.kinds[id] == NodeKind::Block && m_ast.b[id] == 1) {
            const NodeId st = listItem(m_ast.a[id], 0);
            if (st != kInvalidNode && m_ast.kinds[st] == NodeKind::ExprStmt) {
                return emitConstExpr(m_ast.a[st], visiting);
            }
        }
        if (m_ast.kinds[id] == NodeKind::UnaryExpr) {
            const auto op = static_cast<TokenKind>(m_ast.c[id]);
            const NodeId inner = m_ast.a[id];
            if (op == TokenKind::Minus) {
                if (m_sema.types.isSignedInt(ty)) {
                    std::unordered_set<uint32_t> evalVisiting = visiting;
                    int64_t folded = 0;
                    bool hadError = false;
                    if (evalConstSignedInt(id, ty, evalVisiting, folded, hadError)) {
                        return formatSignedConstLiteral(folded, ty);
                    }
                    if (hadError) {
                        return "0";
                    }
                }
                return "(-" + emitConstExpr(inner, visiting) + ")";
            }
            if (op == TokenKind::Bang) {
                return "(!" + emitConstExpr(inner, visiting) + ")";
            }
            if (op == TokenKind::Tilde) {
                if (m_sema.types.kindOf(ty) == TypeKind::Enum && m_sema.types.enumInfo(ty).isBitflags) {
                    return "((" + cType(ty) + ")(~((uint64_t)(" + emitConstExpr(inner, visiting) + "))))";
                }
                return "((" + cType(ty) + ")(~" + emitConstExpr(inner, visiting) + "))";
            }
        }
        m_diags.error("E_CODEGEN_UNSUPPORTED_CONST", m_ast.spans[id],
                      "constant initializer must be a literal, unary expression, or constant reference");
        return "0";
    }

    static bool isGpuOnlyShader(const KernelInfo& ki)
    {
        if (ki.stage != ShaderStage::Compute || ki.usesWorkgroupOrSync) {
            return true;
        }
        for (const auto& b : ki.bindings) {
            if (b.kind == KernelParamBinding::Kind::UniformBuffer || b.kind == KernelParamBinding::Kind::Sampler2D
                || b.kind == KernelParamBinding::Kind::Sampler2DArray
                || b.kind == KernelParamBinding::Kind::StorageImage2D || b.kind == KernelParamBinding::Kind::Texture2D
                || b.kind == KernelParamBinding::Kind::Sampler || b.kind == KernelParamBinding::Kind::Sampler3D
                || b.kind == KernelParamBinding::Kind::SamplerCube
                || b.kind == KernelParamBinding::Kind::Sampler2DShadow
                || b.kind == KernelParamBinding::Kind::BuiltInInput) {
                return true;
            }
        }
        return false;
    }

    void emitKernelSpirvData()
    {
        m_kernelSpirvWordCounts.assign(m_sema.kernels.size(), 0U);
        if (m_sema.kernels.empty()) {
            return;
        }
        std::unordered_map<uint32_t, uint32_t> fnIdxToRvsdg;
        for (uint32_t ri = 0; ri < m_rvsdg.functions.size(); ++ri) {
            fnIdxToRvsdg[m_rvsdg.functions[ri].fnIdx] = ri;
        }
        for (uint32_t ki = 0; ki < m_sema.kernels.size(); ++ki) {
            const auto& kinfo = m_sema.kernels[ki];
            const auto it = fnIdxToRvsdg.find(kinfo.fnIdx);
            if (it == fnIdxToRvsdg.end()) {
                m_diags.error("E_EMIT_SPIRV", m_ast.spans[m_sema.fns[kinfo.fnIdx].declNode],
                              "failed to locate lowered RVSDG for shader");
                continue;
            }
            const SpirvEmitResult sr = emitKernelSpirv(m_rvsdg, it->second, m_sema, m_strings);
            if (!sr.ok || sr.words.empty()) {
                m_diags.error("E_EMIT_SPIRV", m_ast.spans[m_sema.fns[kinfo.fnIdx].declNode],
                              sr.error.empty() ? "failed to emit SPIR-V binary for shader" : sr.error);
                continue;
            }
            m_kernelSpirvWordCounts[ki] = static_cast<uint32_t>(sr.words.size());
            m_out << "STRIA_MAYBE_UNUSED static const uint32_t stria_kernel_spirv_" << ki << "[" << sr.words.size()
                  << "] = {\n";
            for (size_t i = 0; i < sr.words.size(); ++i) {
                if ((i % 8U) == 0U) {
                    m_out << "    ";
                }
                char hexBuf[16];
                std::snprintf(hexBuf, sizeof(hexBuf), "0x%08xu", sr.words[i]);
                m_out << hexBuf;
                if (i + 1U < sr.words.size()) {
                    m_out << ',';
                }
                if ((i % 8U) == 7U || i + 1U == sr.words.size()) {
                    m_out << '\n';
                } else {
                    m_out << ' ';
                }
            }
            m_out << "};\n\n";
        }
    }

    bool scanInlineHintNode(NodeId id, uint32_t selfFnIdx, uint32_t& budget) const
    {
        if (id == kInvalidNode || id >= m_ast.kinds.size()) {
            return true;
        }
        if (budget == 0U) {
            return false;
        }
        --budget;
        switch (m_ast.kinds[id]) {
        case NodeKind::LiteralExpr:
        case NodeKind::EmbedExpr:
        case NodeKind::IdentExpr:
        case NodeKind::DotVariantExpr:
        case NodeKind::ContinueStmt:
            return true;
        case NodeKind::ForStmt:
        case NodeKind::LoopExpr:
        case NodeKind::ScopeStmt:
        case NodeKind::WeakStmt:
        case NodeKind::RaceExpr:
        case NodeKind::DeferStmt:
        case NodeKind::ErrDeferStmt:
        case NodeKind::WithStmt:
        case NodeKind::LambdaExpr:
        case NodeKind::TrustExpr:
            return false;
        case NodeKind::Block: {
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            for (uint32_t i = 0; i < c; ++i) {
                if (!scanInlineHintNode(listItem(s, i), selfFnIdx, budget)) {
                    return false;
                }
            }
            return scanInlineHintNode(m_ast.c[id], selfFnIdx, budget);
        }
        case NodeKind::LetStmt:
            return scanInlineHintNode(m_ast.c[id], selfFnIdx, budget);
        case NodeKind::VarStmt:
            return scanInlineHintNode(m_ast.b[id], selfFnIdx, budget);
        case NodeKind::AssignStmt:
            return scanInlineHintNode(m_ast.a[id], selfFnIdx, budget)
                && scanInlineHintNode(m_ast.b[id], selfFnIdx, budget);
        case NodeKind::ReturnStmt:
        case NodeKind::BreakStmt:
        case NodeKind::ExprStmt:
        case NodeKind::UnaryExpr:
        case NodeKind::MoveExpr:
        case NodeKind::FieldExpr:
        case NodeKind::TupleIndexExpr:
        case NodeKind::TryExpr:
        case NodeKind::FailExpr:
            return scanInlineHintNode(m_ast.a[id], selfFnIdx, budget);
        case NodeKind::BinaryExpr:
        case NodeKind::CoalesceExpr:
        case NodeKind::RangeExpr:
        case NodeKind::IndexExpr:
        case NodeKind::CatchExpr:
            return scanInlineHintNode(m_ast.a[id], selfFnIdx, budget)
                && scanInlineHintNode(m_ast.b[id], selfFnIdx, budget);
        case NodeKind::GenericApplyExpr:
            return scanInlineHintNode(m_ast.c[id], selfFnIdx, budget);
        case NodeKind::IfExpr:
            return scanInlineHintNode(m_ast.a[id], selfFnIdx, budget)
                && scanInlineHintNode(m_ast.b[id], selfFnIdx, budget)
                && scanInlineHintNode(m_ast.c[id], selfFnIdx, budget);
        case NodeKind::MatchExpr: {
            if (!scanInlineHintNode(m_ast.c[id], selfFnIdx, budget)) {
                return false;
            }
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                const NodeId arm = listItem(m_ast.a[id], i);
                if (arm == kInvalidNode) {
                    continue;
                }
                if (!scanInlineHintNode(m_ast.b[arm], selfFnIdx, budget)
                    || !scanInlineHintNode(m_ast.c[arm], selfFnIdx, budget)) {
                    return false;
                }
            }
            return true;
        }
        case NodeKind::TupleExpr:
        case NodeKind::ArrayExpr:
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                if (!scanInlineHintNode(listItem(m_ast.a[id], i), selfFnIdx, budget)) {
                    return false;
                }
            }
            return true;
        case NodeKind::StructLitExpr:
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                const NodeId fi = listItem(m_ast.a[id], i);
                if (fi != kInvalidNode && !scanInlineHintNode(m_ast.a[fi], selfFnIdx, budget)) {
                    return false;
                }
            }
            return true;
        case NodeKind::CallExpr: {
            if (m_sema.nodeTargetKinds[id] == TargetKind::Fn && m_sema.nodeTargets[id] == selfFnIdx) {
                return false;
            }
            if (!scanInlineHintNode(m_ast.c[id], selfFnIdx, budget)) {
                return false;
            }
            for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                const NodeId arg = listItem(m_ast.a[id], i);
                if (arg != kInvalidNode && !scanInlineHintNode(m_ast.a[arg], selfFnIdx, budget)) {
                    return false;
                }
            }
            return true;
        }
        default:
            return false;
        }
    }

    bool fnCallsCaptureBacktrace(uint32_t fnIdx) const
    {
        return std::ranges::contains(m_sema.captureBacktraceFns, fnIdx);
    }

    bool shouldEmitInlineHint(uint32_t fnIdx) const
    {
        const auto& fn = m_sema.fns[fnIdx];
        if (!fn.hasBody || fn.isExternC || fn.isCppBridge || fn.isOverlayWrapper || fn.isKernel || fn.isTailCall
            || fnCallsCaptureBacktrace(fnIdx) || fn.declNode == kInvalidNode || fn.declNode >= m_ast.d.size()) {
            return false;
        }
        if (m_strings.view(fn.name) == "main") {
            return false;
        }
        const NodeId body = m_ast.d[fn.declNode];
        if (body == kInvalidNode) {
            return false;
        }
        uint32_t budget = 128U;
        return scanInlineHintNode(body, fnIdx, budget);
    }

    void emitFnSignature(uint32_t fnIdx, std::ostringstream& dst, bool isProto)
    {
        const auto& fn = m_sema.fns[fnIdx];
        const bool isExactKernel = fn.isKernel && fn.kernelIdx < m_sema.kernels.size()
            && m_sema.kernels[fn.kernelIdx].fpMode == KernelFpMode::Exact;
        if (m_opts.libraryMode && !m_splitMode) {
            if (shouldEmitInlineHint(fnIdx)) {
                dst << "STRIA_MAYBE_UNUSED static inline ";
            } else {
                dst << "STRIA_MAYBE_UNUSED static ";
            }
        } else if (isProto) {
            dst << "extern ";
        }
        if (isExactKernel || fnCallsCaptureBacktrace(fnIdx)) {
            dst << "STRIA_NOINLINE ";
        }
        dst << cFnReturnType(fn.returnType, fn.errorType) << " " << fnCName(fnIdx) << "(";
        bool wroteAny = false;
        for (size_t i = 0; i < fn.params.size(); ++i) {
            if (wroteAny) {
                dst << ", ";
            }
            const auto& p = fn.params[i];
            emitParamCType(p.type, p.mode, dst, /*allowRestrict=*/true);
            if (m_splitMode && isProto) {
                dst << " _p" << i;
            } else {
                dst << ' ' << localCName(p.localId);
            }
            wroteAny = true;
        }
        for (CapId cid : fn.needsCaps) {
            if (!capHasHandler(cid)) {
                continue;
            }
            if (wroteAny) {
                dst << ", ";
            }
            dst << capPtrCType(cid) << " _cap_" << cid;
            wroteAny = true;
        }
        if (!wroteAny) {
            dst << "void";
        }
        dst << ')';
    }

    void emitLambdaSignature(const LambdaInfo& lam, std::ostringstream& dst, bool isProto = false)
    {
        if (m_splitMode) {
            if (isProto) {
                dst << "extern ";
            }
        } else {
            dst << "STRIA_MAYBE_UNUSED static ";
        }
        dst << cFnReturnType(lam.returnType, lam.errorType) << " stria_lam_" << lam.id << "(void* _raw_env";
        for (size_t i = 0; i < lam.params.size(); ++i) {
            const auto& p = lam.params[i];
            dst << ", ";
            emitParamCType(p.type, p.mode, dst, /*allowRestrict=*/true);
            if (m_splitMode && isProto) {
                dst << " _p" << i;
            } else {
                dst << ' ' << localCName(p.localId);
            }
        }
        for (CapId cid : lam.needsCaps) {
            if (capHasHandler(cid)) {
                dst << ", " << capPtrCType(cid) << " _cap_" << cid;
            }
        }
        dst << ')';
    }

    void emitFnPrototypes()
    {
        std::unordered_set<std::string> emittedExterns;
        for (uint32_t fnIdx = 0; fnIdx < m_sema.fns.size(); ++fnIdx) {
            const auto& fn = m_sema.fns[fnIdx];
            if (fn.isExternC) {
                if (fn.isFromHeader) {
                    continue;
                }
                if (!emittedExterns.insert(fn.externSymbol).second) {
                    continue;
                }
                const bool skipWin32ErrnoProto = (fn.externSymbol == "_errno");
                if (skipWin32ErrnoProto) {
                    m_out << "#if !defined(_WIN32)\n";
                }
                m_out << "extern " << cFnReturnType(fn.returnType) << " " << fn.externSymbol << "(";
                if (fn.params.empty()) {
                    m_out << "void";
                } else {
                    const bool hasVariadic = fn.externVariadicAfter > 0 && fn.externVariadicAfter < fn.params.size();
                    const size_t fixedCount =
                        hasVariadic ? static_cast<size_t>(fn.externVariadicAfter) : fn.params.size();
                    for (size_t i = 0; i < fixedCount; ++i) {
                        if (i > 0) {
                            m_out << ", ";
                        }
                        m_out << cType(fn.params[i].type);
                        if (passParamByPtr(fn.params[i].type, fn.params[i].mode)) {
                            m_out << '*';
                        }
                    }
                    if (hasVariadic) {
                        m_out << ", ...";
                    }
                }
                m_out << ");\n";
                if (skipWin32ErrnoProto) {
                    m_out << "#endif\n";
                }
                continue;
            }
            if (fn.isCppBridge) {
                const auto& bf = m_sema.cppBridgeFns[fn.cppBridgeIdx];
                m_out << "extern bool " << bf.bridgeSymbol << "(";
                bool wrote = false;
                auto comma = [&]() {
                    if (wrote) {
                        m_out << ", ";
                    }
                    wrote = true;
                };
                if (bf.isMethod && !bf.isStaticMethod) {
                    comma();
                    m_out << "void* _self";
                }
                for (size_t i = 0; i < bf.paramTypes.size(); ++i) {
                    const TypeId pty = bf.paramTypes[i];
                    const bool pIsOpaque =
                        (m_sema.types.kindOf(pty) == TypeKind::Struct
                         && (m_sema.types.structInfo(pty).isCppOpaque || m_sema.types.structInfo(pty).isOpaque));
                    const bool pIsMutRef =
                        (i < bf.paramIsRef.size() && bf.paramIsRef[i] && !bf.paramIsConstRef[i] && !pIsOpaque);
                    if (bf.paramIsStringView[i]) {
                        comma();
                        m_out << "const uint8_t* _p" << i << "_data";
                        comma();
                        m_out << "size_t _p" << i << "_len";
                    } else if (bf.paramIsSpan[i]) {
                        const auto& vs = m_sema.types.viewSliceInfo(pty);
                        comma();
                        m_out << (vs.isMut ? "" : "const ") << cType(vs.elem) << "* _p" << i << "_data";
                        comma();
                        m_out << "size_t _p" << i << "_len";
                    } else if (pIsOpaque) {
                        comma();
                        m_out << "void* _p" << i;
                    } else if (pIsMutRef) {
                        comma();
                        m_out << cType(pty) << "* _p" << i;
                    } else {
                        comma();
                        m_out << cType(pty) << " _p" << i;
                    }
                }
                const bool hasRetOut = (bf.returnType != kUnitType && bf.returnType != kErrorType);
                if (hasRetOut) {
                    comma();
                    if (m_sema.types.kindOf(bf.returnType) == TypeKind::Struct
                        && m_sema.types.structInfo(bf.returnType).isCppOpaque) {
                        m_out << "void** _ret_out";
                    } else {
                        m_out << cType(bf.returnType) << "* _ret_out";
                    }
                }
                comma();
                m_out << cType(bf.cppErrorType) << "* _err_out);\n";
            }
            if (!fn.hasBody) {
                continue;
            }
            if (fn.isKernel && fn.kernelIdx < m_sema.kernels.size() && isGpuOnlyShader(m_sema.kernels[fn.kernelIdx])) {
                continue;
            }
            emitFnSignature(fnIdx, m_out, /*isProto=*/true);
            m_out << ";\n";
        }
        for (const auto& lam : m_sema.lambdas) {
            emitLambdaSignature(lam, m_out, /*isProto=*/true);
            m_out << ";\n";
        }
        for (uint32_t fnIdx : m_sema.coercedFnValues) {
            const auto& fn = m_sema.fns[fnIdx];
            const std::string retCty = cFnReturnType(fn.returnType, fn.errorType);
            m_out << "STRIA_MAYBE_UNUSED static " << retCty << " stria_fnwrap_" << fnIdx << "(void* _env";
            for (size_t i = 0; i < fn.params.size(); ++i) {
                m_out << ", ";
                emitParamCType(fn.params[i].type, fn.params[i].mode, m_out,
                               /*allowRestrict=*/!fn.isExternC && !fn.isCppBridge);
                m_out << " _p" << i;
            }
            for (CapId cid : fn.needsCaps) {
                if (capHasHandler(cid)) {
                    m_out << ", " << capPtrCType(cid) << " _cap_" << cid;
                }
            }
            m_out << ") {\n    (void)_env;\n";
            if (fn.isExternC) {
                for (CapId cid : fn.needsCaps) {
                    if (capHasHandler(cid)) {
                        m_out << "    (void)_cap_" << cid << ";\n";
                    }
                }
            }
            m_out << "    ";
            if (retCty != "void") {
                m_out << "return ";
            }
            m_out << fnCName(fnIdx) << "(";
            bool wrote = false;
            for (size_t i = 0; i < fn.params.size(); ++i) {
                if (wrote) {
                    m_out << ", ";
                }
                m_out << "_p" << i;
                wrote = true;
            }
            if (!fn.isExternC) {
                for (CapId cid : fn.needsCaps) {
                    if (capHasHandler(cid)) {
                        if (wrote) {
                            m_out << ", ";
                        }
                        m_out << "_cap_" << cid;
                        wrote = true;
                    }
                }
            }
            m_out << ");\n}\n";
        }
        if (!m_sema.fns.empty() || !m_sema.lambdas.empty() || !m_sema.coercedFnValues.empty()) {
            m_out << '\n';
        }
    }

    void emitWithAllocTrampolines()
    {
        for (size_t i = 0; i < m_sema.withAllocBinds.size(); ++i) {
            const auto& bind = m_sema.withAllocBinds[i];
            if (bind.allocatorType == kErrorType || bind.allocFnIdx >= m_sema.fns.size()
                || bind.reallocFnIdx >= m_sema.fns.size() || bind.freeFnIdx >= m_sema.fns.size()) {
                continue;
            }
            const std::string allocCty = cType(bind.allocatorType);
            const std::string blkCty = cType(bind.blockType);
            const std::string allocResCty =
                cFnReturnType(m_sema.fns[bind.allocFnIdx].returnType, m_sema.fns[bind.allocFnIdx].errorType);
            const std::string reallocResCty =
                cFnReturnType(m_sema.fns[bind.reallocFnIdx].returnType, m_sema.fns[bind.reallocFnIdx].errorType);
            const std::string freeResCty =
                cFnReturnType(m_sema.fns[bind.freeFnIdx].returnType, m_sema.fns[bind.freeFnIdx].errorType);
            const std::string allocFn = fnCName(bind.allocFnIdx);
            const std::string reallocFn = fnCName(bind.reallocFnIdx);
            const std::string freeFn = fnCName(bind.freeFnIdx);

            m_out << "STRIA_MAYBE_UNUSED static void* stria_alloc_tramp_alloc_" << i
                  << "(void* ctx, size_t size, size_t align) {\n"
                  << "    stria_alloc_hook _saved = stria_tls_alloc_hook;\n"
                  << "    size_t _saved_trace = stria_tls_trace_len;\n"
                  << "    stria_tls_alloc_hook = (stria_alloc_hook){ NULL, NULL, NULL, NULL };\n"
                  << "    " << allocResCty << " _r = " << allocFn << "((" << allocCty << "*)ctx, size, align);\n"
                  << "    stria_tls_alloc_hook = _saved;\n"
                  << "    if (_r.is_err) { stria_tls_trace_len = _saved_trace; return NULL; }\n"
                  << "    return (void*)(uintptr_t)_r.u.ok.f_ptr;\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static void* stria_alloc_tramp_realloc_" << i
                  << "(void* ctx, void* ptr, size_t old_size, size_t new_size, size_t align) {\n"
                  << "    stria_alloc_hook _saved = stria_tls_alloc_hook;\n"
                  << "    size_t _saved_trace = stria_tls_trace_len;\n"
                  << "    stria_tls_alloc_hook = (stria_alloc_hook){ NULL, NULL, NULL, NULL };\n"
                  << "    " << blkCty << " _blk = { (size_t)(uintptr_t)ptr, old_size, align };\n"
                  << "    " << reallocResCty << " _r = " << reallocFn << "((" << allocCty
                  << "*)ctx, _blk, new_size, align);\n"
                  << "    stria_tls_alloc_hook = _saved;\n"
                  << "    if (_r.is_err) { stria_tls_trace_len = _saved_trace; return NULL; }\n"
                  << "    return (void*)(uintptr_t)_r.u.ok.f_ptr;\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static void stria_alloc_tramp_free_" << i
                  << "(void* ctx, void* ptr, size_t size, size_t align) {\n"
                  << "    stria_alloc_hook _saved = stria_tls_alloc_hook;\n"
                  << "    size_t _saved_trace = stria_tls_trace_len;\n"
                  << "    stria_tls_alloc_hook = (stria_alloc_hook){ NULL, NULL, NULL, NULL };\n"
                  << "    " << blkCty << " _blk = { (size_t)(uintptr_t)ptr, size, align };\n"
                  << "    " << freeResCty << " _r = " << freeFn << "((" << allocCty << "*)ctx, _blk);\n"
                  << "    stria_tls_alloc_hook = _saved;\n"
                  << "    if (_r.is_err) { stria_tls_trace_len = _saved_trace; }\n"
                  << "}\n\n";
        }
    }

    void emitConcurrencyHelpers()
    {
        if (needTasksPool()) {
            for (TypeId tid : m_sema.types.allTaskTypes()) {
                const auto& ti = m_sema.types.taskInfo(tid);
                const std::string retCty = cFnReturnType(ti.ret, ti.err);
                const bool hasResult = (retCty != "void");
                m_out << "struct stria_task_node_" << tid << " {\n"
                      << "    stria_scope_node base;\n"
                      << "    void (*run)(stria_task_node_" << tid << "*);\n"
                      << "    void* ctx;\n"
                      << "    void (*ctx_drop)(void*);\n";
                if (hasResult) {
                    m_out << "    " << retCty << " result;\n";
                }
                m_out << "};\n"
                      << "STRIA_MAYBE_UNUSED static void stria_task_trampoline_" << tid
                      << "(stria_scope_node* _base) {\n"
                      << "    stria_task_node_" << tid << "* _n = (stria_task_node_" << tid << "*)_base;\n"
                      << "    _n->run(_n);\n"
                      << "}\n"
                      << "STRIA_MAYBE_UNUSED static void stria_task_cleanup_" << tid
                      << "(stria_scope_node* _base, bool _drop_res) {\n"
                      << "    stria_task_node_" << tid << "* _n = (stria_task_node_" << tid << "*)_base;\n"
                      << "    (void)_drop_res;\n"
                      << "    if (_n->ctx) {\n"
                      << "        if (_n->ctx_drop) { _n->ctx_drop(_n->ctx); }\n"
                      << "        free(_n->ctx);\n"
                      << "        _n->ctx = NULL;\n"
                      << "    }\n";
                if (ti.err != kErrorType) {
                    const bool dropOk = m_sema.types.needsDrop(ti.ret);
                    const bool dropErr = m_sema.types.needsDrop(ti.err);
                    if (dropOk || dropErr) {
                        m_out << "    if (_drop_res) {\n"
                              << "        if (_n->result.is_err) {\n";
                        if (dropErr) {
                            m_out << "            " << dropFnName(ti.err) << "(&_n->result.u.err);\n";
                        }
                        m_out << "        } else {\n";
                        if (dropOk) {
                            m_out << "            " << dropFnName(ti.ret) << "(&_n->result.u.ok);\n";
                        }
                        m_out << "        }\n"
                              << "    }\n";
                    }
                } else if (hasResult && m_sema.types.needsDrop(ti.ret)) {
                    m_out << "    if (_drop_res) { " << dropFnName(ti.ret) << "(&_n->result); }\n";
                }
                m_out << "}\n"
                      << "STRIA_MAYBE_UNUSED static inline " << retCty << " stria_task_join_" << tid << "("
                      << cType(tid) << " _t) {\n"
                      << "    stria_task_node_" << tid << "* _n = _t.node;\n"
                      << "    if (!_n) { stria_trap(\"join on null task\"); }\n"
                      << "    if (!_n->base.joined) {\n"
                      << "        stria_pool_wait_node(&_n->base);\n"
                      << "        _n->base.joined = true;\n"
                      << "    }\n";
                if (hasResult) {
                    m_out << "    " << retCty << " _out = _n->result;\n"
                          << "    memset(&_n->result, 0, sizeof(_n->result));\n"
                          << "    return _out;\n";
                }
                m_out << "}\n\n";
            }

            for (size_t spawnIdx = 0; spawnIdx < m_sema.scopeSpawns.size(); ++spawnIdx) {
                const auto& sp = m_sema.scopeSpawns[spawnIdx];
                const auto& ti = m_sema.types.taskInfo(sp.taskType);
                const auto& fti = m_sema.types.fnTypeInfo(sp.fnType);
                const std::string retCty = cFnReturnType(ti.ret, ti.err);
                const bool hasResult = (retCty != "void");
                const bool isDirect = (sp.directLambdaId != std::numeric_limits<uint32_t>::max());

                m_out << "typedef struct stria_spawn_ctx_" << spawnIdx << " {\n";
                if (isDirect) {
                    m_out << "    stria_env_" << sp.directLambdaId << " env;\n";
                } else {
                    m_out << "    " << cType(sp.fnType) << " fn;\n";
                }
                for (CapId cid : fti.needsCaps) {
                    if (capHasHandler(cid)) {
                        m_out << "    " << capPtrCType(cid) << " cap_" << cid << ";\n";
                    }
                }
                m_out << "} stria_spawn_ctx_" << spawnIdx << ";\n";

                if (isDirect && lambdaHasDropMove(m_sema.lambdas[sp.directLambdaId])) {
                    m_out << "STRIA_MAYBE_UNUSED static void stria_spawn_ctx_drop_" << spawnIdx << "(void* _p) {\n"
                          << "    stria_spawn_ctx_" << spawnIdx << "* _c = (stria_spawn_ctx_" << spawnIdx << "*)_p;\n"
                          << "    stria_env_drop_" << sp.directLambdaId << "(&_c->env);\n"
                          << "}\n";
                }

                m_out << "STRIA_MAYBE_UNUSED static void stria_spawn_run_" << spawnIdx << "(stria_task_node_"
                      << sp.taskType << "* _n) {\n"
                      << "    stria_spawn_ctx_" << spawnIdx << "* _c = (stria_spawn_ctx_" << spawnIdx << "*)_n->ctx;\n"
                      << "    (void)_c;\n"
                      << "    ";
                if (hasResult) {
                    m_out << "_n->result = ";
                }
                if (isDirect) {
                    m_out << "stria_lam_" << sp.directLambdaId << "(&_c->env";
                } else {
                    m_out << "_c->fn.call(_c->fn.env";
                }
                for (CapId cid : fti.needsCaps) {
                    if (capHasHandler(cid)) {
                        m_out << ", _c->cap_" << cid;
                    }
                }
                m_out << ");\n}\n\n";
            }
        }

        // Thread.spawn / JoinHandle helpers.
        if (!m_sema.types.allJoinHandleTypes().empty() || !m_sema.threadSpawns.empty()) {
            m_out << "#if !defined(__wasi__)\n"
                  << "STRIA_MAYBE_UNUSED static int stria_pthread_create_with_stack(pthread_t* th, void* "
                     "(*start_fn)(void*), void* arg, size_t stack_bytes) {\n"
                  << "    if (stack_bytes == 0u) {\n"
                  << "        return pthread_create(th, NULL, start_fn, arg);\n"
                  << "    }\n"
                  << "    if (stack_bytes > (size_t)0x7FFF0000u) {\n"
                  << "        return -1;\n"
                  << "    }\n"
                  << "    pthread_attr_t attr;\n"
                  << "    if (pthread_attr_init(&attr) != 0) {\n"
                  << "        return -1;\n"
                  << "    }\n"
                  << "#if defined(_SC_THREAD_STACK_MIN) && !defined(_WIN32)\n"
                  << "    {\n"
                  << "        long sc_min = sysconf(_SC_THREAD_STACK_MIN);\n"
                  << "        if (sc_min > 0L && stack_bytes < (size_t)sc_min) {\n"
                  << "            stack_bytes = (size_t)sc_min;\n"
                  << "        }\n"
                  << "    }\n"
                  << "#endif\n"
                  << "#ifdef PTHREAD_STACK_MIN\n"
                  << "    {\n"
                  << "        long min_stack = (long)PTHREAD_STACK_MIN;\n"
                  << "        if (min_stack > 0L && stack_bytes < (size_t)min_stack) {\n"
                  << "            stack_bytes = (size_t)min_stack;\n"
                  << "        }\n"
                  << "    }\n"
                  << "#endif\n"
                  << "    size_t page_sz = 4096u;\n"
                  << "#if !defined(_WIN32) && defined(_SC_PAGESIZE)\n"
                  << "    {\n"
                  << "        long ps = sysconf(_SC_PAGESIZE);\n"
                  << "        if (ps > 0L) {\n"
                  << "            page_sz = (size_t)ps;\n"
                  << "        }\n"
                  << "    }\n"
                  << "#endif\n"
                  << "    if (page_sz > 1u) {\n"
                  << "        size_t rem = stack_bytes % page_sz;\n"
                  << "        if (rem != 0u) {\n"
                  << "            size_t add = page_sz - rem;\n"
                  << "            if (stack_bytes > SIZE_MAX - add) {\n"
                  << "                pthread_attr_destroy(&attr);\n"
                  << "                return -1;\n"
                  << "            }\n"
                  << "            stack_bytes += add;\n"
                  << "        }\n"
                  << "    }\n"
                  << "    int rc = pthread_attr_setstacksize(&attr, stack_bytes);\n"
                  << "    if (rc == 0) {\n"
                  << "        rc = pthread_create(th, &attr, start_fn, arg);\n"
                  << "    }\n"
                  << "    pthread_attr_destroy(&attr);\n"
                  << "    return rc;\n"
                  << "}\n"
                  << "#endif\n\n";
        }
        for (TypeId tid : m_sema.types.allJoinHandleTypes()) {
            const auto& jh = m_sema.types.joinHandleInfo(tid);
            const std::string retCty = cFnReturnType(jh.ret, jh.err);
            const bool hasResult = (retCty != "void");
            m_out << "struct stria_thread_node_" << tid << " {\n"
                  << "    pthread_t thread;\n"
                  << "    _Atomic(uint8_t) finished;\n"
                  << "    void (*run)(stria_thread_node_" << tid << "*);\n"
                  << "    void* ctx;\n"
                  << "    void (*ctx_drop)(void*);\n";
            if (hasResult) {
                m_out << "    " << retCty << " result;\n";
            }
            m_out << "};\n"
                  << "STRIA_MAYBE_UNUSED static void* stria_thread_trampoline_" << tid << "(void* _arg) {\n"
                  << "    stria_thread_node_" << tid << "* _n = (stria_thread_node_" << tid << "*)_arg;\n"
                  << "    _n->run(_n);\n"
                  << "    atomic_store_explicit(&_n->finished, (uint8_t)1u, memory_order_release);\n"
                  << "    return NULL;\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static void stria_thread_drop_node_" << tid << "(stria_thread_node_" << tid
                  << "* _n) {\n"
                  << "    if (!_n) return;\n"
                  << "    pthread_join(_n->thread, NULL);\n"
                  << "    if (_n->ctx) {\n"
                  << "        if (_n->ctx_drop) { _n->ctx_drop(_n->ctx); }\n"
                  << "        free(_n->ctx);\n"
                  << "        _n->ctx = NULL;\n"
                  << "    }\n";
            if (jh.err != kErrorType) {
                const bool dropOk = m_sema.types.needsDrop(jh.ret);
                const bool dropErr = m_sema.types.needsDrop(jh.err);
                if (dropOk || dropErr) {
                    m_out << "    if (_n->result.is_err) {\n";
                    if (dropErr) {
                        m_out << "        " << dropFnName(jh.err) << "(&_n->result.u.err);\n";
                    }
                    m_out << "    } else {\n";
                    if (dropOk) {
                        m_out << "        " << dropFnName(jh.ret) << "(&_n->result.u.ok);\n";
                    }
                    m_out << "    }\n";
                }
            } else if (hasResult && m_sema.types.needsDrop(jh.ret)) {
                m_out << "    " << dropFnName(jh.ret) << "(&_n->result);\n";
            }
            m_out << "    free(_n);\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline " << retCty << " stria_thread_join_" << tid << "(" << cType(tid)
                  << " _h) {\n"
                  << "    stria_thread_node_" << tid << "* _n = _h.node;\n"
                  << "    if (!_n) { stria_trap(\"join on null JoinHandle\"); }\n"
                  << "    pthread_join(_n->thread, NULL);\n"
                  << "    if (_n->ctx) {\n"
                  << "        if (_n->ctx_drop) { _n->ctx_drop(_n->ctx); }\n"
                  << "        free(_n->ctx);\n"
                  << "        _n->ctx = NULL;\n"
                  << "    }\n";
            if (hasResult) {
                m_out << "    " << retCty << " _out = _n->result;\n"
                      << "    memset(&_n->result, 0, sizeof(_n->result));\n"
                      << "    free(_n);\n"
                      << "    return _out;\n";
            } else {
                m_out << "    free(_n);\n";
            }
            m_out << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline bool stria_thread_is_finished_" << tid << "(const " << cType(tid)
                  << "* _h) {\n"
                  << "    if (!_h || !_h->node) return true;\n"
                  << "    return atomic_load_explicit(&_h->node->finished, memory_order_acquire) != 0u;\n"
                  << "}\n\n";
        }

        for (size_t spawnIdx = 0; spawnIdx < m_sema.threadSpawns.size(); ++spawnIdx) {
            const auto& sp = m_sema.threadSpawns[spawnIdx];
            const auto& jh = m_sema.types.joinHandleInfo(sp.handleType);
            const auto& fti = m_sema.types.fnTypeInfo(sp.fnType);
            const std::string retCty = cFnReturnType(jh.ret, jh.err);
            const bool hasResult = (retCty != "void");
            const bool isDirect = (sp.directLambdaId != std::numeric_limits<uint32_t>::max());

            m_out << "typedef struct stria_tspawn_ctx_" << spawnIdx << " {\n";
            if (isDirect) {
                m_out << "    stria_env_" << sp.directLambdaId << " env;\n";
            } else {
                m_out << "    " << cType(sp.fnType) << " fn;\n";
            }
            for (CapId cid : fti.needsCaps) {
                if (capHasHandler(cid)) {
                    m_out << "    " << capPtrCType(cid) << " cap_" << cid << ";\n";
                }
            }
            m_out << "} stria_tspawn_ctx_" << spawnIdx << ";\n";

            if (isDirect && lambdaHasDropMove(m_sema.lambdas[sp.directLambdaId])) {
                m_out << "STRIA_MAYBE_UNUSED static void stria_tspawn_ctx_drop_" << spawnIdx << "(void* _p) {\n"
                      << "    stria_tspawn_ctx_" << spawnIdx << "* _c = (stria_tspawn_ctx_" << spawnIdx << "*)_p;\n"
                      << "    stria_env_drop_" << sp.directLambdaId << "(&_c->env);\n"
                      << "}\n";
            }

            m_out << "STRIA_MAYBE_UNUSED static void stria_tspawn_run_" << spawnIdx << "(stria_thread_node_"
                  << sp.handleType << "* _n) {\n"
                  << "    stria_tspawn_ctx_" << spawnIdx << "* _c = (stria_tspawn_ctx_" << spawnIdx << "*)_n->ctx;\n"
                  << "    (void)_c;\n"
                  << "    ";
            if (hasResult) {
                m_out << "_n->result = ";
            }
            if (isDirect) {
                m_out << "stria_lam_" << sp.directLambdaId << "(&_c->env";
            } else {
                m_out << "_c->fn.call(_c->fn.env";
            }
            for (CapId cid : fti.needsCaps) {
                if (capHasHandler(cid)) {
                    m_out << ", _c->cap_" << cid;
                }
            }
            m_out << ");\n}\n\n";
        }

        // ArcBox / WeakBox helpers.
        for (TypeId aid : m_sema.types.allArcBoxTypes()) {
            const TypeId inner = m_sema.types.arcBoxInfo(aid).inner;
            const std::string act = cType(aid);
            const std::string ict = cType(inner);
            m_out << "STRIA_MAYBE_UNUSED static inline " << act << " " << act << "_new(const " << ict << "* val) {\n"
                  << "    stria_arc_cb_" << inner << "* cb = (stria_arc_cb_" << inner
                  << "*)stria_alloc(sizeof(stria_arc_cb_" << inner << "), _Alignof(stria_arc_cb_" << inner << "));\n"
                  << "    atomic_init(&cb->strong, (size_t)1u);\n"
                  << "    atomic_init(&cb->weak, (size_t)1u);\n"
                  << "    cb->val = *val;\n"
                  << "    return (" << act << "){ cb };\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline " << act << " " << act << "_clone(const " << act << "* a) {\n"
                  << "    if (!a || !a->cb) return (" << act << "){ NULL };\n"
                  << "    size_t old = atomic_fetch_add_explicit(&a->cb->strong, (size_t)1u, memory_order_relaxed);\n"
                  << "    if (STRIA_UNLIKELY(old > (SIZE_MAX / 2u))) { stria_trap(\"Arc strong reference count "
                     "overflow\"); }\n"
                  << "    return (" << act << "){ a->cb };\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline size_t " << act << "_strong_count(const " << act << "* a) {\n"
                  << "    if (!a || !a->cb) return 0u;\n"
                  << "    return atomic_load_explicit(&a->cb->strong, memory_order_acquire);\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline size_t " << act << "_weak_count(const " << act << "* a) {\n"
                  << "    if (!a || !a->cb) return 0u;\n"
                  << "    size_t w = atomic_load_explicit(&a->cb->weak, memory_order_acquire);\n"
                  << "    return (w == SIZE_MAX || w == 0u) ? 0u : (w - 1u);\n"
                  << "}\n";
            // Downgrade helper if corresponding WeakBox[inner] exists.
            for (TypeId wid : m_sema.types.allWeakBoxTypes()) {
                if (m_sema.types.weakBoxInfo(wid).inner == inner) {
                    const std::string wct = cType(wid);
                    m_out << "STRIA_MAYBE_UNUSED static inline " << wct << " " << act << "_downgrade(const " << act
                          << "* a) {\n"
                          << "    if (!a || !a->cb) return (" << wct << "){ NULL };\n"
                          << "    size_t cur = atomic_load_explicit(&a->cb->weak, memory_order_relaxed);\n"
                          << "    for (;;) {\n"
                          << "        if (cur == SIZE_MAX) { stria_spin_loop_hint(); cur = "
                             "atomic_load_explicit(&a->cb->weak, memory_order_relaxed); continue; }\n"
                          << "        if (STRIA_UNLIKELY(cur > (SIZE_MAX / 2u))) { stria_trap(\"Arc weak reference "
                             "count overflow\"); }\n"
                          << "        if (atomic_compare_exchange_weak_explicit(&a->cb->weak, &cur, cur + 1u, "
                             "memory_order_acquire, memory_order_relaxed)) { break; }\n"
                          << "    }\n"
                          << "    return (" << wct << "){ a->cb };\n"
                          << "}\n";
                    break;
                }
            }
            // try_unwrap helper if Option[inner] exists.
            for (TypeId oid : m_sema.types.allOptionTypes()) {
                if (m_sema.types.optionInfo(oid).inner == inner) {
                    const std::string oct = cType(oid);
                    m_out << "STRIA_MAYBE_UNUSED static inline " << oct << " " << act << "_try_unwrap(" << act
                          << " a) {\n"
                          << "    " << oct << " out;\n"
                          << "    memset(&out, 0, sizeof(out));\n"
                          << "    if (!a.cb) return out;\n"
                          << "    size_t exp = 1u;\n"
                          << "    if (atomic_compare_exchange_strong_explicit(&a.cb->strong, &exp, (size_t)0u, "
                             "memory_order_acquire, memory_order_relaxed)) {\n"
                          << "        stria_arc_cb_" << inner << "* cb = a.cb;\n"
                          << "        a.cb = NULL;\n"
                          << "        out.has_value = true;\n"
                          << "        out.value = cb->val;\n"
                          << "        memset(&cb->val, 0, sizeof(cb->val));\n"
                          << "        if (atomic_fetch_sub_explicit(&cb->weak, (size_t)1u, memory_order_release) == "
                             "1u) {\n"
                          << "            atomic_thread_fence(memory_order_acquire);\n"
                          << "            stria_free(cb, sizeof(stria_arc_cb_" << inner << "), _Alignof(stria_arc_cb_"
                          << inner << "));\n"
                          << "        }\n"
                          << "        return out;\n"
                          << "    }\n"
                          << "    " << dropFnName(aid) << "(&a);\n"
                          << "    return out;\n"
                          << "}\n";
                    break;
                }
            }
            m_out << "\n";
        }
        for (TypeId wid : m_sema.types.allWeakBoxTypes()) {
            const TypeId inner = m_sema.types.weakBoxInfo(wid).inner;
            const std::string wct = cType(wid);
            m_out << "STRIA_MAYBE_UNUSED static inline " << wct << " " << wct << "_clone(const " << wct << "* w) {\n"
                  << "    if (!w || !w->cb) return (" << wct << "){ NULL };\n"
                  << "    size_t cur = atomic_load_explicit(&w->cb->weak, memory_order_relaxed);\n"
                  << "    for (;;) {\n"
                  << "        if (cur == SIZE_MAX) { stria_spin_loop_hint(); cur = atomic_load_explicit(&w->cb->weak, "
                     "memory_order_relaxed); continue; }\n"
                  << "        if (STRIA_UNLIKELY(cur > (SIZE_MAX / 2u))) { stria_trap(\"Weak reference count "
                     "overflow\"); }\n"
                  << "        if (atomic_compare_exchange_weak_explicit(&w->cb->weak, &cur, cur + 1u, "
                     "memory_order_relaxed, memory_order_relaxed)) { break; }\n"
                  << "    }\n"
                  << "    return (" << wct << "){ w->cb };\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline size_t " << wct << "_strong_count(const " << wct << "* w) {\n"
                  << "    if (!w || !w->cb) return 0u;\n"
                  << "    return atomic_load_explicit(&w->cb->strong, memory_order_acquire);\n"
                  << "}\n"
                  << "STRIA_MAYBE_UNUSED static inline size_t " << wct << "_weak_count(const " << wct << "* w) {\n"
                  << "    if (!w || !w->cb) return 0u;\n"
                  << "    if (atomic_load_explicit(&w->cb->strong, memory_order_acquire) == 0u) return 0u;\n"
                  << "    size_t wk = atomic_load_explicit(&w->cb->weak, memory_order_acquire);\n"
                  << "    return (wk == SIZE_MAX || wk == 0u) ? 0u : (wk - 1u);\n"
                  << "}\n";
            // Upgrade helper if Option[ArcBox[inner]] exists.
            for (TypeId aid : m_sema.types.allArcBoxTypes()) {
                if (m_sema.types.arcBoxInfo(aid).inner == inner) {
                    for (TypeId oid : m_sema.types.allOptionTypes()) {
                        if (m_sema.types.optionInfo(oid).inner == aid) {
                            const std::string oct = cType(oid);
                            m_out << "STRIA_MAYBE_UNUSED static inline " << oct << " " << wct << "_upgrade(const "
                                  << wct << "* w) {\n"
                                  << "    " << oct << " out;\n"
                                  << "    memset(&out, 0, sizeof(out));\n"
                                  << "    if (!w || !w->cb) return out;\n"
                                  << "    size_t cur = atomic_load_explicit(&w->cb->strong, memory_order_relaxed);\n"
                                  << "    for (;;) {\n"
                                  << "        if (cur == 0u) return out;\n"
                                  << "        if (STRIA_UNLIKELY(cur > (SIZE_MAX / 2u))) { stria_trap(\"Arc strong "
                                     "reference count overflow\"); }\n"
                                  << "        if (atomic_compare_exchange_weak_explicit(&w->cb->strong, &cur, cur + "
                                     "1u, memory_order_acquire, memory_order_relaxed)) {\n"
                                  << "            out.has_value = true;\n"
                                  << "            out.value.cb = w->cb;\n"
                                  << "            return out;\n"
                                  << "        }\n"
                                  << "    }\n"
                                  << "}\n";
                            break;
                        }
                    }
                    break;
                }
            }
            m_out << "\n";
        }

        for (size_t eachIdx = 0; eachIdx < m_sema.tableEaches.size(); ++eachIdx) {
            const auto& te = m_sema.tableEaches[eachIdx];
            if (!te.isPar || te.tableType == kErrorType || te.fnType == kErrorType) {
                continue;
            }
            const auto& ti = m_sema.types.tableInfo(te.tableType);
            const auto& fti = m_sema.types.fnTypeInfo(te.fnType);
            m_out << "typedef struct stria_pareach_chunk_" << eachIdx << " {\n"
                  << "    " << cType(te.fnType) << " fn;\n"
                  << "    " << (te.anyMutCol ? "" : "const ") << cType(te.tableType) << "* tbl;\n";
            for (CapId cid : fti.needsCaps) {
                if (capHasHandler(cid)) {
                    m_out << "    " << capPtrCType(cid) << " cap_" << cid << ";\n";
                }
            }
            m_out << "} stria_pareach_chunk_" << eachIdx << ";\n"
                  << "STRIA_MAYBE_UNUSED static void stria_pareach_worker_" << eachIdx
                  << "(void* _arg, size_t _start, size_t _end) {\n"
                  << "    const stria_pareach_chunk_" << eachIdx << "* _ch = (const stria_pareach_chunk_" << eachIdx
                  << "*)_arg;\n"
                  << "    for (size_t _i = _start; _i < _end; ++_i) {\n"
                  << "        if (!_ch->tbl->_alive || !_ch->tbl->_alive[_i]) continue;\n"
                  << "        _ch->fn.call(_ch->fn.env, _i";
            for (const auto& col : te.cols) {
                const auto& cinfo = ti.cols[col.colIndex];
                const std::string cname = "c_" + std::string(m_strings.view(cinfo.name));
                if (col.isInout || m_sema.types.isInteriorMut(cinfo.type)) {
                    m_out << ", &_ch->tbl->" << cname << "[_i]";
                } else {
                    m_out << ", _ch->tbl->" << cname << "[_i]";
                }
            }
            for (CapId cid : fti.needsCaps) {
                if (capHasHandler(cid)) {
                    m_out << ", _ch->cap_" << cid;
                }
            }
            m_out << ");\n"
                  << "    }\n"
                  << "}\n\n";
        }

        for (size_t raceIdx = 0; raceIdx < m_sema.raceExprs.size(); ++raceIdx) {
            const auto& ri = m_sema.raceExprs[raceIdx];
            const bool hasResult =
                (ri.resultType != kUnitType && ri.resultType != kNeverType && ri.resultType != kErrorType);
            m_out << "typedef struct stria_race_shared_" << raceIdx << " {\n"
                  << "    stria_cancel_node cancel;\n"
                  << "    _Atomic bool winner_claimed;\n";
            if (hasResult) {
                m_out << "    " << cType(ri.resultType) << " result;\n";
            }
            m_out << "} stria_race_shared_" << raceIdx << ";\n";

            for (size_t bi = 0; bi < ri.branches.size(); ++bi) {
                const auto& br = ri.branches[bi];
                if (br.directLambdaId == std::numeric_limits<uint32_t>::max() || br.fnType == kErrorType) {
                    continue;
                }
                const auto& fti = m_sema.types.fnTypeInfo(br.fnType);
                const auto& lam = m_sema.lambdas[br.directLambdaId];
                m_out << "typedef struct stria_race_ctx_" << raceIdx << "_" << bi << " {\n"
                      << "    stria_race_shared_" << raceIdx << "* shared;\n"
                      << "    stria_env_" << br.directLambdaId << " env;\n";
                for (CapId cid : fti.needsCaps) {
                    if (capHasHandler(cid)) {
                        m_out << "    " << capPtrCType(cid) << " cap_" << cid << ";\n";
                    }
                }
                m_out << "} stria_race_ctx_" << raceIdx << "_" << bi << ";\n";
                if (lambdaHasDropMove(lam)) {
                    m_out << "STRIA_MAYBE_UNUSED static void stria_race_ctx_drop_" << raceIdx << "_" << bi
                          << "(stria_race_ctx_" << raceIdx << "_" << bi << "* _c) {\n"
                          << "    stria_env_drop_" << br.directLambdaId << "(&_c->env);\n"
                          << "}\n";
                }
                m_out << "STRIA_MAYBE_UNUSED static void* stria_race_worker_" << raceIdx << "_" << bi
                      << "(void* _arg) {\n"
                      << "    stria_race_ctx_" << raceIdx << "_" << bi << "* _c = (stria_race_ctx_" << raceIdx << "_"
                      << bi << "*)_arg;\n"
                      << "    stria_race_shared_" << raceIdx << "* _sh = _c->shared;\n"
                      << "    const stria_cancel_node* _prev = stria_tls_cancel;\n"
                      << "    stria_tls_cancel = &_sh->cancel;\n";
                if (br.takesScopeHandle) {
                    m_out << "    stria_scope _rscope = { NULL, &_sh->cancel, _prev };\n";
                }
                const bool branchReturnsVal = (hasResult && fti.retType != kNeverType && fti.retType != kUnitType);
                m_out << "    ";
                if (branchReturnsVal) {
                    m_out << cType(ri.resultType) << " _val = ";
                }
                m_out << "stria_lam_" << br.directLambdaId << "(&_c->env";
                if (br.takesScopeHandle) {
                    m_out << ", _rscope";
                }
                for (CapId cid : fti.needsCaps) {
                    if (capHasHandler(cid)) {
                        m_out << ", _c->cap_" << cid;
                    }
                }
                m_out << ");\n";
                if (fti.retType != kNeverType) {
                    m_out << "    bool _exp = false;\n"
                          << "    if (atomic_compare_exchange_strong_explicit(&_sh->winner_claimed, &_exp, true, "
                             "memory_order_acq_rel, memory_order_acquire)) {\n";
                    if (branchReturnsVal) {
                        m_out << "        _sh->result = _val;\n";
                    }
                    m_out << "        stria_scope_cancel(&_sh->cancel);\n"
                          << "    } else {\n";
                    if (branchReturnsVal) {
                        if (m_sema.types.needsDrop(ri.resultType)) {
                            m_out << "        " << dropFnName(ri.resultType) << "(&_val);\n";
                        } else {
                            m_out << "        (void)_val;\n";
                        }
                    }
                    m_out << "    }\n";
                }
                m_out << "    stria_tls_cancel = _prev;\n"
                      << "    return NULL;\n"
                      << "}\n\n";
            }
        }

        // CFn.from_fn C-ABI callback thunks.
        for (uint32_t fi : m_sema.cfnCallbackFns) {
            if (fi >= m_sema.fns.size()) {
                continue;
            }
            const auto& fn = m_sema.fns[fi];
            const std::string retCty = cFnReturnType(fn.returnType);
            m_out << "STRIA_MAYBE_UNUSED static " << retCty << " stria_cfn_cb_" << fi << "(";
            if (fn.params.empty()) {
                m_out << "void";
            } else {
                for (size_t pi = 0; pi < fn.params.size(); ++pi) {
                    if (pi > 0) {
                        m_out << ", ";
                    }
                    m_out << cType(fn.params[pi].type) << " _p" << pi;
                }
            }
            m_out << ") {\n    ";
            if (retCty != "void") {
                m_out << "return ";
            }
            m_out << fnCName(fi) << "(";
            for (size_t pi = 0; pi < fn.params.size(); ++pi) {
                if (pi > 0) {
                    m_out << ", ";
                }
                m_out << "_p" << pi;
            }
            m_out << ");\n}\n\n";
        }
    }

    void emitCppBridgeFnBody(uint32_t fnIdx)
    {
        const auto& fn = m_sema.fns[fnIdx];
        const auto& bf = m_sema.cppBridgeFns[fn.cppBridgeIdx];
        emitFnSignature(fnIdx, m_out, /*isProto=*/false);
        m_out << " {\n";
        const std::string resCt = resultCType(fn.returnType, fn.errorType);
        m_out << "    " << resCt << " _res;\n"
              << "    memset(&_res, 0, sizeof(_res));\n";
        const bool hasRetOut = (bf.returnType != kUnitType && bf.returnType != kErrorType);
        const bool retIsOpaque = (hasRetOut && m_sema.types.kindOf(bf.returnType) == TypeKind::Struct
                                  && m_sema.types.structInfo(bf.returnType).isCppOpaque);
        if (hasRetOut) {
            if (retIsOpaque) {
                m_out << "    void* _raw_ret = NULL;\n";
            } else {
                m_out << "    " << cType(bf.returnType) << " _raw_ret = {0};\n";
            }
        }
        m_out << "    " << cType(bf.cppErrorType) << " _err = {0};\n"
              << "    const bool _ok = " << bf.bridgeSymbol << "(";
        bool wrote = false;
        auto comma = [&]() {
            if (wrote) {
                m_out << ", ";
            }
            wrote = true;
        };
        size_t fnParamIdx = 0;
        if (bf.isMethod && !bf.isStaticMethod) {
            comma();
            const auto& sp = fn.params[fnParamIdx++];
            m_out << localCName(sp.localId) << (passParamByPtr(sp.type, sp.mode) ? "->ptr" : ".ptr");
        }
        for (size_t i = 0; i < bf.paramTypes.size(); ++i) {
            const auto& p = fn.params[fnParamIdx++];
            const std::string pname = localCName(p.localId);
            if (bf.paramIsStringView[i] || bf.paramIsSpan[i]) {
                comma();
                m_out << pname << ".data";
                comma();
                m_out << pname << ".len";
            } else if (m_sema.types.kindOf(p.type) == TypeKind::Struct
                       && (m_sema.types.structInfo(p.type).isCppOpaque || m_sema.types.structInfo(p.type).isOpaque)) {
                comma();
                m_out << pname << (passParamByPtr(p.type, p.mode) ? "->ptr" : ".ptr");
            } else {
                comma();
                m_out << pname;
            }
        }
        if (hasRetOut) {
            comma();
            m_out << "&_raw_ret";
        }
        comma();
        m_out << "&_err);\n";
        auto emitDropOwnedParams = [&](const char* pad) {
            for (size_t pi = fn.params.size(); pi-- > 0;) {
                const auto& p = fn.params[pi];
                const bool callerKeepsLinear =
                    ((p.mode == ParamMode::In || p.mode == ParamMode::InBorrow) && m_sema.types.isLinear(p.type));
                if (!passParamByPtr(p.type, p.mode) && !callerKeepsLinear && m_sema.types.needsDrop(p.type)) {
                    m_out << pad << dropFnName(p.type) << "(&" << localCName(p.localId) << ");\n";
                }
            }
        };
        m_out << "    if (!_ok) {\n"
              << "        _res.is_err = true;\n"
              << "        _res.u.err = _err;\n";
        emitDropOwnedParams("        ");
        m_out << "        return _res;\n"
              << "    }\n";
        if (hasRetOut) {
            if (retIsOpaque) {
                m_out << "    _res.u.ok.ptr = _raw_ret;\n";
            } else {
                m_out << "    _res.u.ok = _raw_ret;\n";
            }
        }
        emitDropOwnedParams("    ");
        m_out << "    return _res;\n}\n\n";
    }

    void emitOverlayWrapperBody(uint32_t fnIdx)
    {
        const auto& fn = m_sema.fns[fnIdx];
        const auto& winfo = m_sema.overlayWrappers[fn.overlayWrapperIdx];
        const auto& targetFn = m_sema.fns[winfo.targetFnIdx];
        emitFnSignature(fnIdx, m_out, /*isProto=*/false);
        m_out << " {\n";
        for (const auto& p : fn.params) {
            m_out << "    (void)" << localCName(p.localId) << ";\n";
        }
        auto emitDropOwnedParams = [&](const char* pad) {
            for (size_t pi = fn.params.size(); pi-- > 0;) {
                const auto& p = fn.params[pi];
                const bool callerKeepsLinear =
                    ((p.mode == ParamMode::In || p.mode == ParamMode::InBorrow) && m_sema.types.isLinear(p.type));
                if (passParamByPtr(p.type, p.mode) || callerKeepsLinear || !m_sema.types.needsDrop(p.type)) {
                    continue;
                }
                bool transferredToCallee = false;
                if (winfo.isCppBridge) {
                    for (const auto& pm : winfo.cArgMaps) {
                        if (pm.kind == OverlayParamMap::Kind::PassVal && pm.striaParamIdx == pi) {
                            transferredToCallee = true;
                            break;
                        }
                    }
                }
                if (!transferredToCallee) {
                    m_out << pad << dropFnName(p.type) << "(&" << localCName(p.localId) << ");\n";
                }
            }
        };
        const bool isFallible = (fn.errorType != kErrorType);
        const std::string resCt = isFallible ? resultCType(fn.returnType, fn.errorType) : cFnReturnType(fn.returnType);
        if (isFallible) {
            m_out << "    " << resCt << " _res;\n"
                  << "    memset(&_res, 0, sizeof(_res));\n";
        }
        for (size_t oi = 0; oi < winfo.outTypes.size(); ++oi) {
            m_out << "    " << cType(winfo.outTypes[oi]) << " _out_" << oi << " = {0};\n";
        }

        std::vector<std::string> callArgs;
        callArgs.reserve(winfo.cArgMaps.size());
        for (size_t ai = 0; ai < winfo.cArgMaps.size(); ++ai) {
            const auto& pm = winfo.cArgMaps[ai];
            switch (pm.kind) {
            case OverlayParamMap::Kind::PassVal: {
                const auto& sp = fn.params[pm.striaParamIdx];
                const std::string pname = localCName(sp.localId);
                if (pm.isVariadicArg) {
                    const TypeKind pk = m_sema.types.kindOf(sp.type);
                    if (pk == TypeKind::Bool || pk == TypeKind::I8 || pk == TypeKind::I16 || pk == TypeKind::U8
                        || pk == TypeKind::U16) {
                        callArgs.push_back("((int)(" + pname + "))");
                    } else if (pk == TypeKind::F32) {
                        callArgs.push_back("((double)(" + pname + "))");
                    } else {
                        callArgs.push_back(pname);
                    }
                } else {
                    callArgs.push_back(pname);
                }
                break;
            }
            case OverlayParamMap::Kind::PassAddrIn:
                callArgs.push_back("&" + localCName(fn.params[pm.striaParamIdx].localId));
                break;
            case OverlayParamMap::Kind::PassAddrInout:
                callArgs.push_back(localCName(fn.params[pm.striaParamIdx].localId));
                break;
            case OverlayParamMap::Kind::PassOutAddr:
                callArgs.push_back("&_out_" + std::to_string(pm.outIdx));
                break;
            case OverlayParamMap::Kind::PassSliceData: {
                const std::string pname = localCName(fn.params[pm.striaParamIdx].localId);
                if (!pm.cParamTypeStr.empty()) {
                    callArgs.push_back("((" + pm.cParamTypeStr + ")(" + pname + ".data))");
                } else if (pm.cParamType == kCStrType) {
                    callArgs.push_back("((const char*)(" + pname + ".data))");
                } else {
                    callArgs.push_back(pname + ".data");
                }
                break;
            }
            case OverlayParamMap::Kind::PassSliceLen:
                callArgs.push_back("((" + cType(pm.cParamType) + ")" + localCName(fn.params[pm.striaParamIdx].localId)
                                   + ".len)");
                break;
            case OverlayParamMap::Kind::PassNullableAddr: {
                const auto& sp = fn.params[pm.striaParamIdx];
                const std::string pname = localCName(sp.localId);
                if (pm.cParamType == kCStrType) {
                    callArgs.push_back("(" + pname + ".has_value ? " + pname + ".value : (const char*)NULL)");
                } else if (m_sema.types.kindOf(sp.type) == TypeKind::Option) {
                    const TypeId inner = m_sema.types.optionInfo(sp.type).inner;
                    const std::string castTy = !pm.cParamTypeStr.empty() ? pm.cParamTypeStr : cType(pm.cParamType);
                    if (m_sema.types.kindOf(inner) == TypeKind::Struct
                        && (m_sema.types.structInfo(inner).isOpaque || m_sema.types.structInfo(inner).isCppOpaque)) {
                        callArgs.push_back("(" + pname + ".has_value ? ((" + castTy + ")(" + pname + ".value.ptr)) : (("
                                           + castTy + ")NULL))");
                    } else {
                        callArgs.push_back("(" + pname + ".has_value ? &" + pname + ".value : ((" + castTy + ")NULL))");
                    }
                } else {
                    callArgs.push_back("(" + pname + ".has_value ? &" + pname + ".value : NULL)");
                }
                break;
            }
            case OverlayParamMap::Kind::PassOpaquePtr: {
                const auto& sp = fn.params[pm.striaParamIdx];
                const std::string access =
                    localCName(sp.localId) + (passParamByPtr(sp.type, sp.mode) ? "->ptr" : ".ptr");
                const std::string castTy = !pm.cParamTypeStr.empty() ? pm.cParamTypeStr : cType(pm.cParamType);
                callArgs.push_back("((" + castTy + ")(" + access + "))");
                break;
            }
            }
        }

        std::string callExpr = fnCName(winfo.targetFnIdx) + "(";
        for (size_t i = 0; i < callArgs.size(); ++i) {
            if (i > 0) {
                callExpr += ", ";
            }
            callExpr += callArgs[i];
        }
        callExpr += ")";

        std::string cRetExpr;
        if (winfo.isCppBridge) {
            const std::string bResCt = resultCType(targetFn.returnType, targetFn.errorType);
            m_out << "    " << bResCt << " _bres = " << callExpr << ";\n"
                  << "    if (_bres.is_err) {\n"
                  << "        _res.is_err = true;\n"
                  << "        _res.u.err = _bres.u.err;\n";
            emitDropOwnedParams("        ");
            m_out << "        return _res;\n"
                  << "    }\n";
            if (targetFn.returnType != kUnitType && targetFn.returnType != kErrorType) {
                cRetExpr = "_bres.u.ok";
            }
        } else {
            const bool hasCRet = (targetFn.returnType != kUnitType && targetFn.returnType != kErrorType);
            if (hasCRet) {
                const std::string cretType = (winfo.wrapsNullableCStrReturn || winfo.wrapsCStrReturn)
                    ? "const char*"
                    : cType(targetFn.returnType);
                m_out << "    " << cretType << " _cret = " << callExpr << ";\n";
                cRetExpr = "_cret";
            } else {
                m_out << "    " << callExpr << ";\n";
            }
            auto emitErrAssign = [&](const std::string& codeExpr) {
                if (m_sema.types.kindOf(winfo.errorType) == TypeKind::Struct && winfo.errorType == m_sema.cErrorType) {
                    m_out << "        _res.u.err.f_code = (int32_t)(" << codeExpr << ");\n";
                } else if (m_sema.types.kindOf(winfo.errorType) == TypeKind::Enum
                           && m_sema.types.enumInfo(winfo.errorType).isOpenExternC) {
                    m_out << "        _res.u.err = (" << cType(winfo.errorType) << ")(" << codeExpr << ");\n";
                } else if (m_sema.types.kindOf(winfo.errorType) == TypeKind::Enum) {
                    m_out << "        _res.u.err.tag = (uint32_t)(" << codeExpr << ");\n";
                }
            };
            if (winfo.errorKind == OverlayErrorKind::NonZero && hasCRet) {
                m_out << "    if (_cret != 0) {\n"
                      << "        _res.is_err = true;\n";
                emitErrAssign("_cret");
                emitDropOwnedParams("        ");
                m_out << "        return _res;\n"
                      << "    }\n";
            } else if (winfo.errorKind == OverlayErrorKind::Negative && hasCRet) {
                m_out << "    if (_cret < 0) {\n"
                      << "        _res.is_err = true;\n";
                emitErrAssign("_cret");
                emitDropOwnedParams("        ");
                m_out << "        return _res;\n"
                      << "    }\n";
            } else if (winfo.errorKind == OverlayErrorKind::Null && hasCRet) {
                m_out << "    if (_cret == NULL) {\n"
                      << "        _res.is_err = true;\n";
                emitErrAssign("-1");
                emitDropOwnedParams("        ");
                m_out << "        return _res;\n"
                      << "    }\n";
            }
            if (winfo.wrapsOwnedReturn && hasCRet) {
                if (winfo.errorKind != OverlayErrorKind::Null) {
                    m_out << "    if (_cret == NULL) { stria_trap(\"C function returned NULL for owns handle\"); }\n";
                }
                m_out << "    " << cType(winfo.ownedReturnType) << " _owned = { (void*)_cret };\n";
                cRetExpr = "_owned";
            } else if (winfo.wrapsNullableCStrReturn && hasCRet) {
                m_out << "    " << cType(winfo.cstrReturnOptionType) << " _opt_cstr = {0};\n"
                      << "    if (_cret != NULL) {\n"
                      << "        _opt_cstr.has_value = true;\n"
                      << "        _opt_cstr.value = (stria_str){ _cret, strlen(_cret) };\n"
                      << "    }\n";
                cRetExpr = "_opt_cstr";
            } else if (winfo.wrapsCStrReturn && hasCRet) {
                if (winfo.errorKind != OverlayErrorKind::Null) {
                    m_out << "    if (_cret == NULL) { stria_trap(\"C function returned NULL for cstr\"); }\n";
                }
                m_out << "    stria_str _cstr_ret = { _cret, strlen(_cret) };\n";
                cRetExpr = "_cstr_ret";
            }
        }

        // Pack return value (unit, single value, or tuple).
        std::vector<std::string> outVals;
        if (winfo.includeCRetInResult && !cRetExpr.empty()) {
            outVals.push_back(cRetExpr);
        }
        for (size_t oi = 0; oi < winfo.outTypes.size(); ++oi) {
            outVals.push_back("_out_" + std::to_string(oi));
        }
        std::string finalVal;
        if (outVals.size() == 1) {
            finalVal = outVals[0];
        } else if (outVals.size() > 1) {
            m_out << "    " << cType(fn.returnType) << " _tup = {0};\n";
            for (size_t i = 0; i < outVals.size(); ++i) {
                m_out << "    _tup.f" << i << " = " << outVals[i] << ";\n";
            }
            finalVal = "_tup";
        }

        emitDropOwnedParams("    ");
        if (isFallible) {
            if (!finalVal.empty()) {
                m_out << "    _res.u.ok = " << finalVal << ";\n";
            }
            m_out << "    return _res;\n";
        } else if (!finalVal.empty()) {
            m_out << "    return " << finalVal << ";\n";
        }
        m_out << "}\n\n";
    }

    NodeId blockTailExpr(NodeId blk) const
    {
        if (blk == kInvalidNode || m_ast.kinds[blk] != NodeKind::Block) {
            return kInvalidNode;
        }
        const uint32_t stS = m_ast.a[blk];
        const uint32_t stC = m_ast.b[blk];
        if (stC == 0U) {
            return kInvalidNode;
        }
        for (uint32_t i = 0; i < stC; ++i) {
            const NodeKind sk = m_ast.kinds[listItem(stS, i)];
            if (sk == NodeKind::DeferStmt || sk == NodeKind::ErrDeferStmt) {
                return kInvalidNode;
            }
        }
        const NodeId last = listItem(stS, stC - 1U);
        if (last == kInvalidNode) {
            return kInvalidNode;
        }
        if (m_ast.kinds[last] == NodeKind::ExprStmt) {
            return m_ast.a[last];
        }
        if (m_ast.kinds[last] == NodeKind::Block) {
            return blockTailExpr(last);
        }
        return kInvalidNode;
    }

    void emitFnRequires(uint32_t fnIdx, std::ostringstream& out, uint32_t ind)
    {
        if (fnIdx >= m_sema.fns.size()) {
            return;
        }
        const bool hasClosures = !m_sema.lambdas.empty();
        for (NodeId reqExpr : m_sema.fns[fnIdx].requiresExprs) {
            const bool proven = RangeDetail::isCondProvenTrue(m_range, m_ast, m_sema, m_strings, reqExpr);
            if (!proven) {
                const std::string cond = emitExpr(reqExpr, out, ind);
                if (m_sema.nodeTypes[reqExpr] != kNeverType && !cond.empty()) {
                    indent(out, ind);
                    out << "if (STRIA_UNLIKELY(!(" << cond << "))) { stria_trap(\"precondition failed\"); }\n";
                }
            }
            RangeDetail::recordCondFacts(m_range, m_ast, m_sema, m_strings, reqExpr, false);
            RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, reqExpr, hasClosures);
        }
    }

    void emitFnEnsures(uint32_t fnIdx, NodeId retExpr, const std::string& retCVal, bool hasRetVal,
                       std::ostringstream& out, uint32_t ind)
    {
        if (fnIdx >= m_sema.fns.size()) {
            return;
        }
        const auto& fn = m_sema.fns[fnIdx];
        if (fn.ensuresExprs.empty()) {
            return;
        }
        const bool hasClosures = !m_sema.lambdas.empty();
        const uint32_t resLid = fn.ensuresResultLocalId;
        const IntRange retR = (hasRetVal && retExpr != kInvalidNode)
            ? RangeDetail::evalExprRange(m_range, m_ast, m_sema, m_strings, retExpr)
            : IntRange{};
        const uint32_t retAliasLid =
            (hasRetVal && retExpr != kInvalidNode && m_ast.kinds[retExpr] == NodeKind::IdentExpr
             && m_sema.nodeTargetKinds[retExpr] == TargetKind::Local)
            ? m_sema.nodeTargets[retExpr]
            : 0U;

        bool anyUnproven = false;
        for (NodeId ensExpr : fn.ensuresExprs) {
            if (!RangeDetail::isCondProvenTrue(m_range, m_ast, m_sema, m_strings, ensExpr, resLid, retR, retAliasLid)) {
                anyUnproven = true;
                break;
            }
        }
        if (!anyUnproven) {
            return;
        }

        const uint32_t savedCurFnIdx = m_curFnIdx;
        m_curFnIdx = std::numeric_limits<uint32_t>::max();
        RangeState saved = m_range.cloneCompact();
        if (hasRetVal && resLid != 0U) {
            if (retR.valid) {
                m_range.recordIntRange(resLid, retR);
            }
            if (retAliasLid != 0U) {
                m_range.recordEqLocal(resLid, retAliasLid);
            }
        }
        indent(out, ind);
        out << "{\n";
        if (hasRetVal && resLid != 0U) {
            indent(out, ind + 1);
            out << cType(fn.returnType) << " " << localCName(resLid) << " = " << retCVal << ";\n";
            indent(out, ind + 1);
            out << "(void)" << localCName(resLid) << ";\n";
        }
        for (NodeId ensExpr : fn.ensuresExprs) {
            const bool proven =
                RangeDetail::isCondProvenTrue(m_range, m_ast, m_sema, m_strings, ensExpr, resLid, retR, retAliasLid);
            if (!proven) {
                const std::string cond = emitExpr(ensExpr, out, ind + 1);
                if (m_sema.nodeTypes[ensExpr] != kNeverType && !cond.empty()) {
                    indent(out, ind + 1);
                    out << "if (STRIA_UNLIKELY(!(" << cond << "))) { stria_trap(\"postcondition failed\"); }\n";
                }
            }
            RangeDetail::recordCondFacts(m_range, m_ast, m_sema, m_strings, ensExpr, false);
            RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, ensExpr, hasClosures);
        }
        indent(out, ind);
        out << "}\n";
        m_range = std::move(saved);
        m_curFnIdx = savedCurFnIdx;
    }

    void emitFnBodies()
    {
        for (uint32_t fnIdx = 0; fnIdx < m_sema.fns.size(); ++fnIdx) {
            emitFnBody(fnIdx);
        }
    }

    void emitFnBody(uint32_t fnIdx)
    {
        const auto& fn = m_sema.fns[fnIdx];
        if (!fn.hasBody) {
            return;
        }
        if (fn.isKernel && fn.kernelIdx < m_sema.kernels.size() && isGpuOnlyShader(m_sema.kernels[fn.kernelIdx])) {
            return;
        }
        if (fn.isCppBridge) {
            emitCppBridgeFnBody(fnIdx);
            return;
        }
        if (fn.isOverlayWrapper) {
            emitOverlayWrapperBody(fnIdx);
            return;
        }
        m_curReturnType = fn.returnType;
        m_curErrorType = fn.errorType;
        m_curFnName = std::string(m_strings.view(fn.name));
        m_curFnIdx = fnIdx;
        m_inKernel = fn.isKernel;
        m_curTailCallFnIdx = fn.isTailCall ? fnIdx : std::numeric_limits<uint32_t>::max();
        m_range.clear();
        m_hoistedContainers.clear();
        m_fastProvenIdxNodes.clear();
        m_scopes.clear();
        m_envDropFloor = 0;
        m_loops.clear();
        m_capVarNames.clear();
        for (CapId cid : fn.needsCaps) {
            if (capHasHandler(cid)) {
                m_capVarNames[cid] = "_cap_" + std::to_string(cid);
            }
        }
        const bool isExactKernel = fn.isKernel && fn.kernelIdx < m_sema.kernels.size()
            && m_sema.kernels[fn.kernelIdx].fpMode == KernelFpMode::Exact;
        if (isExactKernel) {
            m_out << "#if defined(__clang__)\n"
                  << "#pragma STDC FP_CONTRACT OFF\n"
                  << "#elif defined(__GNUC__)\n"
                  << "#pragma GCC push_options\n"
                  << "#pragma GCC optimize(\"fp-contract=off\")\n"
                  << "#endif\n";
        }
        resetLineDirectiveState();
        if (fn.declNode != kInvalidNode && fn.declNode < m_ast.spans.size()) {
            emitLineDirective(m_ast.spans[fn.declNode], m_out);
        }
        emitFnSignature(fnIdx, m_out, /*isProto=*/false);
        m_out << " {\n";
        m_scopes.emplace_back();

        for (const auto& p : fn.params) {
            m_out << "    (void)" << localCName(p.localId) << ";\n";
            const bool callerKeepsLinear =
                ((p.mode == ParamMode::In || p.mode == ParamMode::InBorrow) && m_sema.types.isLinear(p.type));
            if (!passParamByPtr(p.type, p.mode) && !callerKeepsLinear && m_sema.types.needsDrop(p.type)) {
                m_scopes.back().push_back(CleanupItem::makeDropLocal(p.localId, p.type));
            }
        }
        for (CapId cid : fn.needsCaps) {
            if (capHasHandler(cid)) {
                m_out << "    (void)_cap_" << cid << ";\n";
            }
        }

        std::ostringstream bodyCode;
        m_fnEnvDecls.str("");
        m_fnEnvDecls.clear();
        const NodeId body = m_ast.d[fn.declNode];
        m_escape = analyzeFunctionEscape(m_ast, m_sema, body, fnIdx);
        const bool returnsVal = (fn.returnType != kUnitType && fn.returnType != kNeverType);
        if (fn.isTailCall) {
            bodyCode << "stria_tco_entry:;\n";
        }
        resetLineDirectiveState();
        emitFnRequires(fnIdx, bodyCode, 1);
        const std::string tail = emitBlock(body, returnsVal, bodyCode, 1);

        if (fn.errorType != kErrorType) {
            if (m_sema.nodeTypes[body] != kNeverType && (!returnsVal || !tail.empty())) {
                const std::string resTmp = freshTmp();
                bodyCode << "    " << resultCType(fn.returnType, fn.errorType) << " " << resTmp << " = {0};\n"
                         << "    " << resTmp << ".is_err = false;\n";
                if (returnsVal) {
                    bodyCode << "    " << resTmp << ".u.ok = " << tail << ";\n";
                    emitFnEnsures(fnIdx, blockTailExpr(body), resTmp + ".u.ok", true, bodyCode, 1);
                } else {
                    bodyCode << "    " << resTmp << ".u.ok = ((stria_unit){0});\n";
                    emitFnEnsures(fnIdx, kInvalidNode, "", false, bodyCode, 1);
                }
                emitCleanupsRange(bodyCode, 0, 1, /*isErrorExit=*/false);
                bodyCode << "    return " << resTmp << ";\n";
            }
        } else if (returnsVal) {
            if (m_sema.nodeTypes[body] != kNeverType && !tail.empty()) {
                const std::string retTmp = freshTmp();
                bodyCode << "    " << cType(fn.returnType) << " " << retTmp << " = " << tail << ";\n";
                emitFnEnsures(fnIdx, blockTailExpr(body), retTmp, true, bodyCode, 1);
                emitCleanupsRange(bodyCode, 0, 1, /*isErrorExit=*/false);
                bodyCode << "    return " << retTmp << ";\n";
            }
        } else if (m_sema.nodeTypes[body] != kNeverType && !tail.empty()) {
            emitFnEnsures(fnIdx, kInvalidNode, "", false, bodyCode, 1);
            emitCleanupsRange(bodyCode, 0, 1, /*isErrorExit=*/false);
        }
        m_out << m_fnEnvDecls.str();
        m_out << bodyCode.str();
        m_escape.promoted.clear();
        m_scopes.pop_back();
        m_inKernel = false;
        m_curFnIdx = std::numeric_limits<uint32_t>::max();
        m_curTailCallFnIdx = std::numeric_limits<uint32_t>::max();
        m_range.clear();
        m_out << "}\n\n";
        if (isExactKernel) {
            m_out << "#if defined(__clang__)\n"
                  << "#pragma STDC FP_CONTRACT DEFAULT\n"
                  << "#elif defined(__GNUC__)\n"
                  << "#pragma GCC pop_options\n"
                  << "#endif\n\n";
        }
    }

    void emitLambdaBodies()
    {
        for (const auto& lam : m_sema.lambdas) {
            if (m_splitMode) {
                m_tmpCounter = 0;
                m_labelCounter = 0;
                m_fnLocalRemap.clear();
                m_nextFnLocalOrd = 0;
            }
            m_curReturnType = lam.returnType;
            m_curErrorType = lam.errorType;
            m_curFnName = "<lambda>";
            m_curFnIdx = std::numeric_limits<uint32_t>::max();
            m_range.clear();
            m_hoistedContainers.clear();
            m_fastProvenIdxNodes.clear();
            m_scopes.clear();
            m_envDropFloor = 0;
            m_loops.clear();
            m_capVarNames.clear();
            m_curLambdaCaptures.clear();
            for (const auto& cap : lam.captures) {
                m_curLambdaCaptures[cap.localId] = cap.mode;
            }
            for (CapId cid : lam.capturedCaps) {
                if (capHasHandler(cid)) {
                    m_capVarNames[cid] = "_env->cap_" + std::to_string(cid);
                }
            }
            for (CapId cid : lam.needsCaps) {
                if (capHasHandler(cid)) {
                    m_capVarNames[cid] = "_cap_" + std::to_string(cid);
                }
            }

            resetLineDirectiveState();
            if (lam.exprNode != kInvalidNode && lam.exprNode < m_ast.spans.size()) {
                emitLineDirective(m_ast.spans[lam.exprNode], m_out);
            }
            emitLambdaSignature(lam, m_out);
            m_out << " {\n";
            if (lam.inTest && !m_opts.testRunner) {
                m_out << "    (void)_raw_env;\n";
                for (const auto& p : lam.params) {
                    m_out << "    (void)" << localCName(p.localId) << ";\n";
                }
                for (CapId cid : lam.needsCaps) {
                    if (capHasHandler(cid)) {
                        m_out << "    (void)_cap_" << cid << ";\n";
                    }
                }
                m_out << "    stria_trap(\"unreachable test lambda\");\n";
                m_out << "}\n\n";
                continue;
            }
            m_out << "    stria_env_" << lam.id << "* _env = (stria_env_" << lam.id << "*)_raw_env;\n";
            m_out << "    (void)_env;\n";
            if (lambdaHasDropMove(lam)) {
                m_out << "    _env->_consumed = true;\n";
            }

            m_scopes.emplace_back();
            for (const auto& cap : lam.captures) {
                if (cap.mode != CaptureMode::Move) {
                    continue;
                }
                const TypeId cty = m_sema.locals[cap.localId].type;
                m_out << "    " << cType(cty) << " " << localCName(cap.localId) << " = _env->c_" << cap.localId
                      << ";\n";
                m_out << "    (void)" << localCName(cap.localId) << ";\n";
                if (m_sema.types.needsDrop(cty)) {
                    m_out << "    memset(&_env->c_" << cap.localId << ", 0, sizeof(_env->c_" << cap.localId << "));\n";
                    m_scopes.back().push_back(CleanupItem::makeDropLocal(cap.localId, cty));
                }
            }
            for (const auto& p : lam.params) {
                m_out << "    (void)" << localCName(p.localId) << ";\n";
                const bool callerKeepsLinear =
                    ((p.mode == ParamMode::In || p.mode == ParamMode::InBorrow) && m_sema.types.isLinear(p.type));
                if (!passParamByPtr(p.type, p.mode) && !callerKeepsLinear && m_sema.types.needsDrop(p.type)) {
                    m_scopes.back().push_back(CleanupItem::makeDropLocal(p.localId, p.type));
                }
            }
            for (CapId cid : lam.needsCaps) {
                if (capHasHandler(cid)) {
                    m_out << "    (void)_cap_" << cid << ";\n";
                }
            }

            std::ostringstream bodyCode;
            m_fnEnvDecls.str("");
            m_fnEnvDecls.clear();
            const NodeId body = m_ast.d[lam.exprNode];
            m_escape = analyzeFunctionEscape(m_ast, m_sema, body);
            const bool returnsVal = (lam.returnType != kUnitType && lam.returnType != kNeverType);
            resetLineDirectiveState();
            const std::string tail = (m_ast.kinds[body] == NodeKind::Block) ? emitBlock(body, returnsVal, bodyCode, 1)
                                                                            : emitMoveOrExpr(body, bodyCode, 1);

            if (lam.errorType != kErrorType) {
                if (m_sema.nodeTypes[body] != kNeverType) {
                    const std::string resTmp = freshTmp();
                    bodyCode << "    " << resultCType(lam.returnType, lam.errorType) << " " << resTmp << " = {0};\n"
                             << "    " << resTmp << ".is_err = false;\n";
                    if (returnsVal) {
                        bodyCode << "    " << resTmp << ".u.ok = " << tail << ";\n";
                    } else {
                        bodyCode << "    " << resTmp << ".u.ok = ((stria_unit){0});\n";
                    }
                    emitCleanupsRange(bodyCode, 0, 1, /*isErrorExit=*/false);
                    bodyCode << "    return " << resTmp << ";\n";
                } else {
                    bodyCode << "    stria_trap(\"unreachable\");\n";
                }
            } else if (returnsVal) {
                if (m_sema.nodeTypes[body] != kNeverType) {
                    const std::string retTmp = freshTmp();
                    bodyCode << "    " << cType(lam.returnType) << " " << retTmp << " = " << tail << ";\n";
                    emitCleanupsRange(bodyCode, 0, 1, /*isErrorExit=*/false);
                    bodyCode << "    return " << retTmp << ";\n";
                } else {
                    bodyCode << "    stria_trap(\"unreachable\");\n";
                }
            } else if (m_sema.nodeTypes[body] != kNeverType) {
                if (m_ast.kinds[body] != NodeKind::Block) {
                    emitDiscardValue(bodyCode, tail, m_sema.nodeTypes[body], 1);
                }
                emitCleanupsRange(bodyCode, 0, 1, /*isErrorExit=*/false);
            }
            m_out << m_fnEnvDecls.str();
            m_out << bodyCode.str();
            m_escape.promoted.clear();
            m_scopes.pop_back();
            m_curLambdaCaptures.clear();
            m_out << "}\n\n";
        }
    }

    void emitTestRunner()
    {
        std::vector<uint32_t> validIndices;
        validIndices.reserve(m_opts.selectedTestIndices.size());
        for (uint32_t idx : m_opts.selectedTestIndices) {
            if (idx < m_sema.tests.size()) {
                validIndices.push_back(idx);
            }
        }

        for (uint32_t idx : validIndices) {
            const auto& ti = m_sema.tests[idx];
            m_curReturnType = kUnitType;
            m_curErrorType = kErrorType;
            m_curFnName = ti.modulePath + "::" + ti.name;
            m_scopes.clear();
            m_envDropFloor = 0;
            m_loops.clear();
            m_capVarNames.clear();
            m_curLambdaCaptures.clear();
            if (capHasHandler(kCapClock)) {
                m_capVarNames[kCapClock] = "(&stria_default_clock)";
            }
            if (capHasHandler(kCapRng)) {
                m_capVarNames[kCapRng] = "(&stria_default_rng)";
            }

            resetLineDirectiveState();
            if (ti.declNode != kInvalidNode && ti.declNode < m_ast.spans.size()) {
                emitLineDirective(m_ast.spans[ti.declNode], m_out);
            }
            m_out << "static void stria_test_" << idx << "(void) {\n";
            m_scopes.emplace_back();
            std::ostringstream bodyCode;
            m_fnEnvDecls.str("");
            m_fnEnvDecls.clear();
            const NodeId body = m_ast.a[ti.declNode];
            m_escape = analyzeFunctionEscape(m_ast, m_sema, body);
            resetLineDirectiveState();
            (void)emitBlock(body, false, bodyCode, 1);
            if (m_sema.nodeTypes[body] != kNeverType) {
                emitCleanupsRange(bodyCode, 0, 1, /*isErrorExit=*/false);
            }
            m_escape.promoted.clear();
            m_out << m_fnEnvDecls.str();
            m_out << bodyCode.str();
            m_scopes.pop_back();
            m_inKernel = false;
            m_out << "}\n\n";
        }

        m_out << "STRIA_MAYBE_UNUSED STRIA_NOINLINE static int stria_run_one_test(void (*fn)(void)) {\n"
              << "    stria_tls_trace_len = 0;\n"
              << "    stria_test_err = NULL;\n"
              << "    stria_test_active = 1;\n"
              << "    if (setjmp(stria_test_jmp) == 0) {\n"
              << "        fn();\n"
              << "        stria_test_active = 0;\n"
              << "        return 0;\n"
              << "    }\n"
              << "    stria_test_active = 0;\n"
              << "    return 1;\n"
              << "}\n\n";

        m_out << "STRIA_MAYBE_UNUSED static void stria_write_tsv_field(FILE* fp, const char* s) {\n"
              << "    if (!s) {\n"
              << "        return;\n"
              << "    }\n"
              << "    for (const char* p = s; *p != '\\0'; ++p) {\n"
              << "        if (*p == '\\\\') {\n"
              << "            fputs(\"\\\\\\\\\", fp);\n"
              << "        } else if (*p == '\\t') {\n"
              << "            fputs(\"\\\\t\", fp);\n"
              << "        } else if (*p == '\\n') {\n"
              << "            fputs(\"\\\\n\", fp);\n"
              << "        } else if (*p == '\\r') {\n"
              << "            fputs(\"\\\\r\", fp);\n"
              << "        } else {\n"
              << "            fputc((unsigned char)*p, fp);\n"
              << "        }\n"
              << "    }\n"
              << "}\n\n";

        m_out << "int main(void) {\n";
        if (validIndices.empty()) {
            m_out << "    printf(\"test result: ok. 0 passed, 0 failed\\n\");\n"
                  << "    return 0;\n"
                  << "}\n";
            return;
        }
        m_out << "    static const struct { const char* name; void (*fn)(void); } stria_tests[] = {\n";
        for (uint32_t idx : validIndices) {
            const auto& ti = m_sema.tests[idx];
            const std::string fullName = ti.modulePath.empty() ? ti.name : (ti.modulePath + "::" + ti.name);
            m_out << "        { " << cStringLiteral(fullName) << ", stria_test_" << idx << " },\n";
        }
        m_out << "    };\n"
              << "    const char* seed_env = getenv(\"STRIA_TEST_SEED\");\n"
              << "    bool has_seed = false;\n"
              << "    uint64_t test_seed = 0ULL;\n"
              << "    if (seed_env && seed_env[0] >= '0' && seed_env[0] <= '9') {\n"
              << "        char* endp = NULL;\n"
              << "        errno = 0;\n"
              << "        unsigned long long parsed = strtoull(seed_env, &endp, 10);\n"
              << "        if (errno == 0 && endp && *endp == '\\0' && parsed <= UINT64_MAX) {\n"
              << "            has_seed = true;\n"
              << "            test_seed = (uint64_t)parsed;\n"
              << "        }\n"
              << "    }\n"
              << "    const char* report_path = getenv(\"STRIA_TEST_REPORT_FILE\");\n"
              << "    FILE* report_fp = (report_path && report_path[0] != '\\0') ? fopen(report_path, \"wb\") : NULL;\n"
              << "    const size_t total = sizeof(stria_tests) / sizeof(stria_tests[0]);\n"
              << "    size_t passed = 0;\n"
              << "    size_t failed = 0;\n"
              << "    for (size_t i = 0; i < total; ++i) {\n"
              << "        if (has_seed) {\n"
              << "            stria_default_rng_state = test_seed;\n"
              << "        }\n"
              << "        const uint64_t t0 = stria_default_clock_now_ns();\n"
              << "        const int rc = stria_run_one_test(stria_tests[i].fn);\n"
              << "        const uint64_t t1 = stria_default_clock_now_ns();\n"
              << "        const uint64_t elapsed_ns = (t1 >= t0) ? (t1 - t0) : 0ULL;\n"
              << "        if (rc == 0) {\n"
              << "            printf(\"PASS %s\\n\", stria_tests[i].name);\n"
              << "            if (report_fp) {\n"
              << "                fprintf(report_fp, \"PASS\\t%\" PRIu64 \"\\t\", elapsed_ns);\n"
              << "                stria_write_tsv_field(report_fp, stria_tests[i].name);\n"
              << "                fputc('\\n', report_fp);\n"
              << "                fflush(report_fp);\n"
              << "            }\n"
              << "            ++passed;\n"
              << "        } else {\n"
              << "            const char* err_msg = stria_test_err ? stria_test_err : \"trap\";\n"
              << "            printf(\"FAIL %s: %s\\n\", stria_tests[i].name, err_msg);\n"
              << "            if (report_fp) {\n"
              << "                fprintf(report_fp, \"FAIL\\t%\" PRIu64 \"\\t\", elapsed_ns);\n"
              << "                stria_write_tsv_field(report_fp, stria_tests[i].name);\n"
              << "                fputc('\\t', report_fp);\n"
              << "                stria_write_tsv_field(report_fp, err_msg);\n"
              << "                fputc('\\n', report_fp);\n"
              << "                fflush(report_fp);\n"
              << "            }\n"
              << "            ++failed;\n"
              << "        }\n"
              << "    }\n"
              << "    if (report_fp) {\n"
              << "        fclose(report_fp);\n"
              << "    }\n"
              << "    printf(\"test result: %s. %zu passed, %zu failed\\n\", failed == 0 ? \"ok\" : \"FAILED\", "
                 "passed, failed);\n"
              << "    return failed == 0 ? 0 : 1;\n"
              << "}\n";
    }

    void emitMainWrapper()
    {
        if (m_sema.entryMainFnIdx == UINT32_MAX || m_sema.entryMainFnIdx >= m_sema.fns.size()) {
            return;
        }
        const auto& fn = m_sema.fns[m_sema.entryMainFnIdx];
        if (!fn.hasBody) {
            return;
        }
        const bool hasArgsParam =
            (fn.params.size() == 1 && m_sema.types.kindOf(fn.params[0].type) == TypeKind::ViewSlice
             && !m_sema.types.viewSliceInfo(fn.params[0].type).isMut
             && m_sema.types.viewSliceInfo(fn.params[0].type).elem == kStrType);
        if (!fn.params.empty() && !hasArgsParam) {
            return;
        }
        std::string mainArgs;
        if (hasArgsParam) {
            mainArgs = "_stria_args";
        }
        for (CapId cid : fn.needsCaps) {
            if (!capHasHandler(cid)) {
                continue;
            }
            if (!mainArgs.empty()) {
                mainArgs += ", ";
            }
            if (cid == kCapClock) {
                mainArgs += "&stria_default_clock";
            } else if (cid == kCapRng) {
                mainArgs += "&stria_default_rng";
            }
        }
        const std::string mainCall = fnCName(m_sema.entryMainFnIdx) + "(" + mainArgs + ")";
        if (hasArgsParam) {
            m_out << "int main(int argc, char** argv) {\n"
                  << "    stria_str _args_stack[64];\n"
                  << "    size_t _argc = (argc > 0) ? (size_t)argc : 0u;\n"
                  << "    stria_str* _args_buf = _args_stack;\n"
                  << "    bool _args_heap = false;\n"
                  << "    if (_argc > 64u) {\n"
                  << "        _args_buf = (stria_str*)malloc(stria_checked_mul_size(_argc, sizeof(stria_str)));\n"
                  << "        if (STRIA_UNLIKELY(!_args_buf)) { stria_trap(\"out of memory\"); }\n"
                  << "        _args_heap = true;\n"
                  << "    }\n"
                  << "    for (size_t _i = 0u; _i < _argc; ++_i) {\n"
                  << "        const char* _s = (argv && argv[_i]) ? argv[_i] : \"\";\n"
                  << "        _args_buf[_i] = (stria_str){ _s, strlen(_s) };\n"
                  << "    }\n"
                  << "    " << cType(fn.params[0].type) << " _stria_args = { _args_buf, _argc };\n";
        } else {
            m_out << "int main(void) {\n";
        }
        m_out << "    int _main_rc = 0;\n";
        if (fn.errorType != kErrorType) {
            const std::string resTy = resultCType(fn.returnType, fn.errorType);
            m_out << "    " << resTy << " _main_res = " << mainCall << ";\n"
                  << "    if (_main_res.is_err) {\n"
                  << "        fprintf(stderr, \"stria error in main:\\n\");\n"
                  << "        stria_error_trace_print((stria_error_trace){0u, stria_trace_mark()});\n";
            if (m_sema.types.needsDrop(fn.errorType)) {
                m_out << "        " << dropFnName(fn.errorType) << "(&_main_res.u.err);\n";
            }
            m_out << "        _main_rc = 1;\n"
                  << "    } else {\n";
            if (fn.returnType == kUnitType) {
                m_out << "        _main_rc = 0;\n";
            } else {
                m_out << "        _main_rc = (int)_main_res.u.ok;\n";
            }
            m_out << "    }\n";
        } else if (fn.returnType == kUnitType) {
            m_out << "    " << mainCall << ";\n";
        } else {
            m_out << "    _main_rc = (int)" << mainCall << ";\n";
        }
        if (hasArgsParam) {
            m_out << "    if (_args_heap) { free(_args_buf); }\n";
        }
        m_out << "    return _main_rc;\n}\n";
    }

    static std::string sanitizeCExportPrefix(std::string_view raw)
    {
        std::string tmp;
        tmp.reserve(raw.size());
        bool prevUnderscore = false;
        for (char c : raw) {
            const bool isAlnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
            if (isAlnum) {
                tmp.push_back(c);
                prevUnderscore = false;
            } else if (!prevUnderscore) {
                tmp.push_back('_');
                prevUnderscore = true;
            }
        }
        while (!tmp.empty() && tmp.back() == '_') {
            tmp.pop_back();
        }
        bool hadLeadingUnderscore = false;
        size_t start = 0U;
        while (start < tmp.size() && tmp[start] == '_') {
            hadLeadingUnderscore = true;
            ++start;
        }
        const std::string_view core = std::string_view(tmp).substr(start);
        if (core.empty()) {
            return "stria_lib";
        }
        if (hadLeadingUnderscore || (core[0] >= '0' && core[0] <= '9')) {
            return "stria_" + std::string(core);
        }
        return std::string(core);
    }

    static std::string cExportHeaderGuard(std::string_view prefix)
    {
        std::string out = "STRIA_";
        out.reserve(prefix.size() + 8U);
        for (char c : prefix) {
            if (c >= 'a' && c <= 'z') {
                out.push_back(static_cast<char>(c - 'a' + 'A'));
            } else {
                out.push_back(c);
            }
        }
        out += "_H";
        return out;
    }

    static bool isCCppKeyword(std::string_view s)
    {
        static const std::unordered_set<std::string_view> kKeywords = {
            "alignas",
            "alignof",
            "and",
            "and_eq",
            "asm",
            "auto",
            "bitand",
            "bitor",
            "bool",
            "break",
            "case",
            "catch",
            "char",
            "char16_t",
            "char32_t",
            "char8_t",
            "class",
            "co_await",
            "co_return",
            "co_yield",
            "compl",
            "concept",
            "const",
            "const_cast",
            "consteval",
            "constexpr",
            "constinit",
            "continue",
            "decltype",
            "default",
            "delete",
            "do",
            "double",
            "dynamic_cast",
            "else",
            "enum",
            "explicit",
            "export",
            "extern",
            "false",
            "final",
            "float",
            "for",
            "friend",
            "goto",
            "if",
            "inline",
            "int",
            "long",
            "mutable",
            "namespace",
            "new",
            "noexcept",
            "not",
            "not_eq",
            "nullptr",
            "operator",
            "or",
            "or_eq",
            "override",
            "private",
            "protected",
            "public",
            "register",
            "reinterpret_cast",
            "requires",
            "restrict",
            "return",
            "short",
            "signed",
            "sizeof",
            "static",
            "static_assert",
            "static_cast",
            "struct",
            "switch",
            "template",
            "this",
            "thread_local",
            "throw",
            "true",
            "try",
            "typedef",
            "typeid",
            "typename",
            "union",
            "unsigned",
            "using",
            "virtual",
            "void",
            "volatile",
            "wchar_t",
            "while",
            "xor",
            "xor_eq",
        };
        return kKeywords.contains(s);
    }

    static std::string escapeCApiIdent(std::string_view raw)
    {
        if (raw.empty()) {
            return "arg";
        }
        if (raw.starts_with("_stria_") || raw == "stria_cb_fn_t_" || raw == "stria_cb_fn_ref_t_") {
            return "p" + std::string(raw);
        }
        if (isCCppKeyword(raw)) {
            return std::string(raw) + "_";
        }
        return std::string(raw);
    }

    struct CApiParamNames
    {
        std::string primary;
        std::string secondary;
    };

    static std::string allocUniqueParamName(std::string base, std::unordered_set<std::string>& used)
    {
        if (used.insert(base).second) {
            return base;
        }
        const std::string sep = (!base.empty() && base.back() == '_') ? "" : "_";
        for (uint32_t n = 1U;; ++n) {
            std::string cand = base + sep + std::to_string(n);
            if (used.insert(cand).second) {
                return cand;
            }
        }
    }

    std::vector<CApiParamNames> computeCApiParamNames(const FnDeclInfo& fn) const
    {
        std::vector<CApiParamNames> res;
        res.reserve(fn.params.size());
        std::unordered_set<std::string> used;
        for (size_t i = 0; i < fn.params.size(); ++i) {
            const auto& p = fn.params[i];
            const std::string raw = (p.name != kInvalidSym && !m_strings.view(p.name).empty())
                ? std::string(m_strings.view(p.name))
                : ("arg_" + std::to_string(i));
            const std::string base = escapeCApiIdent(raw);
            const TypeKind k = m_sema.types.kindOf(p.type);
            CApiParamNames names;
            if (k == TypeKind::Str || k == TypeKind::ViewSlice) {
                names.primary = allocUniqueParamName(base + "_ptr", used);
                names.secondary = allocUniqueParamName(base + "_len", used);
            } else {
                names.primary = allocUniqueParamName(base, used);
            }
            res.push_back(std::move(names));
        }
        return res;
    }

    struct CApiResultPair
    {
        TypeId okType = kUnitType;
        TypeId errType = kErrorType;
        std::string cName;
    };

    struct CApiCallbackTypedef
    {
        TypeId cfnType = kErrorType;
        std::string cName;
    };

    struct CApiExportPlan
    {
        std::vector<TypeId> valueTypes;
        std::unordered_set<TypeId> valueSet;
        std::vector<TypeId> opaqueTypes;
        std::unordered_set<TypeId> opaqueSet;
        std::vector<CApiResultPair> resultPairs;
        std::vector<CApiCallbackTypedef> callbackTypedefs;
        std::vector<uint32_t> exportedFns;
        std::unordered_set<uint32_t> exportedFnSet;
        std::unordered_set<uint32_t> collisionSkippedFnSet;
    };

    bool isCApiScalarType(TypeId tid) const
    {
        switch (m_sema.types.kindOf(tid)) {
        case TypeKind::Bool:
        case TypeKind::I8:
        case TypeKind::I16:
        case TypeKind::I32:
        case TypeKind::I64:
        case TypeKind::ISize:
        case TypeKind::U8:
        case TypeKind::U16:
        case TypeKind::U32:
        case TypeKind::U64:
        case TypeKind::USize:
        case TypeKind::F32:
        case TypeKind::F64:
            return true;
        default:
            return false;
        }
    }

    bool isCApiCPtrEligible(TypeId tid) const
    {
        if (m_sema.types.kindOf(tid) != TypeKind::CPtr) {
            return false;
        }
        const TypeId pointee = m_sema.types.cPtrInfo(tid).pointee;
        return pointee == kUnitType || isCApiScalarType(pointee);
    }

    bool isCApiDirectType(TypeId tid) const
    {
        return isCApiScalarType(tid) || isCApiCPtrEligible(tid);
    }

    bool isCApiCFnEligible(TypeId tid) const
    {
        if (m_sema.types.kindOf(tid) != TypeKind::CFn) {
            return false;
        }
        const TypeId fnTy = m_sema.types.cFnInfo(tid).fnType;
        if (fnTy == kErrorType || m_sema.types.kindOf(fnTy) != TypeKind::FnType) {
            return false;
        }
        const auto& fti = m_sema.types.fnTypeInfo(fnTy);
        if (fti.errorType != kErrorType || !fti.needsCaps.empty()) {
            return false;
        }
        if (fti.retType != kUnitType && !isCApiDirectType(fti.retType)) {
            return false;
        }
        for (TypeId pt : fti.paramTypes) {
            if (!isCApiDirectType(pt)) {
                return false;
            }
        }
        return true;
    }

    bool isCApiStructCandidate(TypeId tid) const
    {
        if (m_sema.types.kindOf(tid) != TypeKind::Struct) {
            return false;
        }
        const auto& si = m_sema.types.structInfo(tid);
        if (si.declNode == kInvalidNode || si.moduleId != m_sema.entryModuleId || !si.isPub || si.isGenericInst
            || si.isExternC || si.isUnion || si.isOpaque || si.isCppOpaque || si.isLinear || si.isView
            || si.isThreadConfined) {
            return false;
        }
        if (si.layoutKind != StructLayoutKind::Default && si.layoutKind != StructLayoutKind::ReprC) {
            return false;
        }
        if (si.explicitAlign != 0U) {
            return false;
        }
        return si.isFlat || m_sema.types.isPlain(tid);
    }

    bool isCApiOpaqueStructCandidate(TypeId tid) const
    {
        if (m_sema.types.kindOf(tid) != TypeKind::Struct) {
            return false;
        }
        const auto& si = m_sema.types.structInfo(tid);
        if (si.declNode == kInvalidNode || si.moduleId != m_sema.entryModuleId || !si.isPub || si.isGenericInst
            || si.isExternC || si.isUnion || si.isOpaque || si.isCppOpaque || si.isLinear || si.isView
            || si.isThreadConfined) {
            return false;
        }
        if (si.isFlat || m_sema.types.isPlain(tid) || m_sema.types.isLinear(tid) || m_sema.types.isView(tid)) {
            return false;
        }
        return true;
    }

    bool isCApiEnumCandidate(TypeId tid) const
    {
        if (m_sema.types.kindOf(tid) != TypeKind::Enum) {
            return false;
        }
        const auto& ei = m_sema.types.enumInfo(tid);
        if (ei.declNode == kInvalidNode || ei.moduleId != m_sema.entryModuleId || !ei.isPub || ei.isGenericInst
            || ei.isOpenExternC || ei.isLinear || ei.variants.empty()) {
            return false;
        }
        for (const auto& v : ei.variants) {
            if (!v.payloads.empty()) {
                return false;
            }
        }
        return true;
    }

    bool isCApiDistinctCandidate(TypeId tid) const
    {
        if (m_sema.types.kindOf(tid) != TypeKind::Distinct) {
            return false;
        }
        const auto& di = m_sema.types.distinctInfo(tid);
        return di.declNode != kInvalidNode && di.moduleId == m_sema.entryModuleId && di.isPub && !di.isGenericInst;
    }

    bool isCApiValueTypeRec(TypeId tid, std::unordered_set<TypeId>& visiting, bool allowArray) const
    {
        if (isCApiScalarType(tid)) {
            return true;
        }
        const TypeKind k = m_sema.types.kindOf(tid);
        if (k == TypeKind::Array) {
            const auto& ai = m_sema.types.arrayInfo(tid);
            return allowArray && ai.length > 0U && isCApiValueTypeRec(ai.elem, visiting, true);
        }
        if (k == TypeKind::Enum) {
            return isCApiEnumCandidate(tid);
        }
        if (k == TypeKind::Distinct) {
            if (!isCApiDistinctCandidate(tid)) {
                return false;
            }
            if (!visiting.insert(tid).second) {
                return false;
            }
            const bool ok = isCApiValueTypeRec(m_sema.types.distinctInfo(tid).underlying, visiting, false);
            visiting.erase(tid);
            return ok;
        }
        if (k == TypeKind::Struct) {
            if (!isCApiStructCandidate(tid)) {
                return false;
            }
            if (!visiting.insert(tid).second) {
                return false;
            }
            const auto& si = m_sema.types.structInfo(tid);
            bool ok = true;
            for (const auto& f : si.fields) {
                if (!isCApiValueTypeRec(f.type, visiting, true)) {
                    ok = false;
                    break;
                }
            }
            visiting.erase(tid);
            return ok;
        }
        return false;
    }

    bool isCApiValueType(TypeId tid) const
    {
        std::unordered_set<TypeId> visiting;
        return isCApiValueTypeRec(tid, visiting, false);
    }

    void collectCApiExportedTypes(std::vector<TypeId>& orderedOut, std::unordered_set<TypeId>& exportedSet) const
    {
        std::unordered_set<TypeId> eligible;
        std::vector<TypeId> candidates;
        for (TypeId tid : m_sema.types.allEnumTypes()) {
            if (isCApiEnumCandidate(tid)) {
                eligible.insert(tid);
                candidates.push_back(tid);
            }
        }
        for (TypeId tid : m_sema.types.allDistinctTypes()) {
            if (isCApiValueType(tid)) {
                eligible.insert(tid);
                candidates.push_back(tid);
            }
        }
        for (TypeId tid : m_sema.types.allStructTypes()) {
            if (isCApiValueType(tid)) {
                eligible.insert(tid);
                candidates.push_back(tid);
            }
        }
        std::sort(candidates.begin(), candidates.end());

        std::unordered_set<TypeId> visited;
        auto visit = [&](auto&& self, TypeId tid) -> void {
            if (visited.contains(tid)) {
                return;
            }
            visited.insert(tid);
            const TypeKind k = m_sema.types.kindOf(tid);
            if (k == TypeKind::Distinct) {
                TypeId dep = m_sema.types.distinctInfo(tid).underlying;
                while (m_sema.types.kindOf(dep) == TypeKind::Array) {
                    dep = m_sema.types.arrayInfo(dep).elem;
                }
                if (eligible.contains(dep)) {
                    self(self, dep);
                }
            } else if (k == TypeKind::Struct) {
                for (const auto& f : m_sema.types.structInfo(tid).fields) {
                    TypeId dep = f.type;
                    while (m_sema.types.kindOf(dep) == TypeKind::Array) {
                        dep = m_sema.types.arrayInfo(dep).elem;
                    }
                    if (eligible.contains(dep)) {
                        self(self, dep);
                    }
                }
            }
            orderedOut.push_back(tid);
            exportedSet.insert(tid);
        };

        for (TypeId tid : candidates) {
            visit(visit, tid);
        }
    }

    void collectCApiOpaqueTypes(std::vector<TypeId>& orderedOut, std::unordered_set<TypeId>& opaqueSet) const
    {
        for (TypeId tid : m_sema.types.allStructTypes()) {
            if (isCApiOpaqueStructCandidate(tid)) {
                orderedOut.push_back(tid);
                opaqueSet.insert(tid);
            }
        }
        std::sort(orderedOut.begin(), orderedOut.end());
    }

    bool isOpaqueParamConsumed(const FnParamInfo& p) const
    {
        if (p.mode == ParamMode::Move) {
            return true;
        }
        if (p.mode == ParamMode::Inout || p.mode == ParamMode::InBorrow) {
            return false;
        }
        return !passParamByPtr(p.type, p.mode) && !m_sema.types.isLinear(p.type);
    }

    bool isCApiParamEligible(const FnParamInfo& p, const CApiExportPlan& plan) const
    {
        const TypeKind k = m_sema.types.kindOf(p.type);
        if (k == TypeKind::Str) {
            return p.mode == ParamMode::In || p.mode == ParamMode::InBorrow;
        }
        if (k == TypeKind::ViewSlice) {
            if (p.mode != ParamMode::In && p.mode != ParamMode::InBorrow) {
                return false;
            }
            const TypeId elem = m_sema.types.viewSliceInfo(p.type).elem;
            return isCApiScalarType(elem) || plan.valueSet.contains(elem);
        }
        if (k == TypeKind::CPtr) {
            return (p.mode == ParamMode::In || p.mode == ParamMode::InBorrow) && isCApiCPtrEligible(p.type);
        }
        if (k == TypeKind::CFn) {
            return (p.mode == ParamMode::In || p.mode == ParamMode::InBorrow) && isCApiCFnEligible(p.type);
        }
        if (plan.opaqueSet.contains(p.type)) {
            return p.mode == ParamMode::In || p.mode == ParamMode::InBorrow || p.mode == ParamMode::Inout
                || p.mode == ParamMode::Move;
        }
        if (isCApiScalarType(p.type) || plan.valueSet.contains(p.type)) {
            return p.mode == ParamMode::In || p.mode == ParamMode::InBorrow || p.mode == ParamMode::Inout
                || p.mode == ParamMode::Move;
        }
        return false;
    }

    bool isCApiReturnEligible(TypeId retTy, const CApiExportPlan& plan) const
    {
        if (retTy == kUnitType) {
            return true;
        }
        return isCApiDirectType(retTy) || plan.valueSet.contains(retTy) || plan.opaqueSet.contains(retTy);
    }

    bool isCApiErrorEligible(TypeId errTy, const CApiExportPlan& plan) const
    {
        if (errTy == kErrorType || errTy == kUnitType) {
            return false;
        }
        return isCApiDirectType(errTy) || plan.valueSet.contains(errTy) || plan.opaqueSet.contains(errTy);
    }

    bool isCApiFnExportCandidate(const FnDeclInfo& fn, const CApiExportPlan& plan) const
    {
        if (fn.moduleId != m_sema.entryModuleId || !fn.isPub || !fn.hasBody || fn.isGenericInst || fn.isExternC
            || fn.isKernel) {
            return false;
        }
        if (fn.isImplMethod) {
            if (fn.implOwnerType == kErrorType) {
                return false;
            }
            const bool ownerExported =
                plan.valueSet.contains(fn.implOwnerType) || plan.opaqueSet.contains(fn.implOwnerType);
            if (!ownerExported) {
                return false;
            }
            if (plan.opaqueSet.contains(fn.implOwnerType) && m_strings.view(fn.name) == "destroy") {
                return false;
            }
        }
        return true;
    }

    bool isCApiFnEligible(const FnDeclInfo& fn, const CApiExportPlan& plan) const
    {
        if (!isCApiFnExportCandidate(fn, plan)) {
            return false;
        }
        if (fn.errorType != kErrorType && !isCApiErrorEligible(fn.errorType, plan)) {
            return false;
        }
        for (CapId cid : fn.needsCaps) {
            if (capHasHandler(cid) && cid != kCapClock && cid != kCapRng) {
                return false;
            }
        }
        if (!isCApiReturnEligible(fn.returnType, plan)) {
            return false;
        }
        for (const auto& p : fn.params) {
            if (!isCApiParamEligible(p, plan)) {
                return false;
            }
        }
        return true;
    }

    bool cfnTypesHaveSameSignature(TypeId a, TypeId b) const
    {
        if (a == b) {
            return true;
        }
        const auto& fa = m_sema.types.fnTypeInfo(m_sema.types.cFnInfo(a).fnType);
        const auto& fb = m_sema.types.fnTypeInfo(m_sema.types.cFnInfo(b).fnType);
        return fa.retType == fb.retType && fa.paramTypes == fb.paramTypes;
    }

    CApiExportPlan buildCApiExportPlan(const std::string& prefix) const
    {
        CApiExportPlan plan;
        collectCApiExportedTypes(plan.valueTypes, plan.valueSet);
        collectCApiOpaqueTypes(plan.opaqueTypes, plan.opaqueSet);

        std::unordered_set<std::string> usedTypeNames;
        for (TypeId tid : plan.opaqueTypes) {
            usedTypeNames.insert(cApiTypeName(tid, prefix, plan));
        }
        for (TypeId tid : plan.valueTypes) {
            usedTypeNames.insert(cApiTypeName(tid, prefix, plan));
        }

        std::unordered_set<std::string> usedFnNames;
        for (TypeId tid : plan.opaqueTypes) {
            usedFnNames.insert(cApiTypeName(tid, prefix, plan) + "_destroy");
        }

        for (uint32_t fnIdx = 0; fnIdx < m_sema.fns.size(); ++fnIdx) {
            const auto& fn = m_sema.fns[fnIdx];
            if (!isCApiFnEligible(fn, plan)) {
                continue;
            }
            const std::string sym = cApiExportedFnName(fn, prefix);
            if (!usedFnNames.insert(sym).second) {
                plan.collisionSkippedFnSet.insert(fnIdx);
                continue;
            }
            plan.exportedFns.push_back(fnIdx);
            plan.exportedFnSet.insert(fnIdx);

            if (fn.errorType != kErrorType) {
                const TypeId okTy = normOkType(fn.returnType);
                const TypeId errTy = fn.errorType;
                bool exists = false;
                for (const auto& rp : plan.resultPairs) {
                    if (rp.okType == okTy && rp.errType == errTy) {
                        exists = true;
                        break;
                    }
                }
                if (!exists) {
                    const std::string base = prefix + "_Result_" + cApiTypeTag(okTy) + "_" + cApiTypeTag(errTy);
                    const std::string uniqueName = allocUniqueParamName(base, usedTypeNames);
                    plan.resultPairs.push_back(CApiResultPair{okTy, errTy, uniqueName});
                }
            }
            for (const auto& p : fn.params) {
                if (m_sema.types.kindOf(p.type) != TypeKind::CFn) {
                    continue;
                }
                bool exists = false;
                for (const auto& cb : plan.callbackTypedefs) {
                    if (cfnTypesHaveSameSignature(cb.cfnType, p.type)) {
                        exists = true;
                        break;
                    }
                }
                if (!exists) {
                    const auto& fti = m_sema.types.fnTypeInfo(m_sema.types.cFnInfo(p.type).fnType);
                    std::string base = prefix + "_Cb";
                    if (fti.paramTypes.empty()) {
                        base += "_void";
                    } else {
                        for (TypeId pt : fti.paramTypes) {
                            base += "_" + cApiTypeTag(pt);
                        }
                    }
                    base += "_" + cApiTypeTag(normOkType(fti.retType));
                    const std::string uniqueName = allocUniqueParamName(base, usedTypeNames);
                    plan.callbackTypedefs.push_back(CApiCallbackTypedef{p.type, uniqueName});
                }
            }
        }
        return plan;
    }

    std::string cApiTypeTag(TypeId tid) const
    {
        switch (m_sema.types.kindOf(tid)) {
        case TypeKind::Unit:
        case TypeKind::Never:
        case TypeKind::Error:
            return "void";
        case TypeKind::Bool:
            return "bool";
        case TypeKind::I8:
            return "i8";
        case TypeKind::I16:
            return "i16";
        case TypeKind::I32:
            return "i32";
        case TypeKind::I64:
            return "i64";
        case TypeKind::ISize:
            return "isize";
        case TypeKind::U8:
            return "u8";
        case TypeKind::U16:
            return "u16";
        case TypeKind::U32:
            return "u32";
        case TypeKind::U64:
            return "u64";
        case TypeKind::USize:
            return "usize";
        case TypeKind::F32:
            return "f32";
        case TypeKind::F64:
            return "f64";
        case TypeKind::Distinct:
            return std::string(m_strings.view(m_sema.types.distinctInfo(tid).name));
        case TypeKind::Struct:
            return std::string(m_strings.view(m_sema.types.structInfo(tid).name));
        case TypeKind::Enum:
            return std::string(m_strings.view(m_sema.types.enumInfo(tid).name));
        case TypeKind::CPtr: {
            const auto& cp = m_sema.types.cPtrInfo(tid);
            return std::string(cp.isMut ? "mut_ptr_" : "ptr_") + cApiTypeTag(cp.pointee);
        }
        default:
            return "t" + std::to_string(tid);
        }
    }

    std::string cApiResultTypeName(TypeId okTy, TypeId errTy, const std::string& prefix,
                                   const CApiExportPlan& plan) const
    {
        const TypeId normOk = normOkType(okTy);
        for (const auto& rp : plan.resultPairs) {
            if (rp.okType == normOk && rp.errType == errTy) {
                return rp.cName;
            }
        }
        return prefix + "_Result_" + cApiTypeTag(normOk) + "_" + cApiTypeTag(errTy);
    }

    std::string cApiCallbackTypeName(TypeId cfnTid, const CApiExportPlan& plan) const
    {
        for (const auto& cb : plan.callbackTypedefs) {
            if (cfnTypesHaveSameSignature(cb.cfnType, cfnTid)) {
                return cb.cName;
            }
        }
        return {};
    }

    std::string cApiTypeName(TypeId tid, const std::string& prefix, const CApiExportPlan& plan) const
    {
        if (isCApiScalarType(tid)) {
            return cType(tid);
        }
        const TypeKind k = m_sema.types.kindOf(tid);
        if (k == TypeKind::CPtr) {
            const auto& cp = m_sema.types.cPtrInfo(tid);
            const std::string inner = (cp.pointee == kUnitType) ? std::string("void") : cType(cp.pointee);
            return cp.isMut ? (inner + "*") : ("const " + inner + "*");
        }
        if (k == TypeKind::Distinct && plan.valueSet.contains(tid)) {
            return prefix + "_" + std::string(m_strings.view(m_sema.types.distinctInfo(tid).name));
        }
        if (k == TypeKind::Enum && plan.valueSet.contains(tid)) {
            return prefix + "_" + std::string(m_strings.view(m_sema.types.enumInfo(tid).name));
        }
        if (k == TypeKind::Struct && (plan.valueSet.contains(tid) || plan.opaqueSet.contains(tid))) {
            return prefix + "_" + std::string(m_strings.view(m_sema.types.structInfo(tid).name));
        }
        return cType(tid);
    }

    std::string cApiValueOrHandleTypeName(TypeId tid, const std::string& prefix, const CApiExportPlan& plan) const
    {
        if (plan.opaqueSet.contains(tid)) {
            return cApiTypeName(tid, prefix, plan) + "*";
        }
        return cApiTypeName(tid, prefix, plan);
    }

    void emitCApiCFnDecl(std::ostringstream& dst, TypeId cfnTid, const std::string& varName, const std::string& prefix,
                         const CApiExportPlan& plan) const
    {
        const auto& fti = m_sema.types.fnTypeInfo(m_sema.types.cFnInfo(cfnTid).fnType);
        if (fti.retType == kUnitType) {
            dst << "void";
        } else {
            dst << cApiTypeName(fti.retType, prefix, plan);
        }
        dst << " (*" << varName << ")(";
        if (fti.paramTypes.empty()) {
            dst << "void";
        } else {
            for (size_t i = 0; i < fti.paramTypes.size(); ++i) {
                if (i > 0U) {
                    dst << ", ";
                }
                dst << cApiTypeName(fti.paramTypes[i], prefix, plan);
            }
        }
        dst << ')';
    }

    std::string cApiExportedFnName(const FnDeclInfo& fn, const std::string& prefix) const
    {
        if (fn.isImplMethod && fn.implOwnerType != kErrorType) {
            return prefix + "_" + cApiTypeTag(fn.implOwnerType) + "_" + std::string(m_strings.view(fn.name));
        }
        return prefix + "_" + std::string(m_strings.view(fn.name));
    }

    void emitCApiFieldDecl(std::ostringstream& dst, TypeId tid, const std::string& fieldName, const std::string& prefix,
                           const CApiExportPlan& plan) const
    {
        std::vector<uint64_t> dims;
        TypeId base = tid;
        while (m_sema.types.kindOf(base) == TypeKind::Array) {
            dims.push_back(m_sema.types.arrayInfo(base).length);
            base = m_sema.types.arrayInfo(base).elem;
        }
        dst << cApiTypeName(base, prefix, plan) << ' ' << fieldName;
        for (uint64_t n : dims) {
            dst << '[' << n << ']';
        }
    }

    std::vector<std::string> computeCApiStructFieldNames(const StructInfo& si) const
    {
        std::vector<std::string> res;
        res.reserve(si.fields.size());
        std::unordered_set<std::string> used;
        for (const auto& f : si.fields) {
            res.push_back(allocUniqueParamName(escapeCApiIdent(m_strings.view(f.name)), used));
        }
        return res;
    }

    void emitCApiTypeDecls(std::ostringstream& dst, const std::string& prefix, const CApiExportPlan& plan) const
    {
        if (!plan.opaqueTypes.empty()) {
            for (TypeId tid : plan.opaqueTypes) {
                const std::string cname = cApiTypeName(tid, prefix, plan);
                dst << "typedef struct " << cname << " " << cname << ";\n";
            }
            dst << '\n';
        }
        for (TypeId tid : plan.valueTypes) {
            const TypeKind k = m_sema.types.kindOf(tid);
            if (k == TypeKind::Distinct) {
                const auto& di = m_sema.types.distinctInfo(tid);
                const std::string cname = prefix + "_" + std::string(m_strings.view(di.name));
                dst << "typedef ";
                emitCApiFieldDecl(dst, di.underlying, cname, prefix, plan);
                dst << ";\n\n";
            } else if (k == TypeKind::Enum) {
                const auto& ei = m_sema.types.enumInfo(tid);
                const std::string cname = prefix + "_" + std::string(m_strings.view(ei.name));
                dst << "typedef enum " << cname << " {\n";
                for (size_t vi = 0; vi < ei.variants.size(); ++vi) {
                    dst << "    " << cname << "_" << m_strings.view(ei.variants[vi].name) << " = " << vi;
                    if (vi + 1U < ei.variants.size()) {
                        dst << ',';
                    }
                    dst << '\n';
                }
                dst << "} " << cname << ";\n\n";
            } else if (k == TypeKind::Struct) {
                const auto& si = m_sema.types.structInfo(tid);
                const std::string cname = prefix + "_" + std::string(m_strings.view(si.name));
                dst << "typedef struct " << cname << " {\n";
                if (si.fields.empty()) {
                    dst << "    uint8_t _empty;\n";
                } else {
                    const auto fieldNames = computeCApiStructFieldNames(si);
                    for (size_t fi = 0; fi < si.fields.size(); ++fi) {
                        dst << "    ";
                        emitCApiFieldDecl(dst, si.fields[fi].type, fieldNames[fi], prefix, plan);
                        dst << ";\n";
                    }
                }
                dst << "} " << cname << ";\n\n";
            }
        }
        for (const auto& rp : plan.resultPairs) {
            dst << "typedef struct " << rp.cName << " {\n"
                << "    bool ok;\n";
            if (rp.okType != kUnitType) {
                dst << "    " << cApiValueOrHandleTypeName(rp.okType, prefix, plan) << " value;\n";
            }
            dst << "    " << cApiValueOrHandleTypeName(rp.errType, prefix, plan) << " error;\n"
                << "} " << rp.cName << ";\n\n";
        }
        if (!plan.callbackTypedefs.empty()) {
            for (const auto& cb : plan.callbackTypedefs) {
                dst << "typedef ";
                emitCApiCFnDecl(dst, cb.cfnType, cb.cName, prefix, plan);
                dst << ";\n";
            }
            dst << '\n';
        }
    }

    void emitCApiConstDecls(std::ostringstream& dst, const std::string& prefix, const CApiExportPlan& plan) const
    {
        bool emittedAny = false;
        for (const auto& ci : m_sema.consts) {
            if (ci.moduleId != m_sema.entryModuleId || !ci.isPub || ci.isSynthetic) {
                continue;
            }
            if (ci.foldedValue.kind == ConstValue::Kind::Invalid) {
                continue;
            }
            const ConstValue* val = &ci.foldedValue;
            TypeId rawTy = ci.type;
            while (m_sema.types.kindOf(rawTy) == TypeKind::Distinct && val->kind == ConstValue::Kind::Distinct
                   && !val->elements.empty()) {
                rawTy = m_sema.types.distinctInfo(rawTy).underlying;
                val = &val->elements[0];
            }
            if (!isCApiScalarType(rawTy)) {
                continue;
            }
            if (m_sema.types.kindOf(ci.type) == TypeKind::Distinct && !plan.valueSet.contains(ci.type)) {
                continue;
            }
            const std::string castTy = cApiTypeName(ci.type, prefix, plan);
            const std::string macroName = prefix + "_" + std::string(m_strings.view(ci.name));
            if (val->kind == ConstValue::Kind::Bool) {
                dst << "#define " << macroName << " ((" << castTy << ")" << (val->boolVal ? "true" : "false") << ")\n";
                emittedAny = true;
            } else if (val->kind == ConstValue::Kind::Signed) {
                const std::string lit = formatSignedConstLiteral(val->signedVal, rawTy);
                if (ci.type == rawTy) {
                    dst << "#define " << macroName << " " << lit << "\n";
                } else {
                    dst << "#define " << macroName << " ((" << castTy << ")" << lit << ")\n";
                }
                emittedAny = true;
            } else if (val->kind == ConstValue::Kind::Unsigned) {
                dst << "#define " << macroName << " ((" << castTy << ")" << val->unsignedVal << "ULL)\n";
                emittedAny = true;
            } else if (val->kind == ConstValue::Kind::Float) {
                if (!std::isfinite(val->floatVal)) {
                    continue;
                }
                const std::string lit = formatFloatConstLiteral(val->floatVal, rawTy);
                if (ci.type == rawTy) {
                    dst << "#define " << macroName << " " << lit << "\n";
                } else {
                    dst << "#define " << macroName << " ((" << castTy << ")" << lit << ")\n";
                }
                emittedAny = true;
            }
        }
        if (emittedAny) {
            dst << '\n';
        }
    }

    void emitCApiFnSignature(std::ostringstream& dst, uint32_t fnIdx, const std::string& prefix,
                             const CApiExportPlan& plan, const std::vector<CApiParamNames>& paramNames) const
    {
        const auto& fn = m_sema.fns[fnIdx];
        if (fn.errorType != kErrorType) {
            dst << cApiResultTypeName(fn.returnType, fn.errorType, prefix, plan);
        } else if (fn.returnType == kUnitType) {
            dst << "void";
        } else {
            dst << cApiValueOrHandleTypeName(fn.returnType, prefix, plan);
        }
        dst << ' ' << cApiExportedFnName(fn, prefix) << '(';
        if (fn.params.empty()) {
            dst << "void";
        } else {
            bool first = true;
            for (size_t i = 0; i < fn.params.size(); ++i) {
                const auto& p = fn.params[i];
                const auto& pn = paramNames[i];
                if (!first) {
                    dst << ", ";
                }
                first = false;
                const TypeKind k = m_sema.types.kindOf(p.type);
                if (k == TypeKind::Str) {
                    dst << "const char* " << pn.primary << ", size_t " << pn.secondary;
                } else if (k == TypeKind::ViewSlice) {
                    const auto& vs = m_sema.types.viewSliceInfo(p.type);
                    const std::string elemC = cApiTypeName(vs.elem, prefix, plan);
                    if (!vs.isMut) {
                        dst << "const ";
                    }
                    dst << elemC << "* " << pn.primary << ", size_t " << pn.secondary;
                } else if (k == TypeKind::CFn) {
                    const std::string cbTy = cApiCallbackTypeName(p.type, plan);
                    if (!cbTy.empty()) {
                        dst << cbTy << ' ' << pn.primary;
                    } else {
                        emitCApiCFnDecl(dst, p.type, pn.primary, prefix, plan);
                    }
                } else if (plan.opaqueSet.contains(p.type)) {
                    const std::string hname = cApiTypeName(p.type, prefix, plan);
                    if (isOpaqueParamConsumed(p) || p.mode == ParamMode::Inout) {
                        dst << hname << "* " << pn.primary;
                    } else {
                        dst << "const " << hname << "* " << pn.primary;
                    }
                } else if (p.mode == ParamMode::Inout) {
                    dst << cApiTypeName(p.type, prefix, plan) << "* " << pn.primary;
                } else if (p.mode == ParamMode::InBorrow && k == TypeKind::Struct) {
                    dst << "const " << cApiTypeName(p.type, prefix, plan) << "* " << pn.primary;
                } else {
                    dst << cApiTypeName(p.type, prefix, plan) << ' ' << pn.primary;
                }
            }
        }
        dst << ')';
    }

    void emitCApiDeclsBody(std::ostringstream& dst, const std::string& prefix, const CApiExportPlan& plan) const
    {
        emitCApiTypeDecls(dst, prefix, plan);
        emitCApiConstDecls(dst, prefix, plan);
        if (!plan.opaqueTypes.empty()) {
            for (TypeId tid : plan.opaqueTypes) {
                const std::string cname = cApiTypeName(tid, prefix, plan);
                dst << "void " << cname << "_destroy(" << cname << "* handle);\n";
            }
            dst << '\n';
        }
        for (uint32_t fnIdx : plan.exportedFns) {
            const auto paramNames = computeCApiParamNames(m_sema.fns[fnIdx]);
            emitCApiFnSignature(dst, fnIdx, prefix, plan, paramNames);
            dst << ";\n";
        }
        dst << '\n';
    }

    void emitCApiAssignConv(std::ostringstream& dst, TypeId tid, const std::string& dstExpr, const std::string& srcExpr,
                            bool toInternal, uint32_t depth, const CApiExportPlan& plan) const
    {
        const TypeKind k = m_sema.types.kindOf(tid);
        if (k == TypeKind::Array) {
            const auto& ai = m_sema.types.arrayInfo(tid);
            const std::string idxVar = "_stria_i" + std::to_string(depth);
            indent(dst, depth + 1U);
            dst << "for (size_t " << idxVar << " = 0u; " << idxVar << " < " << ai.length << "u; ++" << idxVar
                << ") {\n";
            const std::string nextDst =
                toInternal ? (dstExpr + ".data[" + idxVar + "]") : (dstExpr + "[" + idxVar + "]");
            const std::string nextSrc =
                toInternal ? (srcExpr + "[" + idxVar + "]") : (srcExpr + ".data[" + idxVar + "]");
            emitCApiAssignConv(dst, ai.elem, nextDst, nextSrc, toInternal, depth + 1U, plan);
            indent(dst, depth + 1U);
            dst << "}\n";
            return;
        }
        indent(dst, depth + 1U);
        if (plan.valueSet.contains(tid)) {
            dst << dstExpr << " = stria_clib_" << (toInternal ? "from_" : "to_") << tid << "(" << srcExpr << ");\n";
        } else {
            dst << dstExpr << " = " << srcExpr << ";\n";
        }
    }

    void emitCApiOpaqueBoxes(std::ostringstream& dst, const std::string& prefix, const CApiExportPlan& plan) const
    {
        if (plan.opaqueTypes.empty()) {
            return;
        }
        dst << "#if defined(_WIN32)\n"
            << "#include <malloc.h>\n"
            << "#endif\n"
            << "STRIA_MAYBE_UNUSED static inline void* stria_clib_box_alloc(size_t sz, size_t al) {\n"
            << "    if (sz == 0u) { sz = 1u; }\n"
            << "    if (al > _Alignof(max_align_t)) {\n"
            << "#if defined(_WIN32)\n"
            << "        return _aligned_malloc(sz, al);\n"
            << "#else\n"
            << "        size_t rem = sz % al;\n"
            << "        size_t padded = (rem == 0u) ? sz : (sz + (al - rem));\n"
            << "        return aligned_alloc(al, padded);\n"
            << "#endif\n"
            << "    }\n"
            << "    return malloc(sz);\n"
            << "}\n"
            << "STRIA_MAYBE_UNUSED static inline void stria_clib_box_free(void* p, size_t al) {\n"
            << "    if (!p) { return; }\n"
            << "#if defined(_WIN32)\n"
            << "    if (al > _Alignof(max_align_t)) {\n"
            << "        _aligned_free(p);\n"
            << "        return;\n"
            << "    }\n"
            << "#else\n"
            << "    (void)al;\n"
            << "#endif\n"
            << "    free(p);\n"
            << "}\n\n";

        for (TypeId tid : plan.opaqueTypes) {
            const std::string pubTy = cApiTypeName(tid, prefix, plan);
            const std::string intTy = cType(tid);
            const bool needsDrop = m_sema.types.needsDrop(tid);
            dst << "struct " << pubTy << " {\n"
                << "    " << intTy << " inner;\n"
                << "};\n\n";
            dst << "STRIA_MAYBE_UNUSED static inline " << pubTy << "* stria_clib_box_" << tid << "(" << intTy
                << " _val) {\n"
                << "    " << pubTy << "* _box = (" << pubTy << "*)stria_clib_box_alloc(sizeof(" << pubTy
                << "), _Alignof(" << pubTy << "));\n"
                << "    if (STRIA_UNLIKELY(!_box)) {\n";
            if (needsDrop) {
                dst << "        " << dropFnName(tid) << "(&_val);\n";
            }
            dst << "        stria_trap(\"out of memory\");\n"
                << "    }\n"
                << "    _box->inner = _val;\n"
                << "    return _box;\n"
                << "}\n\n";
            dst << "STRIA_LIB_EXPORT void " << pubTy << "_destroy(" << pubTy << "* handle) {\n"
                << "    if (!handle) {\n"
                << "        return;\n"
                << "    }\n";
            if (needsDrop) {
                dst << "    " << dropFnName(tid) << "(&handle->inner);\n";
            }
            dst << "    stria_clib_box_free(handle, _Alignof(" << pubTy << "));\n"
                << "}\n\n";
        }
    }

    void emitCApiConverters(std::ostringstream& dst, const std::string& prefix, const CApiExportPlan& plan) const
    {
        for (TypeId tid : plan.valueTypes) {
            const std::string pubTy = cApiTypeName(tid, prefix, plan);
            const std::string intTy = cType(tid);
            const TypeKind k = m_sema.types.kindOf(tid);
            if (k == TypeKind::Distinct) {
                const TypeId und = m_sema.types.distinctInfo(tid).underlying;
                dst << "STRIA_MAYBE_UNUSED static inline " << intTy << " stria_clib_from_" << tid << "(" << pubTy
                    << " _src) {\n"
                    << "    " << intTy << " _dst;\n"
                    << "    memset(&_dst, 0, sizeof(_dst));\n";
                emitCApiAssignConv(dst, und, "_dst.v", "_src", /*toInternal=*/true, 0U, plan);
                dst << "    return _dst;\n}\n";

                dst << "STRIA_MAYBE_UNUSED static inline " << pubTy << " stria_clib_to_" << tid << "(" << intTy
                    << " _src) {\n"
                    << "    " << pubTy << " _dst;\n"
                    << "    memset(&_dst, 0, sizeof(_dst));\n";
                emitCApiAssignConv(dst, und, "_dst", "_src.v", /*toInternal=*/false, 0U, plan);
                dst << "    return _dst;\n}\n\n";
            } else if (k == TypeKind::Enum) {
                const auto& ei = m_sema.types.enumInfo(tid);
                dst << "STRIA_MAYBE_UNUSED static inline " << intTy << " stria_clib_from_" << tid << "(" << pubTy
                    << " _src) {\n"
                    << "    if (STRIA_UNLIKELY((uint32_t)_src >= " << ei.variants.size()
                    << "u)) { stria_trap(\"invalid enum tag\"); }\n"
                    << "    " << intTy << " _dst;\n"
                    << "    _dst.tag = (uint32_t)_src;\n"
                    << "    return _dst;\n}\n";
                dst << "STRIA_MAYBE_UNUSED static inline " << pubTy << " stria_clib_to_" << tid << "(" << intTy
                    << " _src) {\n"
                    << "    return (" << pubTy << ")_src.tag;\n}\n\n";
            } else if (k == TypeKind::Struct) {
                const auto& si = m_sema.types.structInfo(tid);
                const auto fieldNames = computeCApiStructFieldNames(si);
                dst << "STRIA_MAYBE_UNUSED static inline " << intTy << " stria_clib_from_" << tid << "(" << pubTy
                    << " _src) {\n"
                    << "    " << intTy << " _dst;\n"
                    << "    memset(&_dst, 0, sizeof(_dst));\n";
                if (si.fields.empty()) {
                    dst << "    (void)_src;\n";
                } else {
                    for (size_t fi = 0; fi < si.fields.size(); ++fi) {
                        const std::string fnm(m_strings.view(si.fields[fi].name));
                        emitCApiAssignConv(dst, si.fields[fi].type, "_dst.f_" + fnm, "_src." + fieldNames[fi],
                                           /*toInternal=*/true, 0U, plan);
                    }
                }
                dst << "    return _dst;\n}\n";

                dst << "STRIA_MAYBE_UNUSED static inline " << pubTy << " stria_clib_to_" << tid << "(" << intTy
                    << " _src) {\n"
                    << "    " << pubTy << " _dst;\n"
                    << "    memset(&_dst, 0, sizeof(_dst));\n";
                if (si.fields.empty()) {
                    dst << "    (void)_src;\n";
                } else {
                    for (size_t fi = 0; fi < si.fields.size(); ++fi) {
                        const std::string fnm(m_strings.view(si.fields[fi].name));
                        emitCApiAssignConv(dst, si.fields[fi].type, "_dst." + fieldNames[fi], "_src.f_" + fnm,
                                           /*toInternal=*/false, 0U, plan);
                    }
                }
                dst << "    return _dst;\n}\n\n";
            }
        }
    }

    std::string cApiConvertToPublicExpr(TypeId tid, const std::string& expr, const CApiExportPlan& plan) const
    {
        if (plan.opaqueSet.contains(tid)) {
            return "stria_clib_box_" + std::to_string(tid) + "(" + expr + ")";
        }
        if (isCApiDirectType(tid)) {
            return expr;
        }
        return "stria_clib_to_" + std::to_string(tid) + "(" + expr + ")";
    }

    void emitCLibraryExports()
    {
        const std::string prefix = sanitizeCExportPrefix(m_opts.exportPrefix);
        CApiExportPlan plan = buildCApiExportPlan(prefix);

        m_out << "#if defined(_WIN32)\n"
              << "#define STRIA_LIB_EXPORT __declspec(dllexport)\n"
              << "#elif defined(__GNUC__) || defined(__clang__)\n"
              << "#define STRIA_LIB_EXPORT __attribute__((visibility(\"default\")))\n"
              << "#else\n"
              << "#define STRIA_LIB_EXPORT\n"
              << "#endif\n\n";

        emitCApiTypeDecls(m_out, prefix, plan);
        emitCApiOpaqueBoxes(m_out, prefix, plan);
        emitCApiConverters(m_out, prefix, plan);

        for (uint32_t fnIdx = 0; fnIdx < m_sema.fns.size(); ++fnIdx) {
            const auto& fn = m_sema.fns[fnIdx];
            if (!plan.exportedFnSet.contains(fnIdx)) {
                if (plan.collisionSkippedFnSet.contains(fnIdx)) {
                    Diagnostic w;
                    w.code = "W_CLIB_SKIPPED_FN";
                    w.severity = Severity::Warning;
                    w.span = (fn.declNode != kInvalidNode && fn.declNode < m_ast.spans.size())
                        ? m_ast.spans[fn.declNode]
                        : Span{};
                    w.message = "skipping public function '" + std::string(m_strings.view(fn.name))
                        + "' because its C-ABI symbol name collides with another exported symbol";
                    m_diags.emit(std::move(w));
                } else if (isCApiFnExportCandidate(fn, plan)) {
                    Diagnostic w;
                    w.code = "W_CLIB_SKIPPED_FN";
                    w.severity = Severity::Warning;
                    w.span = (fn.declNode != kInvalidNode && fn.declNode < m_ast.spans.size())
                        ? m_ast.spans[fn.declNode]
                        : Span{};
                    w.message = "skipping public function '" + std::string(m_strings.view(fn.name))
                        + "' because its signature is not C-ABI compatible";
                    m_diags.emit(std::move(w));
                }
                continue;
            }
            const auto paramNames = computeCApiParamNames(fn);
            m_out << "STRIA_LIB_EXPORT ";
            emitCApiFnSignature(m_out, fnIdx, prefix, plan, paramNames);
            m_out << " {\n";

            // Phase 1: Validate all pointer, slice, and opaque-handle aliasing preconditions before any free/alloc.
            for (size_t i = 0; i < fn.params.size(); ++i) {
                const auto& p = fn.params[i];
                const auto& pn = paramNames[i];
                const TypeKind k = m_sema.types.kindOf(p.type);
                if (k == TypeKind::Str || k == TypeKind::ViewSlice) {
                    m_out << "    if (STRIA_UNLIKELY(" << pn.secondary << " > 0u && !" << pn.primary
                          << ")) { stria_trap(\"null slice pointer\"); }\n";
                } else if (plan.opaqueSet.contains(p.type)) {
                    m_out << "    if (STRIA_UNLIKELY(!" << pn.primary
                          << ")) { stria_trap(\"null handle argument\"); }\n";
                } else if (p.mode == ParamMode::Inout || (p.mode == ParamMode::InBorrow && k == TypeKind::Struct)) {
                    m_out << "    if (STRIA_UNLIKELY(!" << pn.primary
                          << ")) { stria_trap(\"null pointer argument\"); }\n";
                }
            }
            for (size_t i = 0; i < fn.params.size(); ++i) {
                const auto& pi = fn.params[i];
                if (!plan.opaqueSet.contains(pi.type)) {
                    continue;
                }
                const bool piMutOrMove = isOpaqueParamConsumed(pi) || pi.mode == ParamMode::Inout;
                for (size_t j = i + 1U; j < fn.params.size(); ++j) {
                    const auto& pj = fn.params[j];
                    if (pj.type != pi.type) {
                        continue;
                    }
                    const bool pjMutOrMove = isOpaqueParamConsumed(pj) || pj.mode == ParamMode::Inout;
                    if (piMutOrMove || pjMutOrMove) {
                        m_out << "    if (STRIA_UNLIKELY((const void*)" << paramNames[i].primary << " == (const void*)"
                              << paramNames[j].primary << ")) { stria_trap(\"aliased handle arguments\"); }\n";
                    }
                }
            }

            // Phase 2: Marshal non-consuming parameters (including temporary slice allocations).
            std::vector<std::string> callArgs(fn.params.size());
            std::ostringstream epilogue;
            for (size_t i = 0; i < fn.params.size(); ++i) {
                const auto& p = fn.params[i];
                const auto& pn = paramNames[i];
                const std::string argVar = "_stria_arg_" + std::to_string(i);
                const TypeKind k = m_sema.types.kindOf(p.type);
                if (k == TypeKind::Str) {
                    m_out << "    stria_str " << argVar << " = { " << pn.primary << " ? " << pn.primary << " : \"\", "
                          << pn.secondary << " };\n";
                    callArgs[i] = argVar;
                } else if (k == TypeKind::ViewSlice) {
                    const auto& vs = m_sema.types.viewSliceInfo(p.type);
                    if (isCApiScalarType(vs.elem)) {
                        m_out << "    " << cType(p.type) << " " << argVar << " = { " << pn.primary << ", "
                              << pn.secondary << " };\n";
                    } else {
                        const std::string bufVar = "_stria_buf_" + std::to_string(i);
                        const std::string intElem = cType(vs.elem);
                        m_out << "    " << intElem << "* " << bufVar << " = NULL;\n"
                              << "    if (" << pn.secondary << " > 0u) {\n"
                              << "        " << bufVar << " = (" << intElem << "*)malloc(stria_checked_mul_size("
                              << pn.secondary << ", sizeof(" << intElem << ")));\n"
                              << "        if (STRIA_UNLIKELY(!" << bufVar << ")) { stria_trap(\"out of memory\"); }\n"
                              << "        for (size_t _stria_k = 0u; _stria_k < " << pn.secondary << "; ++_stria_k) { "
                              << bufVar << "[_stria_k] = stria_clib_from_" << vs.elem << "(" << pn.primary
                              << "[_stria_k]); }\n"
                              << "    }\n"
                              << "    " << cType(p.type) << " " << argVar << " = { " << bufVar << ", " << pn.secondary
                              << " };\n";
                        if (vs.isMut) {
                            epilogue << "    for (size_t _stria_k = 0u; _stria_k < " << pn.secondary
                                     << "; ++_stria_k) { " << pn.primary << "[_stria_k] = stria_clib_to_" << vs.elem
                                     << "(" << bufVar << "[_stria_k]); }\n";
                        }
                        epilogue << "    free(" << bufVar << ");\n";
                    }
                    callArgs[i] = argVar;
                } else if (k == TypeKind::CFn || k == TypeKind::CPtr) {
                    callArgs[i] = pn.primary;
                } else if (plan.opaqueSet.contains(p.type)) {
                    if (isOpaqueParamConsumed(p)) {
                        callArgs[i] = argVar;
                    } else if (p.mode == ParamMode::Inout) {
                        callArgs[i] = "&" + pn.primary + "->inner";
                    } else if (passParamByPtr(p.type, p.mode)) {
                        if (!passParamConstPtr(p.type, p.mode)) {
                            callArgs[i] = "((" + cType(p.type) + "*)&" + pn.primary + "->inner)";
                        } else {
                            callArgs[i] = "&" + pn.primary + "->inner";
                        }
                    } else {
                        callArgs[i] = pn.primary + "->inner";
                    }
                } else if (p.mode == ParamMode::Inout) {
                    if (isCApiScalarType(p.type)) {
                        callArgs[i] = pn.primary;
                    } else {
                        m_out << "    " << cType(p.type) << " " << argVar << " = stria_clib_from_" << p.type << "(*"
                              << pn.primary << ");\n";
                        callArgs[i] = "&" + argVar;
                        epilogue << "    *" << pn.primary << " = stria_clib_to_" << p.type << "(" << argVar << ");\n";
                    }
                } else if (p.mode == ParamMode::InBorrow && k == TypeKind::Struct) {
                    m_out << "    " << cType(p.type) << " " << argVar << " = stria_clib_from_" << p.type << "(*"
                          << pn.primary << ");\n";
                    callArgs[i] = passParamByPtr(p.type, p.mode) ? ("&" + argVar) : argVar;
                } else if (isCApiScalarType(p.type)) {
                    callArgs[i] = pn.primary;
                } else {
                    m_out << "    " << cType(p.type) << " " << argVar << " = stria_clib_from_" << p.type << "("
                          << pn.primary << ");\n";
                    callArgs[i] = passParamByPtr(p.type, p.mode) ? ("&" + argVar) : argVar;
                }
            }
            // Phase 3: Unbox and free consumed opaque handles after all validations and allocations succeed.
            for (size_t i = 0; i < fn.params.size(); ++i) {
                const auto& p = fn.params[i];
                if (!plan.opaqueSet.contains(p.type) || !isOpaqueParamConsumed(p)) {
                    continue;
                }
                const auto& pn = paramNames[i];
                const std::string argVar = "_stria_arg_" + std::to_string(i);
                const std::string pubTy = cApiTypeName(p.type, prefix, plan);
                m_out << "    " << cType(p.type) << " " << argVar << " = " << pn.primary << "->inner;\n"
                      << "    stria_clib_box_free(" << pn.primary << ", _Alignof(" << pubTy << "));\n";
            }
            for (CapId cid : fn.needsCaps) {
                if (!capHasHandler(cid)) {
                    continue;
                }
                if (cid == kCapClock) {
                    callArgs.push_back("&stria_default_clock");
                } else if (cid == kCapRng) {
                    callArgs.push_back("&stria_default_rng");
                }
            }

            std::string callExpr = fnCName(fnIdx) + "(";
            for (size_t i = 0; i < callArgs.size(); ++i) {
                if (i > 0U) {
                    callExpr += ", ";
                }
                callExpr += callArgs[i];
            }
            callExpr += ")";

            if (fn.errorType != kErrorType) {
                const std::string resPub = cApiResultTypeName(fn.returnType, fn.errorType, prefix, plan);
                m_out << "    " << resultCType(fn.returnType, fn.errorType) << " _stria_raw_ret = " << callExpr << ";\n"
                      << "    " << resPub << " _stria_ret;\n"
                      << "    memset(&_stria_ret, 0, sizeof(_stria_ret));\n"
                      << "    if (_stria_raw_ret.is_err) {\n"
                      << "        _stria_ret.ok = false;\n"
                      << "        _stria_ret.error = "
                      << cApiConvertToPublicExpr(fn.errorType, "_stria_raw_ret.u.err", plan) << ";\n"
                      << "    } else {\n"
                      << "        _stria_ret.ok = true;\n";
                if (fn.returnType != kUnitType) {
                    m_out << "        _stria_ret.value = "
                          << cApiConvertToPublicExpr(fn.returnType, "_stria_raw_ret.u.ok", plan) << ";\n";
                }
                m_out << "    }\n" << epilogue.str() << "    return _stria_ret;\n";
            } else if (fn.returnType == kUnitType) {
                m_out << "    " << callExpr << ";\n";
                m_out << epilogue.str();
            } else if (plan.opaqueSet.contains(fn.returnType)) {
                m_out << "    " << cType(fn.returnType) << " _stria_raw_ret = " << callExpr << ";\n"
                      << "    " << cApiValueOrHandleTypeName(fn.returnType, prefix, plan)
                      << " _stria_ret = stria_clib_box_" << fn.returnType << "(_stria_raw_ret);\n"
                      << epilogue.str() << "    return _stria_ret;\n";
            } else if (isCApiDirectType(fn.returnType)) {
                m_out << "    " << cApiTypeName(fn.returnType, prefix, plan) << " _stria_ret = " << callExpr << ";\n";
                m_out << epilogue.str();
                m_out << "    return _stria_ret;\n";
            } else {
                m_out << "    " << cType(fn.returnType) << " _stria_raw_ret = " << callExpr << ";\n";
                m_out << "    " << cApiTypeName(fn.returnType, prefix, plan) << " _stria_ret = stria_clib_to_"
                      << fn.returnType << "(_stria_raw_ret);\n";
                m_out << epilogue.str();
                m_out << "    return _stria_ret;\n";
            }
            m_out << "}\n\n";
        }
    }

    enum class CppSelfKind : uint8_t {
        None = 0,
        Static,
        Const,
        Mut,
        Move,
    };

    struct CppCallbackPair
    {
        bool found = false;
        size_t cbParamIdx = 0;
        size_t udParamIdx = 0;
        size_t udArgInCbIdx = 0;
        TypeId cfnType = kErrorType;
        TypeId udType = kErrorType;
    };

    bool isCppUserdataType(TypeId tid) const
    {
        if (m_sema.types.kindOf(tid) != TypeKind::CPtr) {
            return false;
        }
        const TypeId pt = m_sema.types.cPtrInfo(tid).pointee;
        return pt == kUnitType || pt == kU8Type;
    }

    CppCallbackPair findCppCallbackPair(const FnDeclInfo& fn, size_t startParam) const
    {
        CppCallbackPair pair;
        for (size_t i = startParam; i + 1U < fn.params.size(); ++i) {
            if (m_sema.types.kindOf(fn.params[i].type) != TypeKind::CFn) {
                continue;
            }
            const TypeId udTy = fn.params[i + 1U].type;
            if (!isCppUserdataType(udTy)) {
                continue;
            }
            const auto& fti = m_sema.types.fnTypeInfo(m_sema.types.cFnInfo(fn.params[i].type).fnType);
            if (fti.paramTypes.empty()) {
                continue;
            }
            if (fti.paramTypes.back() == udTy) {
                pair.found = true;
                pair.cbParamIdx = i;
                pair.udParamIdx = i + 1U;
                pair.udArgInCbIdx = fti.paramTypes.size() - 1U;
                pair.cfnType = fn.params[i].type;
                pair.udType = udTy;
                return pair;
            }
            if (fti.paramTypes.front() == udTy) {
                pair.found = true;
                pair.cbParamIdx = i;
                pair.udParamIdx = i + 1U;
                pair.udArgInCbIdx = 0U;
                pair.cfnType = fn.params[i].type;
                pair.udType = udTy;
                return pair;
            }
        }
        return pair;
    }

    std::string cppTypeName(TypeId tid, const CApiExportPlan& plan) const
    {
        if (isCApiScalarType(tid)) {
            return cType(tid);
        }
        const TypeKind k = m_sema.types.kindOf(tid);
        if (k == TypeKind::CPtr) {
            const auto& cp = m_sema.types.cPtrInfo(tid);
            const std::string inner = (cp.pointee == kUnitType) ? std::string("void") : cType(cp.pointee);
            return cp.isMut ? (inner + "*") : ("const " + inner + "*");
        }
        if (plan.valueSet.contains(tid) || plan.opaqueSet.contains(tid)) {
            return escapeCApiIdent(cApiTypeTag(tid));
        }
        return cType(tid);
    }

    std::string cppReturnTypeName(const FnDeclInfo& fn, const CApiExportPlan& plan) const
    {
        if (fn.errorType != kErrorType) {
            const std::string okCpp =
                (fn.returnType == kUnitType) ? std::string("void") : cppTypeName(fn.returnType, plan);
            const std::string errCpp = cppTypeName(fn.errorType, plan);
            return "std::expected<" + okCpp + ", " + errCpp + ">";
        }
        if (fn.returnType == kUnitType) {
            return "void";
        }
        return cppTypeName(fn.returnType, plan);
    }

    std::vector<std::string> computeCppParamNames(const FnDeclInfo& fn, size_t startParam) const
    {
        std::vector<std::string> res;
        res.resize(fn.params.size());
        std::unordered_set<std::string> used;
        for (size_t i = startParam; i < fn.params.size(); ++i) {
            const auto& p = fn.params[i];
            const std::string raw = (p.name != kInvalidSym && !m_strings.view(p.name).empty())
                ? std::string(m_strings.view(p.name))
                : ("arg_" + std::to_string(i));
            res[i] = allocUniqueParamName(escapeCApiIdent(raw), used);
        }
        return res;
    }

    struct CppClassMethod
    {
        uint32_t fnIdx = 0;
        std::string cppName;
    };

    std::vector<CppClassMethod> computeCppClassMethods(TypeId ownerTid, const std::string& cls,
                                                       const CApiExportPlan& plan) const
    {
        std::vector<CppClassMethod> res;
        std::unordered_set<std::string> used;
        used.insert(cls);
        used.insert("m_ptr");
        used.insert("from_raw");
        used.insert("reset");
        used.insert("raw");
        used.insert("get");
        used.insert("release");
        for (uint32_t fnIdx : plan.exportedFns) {
            const auto& fn = m_sema.fns[fnIdx];
            if (!fn.isImplMethod || fn.implOwnerType != ownerTid) {
                continue;
            }
            std::string base = escapeCApiIdent(m_strings.view(fn.name));
            if (base == cls || base == "m_ptr" || base == "from_raw" || base == "reset" || base == "raw"
                || base == "get" || base == "release") {
                base += "_";
            }
            const std::string uniq = allocUniqueParamName(std::move(base), used);
            res.push_back(CppClassMethod{fnIdx, uniq});
        }
        return res;
    }

    CppSelfKind classifyCppOpaqueMethod(const FnDeclInfo& fn, TypeId ownerTid) const
    {
        if (!fn.params.empty() && fn.params[0].type == ownerTid) {
            if (isOpaqueParamConsumed(fn.params[0])) {
                return CppSelfKind::Move;
            }
            if (fn.params[0].mode == ParamMode::Inout) {
                return CppSelfKind::Mut;
            }
            return CppSelfKind::Const;
        }
        return CppSelfKind::Static;
    }

    void emitCppParamDecl(std::ostringstream& dst, const FnParamInfo& p, const std::string& pname,
                          const std::string& prefix, const CApiExportPlan& plan) const
    {
        const TypeKind k = m_sema.types.kindOf(p.type);
        if (k == TypeKind::Str) {
            dst << "std::string_view " << pname;
        } else if (k == TypeKind::ViewSlice) {
            const auto& vs = m_sema.types.viewSliceInfo(p.type);
            const std::string elemCpp = cppTypeName(vs.elem, plan);
            dst << "std::span<" << (vs.isMut ? "" : "const ") << elemCpp << "> " << pname;
        } else if (k == TypeKind::CFn) {
            const std::string cbTy = cApiCallbackTypeName(p.type, plan);
            if (!cbTy.empty()) {
                dst << cbTy << ' ' << pname;
            } else {
                emitCApiCFnDecl(dst, p.type, pname, prefix, plan);
            }
        } else if (k == TypeKind::CPtr) {
            dst << cppTypeName(p.type, plan) << ' ' << pname;
        } else if (plan.opaqueSet.contains(p.type)) {
            const std::string hname = cppTypeName(p.type, plan);
            if (isOpaqueParamConsumed(p)) {
                dst << hname << "&& " << pname;
            } else if (p.mode == ParamMode::Inout) {
                dst << hname << "& " << pname;
            } else {
                dst << "const " << hname << "& " << pname;
            }
        } else if (p.mode == ParamMode::Inout) {
            dst << cppTypeName(p.type, plan) << "& " << pname;
        } else if (p.mode == ParamMode::InBorrow && k == TypeKind::Struct) {
            dst << "const " << cppTypeName(p.type, plan) << "& " << pname;
        } else {
            dst << cppTypeName(p.type, plan) << ' ' << pname;
        }
    }

    void emitCppCallbackTemplateHeader(std::ostringstream& dst, const CppCallbackPair& cb, const std::string& prefix,
                                       const CApiExportPlan& plan, const char* pad) const
    {
        const auto& fti = m_sema.types.fnTypeInfo(m_sema.types.cFnInfo(cb.cfnType).fnType);
        dst << pad << "template <typename stria_cb_fn_t_>\n" << pad << "    requires std::invocable<stria_cb_fn_t_&";
        for (size_t i = 0; i < fti.paramTypes.size(); ++i) {
            if (i == cb.udArgInCbIdx) {
                continue;
            }
            dst << ", " << cApiTypeName(fti.paramTypes[i], prefix, plan);
        }
        dst << ">";
        if (fti.retType != kUnitType) {
            dst << " && std::convertible_to<std::invoke_result_t<stria_cb_fn_t_&";
            for (size_t i = 0; i < fti.paramTypes.size(); ++i) {
                if (i == cb.udArgInCbIdx) {
                    continue;
                }
                dst << ", " << cApiTypeName(fti.paramTypes[i], prefix, plan);
            }
            dst << ">, " << cApiTypeName(fti.retType, prefix, plan) << ">";
        }
        dst << '\n';
    }

    void emitCppFnCallAndReturn(std::ostringstream& dst, uint32_t fnIdx, const std::string& prefix,
                                const CApiExportPlan& plan, CppSelfKind selfKind,
                                const std::vector<std::string>& pnames, const CppCallbackPair* lambdaCb) const
    {
        const auto& fn = m_sema.fns[fnIdx];
        const size_t startParam =
            (selfKind == CppSelfKind::Const || selfKind == CppSelfKind::Mut || selfKind == CppSelfKind::Move) ? 1U : 0U;

        std::string udPassExpr;
        if (lambdaCb != nullptr) {
            const auto& fti = m_sema.types.fnTypeInfo(m_sema.types.cFnInfo(lambdaCb->cfnType).fnType);
            const auto& udCp = m_sema.types.cPtrInfo(lambdaCb->udType);
            const std::string cbParamName = pnames[lambdaCb->cbParamIdx];
            dst << "    using stria_cb_fn_ref_t_ = std::remove_reference_t<stria_cb_fn_t_>;\n"
                << "    auto* _stria_ctx = std::addressof(" << cbParamName << ");\n"
                << "    auto _stria_trampoline = +[](";
            for (size_t i = 0; i < fti.paramTypes.size(); ++i) {
                if (i > 0U) {
                    dst << ", ";
                }
                dst << cApiTypeName(fti.paramTypes[i], prefix, plan) << ' ';
                if (i == lambdaCb->udArgInCbIdx) {
                    dst << "_stria_ud";
                } else {
                    dst << "_stria_a" << i;
                }
            }
            const std::string cbRetC =
                (fti.retType == kUnitType) ? std::string("void") : cApiTypeName(fti.retType, prefix, plan);
            dst << ") noexcept -> " << cbRetC << " {\n";
            const std::string recoverExpr =
                "(*static_cast<stria_cb_fn_ref_t_*>(const_cast<void*>(static_cast<const void*>(_stria_ud))))";
            if (fti.retType == kUnitType) {
                dst << "        " << recoverExpr << "(";
            } else {
                dst << "        return static_cast<" << cbRetC << ">(" << recoverExpr << "(";
            }
            bool firstArg = true;
            for (size_t i = 0; i < fti.paramTypes.size(); ++i) {
                if (i == lambdaCb->udArgInCbIdx) {
                    continue;
                }
                if (!firstArg) {
                    dst << ", ";
                }
                firstArg = false;
                dst << "_stria_a" << i;
            }
            if (fti.retType == kUnitType) {
                dst << ");\n";
            } else {
                dst << "));\n";
            }
            dst << "    };\n";

            if (udCp.pointee == kUnitType) {
                udPassExpr = udCp.isMut ? "const_cast<void*>(static_cast<const void*>(_stria_ctx))"
                                        : "static_cast<const void*>(_stria_ctx)";
            } else {
                udPassExpr = udCp.isMut
                    ? "reinterpret_cast<uint8_t*>(const_cast<void*>(static_cast<const void*>(_stria_ctx)))"
                    : "reinterpret_cast<const uint8_t*>(static_cast<const void*>(_stria_ctx))";
            }
        }

        // Sequence borrowed handle .raw() reads before moved handle .release() calls for deterministic aliasing checks.
        bool hasMovedOpaque = (selfKind == CppSelfKind::Move);
        for (size_t i = startParam; !hasMovedOpaque && i < fn.params.size(); ++i) {
            if (plan.opaqueSet.contains(fn.params[i].type) && isOpaqueParamConsumed(fn.params[i])) {
                hasMovedOpaque = true;
            }
        }
        if (hasMovedOpaque) {
            if (selfKind == CppSelfKind::Const) {
                dst << "    const auto* _stria_self = m_ptr;\n";
            } else if (selfKind == CppSelfKind::Mut) {
                dst << "    auto* _stria_self = m_ptr;\n";
            }
            for (size_t i = startParam; i < fn.params.size(); ++i) {
                const auto& p = fn.params[i];
                if (!plan.opaqueSet.contains(p.type) || isOpaqueParamConsumed(p)) {
                    continue;
                }
                if (p.mode == ParamMode::Inout) {
                    dst << "    auto* _stria_h_" << i << " = " << pnames[i] << ".raw();\n";
                } else {
                    dst << "    const auto* _stria_h_" << i << " = " << pnames[i] << ".raw();\n";
                }
            }
            if (selfKind == CppSelfKind::Move) {
                dst << "    auto* _stria_self = release();\n";
            }
            for (size_t i = startParam; i < fn.params.size(); ++i) {
                const auto& p = fn.params[i];
                if (!plan.opaqueSet.contains(p.type) || !isOpaqueParamConsumed(p)) {
                    continue;
                }
                dst << "    auto* _stria_h_" << i << " = " << pnames[i] << ".release();\n";
            }
        }

        std::ostringstream call;
        call << cApiExportedFnName(fn, prefix) << '(';
        bool firstCallArg = true;
        auto addArg = [&](const std::string& a) {
            if (!firstCallArg) {
                call << ", ";
            }
            firstCallArg = false;
            call << a;
        };
        if (selfKind == CppSelfKind::Const || selfKind == CppSelfKind::Mut || selfKind == CppSelfKind::Move) {
            addArg(hasMovedOpaque ? "_stria_self" : "m_ptr");
        }
        for (size_t i = startParam; i < fn.params.size(); ++i) {
            if (lambdaCb != nullptr && i == lambdaCb->cbParamIdx) {
                addArg("_stria_trampoline");
                continue;
            }
            if (lambdaCb != nullptr && i == lambdaCb->udParamIdx) {
                addArg(udPassExpr);
                continue;
            }
            const auto& p = fn.params[i];
            const std::string& pn = pnames[i];
            const TypeKind k = m_sema.types.kindOf(p.type);
            if (k == TypeKind::Str || k == TypeKind::ViewSlice) {
                addArg(pn + ".data()");
                addArg(pn + ".size()");
            } else if (plan.opaqueSet.contains(p.type)) {
                if (hasMovedOpaque) {
                    addArg("_stria_h_" + std::to_string(i));
                } else {
                    addArg(pn + ".raw()");
                }
            } else if (p.mode == ParamMode::Inout || (p.mode == ParamMode::InBorrow && k == TypeKind::Struct)) {
                addArg("&" + pn);
            } else {
                addArg(pn);
            }
        }
        call << ')';

        auto wrapCppValue = [&](TypeId ty, const std::string& expr) -> std::string {
            if (plan.opaqueSet.contains(ty)) {
                return cppTypeName(ty, plan) + "::from_raw(" + expr + ")";
            }
            return expr;
        };

        if (fn.errorType != kErrorType) {
            dst << "    const auto _stria_res = " << call.str() << ";\n"
                << "    if (!_stria_res.ok) {\n"
                << "        return std::unexpected(" << wrapCppValue(fn.errorType, "_stria_res.error") << ");\n"
                << "    }\n";
            if (fn.returnType == kUnitType) {
                dst << "    return {};\n";
            } else {
                dst << "    return " << wrapCppValue(fn.returnType, "_stria_res.value") << ";\n";
            }
        } else if (fn.returnType == kUnitType) {
            dst << "    " << call.str() << ";\n";
        } else {
            dst << "    return " << wrapCppValue(fn.returnType, call.str()) << ";\n";
        }
    }

    void emitCppApiNamespaceBody(std::ostringstream& dst, const std::string& prefix, const CApiExportPlan& plan) const
    {
        std::unordered_set<std::string> usedNsNames;
        for (TypeId tid : plan.opaqueTypes) {
            usedNsNames.insert(cppTypeName(tid, plan));
        }

        // 1. Value type aliases.
        if (!plan.valueTypes.empty()) {
            for (TypeId tid : plan.valueTypes) {
                const std::string cppN = cppTypeName(tid, plan);
                usedNsNames.insert(cppN);
                dst << "using " << cppN << " = " << cApiTypeName(tid, prefix, plan) << ";\n";
            }
            dst << '\n';
        }

        // 2. Constants.
        bool emittedConst = false;
        for (const auto& ci : m_sema.consts) {
            if (ci.moduleId != m_sema.entryModuleId || !ci.isPub || ci.isSynthetic
                || ci.foldedValue.kind == ConstValue::Kind::Invalid) {
                continue;
            }
            const ConstValue* val = &ci.foldedValue;
            TypeId rawTy = ci.type;
            while (m_sema.types.kindOf(rawTy) == TypeKind::Distinct && val->kind == ConstValue::Kind::Distinct
                   && !val->elements.empty()) {
                rawTy = m_sema.types.distinctInfo(rawTy).underlying;
                val = &val->elements[0];
            }
            if (!isCApiScalarType(rawTy)) {
                continue;
            }
            if (m_sema.types.kindOf(ci.type) == TypeKind::Distinct && !plan.valueSet.contains(ci.type)) {
                continue;
            }
            if (val->kind == ConstValue::Kind::Float && !std::isfinite(val->floatVal)) {
                continue;
            }
            const std::string cMacro = prefix + "_" + std::string(m_strings.view(ci.name));
            const std::string escConst = allocUniqueParamName(escapeCApiIdent(m_strings.view(ci.name)), usedNsNames);
            dst << "inline constexpr " << cppTypeName(ci.type, plan) << ' ' << escConst << " = " << cMacro << ";\n";
            emittedConst = true;
        }
        if (emittedConst) {
            dst << '\n';
        }

        // 3. Forward declarations for opaque RAII handle classes.
        if (!plan.opaqueTypes.empty()) {
            for (TypeId tid : plan.opaqueTypes) {
                const std::string cls = cppTypeName(tid, plan);
                usedNsNames.insert(cls);
                dst << "class " << cls << ";\n";
            }
            dst << '\n';
        }

        // Precompute disambiguated method names per opaque class.
        std::vector<std::vector<CppClassMethod>> classMethods;
        classMethods.reserve(plan.opaqueTypes.size());
        for (TypeId tid : plan.opaqueTypes) {
            classMethods.push_back(computeCppClassMethods(tid, cppTypeName(tid, plan), plan));
        }

        // 4. Class definitions for opaque RAII handle classes.
        for (size_t oi = 0; oi < plan.opaqueTypes.size(); ++oi) {
            const TypeId tid = plan.opaqueTypes[oi];
            const std::string cls = cppTypeName(tid, plan);
            const std::string cTy = cApiTypeName(tid, prefix, plan);
            dst << "class " << cls << " final {\n"
                << "public:\n"
                << "    " << cls << "() noexcept = default;\n"
                << "    explicit " << cls << "(" << cTy << "* ptr) noexcept : m_ptr(ptr) {}\n"
                << "    ~" << cls << "() noexcept {\n"
                << "        if (m_ptr != nullptr) {\n"
                << "            " << cTy << "_destroy(m_ptr);\n"
                << "        }\n"
                << "    }\n"
                << "    " << cls << "(const " << cls << "&) = delete;\n"
                << "    " << cls << "& operator=(const " << cls << "&) = delete;\n"
                << "    " << cls << "(" << cls << "&& other) noexcept : m_ptr(std::exchange(other.m_ptr, nullptr)) {}\n"
                << "    " << cls << "& operator=(" << cls << "&& other) noexcept {\n"
                << "        if (this != &other) {\n"
                << "            " << cTy << "* old = std::exchange(m_ptr, std::exchange(other.m_ptr, nullptr));\n"
                << "            if (old != nullptr) {\n"
                << "                " << cTy << "_destroy(old);\n"
                << "            }\n"
                << "        }\n"
                << "        return *this;\n"
                << "    }\n\n"
                << "    [[nodiscard]] static " << cls << " from_raw(" << cTy << "* ptr) noexcept {\n"
                << "        return " << cls << "(ptr);\n"
                << "    }\n"
                << "    [[nodiscard]] explicit operator bool() const noexcept {\n"
                << "        return m_ptr != nullptr;\n"
                << "    }\n"
                << "    [[nodiscard]] " << cTy << "* raw() noexcept { return m_ptr; }\n"
                << "    [[nodiscard]] const " << cTy << "* raw() const noexcept { return m_ptr; }\n"
                << "    [[nodiscard]] " << cTy << "* get() noexcept { return m_ptr; }\n"
                << "    [[nodiscard]] const " << cTy << "* get() const noexcept { return m_ptr; }\n"
                << "    [[nodiscard]] " << cTy << "* release() noexcept { return std::exchange(m_ptr, nullptr); }\n"
                << "    void reset(" << cTy << "* ptr = nullptr) noexcept {\n"
                << "        if (m_ptr == ptr) {\n"
                << "            return;\n"
                << "        }\n"
                << "        " << cTy << "* old = std::exchange(m_ptr, ptr);\n"
                << "        if (old != nullptr) {\n"
                << "            " << cTy << "_destroy(old);\n"
                << "        }\n"
                << "    }\n";

            // Method declarations for inherent impl methods of this opaque type.
            for (const auto& cm : classMethods[oi]) {
                const uint32_t fnIdx = cm.fnIdx;
                const auto& fn = m_sema.fns[fnIdx];
                const CppSelfKind sk = classifyCppOpaqueMethod(fn, tid);
                const size_t startParam = (sk == CppSelfKind::Static) ? 0U : 1U;
                const auto pnames = computeCppParamNames(fn, startParam);
                const std::string retStr = cppReturnTypeName(fn, plan);
                const char* qual = (sk == CppSelfKind::Const) ? " const" : (sk == CppSelfKind::Move) ? " &&" : "";
                dst << "    " << (sk == CppSelfKind::Static ? "static " : "") << retStr << ' ' << cm.cppName << '(';
                for (size_t i = startParam; i < fn.params.size(); ++i) {
                    if (i > startParam) {
                        dst << ", ";
                    }
                    emitCppParamDecl(dst, fn.params[i], pnames[i], prefix, plan);
                }
                dst << ')' << qual << ";\n";

                const CppCallbackPair cb = findCppCallbackPair(fn, startParam);
                if (cb.found) {
                    emitCppCallbackTemplateHeader(dst, cb, prefix, plan, "    ");
                    dst << "    " << (sk == CppSelfKind::Static ? "static " : "") << retStr << ' ' << cm.cppName << '(';
                    bool first = true;
                    for (size_t i = startParam; i < fn.params.size(); ++i) {
                        if (i == cb.udParamIdx) {
                            continue;
                        }
                        if (!first) {
                            dst << ", ";
                        }
                        first = false;
                        if (i == cb.cbParamIdx) {
                            dst << "stria_cb_fn_t_&& " << pnames[i];
                        } else {
                            emitCppParamDecl(dst, fn.params[i], pnames[i], prefix, plan);
                        }
                    }
                    dst << ')' << qual << ";\n";
                }
            }

            dst << "\nprivate:\n"
                << "    " << cTy << "* m_ptr = nullptr;\n"
                << "};\n\n";
        }

        // 5. Out-of-line inline member definitions for opaque RAII handle classes.
        for (size_t oi = 0; oi < plan.opaqueTypes.size(); ++oi) {
            const TypeId tid = plan.opaqueTypes[oi];
            const std::string cls = cppTypeName(tid, plan);
            for (const auto& cm : classMethods[oi]) {
                const uint32_t fnIdx = cm.fnIdx;
                const auto& fn = m_sema.fns[fnIdx];
                const CppSelfKind sk = classifyCppOpaqueMethod(fn, tid);
                const size_t startParam = (sk == CppSelfKind::Static) ? 0U : 1U;
                const auto pnames = computeCppParamNames(fn, startParam);
                const std::string retStr = cppReturnTypeName(fn, plan);
                const char* qual = (sk == CppSelfKind::Const) ? " const" : (sk == CppSelfKind::Move) ? " &&" : "";
                dst << "inline " << retStr << ' ' << cls << "::" << cm.cppName << '(';
                for (size_t i = startParam; i < fn.params.size(); ++i) {
                    if (i > startParam) {
                        dst << ", ";
                    }
                    emitCppParamDecl(dst, fn.params[i], pnames[i], prefix, plan);
                }
                dst << ')' << qual << " {\n";
                emitCppFnCallAndReturn(dst, fnIdx, prefix, plan, sk, pnames, nullptr);
                dst << "}\n\n";

                const CppCallbackPair cb = findCppCallbackPair(fn, startParam);
                if (cb.found) {
                    emitCppCallbackTemplateHeader(dst, cb, prefix, plan, "");
                    dst << "inline " << retStr << ' ' << cls << "::" << cm.cppName << '(';
                    bool first = true;
                    for (size_t i = startParam; i < fn.params.size(); ++i) {
                        if (i == cb.udParamIdx) {
                            continue;
                        }
                        if (!first) {
                            dst << ", ";
                        }
                        first = false;
                        if (i == cb.cbParamIdx) {
                            dst << "stria_cb_fn_t_&& " << pnames[i];
                        } else {
                            emitCppParamDecl(dst, fn.params[i], pnames[i], prefix, plan);
                        }
                    }
                    dst << ')' << qual << " {\n";
                    emitCppFnCallAndReturn(dst, fnIdx, prefix, plan, sk, pnames, &cb);
                    dst << "}\n\n";
                }
            }
        }

        // 6. Free functions in namespace (top-level pub fns and inherent impl methods on value types).
        for (uint32_t fnIdx : plan.exportedFns) {
            const auto& fn = m_sema.fns[fnIdx];
            if (fn.isImplMethod && plan.opaqueSet.contains(fn.implOwnerType)) {
                continue;
            }
            const auto pnames = computeCppParamNames(fn, 0U);
            const std::string rawFname = fn.isImplMethod
                ? (cApiTypeTag(fn.implOwnerType) + "_" + std::string(m_strings.view(fn.name)))
                : std::string(m_strings.view(fn.name));
            const std::string fname = allocUniqueParamName(escapeCApiIdent(rawFname), usedNsNames);
            const std::string retStr = cppReturnTypeName(fn, plan);
            dst << "inline " << retStr << ' ' << fname << '(';
            for (size_t i = 0; i < fn.params.size(); ++i) {
                if (i > 0U) {
                    dst << ", ";
                }
                emitCppParamDecl(dst, fn.params[i], pnames[i], prefix, plan);
            }
            dst << ") {\n";
            emitCppFnCallAndReturn(dst, fnIdx, prefix, plan, CppSelfKind::None, pnames, nullptr);
            dst << "}\n\n";

            const CppCallbackPair cb = findCppCallbackPair(fn, 0U);
            if (cb.found) {
                emitCppCallbackTemplateHeader(dst, cb, prefix, plan, "");
                dst << "inline " << retStr << ' ' << fname << '(';
                bool first = true;
                for (size_t i = 0; i < fn.params.size(); ++i) {
                    if (i == cb.udParamIdx) {
                        continue;
                    }
                    if (!first) {
                        dst << ", ";
                    }
                    first = false;
                    if (i == cb.cbParamIdx) {
                        dst << "stria_cb_fn_t_&& " << pnames[i];
                    } else {
                        emitCppParamDecl(dst, fn.params[i], pnames[i], prefix, plan);
                    }
                }
                dst << ") {\n";
                emitCppFnCallAndReturn(dst, fnIdx, prefix, plan, CppSelfKind::None, pnames, &cb);
                dst << "}\n\n";
            }
        }
    }

    static void indent(std::ostringstream& out, uint32_t level)
    {
        for (uint32_t i = 0; i < level; ++i) {
            out << "    ";
        }
    }

    void emitDropCall(std::ostringstream& out, const std::string& lval, TypeId tid, uint32_t ind)
    {
        if (m_sema.types.needsDrop(tid)) {
            indent(out, ind);
            out << dropFnName(tid) << "(&" << lval << ");\n";
        }
    }

    void emitDiscardValue(std::ostringstream& out, const std::string& val, TypeId tid, uint32_t ind)
    {
        if (val.empty() || tid == kNeverType || tid == kErrorType) {
            return;
        }
        if (m_sema.types.needsDrop(tid)) {
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(tid) << " " << tmp << " = " << val << ";\n";
            emitDropCall(out, tmp, tid, ind);
        } else if (tid != kUnitType) {
            indent(out, ind);
            out << "(void)(" << val << ");\n";
        }
    }

    void emitCleanupsRange(std::ostringstream& out, size_t stopDepth, uint32_t ind, bool isErrorExit = false)
    {
        const size_t effectiveStop = std::max(stopDepth, m_cleanupFloor);
        if (m_scopes.empty() || effectiveStop >= m_scopes.size()) {
            return;
        }
        for (size_t d = m_scopes.size(); d-- > effectiveStop;) {
            const auto items = m_scopes[d];
            for (size_t i = items.size(); i-- > 0;) {
                const auto& item = items[i];
                if (item.isDefer) {
                    if (!isErrorExit && item.isErrOnly) {
                        continue;
                    }
                    m_scopes.emplace_back();
                    const size_t deferDepth = m_scopes.size() - 1;
                    const size_t prevFloor = m_cleanupFloor;
                    const auto prevCaps = m_capVarNames;
                    m_cleanupFloor = deferDepth;
                    m_capVarNames = item.capVarNames;
                    const std::string dv = emitMoveOrExpr(item.deferExpr, out, ind);
                    emitDiscardValue(out, dv, m_sema.nodeTypes[item.deferExpr], ind);
                    emitCleanupsRange(out, deferDepth, ind, isErrorExit);
                    m_capVarNames = prevCaps;
                    m_cleanupFloor = prevFloor;
                    m_scopes.pop_back();
                } else if (!item.traceResetVar.empty()) {
                    if (!isErrorExit) {
                        indent(out, ind);
                        out << "stria_trace_reset(" << item.traceResetVar << ");\n";
                    }
                } else if (!item.unlockMutexPtr.empty()) {
                    indent(out, ind);
                    out << "pthread_mutex_unlock(" << item.unlockMutexPtr << ");\n";
                } else if (!item.scopeFinishVar.empty()) {
                    indent(out, ind);
                    out << "stria_scope_finish(&" << item.scopeFinishVar << ");\n";
                } else if (!item.arenaRestorePtr.empty()) {
                    indent(out, ind);
                    out << item.arenaRestorePtr << "->len = " << item.arenaRestoreMark << ";\n";
                } else if (!item.allocRestoreVar.empty()) {
                    indent(out, ind);
                    out << "stria_tls_alloc_hook = " << item.allocRestoreVar << ";\n";
                } else if (item.isDropEnv) {
                    indent(out, ind);
                    out << "stria_env_drop_" << item.dropEnvLamId << "(&" << item.dropTmpName << ");\n";
                } else if (item.dropLocalId != 0) {
                    if (const auto* pi = promotedLocalInfo(item.dropLocalId)) {
                        indent(out, ind);
                        if (pi->isString) {
                            out << "stria_string_drop_stack(&" << localCName(item.dropLocalId) << ", "
                                << localSbufName(item.dropLocalId) << ");\n";
                        } else {
                            out << dropFnName(item.dropType) << "_stack(&" << localCName(item.dropLocalId) << ", "
                                << localSbufName(item.dropLocalId) << ");\n";
                        }
                    } else {
                        emitDropCall(out, localCName(item.dropLocalId), item.dropType, ind);
                    }
                } else if (!item.dropTmpName.empty()) {
                    emitDropCall(out, item.dropTmpName, item.dropType, ind);
                }
            }
        }
    }

    std::string emitBlock(NodeId blk, bool wantValue, std::ostringstream& out, uint32_t ind)
    {
        if (blk == kInvalidNode || m_ast.kinds[blk] != NodeKind::Block) {
            return "((stria_unit){0})";
        }
        m_scopes.emplace_back();
        const size_t myDepth = m_scopes.size() - 1;
        const uint32_t s = m_ast.a[blk];
        const uint32_t c = m_ast.b[blk];
        std::string result = "((stria_unit){0})";
        bool terminated = false;

        for (uint32_t i = 0; i < c; ++i) {
            const NodeId st = listItem(s, i);
            const bool isLast = (i + 1 == c);
            result = emitStmt(st, isLast && wantValue, out, ind);
            if (m_sema.nodeTypes[st] == kNeverType || result.empty()) {
                terminated = true;
                break;
            }
        }

        if (!terminated) {
            const TypeId blkTy = m_sema.nodeTypes[blk];
            if (wantValue && !result.empty() && blkTy != kUnitType && blkTy != kNeverType) {
                const std::string resTmp = freshTmp();
                indent(out, ind);
                out << cType(blkTy) << " " << resTmp << " = " << result << ";\n";
                emitCleanupsRange(out, myDepth, ind);
                result = resTmp;
            } else {
                emitCleanupsRange(out, myDepth, ind);
            }
        }
        m_scopes.pop_back();
        return result;
    }

    bool emitPromotedLocalDecl(uint32_t lid, const PromotedLocalInfo& pi, NodeId init, std::ostringstream& out,
                               uint32_t ind)
    {
        const TargetKind tk = m_sema.nodeTargetKinds[init];
        const uint32_t s = m_ast.a[init];
        std::string argVal;
        if (tk == TargetKind::VecWithCapacity || tk == TargetKind::StringWithCapacity
            || tk == TargetKind::StringFromStr) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            argVal = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || argVal.empty()) {
                return false;
            }
        }
        const std::string lnm = localCName(lid);
        const std::string sbuf = localSbufName(lid);
        const std::string capStr = std::to_string(pi.initCap) + "u";
        indent(out, ind);
        if (pi.isString) {
            out << "uint8_t " << sbuf << "[" << pi.initCap << "];\n";
        } else {
            out << cType(pi.elemType) << " " << sbuf << "[" << pi.initCap << "];\n";
        }
        indent(out, ind);
        if (tk == TargetKind::VecNew) {
            out << cType(pi.type) << " " << lnm << " = { " << sbuf << ", 0u, " << capStr << " };\n";
        } else if (tk == TargetKind::VecWithCapacity) {
            out << cType(pi.type) << " " << lnm << " = " << cType(pi.type) << "_with_capacity_stack(" << argVal << ", "
                << sbuf << ", " << capStr << ");\n";
        } else if (tk == TargetKind::StringNew) {
            out << "stria_string " << lnm << " = { " << sbuf << ", 0u, " << capStr << " };\n";
        } else if (tk == TargetKind::StringWithCapacity) {
            out << "stria_string " << lnm << " = stria_string_with_capacity_stack(" << argVal << ", " << sbuf << ", "
                << capStr << ");\n";
        } else {
            out << "stria_string " << lnm << " = stria_string_from_str_stack(" << argVal << ", " << sbuf << ", "
                << capStr << ");\n";
        }
        indent(out, ind);
        out << "(void)" << lnm << ";\n";
        m_scopes.back().push_back(CleanupItem::makeDropLocal(lid, pi.type));
        return true;
    }

    std::string emitStmt(NodeId st, bool wantValue, std::ostringstream& out, uint32_t ind)
    {
        if (st != kInvalidNode && st < m_ast.spans.size()) {
            emitLineDirective(m_ast.spans[st], out);
        }
        switch (m_ast.kinds[st]) {
        case NodeKind::LetStmt: {
            const NodeId pat = m_ast.a[st];
            const NodeId init = m_ast.c[st];
            uint32_t letLid = 0;
            if (pat != kInvalidNode && m_ast.kinds[pat] == NodeKind::PatternPath
                && m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
                letLid = m_sema.nodeTargets[pat];
                if (const auto* pi = promotedLocalInfo(letLid)) {
                    if (!emitPromotedLocalDecl(letLid, *pi, init, out, ind)) {
                        return {};
                    }
                    return "((stria_unit){0})";
                }
            }
            const std::string val = emitMoveOrExpr(init, out, ind);
            if (m_sema.nodeTypes[init] == kNeverType || val.empty()) {
                return {};
            }
            emitBindPattern(pat, val, m_sema.nodeTypes[pat], out, ind);
            if (letLid != 0) {
                RangeDetail::recordLetFacts(m_range, m_ast, m_sema, m_strings, letLid, init);
            }
            return "((stria_unit){0})";
        }
        case NodeKind::VarStmt: {
            const uint32_t lid = m_sema.nodeTargets[st];
            const TypeId ty = m_sema.locals[lid].type;
            const NodeId init = m_ast.b[st];
            if (const auto* pi = promotedLocalInfo(lid)) {
                if (!emitPromotedLocalDecl(lid, *pi, init, out, ind)) {
                    return {};
                }
                return "((stria_unit){0})";
            }
            const std::string val = emitMoveOrExpr(init, out, ind);
            if (m_sema.nodeTypes[init] == kNeverType || val.empty()) {
                return {};
            }
            indent(out, ind);
            out << cType(ty) << " " << localCName(lid) << " = " << val << ";\n";
            indent(out, ind);
            out << "(void)" << localCName(lid) << ";\n";
            if (m_sema.types.needsDrop(ty)) {
                m_scopes.back().push_back(CleanupItem::makeDropLocal(lid, ty));
            }
            RangeDetail::recordLetFacts(m_range, m_ast, m_sema, m_strings, lid, init);
            return "((stria_unit){0})";
        }
        case NodeKind::AssignStmt: {
            const NodeId lhs = m_ast.a[st];
            const NodeId rhs = m_ast.b[st];
            const TypeId lhsTy = m_sema.nodeTypes[lhs];
            const TypeId rhsTy = m_sema.nodeTypes[rhs];
            const uint32_t rootMut = RangeDetail::placeRootLocal(m_ast, m_sema, lhs);
            const bool isDirectLocal = (lhs != kInvalidNode && m_ast.kinds[lhs] == NodeKind::IdentExpr
                                        && m_sema.nodeTargetKinds[lhs] == TargetKind::Local);
            IntRange assignNewR;
            uint32_t assignAliasLid = 0;
            if (isDirectLocal && rootMut != 0 && RangeDetail::isSideEffectFreeExpr(m_ast, m_sema, rhs)) {
                assignNewR = RangeDetail::evalExprRange(m_range, m_ast, m_sema, m_strings, rhs);
                if (m_ast.kinds[rhs] == NodeKind::IdentExpr && m_sema.nodeTargetKinds[rhs] == TargetKind::Local) {
                    const uint32_t src = m_sema.nodeTargets[rhs];
                    if (src != rootMut) {
                        assignAliasLid = src;
                    }
                }
            }
            auto applyAssignRangeUpdate = [&]() {
                if (rootMut != 0) {
                    m_range.invalidateLocal(rootMut);
                    if (isDirectLocal) {
                        if (assignNewR.valid) {
                            m_range.recordIntRange(rootMut, assignNewR);
                        }
                        if (assignAliasLid != 0) {
                            m_range.recordEqLocal(rootMut, assignAliasLid);
                        }
                    }
                } else if (!RangeDetail::isIndexedPlace(m_ast, lhs)) {
                    m_range.clear();
                }
            };
            // Handle @packed struct field writes (including nested @packed structs) and strided std140 array writes.
            if (lhs != kInvalidNode && m_ast.kinds[lhs] == NodeKind::FieldExpr) {
                const NodeId base = m_ast.a[lhs];
                const TypeId bt = m_sema.nodeTypes[base];
                if (m_sema.types.kindOf(bt) == TypeKind::Struct
                    && m_sema.types.structInfo(bt).layoutKind == StructLayoutKind::Packed) {
                    emitPackedFieldAssign(lhs, rhs, out, ind);
                    applyAssignRangeUpdate();
                    return "((stria_unit){0})";
                }
                if (isStridedStd140Field(bt, m_ast.names[lhs])) {
                    const std::string b = emitPlace(base, out, ind);
                    if (bt == kNeverType || b.empty()) {
                        return {};
                    }
                    const std::string bPtr = freshTmp();
                    indent(out, ind);
                    out << cType(bt) << "* " << bPtr << " = &(" << b << ");\n";
                    const std::string rval = emitMoveOrExpr(rhs, out, ind);
                    if (rhsTy == kNeverType || rval.empty()) {
                        indent(out, ind);
                        out << "(void)" << bPtr << ";\n";
                        return {};
                    }
                    indent(out, ind);
                    out << cType(bt) << "_set_" << m_strings.view(m_ast.names[lhs]) << "(" << bPtr << ", " << rval
                        << ");\n";
                    applyAssignRangeUpdate();
                    return "((stria_unit){0})";
                }
            }
            const std::string lval = emitPlace(lhs, out, ind);
            if (lhsTy == kNeverType || lval.empty()) {
                return {};
            }
            const std::string pTmp = freshTmp();
            indent(out, ind);
            out << cType(lhsTy) << "* " << pTmp << " = &(" << lval << ");\n";
            const std::string rval = emitMoveOrExpr(rhs, out, ind);
            if (rhsTy == kNeverType || rval.empty()) {
                indent(out, ind);
                out << "(void)" << pTmp << ";\n";
                return {};
            }
            if (m_sema.types.needsDrop(lhsTy)) {
                emitDropCall(out, "(*" + pTmp + ")", lhsTy, ind);
            }
            indent(out, ind);
            out << "(*" << pTmp << ") = " << rval << ";\n";
            applyAssignRangeUpdate();
            return "((stria_unit){0})";
        }
        case NodeKind::DeferStmt:
            m_scopes.back().push_back(CleanupItem::makeDefer(m_ast.a[st], m_capVarNames));
            return "((stria_unit){0})";
        case NodeKind::ErrDeferStmt:
            m_scopes.back().push_back(CleanupItem::makeErrDefer(m_ast.a[st], m_capVarNames));
            return "((stria_unit){0})";
        case NodeKind::WithStmt: {
            const uint32_t bs = m_ast.a[st];
            const uint32_t bc = m_ast.b[st];
            const NodeId body = m_ast.c[st];
            const auto savedCaps = m_capVarNames;
            const TypeId stmtTy = m_sema.nodeTypes[st];
            const bool hasVal = wantValue && stmtTy != kUnitType && stmtTy != kNeverType;
            std::string resTmp;
            if (hasVal) {
                resTmp = freshTmp();
                indent(out, ind);
                out << cType(stmtTy) << " " << resTmp << ";\n";
            }
            indent(out, ind);
            out << "{\n";
            std::vector<std::pair<CapId, std::string>> stagedCaps;
            std::vector<std::pair<std::string, std::string>> scratchRestores;
            std::vector<std::pair<std::string, uint32_t>> stagedAllocs;
            bool diverged = false;
            for (uint32_t i = 0; i < bc; ++i) {
                const NodeId bind = listItem(bs, i);
                if (bind == kInvalidNode || m_ast.kinds[bind] != NodeKind::CapBind) {
                    continue;
                }
                const TargetKind btk = m_sema.nodeTargetKinds[bind];
                const NodeId valNode = m_ast.a[bind];
                if (btk == TargetKind::WithAllocBind) {
                    const uint32_t bindIdx = m_sema.nodeTargets[bind];
                    const std::string allocPlace = emitPlace(valNode, out, ind + 1);
                    if (m_sema.nodeTypes[valNode] == kNeverType || allocPlace.empty()) {
                        diverged = true;
                        break;
                    }
                    const std::string ctxVar = freshTmp();
                    indent(out, ind + 1);
                    out << "void* " << ctxVar << " = (void*)&(" << allocPlace << ");\n";
                    stagedAllocs.emplace_back(ctxVar, bindIdx);
                    continue;
                }
                const CapId cid = m_sema.nodeTargets[bind];
                if (cid == kCapScratch) {
                    const std::string arenaPlace = emitPlace(valNode, out, ind + 1);
                    if (m_sema.nodeTypes[valNode] == kNeverType || arenaPlace.empty()) {
                        diverged = true;
                        break;
                    }
                    const std::string ptrVar = freshTmp();
                    const std::string markVar = freshTmp();
                    indent(out, ind + 1);
                    out << "stria_bump_arena* " << ptrVar << " = &(" << arenaPlace << ");\n";
                    indent(out, ind + 1);
                    out << "size_t " << markVar << " = " << ptrVar << "->len;\n";
                    indent(out, ind + 1);
                    out << "(void)" << ptrVar << "; (void)" << markVar << ";\n";
                    stagedCaps.emplace_back(cid, ptrVar);
                    scratchRestores.emplace_back(ptrVar, markVar);
                    continue;
                }
                const std::string hv = emitExpr(valNode, out, ind + 1);
                if (m_sema.nodeTypes[valNode] == kNeverType || hv.empty()) {
                    diverged = true;
                    break;
                }
                if (!capHasHandler(cid)) {
                    indent(out, ind + 1);
                    out << "(void)(" << hv << ");\n";
                    continue;
                }
                const std::string valVar = freshTmp();
                const std::string ptrVar = freshTmp();
                indent(out, ind + 1);
                out << "const " << capCType(cid) << " " << valVar << " = " << hv << ";\n";
                indent(out, ind + 1);
                out << "const " << capCType(cid) << "* " << ptrVar << " = &" << valVar << ";\n";
                indent(out, ind + 1);
                out << "(void)" << ptrVar << ";\n";
                stagedCaps.emplace_back(cid, ptrVar);
            }
            if (!diverged) {
                for (const auto& [cid, ptrVar] : stagedCaps) {
                    m_capVarNames[cid] = ptrVar;
                }
                m_scopes.emplace_back();
                const size_t withDepth = m_scopes.size() - 1;
                for (const auto& [ptrVar, markVar] : scratchRestores) {
                    m_scopes.back().push_back(CleanupItem::makeArenaRestore(ptrVar, markVar));
                }
                for (const auto& [ctxVar, bindIdx] : stagedAllocs) {
                    const std::string savedVar = freshTmp();
                    indent(out, ind + 1);
                    out << "stria_alloc_hook " << savedVar << " = stria_tls_alloc_hook;\n";
                    indent(out, ind + 1);
                    out << "stria_tls_alloc_hook = (stria_alloc_hook){ " << ctxVar << ", stria_alloc_tramp_alloc_"
                        << bindIdx << ", stria_alloc_tramp_realloc_" << bindIdx << ", stria_alloc_tramp_free_"
                        << bindIdx << " };\n";
                    m_scopes.back().push_back(CleanupItem::makeAllocRestore(savedVar));
                }
                const size_t prevEnvDropFloor = m_envDropFloor;
                if (!stagedAllocs.empty()) {
                    m_envDropFloor = withDepth;
                }
                const std::string bv = emitBlock(body, hasVal, out, ind + 1);
                m_envDropFloor = prevEnvDropFloor;
                if (m_sema.nodeTypes[body] != kNeverType) {
                    if (hasVal && !bv.empty()) {
                        indent(out, ind + 1);
                        out << resTmp << " = " << bv << ";\n";
                    }
                    emitCleanupsRange(out, withDepth, ind + 1);
                }
                m_scopes.pop_back();
            }
            indent(out, ind);
            out << "}\n";
            m_capVarNames = savedCaps;
            return (diverged || !hasVal) ? (diverged ? std::string{} : "((stria_unit){0})") : resTmp;
        }
        case NodeKind::ScopeStmt: {
            const uint32_t scopeIdx = m_sema.nodeTargets[st];
            const auto& si = m_sema.scopeStmts[scopeIdx];
            const NodeId body = m_ast.a[st];
            const TypeId stmtTy = m_sema.nodeTypes[st];
            const bool hasVal = wantValue && stmtTy != kUnitType && stmtTy != kNeverType;
            std::string resTmp;
            if (hasVal) {
                resTmp = freshTmp();
                indent(out, ind);
                out << cType(stmtTy) << " " << resTmp << ";\n";
            }
            indent(out, ind);
            out << "{\n";
            const std::string scName = localCName(si.handleLocalId);
            const std::string cnName = freshTmp();
            indent(out, ind + 1);
            out << "stria_cancel_node " << cnName << ";\n";
            indent(out, ind + 1);
            out << "atomic_init(&" << cnName << ".cancelled, false);\n";
            indent(out, ind + 1);
            out << cnName << ".parent = stria_tls_cancel;\n";
            indent(out, ind + 1);
            out << "stria_scope " << scName << " = { NULL, &" << cnName << ", stria_tls_cancel };\n";
            indent(out, ind + 1);
            out << "stria_tls_cancel = &" << cnName << ";\n";
            indent(out, ind + 1);
            out << "(void)" << scName << ";\n";
            m_scopes.emplace_back();
            const size_t scDepth = m_scopes.size() - 1;
            m_scopes.back().push_back(CleanupItem::makeScopeFinish(scName));
            const std::string bv = emitBlock(body, hasVal, out, ind + 1);
            if (m_sema.nodeTypes[body] != kNeverType) {
                if (hasVal && !bv.empty()) {
                    indent(out, ind + 1);
                    out << resTmp << " = " << bv << ";\n";
                }
                emitCleanupsRange(out, scDepth, ind + 1);
            }
            m_scopes.pop_back();
            indent(out, ind);
            out << "}\n";
            if (stmtTy == kNeverType) {
                return {};
            }
            return hasVal ? resTmp : "((stria_unit){0})";
        }
        case NodeKind::WeakStmt: {
            const uint32_t weakIdx = m_sema.nodeTargets[st];
            const auto& wi = m_sema.weakStmts[weakIdx];
            const NodeId lockExpr = m_ast.a[st];
            const NodeId fastBlock = m_ast.b[st];
            const NodeId upgBlock = m_ast.c[st];
            const TypeId stmtTy = m_sema.nodeTypes[st];
            const bool hasVal = wantValue && stmtTy != kUnitType && stmtTy != kNeverType;
            std::string resTmp;
            if (hasVal) {
                resTmp = freshTmp();
                indent(out, ind);
                out << cType(stmtTy) << " " << resTmp << ";\n";
            }
            indent(out, ind);
            out << "{\n";
            m_scopes.emplace_back();
            const size_t outerWeakDepth = m_scopes.size() - 1;
            std::string wlPtr;
            bool lockDiverged = false;
            if (isPlaceExpr(lockExpr)) {
                const std::string place = emitPlace(lockExpr, out, ind + 1);
                if (m_sema.nodeTypes[lockExpr] == kNeverType || place.empty()) {
                    lockDiverged = true;
                } else {
                    wlPtr = freshTmp();
                    indent(out, ind + 1);
                    out << cType(wi.weakLockType) << "* " << wlPtr << " = &(" << place << ");\n";
                }
            } else {
                const std::string lv = emitMoveOrExpr(lockExpr, out, ind + 1);
                if (m_sema.nodeTypes[lockExpr] == kNeverType || lv.empty()) {
                    lockDiverged = true;
                } else {
                    const std::string hold = freshTmp();
                    indent(out, ind + 1);
                    out << cType(wi.weakLockType) << " " << hold << " = " << lv << ";\n";
                    m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, wi.weakLockType));
                    wlPtr = freshTmp();
                    indent(out, ind + 1);
                    out << cType(wi.weakLockType) << "* " << wlPtr << " = &" << hold << ";\n";
                }
            }
            bool diverged = lockDiverged;
            if (!lockDiverged) {
                (void)emitBlock(fastBlock, false, out, ind + 1);
                if (m_sema.nodeTypes[fastBlock] == kNeverType) {
                    diverged = true;
                } else {
                    indent(out, ind + 1);
                    out << "if (!" << wlPtr << "->inner) { stria_trap(\"WeakLock is uninitialized\"); }\n";
                    indent(out, ind + 1);
                    out << "if (pthread_mutex_lock(&" << wlPtr
                        << "->inner->mu) != 0) { stria_trap(\"WeakLock re-entrant lock\"); }\n";
                    m_scopes.emplace_back();
                    const size_t lockDepth = m_scopes.size() - 1;
                    m_scopes.back().push_back(CleanupItem::makeUnlockMutex("&" + wlPtr + "->inner->mu"));
                    const TypeId innerTy = m_sema.types.weakLockInfo(wi.weakLockType).inner;
                    indent(out, ind + 1);
                    out << cType(innerTy) << "* " << localCName(wi.dataLocalId) << " = &" << wlPtr << "->inner->val;\n";
                    indent(out, ind + 1);
                    out << "(void)" << localCName(wi.dataLocalId) << ";\n";
                    const std::string uv = emitBlock(upgBlock, hasVal, out, ind + 1);
                    if (m_sema.nodeTypes[upgBlock] == kNeverType) {
                        diverged = true;
                    } else {
                        if (hasVal && !uv.empty()) {
                            indent(out, ind + 1);
                            out << resTmp << " = " << uv << ";\n";
                        }
                        emitCleanupsRange(out, lockDepth, ind + 1);
                    }
                    m_scopes.pop_back();
                }
            }
            if (!diverged) {
                emitCleanupsRange(out, outerWeakDepth, ind + 1);
            }
            m_scopes.pop_back();
            indent(out, ind);
            out << "}\n";
            if (diverged || stmtTy == kNeverType) {
                return {};
            }
            return hasVal ? resTmp : "((stria_unit){0})";
        }
        case NodeKind::ReturnStmt: {
            const NodeId valNode = m_ast.a[st];
            if (m_curErrorType != kErrorType) {
                const std::string resTy = resultCType(m_curReturnType, m_curErrorType);
                const std::string rt = freshTmp();
                if (valNode != kInvalidNode && m_curReturnType != kUnitType && m_curReturnType != kNeverType) {
                    const std::string v = emitMoveOrExpr(valNode, out, ind);
                    if (m_sema.nodeTypes[valNode] == kNeverType || v.empty()) {
                        return {};
                    }
                    indent(out, ind);
                    out << resTy << " " << rt << " = {0}; " << rt << ".is_err = false; " << rt << ".u.ok = " << v
                        << ";\n";
                    if (m_curFnIdx != std::numeric_limits<uint32_t>::max()) {
                        emitFnEnsures(m_curFnIdx, valNode, rt + ".u.ok", true, out, ind);
                    }
                } else {
                    if (valNode != kInvalidNode) {
                        const std::string v = emitMoveOrExpr(valNode, out, ind);
                        if (v.empty()) {
                            return {};
                        }
                        emitDiscardValue(out, v, m_sema.nodeTypes[valNode], ind);
                    }
                    indent(out, ind);
                    out << resTy << " " << rt << " = {0}; " << rt << ".is_err = false; " << rt
                        << ".u.ok = ((stria_unit){0});\n";
                    if (m_curFnIdx != std::numeric_limits<uint32_t>::max()) {
                        emitFnEnsures(m_curFnIdx, kInvalidNode, "", false, out, ind);
                    }
                }
                emitCleanupsRange(out, 0, ind, /*isErrorExit=*/false);
                indent(out, ind);
                out << "return " << rt << ";\n";
                return {};
            }
            if (valNode != kInvalidNode && m_curReturnType != kUnitType && m_curReturnType != kNeverType) {
                const std::string v = emitMoveOrExpr(valNode, out, ind);
                if (m_sema.nodeTypes[valNode] == kNeverType || v.empty()) {
                    return {};
                }
                const std::string rt = freshTmp();
                indent(out, ind);
                out << cType(m_curReturnType) << " " << rt << " = " << v << ";\n";
                if (m_curFnIdx != std::numeric_limits<uint32_t>::max()) {
                    emitFnEnsures(m_curFnIdx, valNode, rt, true, out, ind);
                }
                emitCleanupsRange(out, 0, ind, /*isErrorExit=*/false);
                indent(out, ind);
                out << "return " << rt << ";\n";
            } else {
                if (valNode != kInvalidNode) {
                    const std::string v = emitMoveOrExpr(valNode, out, ind);
                    if (v.empty()) {
                        return {};
                    }
                    emitDiscardValue(out, v, m_sema.nodeTypes[valNode], ind);
                }
                if (m_curFnIdx != std::numeric_limits<uint32_t>::max()) {
                    emitFnEnsures(m_curFnIdx, kInvalidNode, "", false, out, ind);
                }
                emitCleanupsRange(out, 0, ind, /*isErrorExit=*/false);
                indent(out, ind);
                out << "return;\n";
            }
            return {};
        }
        case NodeKind::BreakStmt: {
            if (LoopTarget* lt = findLoopTarget(m_ast.names[st])) {
                lt->usedBreak = true;
                emitCleanupsRange(out, lt->scopeDepth, ind);
                indent(out, ind);
                out << "goto " << lt->breakLabel << ";\n";
            }
            return {};
        }
        case NodeKind::ContinueStmt: {
            if (LoopTarget* lt = findLoopTarget(m_ast.names[st])) {
                lt->usedContinue = true;
                emitCleanupsRange(out, lt->scopeDepth, ind);
                indent(out, ind);
                out << "goto " << lt->continueLabel << ";\n";
            }
            return {};
        }
        case NodeKind::ForStmt:
            emitForStmt(st, out, ind);
            return "((stria_unit){0})";
        case NodeKind::ExprStmt: {
            const NodeId expr = m_ast.a[st];
            const TypeId ety = m_sema.nodeTypes[expr];
            const std::string e = emitMoveOrExpr(expr, out, ind);
            if (e.empty()) {
                return {};
            }
            if (!wantValue) {
                emitDiscardValue(out, e, ety, ind);
                return "((stria_unit){0})";
            }
            return e;
        }
        default:
            return "((stria_unit){0})";
        }
    }

    LoopTarget* findLoopTarget(SymId label)
    {
        if (m_loops.empty()) {
            return nullptr;
        }
        if (label == kInvalidSym) {
            return &m_loops.back();
        }
        for (auto it = m_loops.rbegin(); it != m_loops.rend(); ++it) {
            if (it->label == label) {
                return &(*it);
            }
        }
        return &m_loops.back();
    }

    bool extractContainerPlace(NodeId expr, uint32_t& rootLid, SymId& fieldSym, TypeId& containerTy, TypeId& elemTy,
                               bool& isVec) const
    {
        if (expr == kInvalidNode || expr >= m_ast.kinds.size()) {
            return false;
        }
        const TypeId ty = m_sema.nodeTypes[expr];
        const TypeKind tk = m_sema.types.kindOf(ty);
        if (tk != TypeKind::Vec && tk != TypeKind::TempVec && tk != TypeKind::ViewSlice) {
            return false;
        }
        if (m_ast.kinds[expr] == NodeKind::IdentExpr && m_sema.nodeTargetKinds[expr] == TargetKind::Local) {
            rootLid = m_sema.nodeTargets[expr];
            fieldSym = kInvalidSym;
        } else if (m_ast.kinds[expr] == NodeKind::FieldExpr) {
            const NodeId obj = m_ast.a[expr];
            if (obj == kInvalidNode || m_ast.kinds[obj] != NodeKind::IdentExpr
                || m_sema.nodeTargetKinds[obj] != TargetKind::Local) {
                return false;
            }
            const TypeId objTy = m_sema.nodeTypes[obj];
            if (m_sema.types.kindOf(objTy) != TypeKind::Struct) {
                return false;
            }
            const auto& si = m_sema.types.structInfo(objTy);
            if (si.layoutKind == StructLayoutKind::Packed || si.isUnion) {
                return false;
            }
            rootLid = m_sema.nodeTargets[obj];
            fieldSym = m_ast.names[expr];
        } else {
            return false;
        }
        containerTy = ty;
        if (tk == TypeKind::Vec) {
            elemTy = m_sema.types.vecInfo(ty).elem;
            isVec = true;
        } else if (tk == TypeKind::TempVec) {
            elemTy = m_sema.types.tempVecInfo(ty).elem;
            isVec = true;
        } else {
            elemTy = m_sema.types.viewSliceInfo(ty).elem;
            isVec = false;
        }
        return true;
    }

    const HoistedContainer* findHoistedContainer(NodeId base) const
    {
        if (m_hoistedContainers.empty()) {
            return nullptr;
        }
        uint32_t rootLid = 0;
        SymId fieldSym = kInvalidSym;
        TypeId containerTy = kErrorType;
        TypeId elemTy = kErrorType;
        bool isVec = false;
        if (!extractContainerPlace(base, rootLid, fieldSym, containerTy, elemTy, isVec)) {
            return nullptr;
        }
        for (const auto& hc : m_hoistedContainers) {
            if (hc.rootLid == rootLid && hc.fieldSym == fieldSym) {
                return &hc;
            }
        }
        return nullptr;
    }

    std::string containerPlaceCExpr(uint32_t rootLid, SymId fieldSym) const
    {
        if (fieldSym == kInvalidSym) {
            return localRef(rootLid);
        }
        const TypeId rootTy = m_sema.locals[rootLid].type;
        return "(" + localRef(rootLid) + "." + structFieldPrefix(rootTy) + std::string(m_strings.view(fieldSym)) + ")";
    }

    bool isScalarTypeForRestrict(TypeId ty) const
    {
        const TypeKind k = m_sema.types.kindOf(RangeDetail::unwrapDistinct(m_sema.types, ty));
        return k == TypeKind::Unit || k == TypeKind::Bool || (k >= TypeKind::I8 && k <= TypeKind::F64);
    }

    struct LoopHoistPlan
    {
        std::vector<HoistedContainer> containers;
        std::unordered_set<NodeId> fastProvenIdxNodes;
        std::vector<std::pair<uint32_t, uint32_t>> domPairs;
        bool allowVecRestrict = true;
    };

    bool analyzeLoopHoist(NodeId body, uint32_t rangeIndLid, LoopHoistPlan& plan) const
    {
        if (body == kInvalidNode || rangeIndLid == 0 || m_inKernel || !m_curLambdaCaptures.empty()
            || !m_hoistedContainers.empty()) {
            return false;
        }
        std::unordered_set<uint32_t> capturedLocals;
        for (const auto& lam : m_sema.lambdas) {
            for (const auto& cap : lam.captures) {
                capturedLocals.insert(cap.localId);
            }
        }
        std::unordered_set<uint32_t> declaredLocals;
        std::unordered_set<uint32_t> disqualifiedRoots;
        std::vector<HoistedContainer> candidates;
        std::vector<std::pair<NodeId, uint32_t>> rangeIdxSites;
        bool allowRestrict = true;
        bool abortScan = false;
        uint32_t budget = 768U;

        auto findOrAddCandidate = [&](NodeId expr, bool isMut) -> int32_t {
            uint32_t rootLid = 0;
            SymId fieldSym = kInvalidSym;
            TypeId containerTy = kErrorType;
            TypeId elemTy = kErrorType;
            bool isVec = false;
            if (!extractContainerPlace(expr, rootLid, fieldSym, containerTy, elemTy, isVec)) {
                return -1;
            }
            if (!isVec) {
                allowRestrict = false;
            }
            for (size_t i = 0; i < candidates.size(); ++i) {
                if (candidates[i].rootLid == rootLid && candidates[i].fieldSym == fieldSym) {
                    if (isMut) {
                        candidates[i].isMutAccess = true;
                    }
                    return static_cast<int32_t>(i);
                }
            }
            HoistedContainer hc;
            hc.rootLid = rootLid;
            hc.fieldSym = fieldSym;
            hc.containerTy = containerTy;
            hc.elemTy = elemTy;
            hc.isVec = isVec;
            hc.isMutAccess = isMut;
            candidates.push_back(std::move(hc));
            return static_cast<int32_t>(candidates.size() - 1);
        };

        auto recordPatternLocals = [&](auto& self, NodeId pat) -> void {
            if (pat == kInvalidNode || pat >= m_ast.kinds.size()) {
                return;
            }
            const NodeKind pk = m_ast.kinds[pat];
            if (pk == NodeKind::PatternPath && m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
                declaredLocals.insert(m_sema.nodeTargets[pat]);
                return;
            }
            if (pk == NodeKind::PatternTuple || pk == NodeKind::PatternOr) {
                for (uint32_t i = 0; i < m_ast.b[pat]; ++i) {
                    self(self, listItem(m_ast.a[pat], i));
                }
                return;
            }
            if (pk == NodeKind::PatternStruct) {
                for (uint32_t i = 0; i < m_ast.b[pat]; ++i) {
                    const NodeId pf = listItem(m_ast.a[pat], i);
                    if (pf != kInvalidNode) {
                        self(self, m_ast.a[pf]);
                    }
                }
            }
        };

        auto rootLocalThroughIndex = [&](NodeId expr) -> uint32_t {
            NodeId cur = expr;
            for (int depth = 0; depth < 32 && cur != kInvalidNode; ++depth) {
                const NodeKind ck = m_ast.kinds[cur];
                if (ck == NodeKind::IdentExpr && m_sema.nodeTargetKinds[cur] == TargetKind::Local) {
                    return m_sema.nodeTargets[cur];
                }
                if (ck == NodeKind::FieldExpr || ck == NodeKind::TupleIndexExpr || ck == NodeKind::IndexExpr
                    || ck == NodeKind::MoveExpr) {
                    cur = m_ast.a[cur];
                } else {
                    break;
                }
            }
            return 0U;
        };

        auto isUnsafeUnhoistedType = [&](TypeId ty) -> bool {
            const TypeKind tk = m_sema.types.kindOf(ty);
            return tk == TypeKind::Vec || tk == TypeKind::TempVec || tk == TypeKind::ViewSlice
                || m_sema.types.needsDrop(ty) || m_sema.types.isView(ty) || m_sema.types.isInteriorMut(ty)
                || isCPtrType(ty);
        };

        auto isPureLocalFieldChain = [&](NodeId expr) -> bool {
            NodeId cur = expr;
            for (int depth = 0; depth < 16 && cur != kInvalidNode; ++depth) {
                const NodeKind ck = m_ast.kinds[cur];
                if (ck == NodeKind::IdentExpr && m_sema.nodeTargetKinds[cur] == TargetKind::Local) {
                    return true;
                }
                if (ck == NodeKind::FieldExpr || ck == NodeKind::TupleIndexExpr) {
                    cur = m_ast.a[cur];
                } else {
                    return false;
                }
            }
            return false;
        };

        auto scanNode = [&](auto& self, NodeId id) -> void {
            if (abortScan || id == kInvalidNode || id >= m_ast.kinds.size()) {
                return;
            }
            if (budget == 0U) {
                abortScan = true;
                return;
            }
            --budget;
            switch (m_ast.kinds[id]) {
            case NodeKind::LiteralExpr:
            case NodeKind::EmbedExpr:
            case NodeKind::DotVariantExpr:
            case NodeKind::ContinueStmt:
                return;
            case NodeKind::IdentExpr:
                if (m_sema.nodeTargetKinds[id] == TargetKind::Local && isUnsafeUnhoistedType(m_sema.nodeTypes[id])) {
                    disqualifiedRoots.insert(m_sema.nodeTargets[id]);
                    allowRestrict = false;
                }
                return;
            case NodeKind::LambdaExpr:
            case NodeKind::ScopeStmt:
            case NodeKind::WeakStmt:
            case NodeKind::RaceExpr:
            case NodeKind::DeferStmt:
            case NodeKind::ErrDeferStmt:
            case NodeKind::WithStmt:
            case NodeKind::TrustExpr:
                abortScan = true;
                return;
            case NodeKind::Block: {
                for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                    self(self, listItem(m_ast.a[id], i));
                }
                self(self, m_ast.c[id]);
                return;
            }
            case NodeKind::LetStmt:
                recordPatternLocals(recordPatternLocals, m_ast.a[id]);
                self(self, m_ast.c[id]);
                return;
            case NodeKind::VarStmt:
                declaredLocals.insert(m_sema.nodeTargets[id]);
                self(self, m_ast.b[id]);
                return;
            case NodeKind::ForStmt: {
                recordPatternLocals(recordPatternLocals, m_ast.a[id]);
                const NodeId iter = m_ast.b[id];
                if (iter == kInvalidNode || m_ast.kinds[iter] != NodeKind::RangeExpr) {
                    allowRestrict = false;
                    const uint32_t root = rootLocalThroughIndex(iter);
                    if (root != 0U) {
                        const TypeId itTy = m_sema.nodeTypes[iter];
                        const TypeKind itTk = m_sema.types.kindOf(itTy);
                        if ((m_ast.flags[id] & kFlagInout) != 0 || itTk == TypeKind::Vec || itTk == TypeKind::TempVec
                            || itTk == TypeKind::ViewSlice) {
                            disqualifiedRoots.insert(root);
                        }
                    }
                }
                self(self, iter);
                self(self, m_ast.c[id]);
                return;
            }
            case NodeKind::LoopExpr:
                self(self, m_ast.a[id]);
                return;
            case NodeKind::AssignStmt: {
                const NodeId lhs = m_ast.a[id];
                NodeId matchedIdxNode = kInvalidNode;
                std::vector<NodeId> chainIdxExprs;
                NodeId cur = lhs;
                for (int depth = 0; depth < 32 && cur != kInvalidNode; ++depth) {
                    const NodeKind ck = m_ast.kinds[cur];
                    if (ck == NodeKind::IndexExpr) {
                        chainIdxExprs.push_back(m_ast.b[cur]);
                        uint32_t tmpRoot = 0;
                        SymId tmpField = kInvalidSym;
                        TypeId tmpCty = kErrorType;
                        TypeId tmpEty = kErrorType;
                        bool tmpIsVec = false;
                        if (extractContainerPlace(m_ast.a[cur], tmpRoot, tmpField, tmpCty, tmpEty, tmpIsVec)) {
                            matchedIdxNode = cur;
                            break;
                        }
                        cur = m_ast.a[cur];
                    } else if (ck == NodeKind::FieldExpr || ck == NodeKind::TupleIndexExpr) {
                        cur = m_ast.a[cur];
                    } else {
                        break;
                    }
                }
                if (matchedIdxNode != kInvalidNode) {
                    const int32_t ci = findOrAddCandidate(m_ast.a[matchedIdxNode], /*isMut=*/true);
                    if (ci >= 0) {
                        const NodeId idxExpr = m_ast.b[matchedIdxNode];
                        if (idxExpr != kInvalidNode && m_ast.kinds[idxExpr] == NodeKind::IdentExpr
                            && m_sema.nodeTargetKinds[idxExpr] == TargetKind::Local
                            && m_sema.nodeTargets[idxExpr] == rangeIndLid && !isProvenInBounds(matchedIdxNode)) {
                            rangeIdxSites.emplace_back(matchedIdxNode, static_cast<uint32_t>(ci));
                        }
                        for (NodeId ie : chainIdxExprs) {
                            self(self, ie);
                        }
                    } else {
                        self(self, lhs);
                    }
                } else {
                    const uint32_t root = rootLocalThroughIndex(lhs);
                    if (root != 0U) {
                        disqualifiedRoots.insert(root);
                    }
                    self(self, lhs);
                }
                self(self, m_ast.b[id]);
                return;
            }
            case NodeKind::MoveExpr: {
                const uint32_t root = rootLocalThroughIndex(m_ast.a[id]);
                if (root != 0U) {
                    disqualifiedRoots.insert(root);
                }
                allowRestrict = false;
                self(self, m_ast.a[id]);
                return;
            }
            case NodeKind::IndexExpr: {
                const int32_t ci = findOrAddCandidate(m_ast.a[id], /*isMut=*/false);
                if (ci >= 0) {
                    const NodeId idxExpr = m_ast.b[id];
                    if (idxExpr != kInvalidNode && m_ast.kinds[idxExpr] == NodeKind::IdentExpr
                        && m_sema.nodeTargetKinds[idxExpr] == TargetKind::Local
                        && m_sema.nodeTargets[idxExpr] == rangeIndLid && !isProvenInBounds(id)) {
                        rangeIdxSites.emplace_back(id, static_cast<uint32_t>(ci));
                    }
                    self(self, idxExpr);
                } else {
                    self(self, m_ast.a[id]);
                    self(self, m_ast.b[id]);
                }
                return;
            }
            case NodeKind::CallExpr: {
                const TargetKind tk = m_sema.nodeTargetKinds[id];
                if (tk == TargetKind::ClosureCall || tk == TargetKind::CFnCall || tk == TargetKind::CapCall
                    || tk == TargetKind::VecAsSlice || tk == TargetKind::VecAsMutSlice
                    || tk == TargetKind::TempVecAsSlice || tk == TargetKind::TempVecAsMutSlice) {
                    allowRestrict = false;
                }
                if (tk == TargetKind::Fn) {
                    const uint32_t fi = m_sema.nodeTargets[id];
                    if (fi < m_sema.fns.size() && (m_sema.fns[fi].isExternC || m_sema.fns[fi].isCppBridge)) {
                        allowRestrict = false;
                    }
                }
                self(self, m_ast.c[id]);
                for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                    const NodeId arg = listItem(m_ast.a[id], i);
                    if (arg == kInvalidNode) {
                        continue;
                    }
                    const NodeId ae = m_ast.a[arg];
                    if ((m_ast.flags[arg] & kFlagInout) != 0) {
                        const uint32_t root = rootLocalThroughIndex(ae);
                        if (root != 0U) {
                            disqualifiedRoots.insert(root);
                        }
                        allowRestrict = false;
                    } else if (ae != kInvalidNode && !isScalarTypeForRestrict(m_sema.nodeTypes[ae])) {
                        allowRestrict = false;
                    }
                    self(self, ae);
                }
                return;
            }
            case NodeKind::FieldExpr:
            case NodeKind::TupleIndexExpr: {
                if (isUnsafeUnhoistedType(m_sema.nodeTypes[id])) {
                    const uint32_t root = rootLocalThroughIndex(id);
                    if (root != 0U) {
                        disqualifiedRoots.insert(root);
                    }
                    allowRestrict = false;
                }
                if (!isPureLocalFieldChain(m_ast.a[id])) {
                    self(self, m_ast.a[id]);
                }
                return;
            }
            case NodeKind::ReturnStmt:
            case NodeKind::BreakStmt:
            case NodeKind::ExprStmt:
            case NodeKind::UnaryExpr:
            case NodeKind::TryExpr:
            case NodeKind::FailExpr:
                self(self, m_ast.a[id]);
                return;
            case NodeKind::BinaryExpr:
            case NodeKind::CoalesceExpr:
            case NodeKind::RangeExpr:
            case NodeKind::CatchExpr:
                self(self, m_ast.a[id]);
                self(self, m_ast.b[id]);
                return;
            case NodeKind::GenericApplyExpr:
                self(self, m_ast.c[id]);
                return;
            case NodeKind::IfExpr:
                self(self, m_ast.a[id]);
                self(self, m_ast.b[id]);
                self(self, m_ast.c[id]);
                return;
            case NodeKind::MatchExpr: {
                self(self, m_ast.c[id]);
                for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                    const NodeId arm = listItem(m_ast.a[id], i);
                    if (arm == kInvalidNode) {
                        continue;
                    }
                    recordPatternLocals(recordPatternLocals, m_ast.a[arm]);
                    self(self, m_ast.b[arm]);
                    self(self, m_ast.c[arm]);
                }
                return;
            }
            case NodeKind::TupleExpr:
            case NodeKind::ArrayExpr:
                for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                    self(self, listItem(m_ast.a[id], i));
                }
                return;
            case NodeKind::StructLitExpr:
                for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                    const NodeId fi = listItem(m_ast.a[id], i);
                    if (fi != kInvalidNode) {
                        self(self, m_ast.a[fi]);
                    }
                }
                return;
            default:
                abortScan = true;
                return;
            }
        };

        scanNode(scanNode, body);
        if (abortScan || candidates.empty()) {
            return false;
        }

        // Filter candidates to those rooted outside body and never disqualified or captured.
        std::vector<int32_t> oldToNew(candidates.size(), -1);
        for (size_t i = 0; i < candidates.size(); ++i) {
            const uint32_t r = candidates[i].rootLid;
            if (r == 0U || declaredLocals.contains(r) || disqualifiedRoots.contains(r) || capturedLocals.contains(r)) {
                continue;
            }
            oldToNew[i] = static_cast<int32_t>(plan.containers.size());
            plan.containers.push_back(std::move(candidates[i]));
        }
        if (plan.containers.empty()) {
            return false;
        }
        plan.allowVecRestrict = allowRestrict;

        for (const auto& [idxNode, oldCi] : rangeIdxSites) {
            const int32_t nci = oldToNew[oldCi];
            if (nci >= 0) {
                plan.containers[static_cast<size_t>(nci)].needRangeGuard = true;
                plan.fastProvenIdxNodes.insert(idxNode);
            }
        }

        // Find the container index in plan.containers for an expression base.
        auto findPlanContainer = [&](NodeId expr) -> int32_t {
            uint32_t rootLid = 0;
            SymId fieldSym = kInvalidSym;
            TypeId containerTy = kErrorType;
            TypeId elemTy = kErrorType;
            bool isVec = false;
            if (!extractContainerPlace(expr, rootLid, fieldSym, containerTy, elemTy, isVec)) {
                return -1;
            }
            for (size_t i = 0; i < plan.containers.size(); ++i) {
                if (plan.containers[i].rootLid == rootLid && plan.containers[i].fieldSym == fieldSym) {
                    return static_cast<int32_t>(i);
                }
            }
            return -1;
        };

        // Find an unconditionally-evaluated index `A[jLid]` inside an expression (never crossing branches).
        auto findUncondIndexOnLocal = [&](auto& self, NodeId expr, uint32_t jLid) -> int32_t {
            if (expr == kInvalidNode || expr >= m_ast.kinds.size()) {
                return -1;
            }
            switch (m_ast.kinds[expr]) {
            case NodeKind::IndexExpr: {
                const int32_t ci = findPlanContainer(m_ast.a[expr]);
                const NodeId idxE = m_ast.b[expr];
                if (ci >= 0 && idxE != kInvalidNode && m_ast.kinds[idxE] == NodeKind::IdentExpr
                    && m_sema.nodeTargetKinds[idxE] == TargetKind::Local && m_sema.nodeTargets[idxE] == jLid) {
                    return ci;
                }
                const int32_t sub = self(self, m_ast.a[expr], jLid);
                return (sub >= 0) ? sub : self(self, m_ast.b[expr], jLid);
            }
            case NodeKind::UnaryExpr:
            case NodeKind::FieldExpr:
            case NodeKind::TupleIndexExpr:
            case NodeKind::TryExpr:
                return self(self, m_ast.a[expr], jLid);
            case NodeKind::BinaryExpr: {
                const auto op = static_cast<TokenKind>(m_ast.c[expr]);
                const int32_t lv = self(self, m_ast.a[expr], jLid);
                if (lv >= 0 || op == TokenKind::KwAnd || op == TokenKind::KwOr) {
                    return lv;
                }
                return self(self, m_ast.b[expr], jLid);
            }
            case NodeKind::CallExpr: {
                for (uint32_t i = 0; i < m_ast.b[expr]; ++i) {
                    const NodeId arg = listItem(m_ast.a[expr], i);
                    if (arg != kInvalidNode) {
                        const int32_t av = self(self, m_ast.a[arg], jLid);
                        if (av >= 0) {
                            return av;
                        }
                    }
                }
                return -1;
            }
            default:
                return -1;
            }
        };

        // Collect all `B[jLid]` index nodes in a subtree that is strictly dominated by `A[jLid]`.
        auto collectDomIndices = [&](auto& self, NodeId id, uint32_t jLid, uint32_t domCi) -> void {
            if (id == kInvalidNode || id >= m_ast.kinds.size()) {
                return;
            }
            switch (m_ast.kinds[id]) {
            case NodeKind::IndexExpr: {
                const int32_t ci = findPlanContainer(m_ast.a[id]);
                const NodeId idxE = m_ast.b[id];
                if (ci >= 0 && idxE != kInvalidNode && m_ast.kinds[idxE] == NodeKind::IdentExpr
                    && m_sema.nodeTargetKinds[idxE] == TargetKind::Local && m_sema.nodeTargets[idxE] == jLid
                    && !isProvenInBounds(id)) {
                    plan.fastProvenIdxNodes.insert(id);
                    if (static_cast<uint32_t>(ci) != domCi) {
                        const std::pair<uint32_t, uint32_t> pair{static_cast<uint32_t>(ci), domCi};
                        if (!std::ranges::contains(plan.domPairs, pair)) {
                            plan.domPairs.push_back(pair);
                        }
                    }
                }
                self(self, m_ast.a[id], jLid, domCi);
                self(self, m_ast.b[id], jLid, domCi);
                return;
            }
            case NodeKind::Block:
                for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                    self(self, listItem(m_ast.a[id], i), jLid, domCi);
                }
                self(self, m_ast.c[id], jLid, domCi);
                return;
            case NodeKind::LetStmt:
                self(self, m_ast.c[id], jLid, domCi);
                return;
            case NodeKind::VarStmt:
                self(self, m_ast.b[id], jLid, domCi);
                return;
            case NodeKind::AssignStmt:
            case NodeKind::BinaryExpr:
            case NodeKind::CoalesceExpr:
            case NodeKind::CatchExpr:
                self(self, m_ast.a[id], jLid, domCi);
                self(self, m_ast.b[id], jLid, domCi);
                return;
            case NodeKind::IfExpr:
                self(self, m_ast.a[id], jLid, domCi);
                self(self, m_ast.b[id], jLid, domCi);
                self(self, m_ast.c[id], jLid, domCi);
                return;
            case NodeKind::ReturnStmt:
            case NodeKind::BreakStmt:
            case NodeKind::ExprStmt:
            case NodeKind::UnaryExpr:
            case NodeKind::FieldExpr:
            case NodeKind::TupleIndexExpr:
            case NodeKind::TryExpr:
            case NodeKind::FailExpr:
            case NodeKind::LoopExpr:
                self(self, m_ast.a[id], jLid, domCi);
                return;
            case NodeKind::ForStmt:
                self(self, m_ast.b[id], jLid, domCi);
                self(self, m_ast.c[id], jLid, domCi);
                return;
            case NodeKind::CallExpr:
                self(self, m_ast.c[id], jLid, domCi);
                for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                    const NodeId arg = listItem(m_ast.a[id], i);
                    if (arg != kInvalidNode) {
                        self(self, m_ast.a[arg], jLid, domCi);
                    }
                }
                return;
            case NodeKind::MatchExpr:
                self(self, m_ast.c[id], jLid, domCi);
                for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                    const NodeId arm = listItem(m_ast.a[id], i);
                    if (arm != kInvalidNode) {
                        self(self, m_ast.b[arm], jLid, domCi);
                        self(self, m_ast.c[arm], jLid, domCi);
                    }
                }
                return;
            case NodeKind::TupleExpr:
            case NodeKind::ArrayExpr:
                for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                    self(self, listItem(m_ast.a[id], i), jLid, domCi);
                }
                return;
            case NodeKind::StructLitExpr:
                for (uint32_t i = 0; i < m_ast.b[id]; ++i) {
                    const NodeId fi = listItem(m_ast.a[id], i);
                    if (fi != kInvalidNode) {
                        self(self, m_ast.a[fi], jLid, domCi);
                    }
                }
                return;
            default:
                return;
            }
        };

        // Scan any block (and nested for/loop blocks) for immutable locals dominated by an unconditional index.
        auto scanBlocksForDom = [&](auto& self, NodeId blk) -> void {
            if (blk == kInvalidNode || m_ast.kinds[blk] != NodeKind::Block) {
                return;
            }
            const uint32_t stS = m_ast.a[blk];
            const uint32_t stC = m_ast.b[blk];
            for (uint32_t i = 0; i < stC; ++i) {
                const NodeId sn = listItem(stS, i);
                if (sn == kInvalidNode) {
                    continue;
                }
                const NodeKind sk = m_ast.kinds[sn];
                if (sk == NodeKind::LetStmt) {
                    const NodeId lpat = m_ast.a[sn];
                    if (lpat != kInvalidNode && m_ast.kinds[lpat] == NodeKind::PatternPath
                        && m_sema.nodeTargetKinds[lpat] == TargetKind::Local) {
                        const uint32_t jLid = m_sema.nodeTargets[lpat];
                        if (jLid != 0U && jLid < m_sema.locals.size() && !m_sema.locals[jLid].isMut) {
                            // Walk straight-line statements after let j to find the first unconditional A[j].
                            for (uint32_t k = i + 1; k < stC; ++k) {
                                const NodeId kn = listItem(stS, k);
                                if (kn == kInvalidNode) {
                                    break;
                                }
                                const NodeKind kk = m_ast.kinds[kn];
                                int32_t domCi = -1;
                                if (kk == NodeKind::AssignStmt) {
                                    domCi = findUncondIndexOnLocal(findUncondIndexOnLocal, m_ast.a[kn], jLid);
                                    if (domCi < 0) {
                                        domCi = findUncondIndexOnLocal(findUncondIndexOnLocal, m_ast.b[kn], jLid);
                                    }
                                } else if (kk == NodeKind::LetStmt) {
                                    domCi = findUncondIndexOnLocal(findUncondIndexOnLocal, m_ast.c[kn], jLid);
                                } else if (kk == NodeKind::VarStmt) {
                                    domCi = findUncondIndexOnLocal(findUncondIndexOnLocal, m_ast.b[kn], jLid);
                                } else if (kk == NodeKind::ExprStmt) {
                                    const NodeId inner = m_ast.a[kn];
                                    if (inner == kInvalidNode || m_ast.kinds[inner] == NodeKind::IfExpr
                                        || m_ast.kinds[inner] == NodeKind::MatchExpr
                                        || m_ast.kinds[inner] == NodeKind::LoopExpr) {
                                        break;
                                    }
                                    domCi = findUncondIndexOnLocal(findUncondIndexOnLocal, inner, jLid);
                                } else {
                                    break;
                                }
                                if (domCi >= 0) {
                                    for (uint32_t m = k + 1; m < stC; ++m) {
                                        collectDomIndices(collectDomIndices, listItem(stS, m), jLid,
                                                          static_cast<uint32_t>(domCi));
                                    }
                                    collectDomIndices(collectDomIndices, m_ast.c[blk], jLid,
                                                      static_cast<uint32_t>(domCi));
                                    break;
                                }
                            }
                        }
                    }
                } else if (sk == NodeKind::ForStmt) {
                    self(self, m_ast.c[sn]);
                } else if (sk == NodeKind::ExprStmt) {
                    const NodeId inner = m_ast.a[sn];
                    if (inner != kInvalidNode && m_ast.kinds[inner] == NodeKind::LoopExpr) {
                        self(self, m_ast.a[inner]);
                    } else if (inner != kInvalidNode && m_ast.kinds[inner] == NodeKind::Block) {
                        self(self, inner);
                    }
                } else if (sk == NodeKind::Block) {
                    self(self, sn);
                }
            }
            const NodeId tail = m_ast.c[blk];
            if (tail != kInvalidNode && m_ast.kinds[tail] == NodeKind::LoopExpr) {
                self(self, m_ast.a[tail]);
            }
        };

        scanBlocksForDom(scanBlocksForDom, body);
        return !plan.fastProvenIdxNodes.empty();
    }

    struct IndForPlan
    {
        bool eligible = false;
        bool heavy = false;
        std::vector<uint32_t> caps;
    };

    void collectPatternLocalIds(NodeId pat, std::unordered_set<uint32_t>& out) const
    {
        if (pat == kInvalidNode) {
            return;
        }
        const NodeKind k = m_ast.kinds[pat];
        if (k == NodeKind::PatternPath || k == NodeKind::PatternDotVariant) {
            if (m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
                const uint32_t lid = m_sema.nodeTargets[pat];
                if (lid != 0) {
                    out.insert(lid);
                }
                return;
            }
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            for (uint32_t i = 0; i < c; ++i) {
                collectPatternLocalIds(listItem(s, i), out);
            }
            return;
        }
        if (k == NodeKind::PatternTuple || k == NodeKind::PatternOr) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            for (uint32_t i = 0; i < c; ++i) {
                collectPatternLocalIds(listItem(s, i), out);
            }
            return;
        }
        if (k == NodeKind::PatternStruct) {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fp = listItem(s, i);
                if (fp != kInvalidNode) {
                    collectPatternLocalIds(m_ast.a[fp], out);
                }
            }
        }
    }

    IndForPlan analyzeIndFor(NodeId pat, NodeId body) const
    {
        IndForPlan plan;
        if (!needTasksPool() || m_inKernel || body == kInvalidNode) {
            return plan;
        }
        if (pat != kInvalidNode && m_ast.kinds[pat] != NodeKind::PatternWild
            && !(m_ast.kinds[pat] == NodeKind::PatternPath && m_sema.nodeTargetKinds[pat] == TargetKind::Local)) {
            return plan;
        }
        std::unordered_set<uint32_t> defined;
        std::unordered_set<uint32_t> seen;
        collectPatternLocalIds(pat, defined);
        bool ok = true;

        auto scan = [&](auto& self, NodeId nid) -> void {
            if (!ok || nid == kInvalidNode) {
                return;
            }
            const NodeKind k = m_ast.kinds[nid];
            switch (k) {
            case NodeKind::LambdaExpr:
            case NodeKind::WithStmt:
            case NodeKind::ScopeStmt:
            case NodeKind::RaceExpr:
                ok = false;
                return;
            case NodeKind::Block: {
                const uint32_t s = m_ast.a[nid];
                const uint32_t c = m_ast.b[nid];
                for (uint32_t i = 0; i < c; ++i) {
                    self(self, listItem(s, i));
                }
                self(self, m_ast.c[nid]);
                return;
            }
            case NodeKind::LetStmt:
                self(self, m_ast.c[nid]);
                collectPatternLocalIds(m_ast.a[nid], defined);
                return;
            case NodeKind::VarStmt: {
                self(self, m_ast.b[nid]);
                const uint32_t lid = m_sema.nodeTargets[nid];
                if (lid != 0) {
                    defined.insert(lid);
                }
                return;
            }
            case NodeKind::AssignStmt:
                self(self, m_ast.a[nid]);
                self(self, m_ast.b[nid]);
                return;
            case NodeKind::ExprStmt:
            case NodeKind::ReturnStmt:
            case NodeKind::BreakStmt:
            case NodeKind::DeferStmt:
            case NodeKind::ErrDeferStmt:
            case NodeKind::UnaryExpr:
            case NodeKind::FieldExpr:
            case NodeKind::TupleIndexExpr:
            case NodeKind::MoveExpr:
            case NodeKind::TrustExpr:
            case NodeKind::TryExpr:
            case NodeKind::FailExpr:
                self(self, m_ast.a[nid]);
                return;
            case NodeKind::ContinueStmt:
            case NodeKind::LiteralExpr:
            case NodeKind::EmbedExpr:
            case NodeKind::DotVariantExpr:
                return;
            case NodeKind::ForStmt:
                plan.heavy = true;
                self(self, m_ast.b[nid]);
                collectPatternLocalIds(m_ast.a[nid], defined);
                self(self, m_ast.c[nid]);
                return;
            case NodeKind::LoopExpr:
                plan.heavy = true;
                self(self, m_ast.a[nid]);
                return;
            case NodeKind::IfExpr:
                self(self, m_ast.a[nid]);
                self(self, m_ast.b[nid]);
                self(self, m_ast.c[nid]);
                return;
            case NodeKind::MatchExpr: {
                self(self, m_ast.c[nid]);
                const uint32_t s = m_ast.a[nid];
                const uint32_t c = m_ast.b[nid];
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId arm = listItem(s, i);
                    if (arm != kInvalidNode) {
                        collectPatternLocalIds(m_ast.a[arm], defined);
                        self(self, m_ast.b[arm]);
                        self(self, m_ast.c[arm]);
                    }
                }
                return;
            }
            case NodeKind::CatchExpr: {
                self(self, m_ast.a[nid]);
                const uint32_t cidx = m_sema.nodeTargets[nid];
                if (cidx < m_sema.catches.size() && m_sema.catches[cidx].errLocalId != 0) {
                    defined.insert(m_sema.catches[cidx].errLocalId);
                }
                self(self, m_ast.b[nid]);
                return;
            }
            case NodeKind::WeakStmt: {
                self(self, m_ast.a[nid]);
                self(self, m_ast.b[nid]);
                const uint32_t widx = m_sema.nodeTargets[nid];
                if (widx < m_sema.weakStmts.size() && m_sema.weakStmts[widx].dataLocalId != 0) {
                    defined.insert(m_sema.weakStmts[widx].dataLocalId);
                }
                self(self, m_ast.c[nid]);
                return;
            }
            case NodeKind::IdentExpr: {
                if (m_sema.nodeTargetKinds[nid] == TargetKind::Local) {
                    const uint32_t lid = m_sema.nodeTargets[nid];
                    if (lid != 0 && defined.count(lid) == 0) {
                        const TypeId cty = RangeDetail::unwrapDistinct(m_sema.types, m_sema.locals[lid].type);
                        const TypeKind ck = m_sema.types.kindOf(cty);
                        if (ck == TypeKind::BumpArena || ck == TypeKind::TempVec || ck == TypeKind::TempStr
                            || ck == TypeKind::ScopeHandle || ck == TypeKind::Task) {
                            ok = false;
                            return;
                        }
                        if (seen.insert(lid).second) {
                            plan.caps.push_back(lid);
                        }
                    }
                }
                return;
            }
            case NodeKind::BinaryExpr:
            case NodeKind::RangeExpr:
            case NodeKind::CoalesceExpr:
            case NodeKind::IndexExpr:
                self(self, m_ast.a[nid]);
                self(self, m_ast.b[nid]);
                return;
            case NodeKind::TupleExpr:
            case NodeKind::ArrayExpr: {
                const uint32_t s = m_ast.a[nid];
                const uint32_t c = m_ast.b[nid];
                for (uint32_t i = 0; i < c; ++i) {
                    self(self, listItem(s, i));
                }
                return;
            }
            case NodeKind::StructLitExpr: {
                const uint32_t s = m_ast.a[nid];
                const uint32_t c = m_ast.b[nid];
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId fi = listItem(s, i);
                    if (fi != kInvalidNode) {
                        self(self, m_ast.a[fi]);
                    }
                }
                return;
            }
            case NodeKind::GenericApplyExpr:
                self(self, m_ast.c[nid]);
                return;
            case NodeKind::CallExpr: {
                const TargetKind tk = m_sema.nodeTargetKinds[nid];
                if (tk == TargetKind::Fn || tk == TargetKind::SysSyscall || tk == TargetKind::CapCall) {
                    plan.heavy = true;
                }
                if (tk == TargetKind::TableEach || tk == TargetKind::TableParEach) {
                    plan.heavy = true;
                    const uint32_t tidx = m_sema.nodeTargets[nid];
                    if (tidx < m_sema.tableEaches.size()) {
                        self(self, m_sema.tableEaches[tidx].tableExpr);
                        self(self, m_sema.tableEaches[tidx].lambdaExpr);
                    }
                    return;
                }
                if (tk != TargetKind::Fn) {
                    self(self, m_ast.c[nid]);
                }
                const uint32_t s = m_ast.a[nid];
                const uint32_t c = m_ast.b[nid];
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId arg = listItem(s, i);
                    if (arg != kInvalidNode) {
                        self(self, m_ast.a[arg]);
                    }
                }
                return;
            }
            default:
                ok = false;
                return;
            }
        };

        scan(scan, body);
        plan.eligible = ok;
        return plan;
    }

    bool isConstIndForCap(uint32_t lid) const
    {
        const TypeId cty = m_sema.locals[lid].type;
        if (m_sema.types.isInteriorMut(cty)) {
            return false;
        }
        if (const auto it = m_curLambdaCaptures.find(lid); it != m_curLambdaCaptures.end()) {
            if (it->second == CaptureMode::In) {
                return true;
            }
        }
        if (m_sema.locals[lid].isPassedByPtr && !m_sema.locals[lid].isInoutParam) {
            return true;
        }
        return false;
    }

    uint32_t emitIndForWorker(bool isRange, TypeId elemTy, bool isStrIter, bool dataIsConst, bool useRestrict,
                              bool isInoutFor, NodeId pat, NodeId body, const IndForPlan& plan,
                              std::vector<CapId>& outCaps)
    {
        const uint32_t wid = m_indForNextId++;
        for (const auto& [cid, _] : m_capVarNames) {
            if (capHasHandler(cid)) {
                outCaps.push_back(cid);
            }
        }
        std::sort(outCaps.begin(), outCaps.end());

        m_parForProtos << "typedef struct stria_indfor_ctx_" << wid << " {\n";
        if (isRange) {
            m_parForProtos << "    uint64_t _base;\n";
        } else if (isStrIter) {
            m_parForProtos << "    const char* _data;\n";
        } else {
            m_parForProtos << "    " << (dataIsConst ? "const " : "") << cType(elemTy) << "* _data;\n";
        }
        for (size_t ci = 0; ci < plan.caps.size(); ++ci) {
            const uint32_t lid = plan.caps[ci];
            const bool isConst = isConstIndForCap(lid);
            m_parForProtos << "    " << (isConst ? "const " : "") << cType(m_sema.locals[lid].type) << "* l_" << ci
                           << ";\n";
        }
        for (CapId cid : outCaps) {
            m_parForProtos << "    " << capPtrCType(cid) << " cap_" << cid << ";\n";
        }
        m_parForProtos << "} stria_indfor_ctx_" << wid << ";\n"
                       << "STRIA_MAYBE_UNUSED static void stria_indfor_worker_" << wid
                       << "(void* _raw, size_t _start, size_t _end);\n\n";

        auto savedScopes = std::move(m_scopes);
        auto savedLoops = std::move(m_loops);
        auto savedHoist = std::move(m_hoistedContainers);
        auto savedProven = std::move(m_fastProvenIdxNodes);
        RangeState savedRange = m_range.cloneCompact();
        auto savedIndCaps = std::move(m_curIndForCaptures);
        auto savedCaps = m_capVarNames;
        const size_t savedEnvDropFloor = m_envDropFloor;

        m_scopes.clear();
        m_loops.clear();
        m_hoistedContainers.clear();
        m_fastProvenIdxNodes.clear();
        m_range = RangeState{};
        m_curIndForCaptures.clear();
        for (size_t ci = 0; ci < plan.caps.size(); ++ci) {
            m_curIndForCaptures[plan.caps[ci]] = static_cast<uint32_t>(ci);
        }
        m_capVarNames.clear();
        for (CapId cid : outCaps) {
            m_capVarNames[cid] = "_par->cap_" + std::to_string(cid);
        }
        m_envDropFloor = 0;

        std::ostringstream& wout = m_parForDefs;
        wout << "STRIA_MAYBE_UNUSED static void stria_indfor_worker_" << wid
             << "(void* _raw, size_t _start, size_t _end) {\n"
             << "    const stria_indfor_ctx_" << wid << "* _par = (const stria_indfor_ctx_" << wid << "*)_raw;\n"
             << "    (void)_par;\n";
        const std::string iv = freshTmp();
        const std::string brk = freshLabel("brk");
        const std::string cont = freshLabel("cont");
        std::string dataTmp;
        if (!isRange) {
            dataTmp = freshTmp();
            if (isStrIter) {
                wout << "    STRIA_MAYBE_UNUSED const char*" << (useRestrict ? " restrict " : " ") << dataTmp
                     << " = _par->_data;\n";
            } else {
                wout << "    STRIA_MAYBE_UNUSED " << (dataIsConst ? "const " : "") << cType(elemTy) << "*"
                     << (useRestrict ? " restrict " : " ") << dataTmp << " = _par->_data;\n";
            }
        }
        wout << "    for (size_t " << iv << " = _start; " << iv << " < _end; ) {\n";
        m_scopes.emplace_back();
        m_loops.push_back(LoopTarget{kInvalidSym, brk, cont, m_scopes.size() - 1, false, false});
        if (isRange) {
            const std::string valExpr = "((" + cType(elemTy) + ")(_par->_base + (uint64_t)" + iv + "))";
            emitBindPattern(pat, valExpr, elemTy, wout, 2);
        } else if (isInoutFor) {
            if (pat != kInvalidNode && m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
                const uint32_t lid = m_sema.nodeTargets[pat];
                wout << "        " << cType(elemTy) << "* " << localCName(lid) << " = &" << dataTmp << "[" << iv
                     << "];\n"
                     << "        (void)" << localCName(lid) << ";\n";
            }
        } else {
            const std::string elemValExpr =
                isStrIter ? ("((uint8_t)" + dataTmp + "[" + iv + "])") : (dataTmp + "[" + iv + "]");
            emitBindPattern(pat, elemValExpr, elemTy, wout, 2);
        }
        (void)emitBlock(body, false, wout, 2);
        const bool usedBrk = m_loops.back().usedBreak;
        const bool usedCont = m_loops.back().usedContinue;
        m_loops.pop_back();
        emitCleanupsRange(wout, m_scopes.size() - 1, 2);
        m_scopes.pop_back();
        if (usedCont) {
            wout << "    " << cont << ":;\n";
        }
        wout << "        ++" << iv << ";\n"
             << "    }\n";
        if (usedBrk) {
            wout << "    " << brk << ":;\n";
        }
        wout << "}\n\n";

        m_scopes = std::move(savedScopes);
        m_loops = std::move(savedLoops);
        m_hoistedContainers = std::move(savedHoist);
        m_fastProvenIdxNodes = std::move(savedProven);
        m_range = std::move(savedRange);
        m_curIndForCaptures = std::move(savedIndCaps);
        m_capVarNames = std::move(savedCaps);
        m_envDropFloor = savedEnvDropFloor;
        return wid;
    }

    void emitForStmt(NodeId st, std::ostringstream& out, uint32_t ind)
    {
        const NodeId pat = m_ast.a[st];
        const NodeId iter = m_ast.b[st];
        const NodeId body = m_ast.c[st];

        if (iter != kInvalidNode && m_ast.kinds[iter] == NodeKind::RangeExpr) {
            const TypeId elemTy = m_sema.nodeTypes[iter];
            const bool inclusive = (m_ast.flags[iter] & kFlagInclusive) != 0;
            const NodeId loNode = m_ast.a[iter];
            const NodeId hiNode = m_ast.b[iter];
            const bool hasClosures = !m_sema.lambdas.empty();
            const uint32_t forIndLid = (pat != kInvalidNode && m_sema.nodeTargetKinds[pat] == TargetKind::Local)
                ? m_sema.nodeTargets[pat]
                : 0U;
            const IntRange forStartR = (forIndLid != 0 && RangeDetail::isSideEffectFreeExpr(m_ast, m_sema, loNode))
                ? RangeDetail::evalExprRange(m_range, m_ast, m_sema, m_strings, loNode)
                : IntRange{};
            const bool forStartMut =
                (loNode != kInvalidNode && m_ast.kinds[loNode] == NodeKind::IdentExpr
                 && m_sema.nodeTargetKinds[loNode] == TargetKind::Local
                 && (RangeDetail::isLocalMutatedInExpr(m_ast, m_sema, hiNode, m_sema.nodeTargets[loNode], hasClosures)
                     || RangeDetail::isLocalMutatedInBlock(m_ast, m_sema, body, m_sema.nodeTargets[loNode],
                                                           hasClosures)));
            const bool forEndMut =
                (hiNode != kInvalidNode && m_ast.kinds[hiNode] == NodeKind::IdentExpr
                 && m_sema.nodeTargetKinds[hiNode] == TargetKind::Local
                 && RangeDetail::isLocalMutatedInBlock(m_ast, m_sema, body, m_sema.nodeTargets[hiNode], hasClosures));
            const std::string lo = emitExpr(loNode, out, ind);
            if (m_sema.nodeTypes[loNode] == kNeverType || lo.empty()) {
                return;
            }
            const IntRange forEndR = (forIndLid != 0 && RangeDetail::isSideEffectFreeExpr(m_ast, m_sema, hiNode))
                ? RangeDetail::evalExprRange(m_range, m_ast, m_sema, m_strings, hiNode)
                : IntRange{};
            const std::string hi = emitExpr(hiNode, out, ind);
            if (m_sema.nodeTypes[hiNode] == kNeverType || hi.empty() || elemTy == kNeverType) {
                indent(out, ind);
                out << "(void)(" << lo << ");\n";
                return;
            }

            const TypeKind elemTk = m_sema.types.kindOf(elemTy);
            const bool isIndependentRange = (m_ast.flags[st] & kFlagIndependent) != 0;
            const bool isUnsignedRange = elemTk == TypeKind::USize || elemTk == TypeKind::U32 || elemTk == TypeKind::U16
                || elemTk == TypeKind::U8;
            const IndForPlan rangeParPlan = (isIndependentRange && elemTk != TypeKind::I128 && elemTk != TypeKind::U128)
                ? analyzeIndFor(pat, body)
                : IndForPlan{};
            LoopHoistPlan hoistPlan;
            const bool canVersion = !inclusive && isUnsignedRange && analyzeLoopHoist(body, forIndLid, hoistPlan);

            auto emitRangeLoopBody = [&](const std::string& loExpr, const std::string& hiVar, uint32_t loopInd,
                                         const RangeState& entryRange) {
                const std::string loopIv = freshTmp();
                const std::string loopBrk = freshLabel("brk");
                const std::string loopCont = freshLabel("cont");
                indent(out, loopInd);
                out << "for (" << cType(elemTy) << " " << loopIv << " = " << loExpr << "; " << loopIv
                    << (inclusive ? " <= " : " < ") << hiVar << "; ) {\n";

                m_range = entryRange.cloneCompact();
                RangeDetail::invalidateMutatedInBlock(m_range, m_ast, m_sema, body, hasClosures);
                if (forIndLid != 0) {
                    RangeDetail::recordForRangeFacts(m_range, m_ast, m_sema, forIndLid, loNode, hiNode, inclusive,
                                                     forStartR, forEndR, forStartMut, forEndMut);
                }
                m_scopes.emplace_back();
                m_loops.push_back(LoopTarget{kInvalidSym, loopBrk, loopCont, m_scopes.size() - 1, false, false});
                emitBindPattern(pat, loopIv, elemTy, out, loopInd + 1);
                (void)emitBlock(body, false, out, loopInd + 1);
                const bool usedBrk = m_loops.back().usedBreak;
                const bool usedCont = m_loops.back().usedContinue;
                m_loops.pop_back();
                emitCleanupsRange(out, m_scopes.size() - 1, loopInd + 1);
                m_scopes.pop_back();

                if (usedCont) {
                    indent(out, loopInd);
                    out << loopCont << ":;\n";
                }
                if (inclusive) {
                    indent(out, loopInd + 1);
                    out << "if (" << loopIv << " == " << hiVar << ") break;\n";
                }
                indent(out, loopInd + 1);
                out << "++" << loopIv << ";\n";
                indent(out, loopInd);
                out << "}\n";
                if (usedBrk) {
                    indent(out, loopInd);
                    out << loopBrk << ":;\n";
                }
            };

            const std::string hiTmp = freshTmp();
            const RangeState savedRange = m_range.cloneCompact();
            indent(out, ind);
            out << "{\n";
            indent(out, ind + 1);
            out << cType(elemTy) << " " << hiTmp << " = " << hi << ";\n";

            if (rangeParPlan.eligible) {
                const std::string loPar = freshTmp();
                const std::string spanVar = freshTmp();
                const std::string okVar = freshTmp();
                const std::string cntVar = freshTmp();
                const std::string ctxVar = freshTmp();
                const size_t minIters = rangeParPlan.heavy ? 2u : 16384u;
                std::vector<CapId> capIds;
                const uint32_t wid =
                    emitIndForWorker(true, elemTy, false, true, false, false, pat, body, rangeParPlan, capIds);
                indent(out, ind + 1);
                out << cType(elemTy) << " " << loPar << " = " << lo << ";\n";
                indent(out, ind + 1);
                out << "uint64_t " << spanVar << " = (" << loPar << " < " << hiTmp << ") ? ((uint64_t)" << hiTmp
                    << " - (uint64_t)" << loPar << ") : 0u;\n";
                indent(out, ind + 1);
                out << "bool " << okVar << " = (" << loPar << " < " << hiTmp << ") ? "
                    << (inclusive ? ("(" + spanVar + " < UINT64_MAX)") : "true") << " : "
                    << (inclusive ? ("(" + loPar + " == " + hiTmp + ")") : "false") << ";\n";
                indent(out, ind + 1);
                out << "uint64_t " << cntVar << " = " << okVar << " ? (" << spanVar << (inclusive ? " + 1u" : "")
                    << ") : 0u;\n";
                indent(out, ind + 1);
                out << "if (" << okVar << " && " << cntVar << " >= " << minIters << "u && " << cntVar
                    << " == (uint64_t)(size_t)" << cntVar << ") {\n";
                indent(out, ind + 2);
                out << "stria_indfor_ctx_" << wid << " " << ctxVar << ";\n";
                indent(out, ind + 2);
                out << ctxVar << "._base = (uint64_t)" << loPar << ";\n";
                for (size_t ci = 0; ci < rangeParPlan.caps.size(); ++ci) {
                    const uint32_t lid = rangeParPlan.caps[ci];
                    indent(out, ind + 2);
                    out << ctxVar << ".l_" << ci << " = &(" << localRef(lid) << ");\n";
                }
                for (CapId cid : capIds) {
                    indent(out, ind + 2);
                    out << ctxVar << ".cap_" << cid << " = " << m_capVarNames.at(cid) << ";\n";
                }
                indent(out, ind + 2);
                out << "stria_pool_par_for(stria_indfor_worker_" << wid << ", &" << ctxVar << ", (size_t)" << cntVar
                    << ", " << minIters << "u);\n";
                indent(out, ind + 1);
                out << "} else {\n";
                emitRangeLoopBody(loPar, hiTmp, ind + 2, savedRange);
                indent(out, ind + 1);
                out << "}\n";
            } else if (canVersion) {
                const std::string loTmp = freshTmp();
                indent(out, ind + 1);
                out << cType(elemTy) << " " << loTmp << " = " << lo << ";\n";

                std::ostringstream guard;
                bool anyGuard = false;
                for (const auto& hc : hoistPlan.containers) {
                    if (!hc.needRangeGuard) {
                        continue;
                    }
                    if (anyGuard) {
                        guard << " && ";
                    }
                    guard << "((size_t)(" << hiTmp << ") <= " << containerPlaceCExpr(hc.rootLid, hc.fieldSym)
                          << ".len)";
                    anyGuard = true;
                }
                for (const auto& [bCi, aCi] : hoistPlan.domPairs) {
                    if (anyGuard) {
                        guard << " && ";
                    }
                    const auto& hb = hoistPlan.containers[bCi];
                    const auto& ha = hoistPlan.containers[aCi];
                    guard << "(" << containerPlaceCExpr(hb.rootLid, hb.fieldSym)
                          << ".len >= " << containerPlaceCExpr(ha.rootLid, ha.fieldSym) << ".len)";
                    anyGuard = true;
                }

                for (auto& hc : hoistPlan.containers) {
                    hc.dataVar = freshTmp();
                    hc.lenVar = freshTmp();
                }

                auto emitHoistDecls = [&](uint32_t declInd) {
                    for (const auto& hc : hoistPlan.containers) {
                        const std::string placeExpr = containerPlaceCExpr(hc.rootLid, hc.fieldSym);
                        const bool elemIntMut = m_sema.types.isInteriorMut(hc.elemTy);
                        bool useConst = false;
                        bool useRestrict = false;
                        if (hc.isVec) {
                            useConst = !hc.isMutAccess && !elemIntMut;
                            useRestrict = hoistPlan.allowVecRestrict && !elemIntMut && !isCPtrType(hc.elemTy)
                                && !m_sema.types.isView(hc.elemTy);
                        } else {
                            const auto& vs = m_sema.types.viewSliceInfo(hc.containerTy);
                            useConst = !vs.isMut && !elemIntMut;
                        }
                        indent(out, declInd);
                        out << "STRIA_MAYBE_UNUSED " << (useConst ? "const " : "") << cType(hc.elemTy) << "*"
                            << (useRestrict ? " restrict " : " ") << hc.dataVar << " = " << placeExpr << ".data;\n";
                        indent(out, declInd);
                        out << "STRIA_MAYBE_UNUSED const size_t " << hc.lenVar << " = " << placeExpr << ".len;\n";
                    }
                };

                if (anyGuard) {
                    indent(out, ind + 1);
                    out << "if (STRIA_LIKELY(" << guard.str() << ")) {\n";
                    emitHoistDecls(ind + 2);
                    m_hoistedContainers = std::move(hoistPlan.containers);
                    m_fastProvenIdxNodes = std::move(hoistPlan.fastProvenIdxNodes);
                    emitRangeLoopBody(loTmp, hiTmp, ind + 2, savedRange);
                    m_hoistedContainers.clear();
                    m_fastProvenIdxNodes.clear();
                    indent(out, ind + 1);
                    out << "} else {\n";
                    emitRangeLoopBody(loTmp, hiTmp, ind + 2, savedRange);
                    indent(out, ind + 1);
                    out << "}\n";
                } else {
                    emitHoistDecls(ind + 1);
                    m_hoistedContainers = std::move(hoistPlan.containers);
                    m_fastProvenIdxNodes = std::move(hoistPlan.fastProvenIdxNodes);
                    emitRangeLoopBody(loTmp, hiTmp, ind + 1, savedRange);
                    m_hoistedContainers.clear();
                    m_fastProvenIdxNodes.clear();
                }
            } else {
                emitRangeLoopBody(lo, hiTmp, ind + 1, savedRange);
            }

            m_range = savedRange.cloneCompact();
            RangeDetail::invalidateMutatedInBlock(m_range, m_ast, m_sema, body, hasClosures);
            indent(out, ind);
            out << "}\n";
            return;
        }

        const std::string brk = freshLabel("brk");
        const std::string cont = freshLabel("cont");

        const TypeId iterTy = m_sema.nodeTypes[iter];
        if (iterTy == kNeverType) {
            (void)emitExpr(iter, out, ind);
            return;
        }
        const TypeKind ik = m_sema.types.kindOf(iterTy);
        const bool isInoutFor = (m_ast.flags[st] & kFlagInout) != 0;
        const bool isIndependentFor = (m_ast.flags[st] & kFlagIndependent) != 0;
        if (ik == TypeKind::Array || ik == TypeKind::ViewSlice || iterTy == kStrType) {
            const TypeId elemTy = (iterTy == kStrType)
                ? kU8Type
                : ((ik == TypeKind::Array) ? m_sema.types.arrayInfo(iterTy).elem
                                           : m_sema.types.viewSliceInfo(iterTy).elem);
            const bool useRestrict = isIndependentFor && !m_sema.types.isInteriorMut(elemTy) && !isCPtrType(elemTy);
            const std::string cTmp = freshTmp();
            const std::string iv = freshTmp();

            indent(out, ind);
            out << "{\n";
            std::string lenExpr;
            std::string dataExpr;
            bool dataIsConst = false;
            std::string aliveExpr;
            bool pushedIterDrop = false;
            if (m_sema.nodeTargetKinds[iter] == TargetKind::TableColField) {
                const NodeId colAccess = m_ast.a[iter];
                const NodeId tblNode = m_ast.a[colAccess];
                const TypeId tblTy = m_sema.nodeTypes[tblNode];
                const std::string colName = "c_" + std::string(m_strings.view(m_ast.names[iter]));
                if (isPlaceExpr(tblNode)) {
                    const std::string place = emitPlace(tblNode, out, ind + 1, /*isReadOnly=*/!isInoutFor);
                    if (tblTy == kNeverType || place.empty()) {
                        indent(out, ind);
                        out << "}\n";
                        return;
                    }
                    const bool useConst = !isInoutFor && !m_sema.types.isInteriorMut(tblTy);
                    indent(out, ind + 1);
                    out << (useConst ? "const " : "") << cType(tblTy) << "* " << cTmp << " = &(" << place << ");\n";
                    lenExpr = cTmp + "->len";
                    dataExpr = cTmp + "->" + colName;
                    dataIsConst = !isInoutFor && !m_sema.types.isInteriorMut(elemTy);
                    aliveExpr = cTmp + "->_alive[" + iv + "]";
                } else {
                    const std::string tblVal = emitExpr(tblNode, out, ind + 1);
                    if (tblTy == kNeverType || tblVal.empty()) {
                        indent(out, ind);
                        out << "}\n";
                        return;
                    }
                    indent(out, ind + 1);
                    out << cType(tblTy) << " " << cTmp << " = " << tblVal << ";\n";
                    if (m_sema.types.needsDrop(tblTy)) {
                        m_scopes.emplace_back();
                        m_scopes.back().push_back(CleanupItem::makeDropTmp(cTmp, tblTy));
                        pushedIterDrop = true;
                    }
                    lenExpr = cTmp + ".len";
                    dataExpr = cTmp + "." + colName;
                    dataIsConst = !isInoutFor && !m_sema.types.isInteriorMut(elemTy);
                    aliveExpr = cTmp + "._alive[" + iv + "]";
                }
            } else if (isInoutFor && ik == TypeKind::Array) {
                const std::string place = emitPlace(iter, out, ind + 1);
                if (place.empty()) {
                    indent(out, ind);
                    out << "}\n";
                    return;
                }
                indent(out, ind + 1);
                out << cType(iterTy) << "* " << cTmp << " = &(" << place << ");\n";
                lenExpr = std::to_string(m_sema.types.arrayInfo(iterTy).length) + "u";
                dataExpr = cTmp + "->data";
                dataIsConst = false;
            } else {
                const std::string container = emitExpr(iter, out, ind + 1);
                if (container.empty()) {
                    indent(out, ind);
                    out << "}\n";
                    return;
                }
                indent(out, ind + 1);
                out << cType(iterTy) << " " << cTmp << " = " << container << ";\n";
                lenExpr = (ik == TypeKind::Array) ? (std::to_string(m_sema.types.arrayInfo(iterTy).length) + "u")
                                                  : (cTmp + ".len");
                dataExpr = cTmp + ".data";
                if (iterTy == kStrType) {
                    dataIsConst = true;
                } else if (ik == TypeKind::ViewSlice) {
                    const auto& vs = m_sema.types.viewSliceInfo(iterTy);
                    dataIsConst = !vs.isMut && !m_sema.types.isInteriorMut(elemTy);
                } else {
                    dataIsConst = !isInoutFor && !m_sema.types.isInteriorMut(elemTy);
                }
            }
            const std::string dataTmp = freshTmp();
            const std::string lenTmp = freshTmp();
            indent(out, ind + 1);
            if (iterTy == kStrType) {
                out << "STRIA_MAYBE_UNUSED const char*" << (useRestrict ? " restrict " : " ") << dataTmp << " = "
                    << dataExpr << ";\n";
            } else {
                out << "STRIA_MAYBE_UNUSED " << (dataIsConst ? "const " : "") << cType(elemTy) << "*"
                    << (useRestrict ? " restrict " : " ") << dataTmp << " = " << dataExpr << ";\n";
            }
            indent(out, ind + 1);
            out << "const size_t " << lenTmp << " = " << lenExpr << ";\n";
            const IndForPlan sliceParPlan =
                (isIndependentFor && aliveExpr.empty()) ? analyzeIndFor(pat, body) : IndForPlan{};
            const uint32_t serInd = sliceParPlan.eligible ? (ind + 2) : (ind + 1);
            if (sliceParPlan.eligible) {
                const size_t minIters = sliceParPlan.heavy ? 2u : 16384u;
                const std::string ctxVar = freshTmp();
                std::vector<CapId> capIds;
                const uint32_t wid = emitIndForWorker(false, elemTy, iterTy == kStrType, dataIsConst, useRestrict,
                                                      isInoutFor, pat, body, sliceParPlan, capIds);
                indent(out, ind + 1);
                out << "if (" << lenTmp << " >= " << minIters << "u) {\n";
                indent(out, ind + 2);
                out << "stria_indfor_ctx_" << wid << " " << ctxVar << ";\n";
                indent(out, ind + 2);
                out << ctxVar << "._data = " << dataTmp << ";\n";
                for (size_t ci = 0; ci < sliceParPlan.caps.size(); ++ci) {
                    const uint32_t lid = sliceParPlan.caps[ci];
                    indent(out, ind + 2);
                    out << ctxVar << ".l_" << ci << " = &(" << localRef(lid) << ");\n";
                }
                for (CapId cid : capIds) {
                    indent(out, ind + 2);
                    out << ctxVar << ".cap_" << cid << " = " << m_capVarNames.at(cid) << ";\n";
                }
                indent(out, ind + 2);
                out << "stria_pool_par_for(stria_indfor_worker_" << wid << ", &" << ctxVar << ", " << lenTmp << ", "
                    << minIters << "u);\n";
                indent(out, ind + 1);
                out << "} else {\n";
            }
            const std::string elemPtrExpr = "&" + dataTmp + "[" + iv + "]";
            const std::string elemValExpr =
                (iterTy == kStrType) ? ("((uint8_t)" + dataTmp + "[" + iv + "])") : (dataTmp + "[" + iv + "]");
            indent(out, serInd);
            out << "for (size_t " << iv << " = 0; " << iv << " < " << lenTmp << "; ) {\n";
            if (!aliveExpr.empty()) {
                indent(out, serInd + 1);
                out << "if (!" << aliveExpr << ") { ++" << iv << "; continue; }\n";
            }

            const bool hasClosures = !m_sema.lambdas.empty();
            RangeState savedRange = m_range.cloneCompact();
            RangeDetail::invalidateMutatedInBlock(m_range, m_ast, m_sema, body, hasClosures);
            m_scopes.emplace_back();
            m_loops.push_back(LoopTarget{kInvalidSym, brk, cont, m_scopes.size() - 1, false, false});
            if (isInoutFor) {
                if (pat != kInvalidNode && m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
                    const uint32_t lid = m_sema.nodeTargets[pat];
                    indent(out, serInd + 1);
                    out << cType(elemTy) << "* " << localCName(lid) << " = " << elemPtrExpr << ";\n";
                    indent(out, serInd + 1);
                    out << "(void)" << localCName(lid) << ";\n";
                }
            } else {
                emitBindPattern(pat, elemValExpr, elemTy, out, serInd + 1);
            }
            (void)emitBlock(body, false, out, serInd + 1);
            m_range = std::move(savedRange);
            RangeDetail::invalidateMutatedInBlock(m_range, m_ast, m_sema, body, hasClosures);
            const bool usedBrk = m_loops.back().usedBreak;
            const bool usedCont = m_loops.back().usedContinue;
            m_loops.pop_back();
            emitCleanupsRange(out, m_scopes.size() - 1, serInd + 1);
            m_scopes.pop_back();

            if (usedCont) {
                indent(out, serInd);
                out << cont << ":;\n";
            }
            indent(out, serInd + 1);
            out << "++" << iv << ";\n";
            indent(out, serInd);
            out << "}\n";
            if (usedBrk) {
                indent(out, serInd);
                out << brk << ":;\n";
            }
            if (sliceParPlan.eligible) {
                indent(out, ind + 1);
                out << "}\n";
            }
            if (pushedIterDrop) {
                emitCleanupsRange(out, m_scopes.size() - 1, ind + 1);
                m_scopes.pop_back();
            }
            indent(out, ind);
            out << "}\n";
            return;
        }

        m_diags.error("E_CODEGEN_UNSUPPORTED", m_ast.spans[st], "unsupported iterable in 'for' loop");
    }

    void emitBindPattern(NodeId pat, const std::string& val, TypeId ty, std::ostringstream& out, uint32_t ind,
                         bool ownValues = true)
    {
        if (pat == kInvalidNode) {
            return;
        }
        switch (m_ast.kinds[pat]) {
        case NodeKind::PatternWild:
            if (ownValues) {
                emitDiscardValue(out, val, ty, ind);
            }
            break;
        case NodeKind::PatternPath: {
            if (m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
                const uint32_t lid = m_sema.nodeTargets[pat];
                indent(out, ind);
                out << cType(ty) << " " << localCName(lid) << " = " << val << ";\n";
                indent(out, ind);
                out << "(void)" << localCName(lid) << ";\n";
                if (ownValues && m_sema.types.needsDrop(ty)) {
                    m_scopes.back().push_back(CleanupItem::makeDropLocal(lid, ty));
                }
            }
            break;
        }
        case NodeKind::PatternTuple: {
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = " << val << ";\n";
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const auto& elems = m_sema.types.tupleInfo(ty).elems;
            for (uint32_t i = 0; i < c; ++i) {
                emitBindPattern(listItem(s, i), tmp + ".f" + std::to_string(i), elems[i], out, ind, ownValues);
            }
            break;
        }
        case NodeKind::PatternStruct: {
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = " << val << ";\n";
            indent(out, ind);
            out << "(void)" << tmp << ";\n";
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const auto& fields = m_sema.types.structInfo(ty).fields;
            const std::string pfx(structFieldPrefix(ty));
            std::vector<bool> bound(fields.size(), false);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fp = listItem(s, i);
                const uint32_t fidx = m_sema.nodeTargets[fp];
                if (fidx < fields.size()) {
                    bound[fidx] = true;
                    const std::string fExpr = tmp + "." + pfx + std::string(m_strings.view(fields[fidx].name));
                    emitBindPattern(m_ast.a[fp], fExpr, fields[fidx].type, out, ind, ownValues);
                }
            }
            if (ownValues) {
                for (uint32_t j = 0; j < fields.size(); ++j) {
                    if (!bound[j] && m_sema.types.needsDrop(fields[j].type)) {
                        emitDropCall(out, tmp + "." + pfx + std::string(m_strings.view(fields[j].name)), fields[j].type,
                                     ind);
                    }
                }
            }
            break;
        }
        default:
            break;
        }
    }

    void emitCommitPatternOwnership(NodeId pat, const std::string& val, TypeId ty, std::ostringstream& out,
                                    uint32_t ind)
    {
        if (pat == kInvalidNode) {
            return;
        }
        switch (m_ast.kinds[pat]) {
        case NodeKind::PatternWild:
            if (m_sema.types.needsDrop(ty)) {
                emitDiscardValue(out, val, ty, ind);
            }
            break;
        case NodeKind::PatternPath: {
            if (m_sema.nodeTargetKinds[pat] == TargetKind::Local && m_sema.types.needsDrop(ty)) {
                const uint32_t lid = m_sema.nodeTargets[pat];
                m_scopes.back().push_back(CleanupItem::makeDropLocal(lid, ty));
            }
            break;
        }
        case NodeKind::PatternTuple: {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const auto& elems = m_sema.types.tupleInfo(ty).elems;
            for (uint32_t i = 0; i < c; ++i) {
                emitCommitPatternOwnership(listItem(s, i), val + ".f" + std::to_string(i), elems[i], out, ind);
            }
            break;
        }
        default:
            break;
        }
    }

    bool isPlaceExpr(NodeId id, bool allowConst = false) const
    {
        NodeId cur = id;
        while (cur != kInvalidNode) {
            switch (m_ast.kinds[cur]) {
            case NodeKind::IdentExpr:
                return m_sema.nodeTargetKinds[cur] == TargetKind::Local
                    || (allowConst && m_sema.nodeTargetKinds[cur] == TargetKind::Const);
            case NodeKind::FieldExpr:
                if (m_sema.nodeTargetKinds[cur] == TargetKind::Const) {
                    return allowConst;
                }
                if (m_sema.nodeTargetKinds[cur] == TargetKind::OptionNone
                    || m_sema.nodeTargetKinds[cur] == TargetKind::EnumVariant
                    || m_sema.nodeTargetKinds[cur] == TargetKind::TableColField
                    || m_sema.nodeTargetKinds[cur] == TargetKind::IdNull
                    || m_sema.nodeTargetKinds[cur] == TargetKind::NumericConst) {
                    return false;
                }
                cur = m_ast.a[cur];
                break;
            case NodeKind::TupleIndexExpr:
                cur = m_ast.a[cur];
                break;
            case NodeKind::IndexExpr: {
                const NodeId base = m_ast.a[cur];
                if (m_sema.nodeTargetKinds[base] == TargetKind::TableColField) {
                    // Column element is a place iff its owning table is a place.
                    cur = m_ast.a[m_ast.a[base]];
                    break;
                }
                if (m_sema.types.kindOf(m_sema.nodeTypes[base]) == TypeKind::ViewSlice) {
                    // A view slice never owns its elements; indexing it always borrows a live place.
                    return true;
                }
                cur = base;
                break;
            }
            default:
                return false;
            }
        }
        return false;
    }

    void emitPackedFieldAssign(NodeId lhsFieldNode, NodeId rhsNode, std::ostringstream& out, uint32_t ind)
    {
        // Walk the packed FieldExpr chain from innermost to outermost so the non-packed root place is evaluated once
        // before RHS (preserving left-to-right order, avoiding double side effects, and handling divergence cleanly).
        std::vector<NodeId> chain;
        NodeId cur = lhsFieldNode;
        while (cur != kInvalidNode && m_ast.kinds[cur] == NodeKind::FieldExpr) {
            const NodeId b = m_ast.a[cur];
            const TypeId bt = m_sema.nodeTypes[b];
            if (m_sema.types.kindOf(bt) != TypeKind::Struct
                || m_sema.types.structInfo(bt).layoutKind != StructLayoutKind::Packed) {
                break;
            }
            chain.push_back(cur);
            cur = b;
        }
        const NodeId rootBase = cur;
        const TypeId rootTy = m_sema.nodeTypes[rootBase];
        const std::string rootLval = emitPlace(rootBase, out, ind);
        if (rootTy == kNeverType || rootLval.empty()) {
            return;
        }
        const std::string rootPtr = freshTmp();
        indent(out, ind);
        out << cType(rootTy) << "* " << rootPtr << " = &(" << rootLval << ");\n";

        const std::string rval = emitMoveOrExpr(rhsNode, out, ind);
        if (m_sema.nodeTypes[rhsNode] == kNeverType || rval.empty()) {
            indent(out, ind);
            out << "(void)" << rootPtr << ";\n";
            return;
        }

        if (chain.size() == 1) {
            indent(out, ind);
            out << cType(rootTy) << "_set_" << m_strings.view(m_ast.names[chain[0]]) << "(" << rootPtr << ", " << rval
                << ");\n";
            return;
        }

        // Read intermediate nested packed structs from outermost down to innermost parent.
        std::vector<std::string> tmps(chain.size() - 1);
        for (size_t k = chain.size() - 1; k >= 1; --k) {
            const NodeId fnNode = chain[k];
            const TypeId parentTy = m_sema.nodeTypes[m_ast.a[fnNode]];
            const TypeId childTy = m_sema.nodeTypes[fnNode];
            const std::string parentExpr = (k == chain.size() - 1) ? ("(*" + rootPtr + ")") : tmps[k];
            tmps[k - 1] = freshTmp();
            indent(out, ind);
            out << cType(childTy) << " " << tmps[k - 1] << " = " << cType(parentTy) << "_get_"
                << m_strings.view(m_ast.names[fnNode]) << "(" << parentExpr << ");\n";
        }
        // Mutate innermost and propagate updated copies back up to *rootPtr.
        {
            const TypeId innerParentTy = m_sema.nodeTypes[m_ast.a[chain[0]]];
            indent(out, ind);
            out << cType(innerParentTy) << "_set_" << m_strings.view(m_ast.names[chain[0]]) << "(&" << tmps[0] << ", "
                << rval << ");\n";
        }
        for (size_t k = 1; k + 1 < chain.size(); ++k) {
            const NodeId fnNode = chain[k];
            const TypeId parentTy = m_sema.nodeTypes[m_ast.a[fnNode]];
            indent(out, ind);
            out << cType(parentTy) << "_set_" << m_strings.view(m_ast.names[fnNode]) << "(&" << tmps[k] << ", "
                << tmps[k - 1] << ");\n";
        }
        {
            const NodeId topNode = chain.back();
            indent(out, ind);
            out << cType(rootTy) << "_set_" << m_strings.view(m_ast.names[topNode]) << "(" << rootPtr << ", "
                << tmps[chain.size() - 2] << ");\n";
        }
    }

    std::string emitPlace(NodeId id, std::ostringstream& out, uint32_t ind, bool isReadOnly = false)
    {
        switch (m_ast.kinds[id]) {
        case NodeKind::IdentExpr: {
            if (m_sema.nodeTargetKinds[id] == TargetKind::Const) {
                return constCName(m_sema.nodeTargets[id]);
            }
            const uint32_t lid = m_sema.nodeTargets[id];
            return localRef(lid);
        }
        case NodeKind::FieldExpr: {
            if (m_sema.nodeTargetKinds[id] == TargetKind::Const) {
                return constCName(m_sema.nodeTargets[id]);
            }
            const NodeId base = m_ast.a[id];
            const std::string b = emitPlace(base, out, ind, isReadOnly);
            if (m_sema.nodeTypes[base] == kNeverType || b.empty()) {
                return {};
            }
            if (m_sema.nodeTargetKinds[id] == TargetKind::SimdLane) {
                return b + ".v[" + std::to_string(m_sema.nodeTargets[id]) + "]";
            }
            return b + "." + structFieldPrefix(m_sema.nodeTypes[base]) + std::string(m_strings.view(m_ast.names[id]));
        }
        case NodeKind::TupleIndexExpr: {
            const NodeId base = m_ast.a[id];
            const std::string b = emitPlace(base, out, ind, isReadOnly);
            if (m_sema.nodeTypes[base] == kNeverType || b.empty()) {
                return {};
            }
            return b + ".f" + std::string(m_strings.view(m_ast.names[id]));
        }
        case NodeKind::IndexExpr: {
            const NodeId base = m_ast.a[id];
            const NodeId idxNode = m_ast.b[id];
            if (m_sema.nodeTargetKinds[base] == TargetKind::TableColField) {
                const NodeId colAccess = m_ast.a[base];
                const NodeId tblNode = m_ast.a[colAccess];
                const TypeId tblTy = m_sema.nodeTypes[tblNode];
                const std::string tbl = emitPlace(tblNode, out, ind, isReadOnly);
                if (tblTy == kNeverType || tbl.empty()) {
                    return {};
                }
                const std::string tPtr = freshTmp();
                const bool useConst = isReadOnly && !m_sema.types.isInteriorMut(tblTy);
                indent(out, ind);
                out << (useConst ? "const " : "") << cType(tblTy) << "* " << tPtr << " = &(" << tbl << ");\n";
                const std::string idx = emitExpr(idxNode, out, ind);
                if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                    indent(out, ind);
                    out << "(void)" << tPtr << ";\n";
                    return {};
                }
                const std::string iTmp = freshTmp();
                indent(out, ind);
                out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << tPtr << "->len);\n";
                indent(out, ind);
                out << "if (STRIA_UNLIKELY(!" << tPtr << "->_alive[" << iTmp
                    << "])) { stria_trap(\"table slot is not alive\"); }\n";
                const std::string colName = "c_" + std::string(m_strings.view(m_ast.names[base]));
                return tPtr + "->" + colName + "[" + iTmp + "]";
            }
            if (base != kInvalidNode && m_ast.kinds[base] == NodeKind::FieldExpr
                && isStridedStd140Field(m_sema.nodeTypes[m_ast.a[base]], m_ast.names[base])) {
                const NodeId structNode = m_ast.a[base];
                const TypeId stTy = m_sema.nodeTypes[structNode];
                const std::string sb = emitPlace(structNode, out, ind, isReadOnly);
                if (stTy == kNeverType || sb.empty()) {
                    return {};
                }
                const std::string sPtr = freshTmp();
                indent(out, ind);
                out << (isReadOnly ? "const " : "") << cType(stTy) << "* " << sPtr << " = &(" << sb << ");\n";
                const std::string idx = emitExpr(idxNode, out, ind);
                if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                    indent(out, ind);
                    out << "(void)" << sPtr << ";\n";
                    return {};
                }
                const uint64_t len = m_sema.types.arrayInfo(m_sema.nodeTypes[base]).length;
                const std::string iTmp = freshTmp();
                indent(out, ind);
                out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << len << "u);\n";
                return sPtr + "->f_" + std::string(m_strings.view(m_ast.names[base])) + "[" + iTmp + "].v";
            }
            const TypeId bt = m_sema.nodeTypes[base];
            if (!m_inKernel) {
                if (const HoistedContainer* hc = findHoistedContainer(base); hc != nullptr) {
                    const std::string idx = emitExpr(idxNode, out, ind);
                    if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                        return {};
                    }
                    if (m_fastProvenIdxNodes.contains(id) || isProvenInBounds(id)) {
                        return hc->dataVar + "[(size_t)(" + idx + ")]";
                    }
                    const std::string iTmp = freshTmp();
                    indent(out, ind);
                    out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << hc->lenVar << ");\n";
                    return hc->dataVar + "[" + iTmp + "]";
                }
            }
            if (m_sema.types.kindOf(bt) == TypeKind::ViewSlice) {
                const std::string b = emitExpr(base, out, ind);
                if (bt == kNeverType || b.empty()) {
                    return {};
                }
                const std::string sTmp = freshTmp();
                indent(out, ind);
                out << cType(bt) << " " << sTmp << " = " << b << ";\n";
                const std::string idx = emitExpr(idxNode, out, ind);
                if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                    indent(out, ind);
                    out << "(void)" << sTmp << ";\n";
                    return {};
                }
                if (m_inKernel) {
                    const TypeId elemTy = m_sema.types.viewSliceInfo(bt).elem;
                    const std::string iTmp = freshTmp();
                    const std::string oobTmp = freshTmp();
                    const std::string pTmp = freshTmp();
                    indent(out, ind);
                    out << "size_t " << iTmp << " = (size_t)(" << idx << ");\n";
                    indent(out, ind);
                    out << cType(elemTy) << " " << oobTmp << " = {0};\n";
                    indent(out, ind);
                    out << (isReadOnly ? "const " : "") << cType(elemTy) << "* " << pTmp << " = (" << iTmp << " < "
                        << sTmp << ".len) ? &" << sTmp << ".data[" << iTmp << "] : &" << oobTmp << ";\n";
                    return "(*" + pTmp + ")";
                }
                if (isProvenInBounds(id)) {
                    return sTmp + ".data[(size_t)(" + idx + ")]";
                }
                const std::string iTmp = freshTmp();
                indent(out, ind);
                out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << sTmp << ".len);\n";
                return sTmp + ".data[" + iTmp + "]";
            }
            if (m_sema.types.kindOf(bt) == TypeKind::Vec || m_sema.types.kindOf(bt) == TypeKind::TempVec) {
                const std::string b = emitPlace(base, out, ind, isReadOnly);
                if (bt == kNeverType || b.empty()) {
                    return {};
                }
                const std::string vPtr = freshTmp();
                const bool useConst = isReadOnly && !m_sema.types.isInteriorMut(bt);
                indent(out, ind);
                out << (useConst ? "const " : "") << cType(bt) << "* " << vPtr << " = &(" << b << ");\n";
                const std::string idx = emitExpr(idxNode, out, ind);
                if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                    indent(out, ind);
                    out << "(void)" << vPtr << ";\n";
                    return {};
                }
                if (isProvenInBounds(id)) {
                    return vPtr + "->data[(size_t)(" + idx + ")]";
                }
                const std::string iTmp = freshTmp();
                indent(out, ind);
                out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << vPtr << "->len);\n";
                return vPtr + "->data[" + iTmp + "]";
            }
            if (m_sema.types.kindOf(bt) == TypeKind::SimdVec) {
                const std::string b = emitPlace(base, out, ind, isReadOnly);
                if (bt == kNeverType || b.empty()) {
                    return {};
                }
                const std::string vPtr = freshTmp();
                indent(out, ind);
                out << (isReadOnly ? "const " : "") << cType(bt) << "* " << vPtr << " = &(" << b << ");\n";
                const std::string idx = emitExpr(idxNode, out, ind);
                if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                    indent(out, ind);
                    out << "(void)" << vPtr << ";\n";
                    return {};
                }
                const uint32_t lanes = m_sema.types.simdVecInfo(bt).lanes;
                const std::string iTmp = freshTmp();
                indent(out, ind);
                out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << lanes << "u);\n";
                return vPtr + "->v[" + iTmp + "]";
            }
            const std::string b = emitPlace(base, out, ind, isReadOnly);
            if (bt == kNeverType || b.empty()) {
                return {};
            }
            const std::string aPtr = freshTmp();
            const bool useConst = isReadOnly && !m_sema.types.isInteriorMut(bt);
            indent(out, ind);
            out << (useConst ? "const " : "") << cType(bt) << "* " << aPtr << " = &(" << b << ");\n";
            const std::string idx = emitExpr(idxNode, out, ind);
            if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                indent(out, ind);
                out << "(void)" << aPtr << ";\n";
                return {};
            }
            const uint64_t len = m_sema.types.arrayInfo(bt).length;
            if (m_inKernel) {
                const TypeId elemTy = m_sema.types.arrayInfo(bt).elem;
                const std::string iTmp = freshTmp();
                const std::string oobTmp = freshTmp();
                const std::string pTmp = freshTmp();
                indent(out, ind);
                out << "size_t " << iTmp << " = (size_t)(" << idx << ");\n";
                indent(out, ind);
                out << cType(elemTy) << " " << oobTmp << " = {0};\n";
                indent(out, ind);
                out << (useConst ? "const " : "") << cType(elemTy) << "* " << pTmp << " = (" << iTmp << " < " << len
                    << "u) ? &" << aPtr << "->data[" << iTmp << "] : &" << oobTmp << ";\n";
                return "(*" + pTmp + ")";
            }
            if (isProvenInBounds(id)) {
                return aPtr + "->data[(size_t)(" + idx + ")]";
            }
            const std::string iTmp = freshTmp();
            indent(out, ind);
            out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << len << "u);\n";
            return aPtr + "->data[" + iTmp + "]";
        }
        default:
            return emitExpr(id, out, ind);
        }
    }

    std::string emitSignedNegIntLiteral(std::string_view raw, TypeId ty) const
    {
        if (m_sema.types.kindOf(ty) == TypeKind::I128) {
            __extension__ unsigned __int128 acc = 0;
            int base = 10;
            size_t pos = 0;
            if (raw.size() >= 2 && raw[0] == '0' && (raw[1] == 'x' || raw[1] == 'X')) {
                base = 16;
                pos = 2;
            } else if (raw.size() >= 2 && raw[0] == '0' && (raw[1] == 'b' || raw[1] == 'B')) {
                base = 2;
                pos = 2;
            }
            for (; pos < raw.size(); ++pos) {
                const char ch = raw[pos];
                if (ch == '_') {
                    continue;
                }
                int d = -1;
                if (ch >= '0' && ch <= '9') {
                    d = ch - '0';
                } else if (base == 16 && ch >= 'a' && ch <= 'f') {
                    d = 10 + (ch - 'a');
                } else if (base == 16 && ch >= 'A' && ch <= 'F') {
                    d = 10 + (ch - 'A');
                }
                if (d < 0 || d >= base) {
                    break;
                }
                acc = acc * static_cast<unsigned>(base) + static_cast<unsigned>(d);
            }
            const uint64_t hi = static_cast<uint64_t>(acc >> 64U);
            const uint64_t lo = static_cast<uint64_t>(acc);
            if (hi == 0x8000000000000000ULL && lo == 0ULL) {
                return "STRIA_I128_MIN";
            }
            if (hi == 0ULL) {
                return "((stria_i128)(-((stria_i128)" + std::to_string(lo) + "ULL)))";
            }
            return "((stria_i128)(-((stria_u128)(((stria_u128)" + std::to_string(hi) + "ULL << 64u) | (stria_u128)"
                + std::to_string(lo) + "ULL))))";
        }
        uint64_t mag = 0;
        if (parseUnsignedMagnitude(raw, mag)) {
            switch (m_sema.types.kindOf(ty)) {
            case TypeKind::I8:
                if (mag == 128ULL)
                    return "INT8_MIN";
                break;
            case TypeKind::I16:
                if (mag == 32768ULL)
                    return "INT16_MIN";
                break;
            case TypeKind::I32:
                if (mag == 2147483648ULL)
                    return "INT32_MIN";
                break;
            case TypeKind::I64:
                if (mag == 9223372036854775808ULL)
                    return "INT64_MIN";
                break;
            case TypeKind::ISize:
                if (mag == 9223372036854775808ULL)
                    return "PTRDIFF_MIN";
                break;
            case TypeKind::I128:
                return "((stria_i128)(-((stria_i128)" + std::to_string(mag) + "ULL)))";
            default:
                break;
            }
            return "((" + cType(ty) + ")(-" + std::to_string(mag) + "LL))";
        }
        bool isBin = false;
        bool isHex = false;
        return "((" + cType(ty) + ")(-" + stripNumericLiteral(raw, isBin, isHex) + "LL))";
    }

    std::string emitLiteral(NodeId id, TypeId ty) const
    {
        const auto tk = static_cast<TokenKind>(m_ast.c[id]);
        const std::string_view raw = m_strings.view(m_ast.names[id]);
        switch (tk) {
        case TokenKind::KwTrue:
            return "true";
        case TokenKind::KwFalse:
            return "false";
        case TokenKind::ByteLit: {
            uint8_t bv = 0;
            if (decodeByteLit(raw, bv)) {
                return "((uint8_t)" + std::to_string(static_cast<unsigned>(bv)) + "u)";
            }
            return "((uint8_t)" + std::string(raw) + ")";
        }
        case TokenKind::StringLit: {
            std::string decoded;
            if (unquoteStringLit(raw, decoded)) {
                const std::string clit = cStringLiteral(decoded);
                if (ty == kCStrType) {
                    return clit;
                }
                return "((stria_str){" + clit + ", " + std::to_string(decoded.size()) + "u})";
            }
            if (ty == kCStrType) {
                return std::string(raw);
            }
            return "((stria_str){" + std::string(raw) + ", sizeof(" + std::string(raw) + ") - 1u})";
        }
        case TokenKind::IntLit: {
            bool isBin = false;
            bool isHex = false;
            const std::string num = stripNumericLiteral(raw, isBin, isHex);
            if (m_sema.types.isBitUInt(ty)) {
                const uint64_t mask = (1ULL << m_sema.types.bitUIntBits(ty)) - 1ULL;
                return "((" + cType(ty) + ")(" + num + "ULL & " + std::to_string(mask) + "ULL))";
            }
            if (ty == kI128Type || ty == kU128Type) {
                __extension__ unsigned __int128 acc = 0;
                int base = 10;
                size_t pos = 0;
                if (raw.size() >= 2 && raw[0] == '0' && (raw[1] == 'x' || raw[1] == 'X')) {
                    base = 16;
                    pos = 2;
                } else if (raw.size() >= 2 && raw[0] == '0' && (raw[1] == 'b' || raw[1] == 'B')) {
                    base = 2;
                    pos = 2;
                }
                for (; pos < raw.size(); ++pos) {
                    const char ch = raw[pos];
                    if (ch == '_')
                        continue;
                    int d = -1;
                    if (ch >= '0' && ch <= '9')
                        d = ch - '0';
                    else if (base == 16 && ch >= 'a' && ch <= 'f')
                        d = 10 + (ch - 'a');
                    else if (base == 16 && ch >= 'A' && ch <= 'F')
                        d = 10 + (ch - 'A');
                    if (d < 0 || d >= base)
                        break;
                    acc = acc * static_cast<unsigned>(base) + static_cast<unsigned>(d);
                }
                const uint64_t hi = static_cast<uint64_t>(acc >> 64U);
                const uint64_t lo = static_cast<uint64_t>(acc);
                if (hi == 0ULL) {
                    return "((" + cType(ty) + ")" + std::to_string(lo) + "ULL)";
                }
                return "((" + cType(ty) + ")(((stria_u128)" + std::to_string(hi) + "ULL << 64u) | (stria_u128)"
                    + std::to_string(lo) + "ULL))";
            }
            const char* suf = m_sema.types.isUnsignedInt(ty) ? "ULL" : "LL";
            return "((" + cType(ty) + ")" + num + suf + ")";
        }
        case TokenKind::FloatLit: {
            bool isBin = false;
            bool isHex = false;
            std::string num = stripNumericLiteral(raw, isBin, isHex);
            if (num.find('.') == std::string::npos && num.find('e') == std::string::npos
                && num.find('E') == std::string::npos) {
                num += ".0";
            }
            if (ty == kF32Type) {
                return "((float)" + num + "f)";
            }
            return "((double)" + num + ")";
        }
        default:
            return "0";
        }
    }

    std::string emitMoveOrExpr(NodeId id, std::ostringstream& out, uint32_t ind)
    {
        if (id == kInvalidNode) {
            return "((stria_unit){0})";
        }
        const TypeId ty = m_sema.nodeTypes[id];
        if (m_ast.kinds[id] == NodeKind::IdentExpr && m_sema.nodeTargetKinds[id] == TargetKind::Local
            && m_sema.types.needsDrop(ty)) {
            const uint32_t lid = m_sema.nodeTargets[id];
            const std::string ref = localRef(lid);
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = " << ref << ";\n";
            indent(out, ind);
            out << "memset(&(" << ref << "), 0, sizeof(" << ref << "));\n";
            return tmp;
        }
        return emitExpr(id, out, ind);
    }

    std::string emitExpr(NodeId id, std::ostringstream& out, uint32_t ind)
    {
        if (id == kInvalidNode) {
            return "((stria_unit){0})";
        }
        const TypeId ty = m_sema.nodeTypes[id];
        switch (m_ast.kinds[id]) {
        case NodeKind::LiteralExpr:
            return emitLiteral(id, ty);
        case NodeKind::EmbedExpr: {
            if (m_sema.nodeTargetKinds[id] == TargetKind::EmbedAsset) {
                const size_t eid = static_cast<size_t>(m_sema.nodeTargets[id]);
                if (eid < m_sema.embeddedAssets.size()) {
                    return "((stria_str){(const char*)stria_embed_" + std::to_string(eid) + ", "
                        + std::to_string(m_sema.embeddedAssets[eid].bytes.size()) + "u})";
                }
            }
            return "((stria_str){(const char*)\"\", 0u})";
        }
        case NodeKind::IdentExpr: {
            const TargetKind tk = m_sema.nodeTargetKinds[id];
            const uint32_t target = m_sema.nodeTargets[id];
            if (tk == TargetKind::Local) {
                return localRef(target);
            }
            if (tk == TargetKind::Const) {
                return constCName(target);
            }
            if (tk == TargetKind::ConstParam) {
                return "((size_t)" + std::to_string(m_sema.constParamValues[target]) + "ULL)";
            }
            if (tk == TargetKind::FnValue) {
                return "((" + cType(ty) + "){ stria_fnwrap_" + std::to_string(target) + ", NULL })";
            }
            return "((stria_unit){0})";
        }
        case NodeKind::DotVariantExpr: {
            const TargetKind tk = m_sema.nodeTargetKinds[id];
            if (tk == TargetKind::OptionNone) {
                const std::string tmp = freshTmp();
                indent(out, ind);
                out << cType(ty) << " " << tmp << " = {0};\n";
                return tmp;
            }
            if (tk == TargetKind::IdNull) {
                return "((" + cType(ty) + "){ 0u, 0u })";
            }
            if (tk == TargetKind::NumericConst) {
                return emitNumericConstExpr(static_cast<TypeId>(m_sema.nodeTargets[id]),
                                            m_strings.view(m_ast.names[id]));
            }
            if (tk == TargetKind::EnumVariant) {
                const uint32_t tag = m_sema.nodeTargets[id];
                if (m_sema.types.kindOf(ty) == TypeKind::Enum && m_sema.types.enumInfo(ty).isOpenExternC) {
                    const int64_t val = m_sema.types.enumInfo(ty).variants[tag].value;
                    return "((" + cType(ty) + ")(" + std::to_string(val) + "LL))";
                }
                const std::string tmp = freshTmp();
                indent(out, ind);
                out << cType(ty) << " " << tmp << " = {0}; " << tmp << ".tag = " << tag << "u;\n";
                return tmp;
            }
            return "((stria_unit){0})";
        }
        case NodeKind::MoveExpr:
            return emitMoveOrExpr(m_ast.a[id], out, ind);
        case NodeKind::UnaryExpr: {
            const auto op = static_cast<TokenKind>(m_ast.c[id]);
            const NodeId inner = m_ast.a[id];
            // Fold unary '-' directly onto signed integer literals so INTn_MIN never traps or overflows.
            if (op == TokenKind::Minus && inner != kInvalidNode && m_ast.kinds[inner] == NodeKind::LiteralExpr
                && static_cast<TokenKind>(m_ast.c[inner]) == TokenKind::IntLit && m_sema.types.isSignedInt(ty)) {
                return emitSignedNegIntLiteral(m_strings.view(m_ast.names[inner]), ty);
            }
            const bool noOvf = (op == TokenKind::Minus)
                && RangeDetail::isNegOverflowFree(m_range, m_ast, m_sema, m_strings, inner, ty);
            const std::string v = emitExpr(inner, out, ind);
            if (m_sema.nodeTypes[inner] == kNeverType) {
                return {};
            }
            if (op == TokenKind::Bang) {
                return "(!" + v + ")";
            }
            if (op == TokenKind::Tilde) {
                if (m_sema.types.kindOf(ty) == TypeKind::Enum && m_sema.types.enumInfo(ty).isBitflags) {
                    return "((" + cType(ty) + ")(~((uint64_t)(" + v + "))))";
                }
                if (m_sema.types.isSimdVec(ty)) {
                    return cType(ty) + "_bitnot(" + v + ")";
                }
                return "((" + cType(ty) + ")(~" + v + "))";
            }
            if (op == TokenKind::Minus) {
                if (m_sema.types.isSimdVec(ty)) {
                    return cType(ty) + "_neg(" + v + ")";
                }
                if (m_sema.types.isSignedInt(ty)) {
                    if (noOvf) {
                        return "((" + cType(ty) + ")(-(" + v + ")))";
                    }
                    return std::string("stria_neg_") + typeShortTag(m_sema.types.kindOf(ty)) + "(" + v + ")";
                }
                return "(-" + v + ")";
            }
            return v;
        }
        case NodeKind::BinaryExpr:
            return emitBinaryExpr(id, out, ind);
        case NodeKind::FailExpr: {
            const NodeId valNode = m_ast.a[id];
            const TypeId srcErrTy = m_sema.nodeTypes[valNode];
            const std::string ev = emitMoveOrExpr(valNode, out, ind);
            if (srcErrTy == kNeverType || ev.empty()) {
                return {};
            }
            emitTracePush(m_ast.spans[id], out, ind);
            const std::string dstErr = emitWidenError(ev, srcErrTy, m_curErrorType, out, ind);
            const std::string rt = freshTmp();
            indent(out, ind);
            out << resultCType(m_curReturnType, m_curErrorType) << " " << rt << " = {0}; " << rt << ".is_err = true; "
                << rt << ".u.err = " << dstErr << ";\n";
            emitCleanupsRange(out, 0, ind, /*isErrorExit=*/true);
            indent(out, ind);
            out << "return " << rt << ";\n";
            return {};
        }
        case NodeKind::TryExpr: {
            const NodeId inner = m_ast.a[id];
            const TypeId calleeErrTy = static_cast<TypeId>(m_sema.nodeTargets[id]);
            if (calleeErrTy == kErrorType) {
                return emitMoveOrExpr(inner, out, ind);
            }
            const std::string resVal = emitExpr(inner, out, ind);
            if (resVal.empty() || m_sema.nodeTypes[inner] == kNeverType) {
                return {};
            }
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << resultCType(ty, calleeErrTy) << " " << resTmp << " = " << resVal << ";\n";
            indent(out, ind);
            out << "if (" << resTmp << ".is_err) {\n";
            emitTracePush(m_ast.spans[id], out, ind + 1);
            const std::string dstErr = emitWidenError(resTmp + ".u.err", calleeErrTy, m_curErrorType, out, ind + 1);
            const std::string outRes = freshTmp();
            indent(out, ind + 1);
            out << resultCType(m_curReturnType, m_curErrorType) << " " << outRes << " = {0}; " << outRes
                << ".is_err = true; " << outRes << ".u.err = " << dstErr << ";\n";
            RangeState savedTryRange = m_range.cloneCompact();
            emitCleanupsRange(out, 0, ind + 1, /*isErrorExit=*/true);
            m_range = std::move(savedTryRange);
            indent(out, ind + 1);
            out << "return " << outRes << ";\n";
            indent(out, ind);
            out << "}\n";
            if (ty == kUnitType || ty == kNeverType) {
                return "((stria_unit){0})";
            }
            return "(" + resTmp + ".u.ok)";
        }
        case NodeKind::CatchExpr: {
            const NodeId lhs = m_ast.a[id];
            const NodeId handler = m_ast.b[id];
            const auto& ci = m_sema.catches[m_sema.nodeTargets[id]];
            const TypeId okTy = m_sema.nodeTypes[lhs];
            const bool hasVal = (ty != kUnitType && ty != kNeverType);
            const std::string wmTmp = freshTmp();
            indent(out, ind);
            out << "size_t " << wmTmp << " = stria_trace_mark();\n";
            const std::string callVal = emitExpr(lhs, out, ind);
            if (callVal.empty() || okTy == kNeverType) {
                indent(out, ind);
                out << "stria_trace_reset(" << wmTmp << ");\n";
                return {};
            }
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << resultCType(okTy, ci.errType) << " " << resTmp << " = " << callVal << ";\n";
            std::string outVal;
            if (hasVal) {
                outVal = freshTmp();
                indent(out, ind);
                out << cType(ty) << " " << outVal << ";\n";
            }
            indent(out, ind);
            out << "if (!" << resTmp << ".is_err) {\n";
            indent(out, ind + 1);
            out << "stria_trace_reset(" << wmTmp << ");\n";
            if (hasVal) {
                indent(out, ind + 1);
                out << outVal << " = " << resTmp << ".u.ok;\n";
            }
            indent(out, ind);
            out << "} else {\n";
            m_scopes.emplace_back();
            const size_t catchDepth = m_scopes.size() - 1;
            m_scopes.back().push_back(CleanupItem::makeTraceReset(wmTmp));
            if (ci.errLocalId != 0) {
                indent(out, ind + 1);
                out << cType(ci.errType) << " " << localCName(ci.errLocalId) << " = " << resTmp << ".u.err;\n";
                indent(out, ind + 1);
                out << "(void)" << localCName(ci.errLocalId) << ";\n";
                if (m_sema.types.needsDrop(ci.errType)) {
                    m_scopes.back().push_back(CleanupItem::makeDropLocal(ci.errLocalId, ci.errType));
                }
            } else if (m_sema.types.needsDrop(ci.errType)) {
                m_scopes.back().push_back(CleanupItem::makeDropTmp(resTmp + ".u.err", ci.errType));
            }
            if (ci.traceLocalId != 0) {
                indent(out, ind + 1);
                out << "stria_error_trace " << localCName(ci.traceLocalId) << " = {" << wmTmp
                    << ", stria_trace_mark()};\n";
                indent(out, ind + 1);
                out << "(void)" << localCName(ci.traceLocalId) << ";\n";
            }
            RangeState savedCatchRange = m_range.cloneCompact();
            const std::string hv = emitMoveOrExpr(handler, out, ind + 1);
            if (m_sema.nodeTypes[handler] != kNeverType) {
                if (hasVal && !hv.empty()) {
                    indent(out, ind + 1);
                    out << outVal << " = " << hv << ";\n";
                }
                emitCleanupsRange(out, catchDepth, ind + 1, /*isErrorExit=*/false);
            }
            m_scopes.pop_back();
            indent(out, ind);
            out << "}\n";
            m_range = std::move(savedCatchRange);
            const bool hasClosuresCatch = !m_sema.lambdas.empty();
            if (m_ast.kinds[handler] == NodeKind::Block) {
                RangeDetail::invalidateMutatedInBlock(m_range, m_ast, m_sema, handler, hasClosuresCatch);
            } else {
                RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, handler, hasClosuresCatch);
            }
            return hasVal ? outVal : "((stria_unit){0})";
        }
        case NodeKind::CoalesceExpr: {
            const NodeId fbNode = m_ast.b[id];
            const std::string optVal = emitMoveOrExpr(m_ast.a[id], out, ind);
            if (m_sema.nodeTypes[m_ast.a[id]] == kNeverType) {
                return {};
            }
            const std::string optTmp = freshTmp();
            const std::string resTmp = freshTmp();
            const TypeId optTy = m_sema.nodeTypes[m_ast.a[id]];
            indent(out, ind);
            out << cType(optTy) << " " << optTmp << " = " << optVal << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << resTmp << ";\n";
            indent(out, ind);
            out << "if (" << optTmp << ".has_value) {\n";
            indent(out, ind + 1);
            out << resTmp << " = " << optTmp << ".value;\n";
            indent(out, ind);
            out << "} else {\n";
            RangeState savedCoRange = m_range.cloneCompact();
            const std::string fb = emitMoveOrExpr(fbNode, out, ind + 1);
            if (m_sema.nodeTypes[fbNode] != kNeverType) {
                indent(out, ind + 1);
                out << resTmp << " = " << fb << ";\n";
            }
            indent(out, ind);
            out << "}\n";
            m_range = std::move(savedCoRange);
            RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, fbNode, !m_sema.lambdas.empty());
            return resTmp;
        }
        case NodeKind::Block:
            return emitBlock(id, ty != kUnitType && ty != kNeverType, out, ind);
        case NodeKind::IfExpr: {
            const NodeId condNode = m_ast.a[id];
            const NodeId thenNode = m_ast.b[id];
            const NodeId elseNode = m_ast.c[id];
            const bool hasClosures = !m_sema.lambdas.empty();
            const std::string cond = emitExpr(condNode, out, ind);
            if (m_sema.nodeTypes[condNode] == kNeverType) {
                return {};
            }
            const bool hasValue = (ty != kUnitType && ty != kNeverType && elseNode != kInvalidNode);
            std::string resTmp;
            if (hasValue) {
                resTmp = freshTmp();
                indent(out, ind);
                out << "STRIA_MAYBE_UNUSED " << cType(ty) << " " << resTmp << " = {0};\n";
            }
            const std::string condTmp = freshTmp();
            indent(out, ind);
            out << "bool " << condTmp << " = " << cond << ";\n";
            indent(out, ind);
            out << "if (" << condTmp << ") {\n";
            RangeState savedRange = m_range.cloneCompact();
            RangeDetail::recordCondFacts(m_range, m_ast, m_sema, m_strings, condNode, false);
            RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, condNode, hasClosures);
            const std::string tv = emitBlock(thenNode, hasValue, out, ind + 1);
            const bool thenProduces = (m_sema.nodeTypes[thenNode] != kNeverType && !tv.empty());
            if (hasValue && thenProduces) {
                indent(out, ind + 1);
                out << resTmp << " = " << tv << ";\n";
            }
            m_range = savedRange.cloneCompact();
            bool elseProduces = (elseNode == kInvalidNode);
            if (elseNode != kInvalidNode) {
                indent(out, ind);
                out << "} else {\n";
                RangeDetail::recordCondFacts(m_range, m_ast, m_sema, m_strings, condNode, true);
                RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, condNode, hasClosures);
                const std::string ev = (m_ast.kinds[elseNode] == NodeKind::Block)
                    ? emitBlock(elseNode, hasValue, out, ind + 1)
                    : emitMoveOrExpr(elseNode, out, ind + 1);
                elseProduces = (m_sema.nodeTypes[elseNode] != kNeverType && !ev.empty());
                if (hasValue && elseProduces) {
                    indent(out, ind + 1);
                    out << resTmp << " = " << ev << ";\n";
                }
                m_range = savedRange.cloneCompact();
            }
            indent(out, ind);
            out << "}\n";
            const bool thenDiv = RangeDetail::isBlockDiverging(m_ast, m_sema, thenNode);
            const bool elseDiv = (elseNode != kInvalidNode) && RangeDetail::isBlockDiverging(m_ast, m_sema, elseNode);
            if (thenDiv && !elseDiv) {
                RangeDetail::recordCondFacts(m_range, m_ast, m_sema, m_strings, condNode, true);
                RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, condNode, hasClosures);
                if (elseNode != kInvalidNode) {
                    if (m_ast.kinds[elseNode] == NodeKind::Block) {
                        RangeDetail::invalidateMutatedInBlock(m_range, m_ast, m_sema, elseNode, hasClosures);
                    } else {
                        RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, elseNode, hasClosures);
                    }
                }
            } else if (elseDiv && !thenDiv) {
                RangeDetail::recordCondFacts(m_range, m_ast, m_sema, m_strings, condNode, false);
                RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, condNode, hasClosures);
                RangeDetail::invalidateMutatedInBlock(m_range, m_ast, m_sema, thenNode, hasClosures);
            } else {
                RangeDetail::invalidateMutatedInBlock(m_range, m_ast, m_sema, thenNode, hasClosures);
                if (elseNode != kInvalidNode) {
                    if (m_ast.kinds[elseNode] == NodeKind::Block) {
                        RangeDetail::invalidateMutatedInBlock(m_range, m_ast, m_sema, elseNode, hasClosures);
                    } else {
                        RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, elseNode, hasClosures);
                    }
                }
            }
            if (!thenProduces && !elseProduces) {
                return {};
            }
            return hasValue ? resTmp : "((stria_unit){0})";
        }
        case NodeKind::LoopExpr: {
            const std::string brk = freshLabel("brk");
            const std::string cont = freshLabel("cont");
            std::ostringstream loopBody;
            const bool hasClosures = !m_sema.lambdas.empty();
            RangeState savedRange = m_range.cloneCompact();
            RangeDetail::invalidateMutatedInBlock(m_range, m_ast, m_sema, m_ast.a[id], hasClosures);
            m_loops.push_back(LoopTarget{m_ast.names[id], brk, cont, m_scopes.size(), false, false});
            (void)emitBlock(m_ast.a[id], false, loopBody, ind + 1);
            m_range = std::move(savedRange);
            RangeDetail::invalidateMutatedInBlock(m_range, m_ast, m_sema, m_ast.a[id], hasClosures);
            const bool usedBrk = m_loops.back().usedBreak;
            const bool usedCont = m_loops.back().usedContinue;
            m_loops.pop_back();
            indent(out, ind);
            out << "for (;;) {\n";
            if (usedCont) {
                indent(out, ind + 1);
                out << cont << ":;\n";
            }
            out << loopBody.str();
            indent(out, ind);
            out << "}\n";
            if (usedBrk) {
                indent(out, ind);
                out << brk << ":;\n";
            }
            return "((stria_unit){0})";
        }
        case NodeKind::MatchExpr:
            return emitMatchExpr(id, out, ind);
        case NodeKind::TupleExpr: {
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            if (c == 0) {
                return "((stria_unit){0})";
            }
            m_scopes.emplace_back();
            std::vector<std::string> vals;
            vals.reserve(c);
            bool diverged = false;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId elem = listItem(s, i);
                const std::string ev = emitMoveOrExpr(elem, out, ind);
                const TypeId et = m_sema.nodeTypes[elem];
                if (et == kNeverType || ev.empty()) {
                    diverged = true;
                    break;
                }
                if (m_sema.types.needsDrop(et)) {
                    const std::string hold = freshTmp();
                    indent(out, ind);
                    out << cType(et) << " " << hold << " = " << ev << ";\n";
                    m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, et));
                    vals.push_back(hold);
                } else {
                    vals.push_back(ev);
                }
            }
            m_scopes.pop_back();
            if (diverged || ty == kNeverType) {
                for (const auto& v : vals) {
                    indent(out, ind);
                    out << "(void)(" << v << ");\n";
                }
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = {0};\n";
            for (uint32_t i = 0; i < c; ++i) {
                indent(out, ind);
                out << tmp << ".f" << i << " = " << vals[i] << ";\n";
            }
            return tmp;
        }
        case NodeKind::ArrayExpr: {
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            m_scopes.emplace_back();
            std::vector<std::string> vals;
            vals.reserve(c);
            bool diverged = false;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId elem = listItem(s, i);
                const std::string ev = emitMoveOrExpr(elem, out, ind);
                const TypeId et = m_sema.nodeTypes[elem];
                if (et == kNeverType || ev.empty()) {
                    diverged = true;
                    break;
                }
                if (m_sema.types.needsDrop(et)) {
                    const std::string hold = freshTmp();
                    indent(out, ind);
                    out << cType(et) << " " << hold << " = " << ev << ";\n";
                    m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, et));
                    vals.push_back(hold);
                } else {
                    vals.push_back(ev);
                }
            }
            m_scopes.pop_back();
            if (diverged || ty == kNeverType) {
                for (const auto& v : vals) {
                    indent(out, ind);
                    out << "(void)(" << v << ");\n";
                }
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = {0};\n";
            for (uint32_t i = 0; i < c; ++i) {
                indent(out, ind);
                out << tmp << ".data[" << i << "] = " << vals[i] << ";\n";
            }
            return tmp;
        }
        case NodeKind::StructLitExpr: {
            if (m_sema.nodeTargetKinds[id] == TargetKind::CapHandlerLit) {
                const CapId cid = m_sema.nodeTargets[id];
                const auto& cap = m_sema.caps[cid];
                const uint32_t s = m_ast.a[id];
                const uint32_t c = m_ast.b[id];
                struct CapMethodSlot
                {
                    std::string fnPtr;
                    std::string envPtr;
                };
                std::unordered_map<std::string, CapMethodSlot> methodSlots;
                bool diverged = false;
                for (uint32_t i = 0; i < c; ++i) {
                    const NodeId fi = listItem(s, i);
                    const std::string fname(m_strings.view(m_ast.names[fi]));
                    if (m_sema.nodeTargetKinds[fi] == TargetKind::Fn) {
                        methodSlots[fname] =
                            CapMethodSlot{"stria_fnwrap_" + std::to_string(m_sema.nodeTargets[fi]), "NULL"};
                    } else {
                        const NodeId valNode = m_ast.a[fi];
                        const std::string fv = emitExpr(valNode, out, ind);
                        const TypeId ft = m_sema.nodeTypes[valNode];
                        if (ft == kNeverType || fv.empty()) {
                            diverged = true;
                            break;
                        }
                        const std::string fnTmp = freshTmp();
                        indent(out, ind);
                        out << cType(ft) << " " << fnTmp << " = " << fv << ";\n";
                        methodSlots[fname] = CapMethodSlot{fnTmp + ".call", fnTmp + ".env"};
                    }
                }
                if (diverged) {
                    return {};
                }
                const std::string tmp = freshTmp();
                indent(out, ind);
                out << capCType(cid) << " " << tmp << " = { ";
                if (cap.methods.empty()) {
                    out << "0";
                } else {
                    for (size_t i = 0; i < cap.methods.size(); ++i) {
                        if (i > 0) {
                            out << ", ";
                        }
                        const auto& slot = methodSlots[cap.methods[i].nameStr];
                        out << slot.fnPtr << ", " << slot.envPtr;
                    }
                }
                out << " };\n";
                return tmp;
            }
            const uint32_t s = m_ast.a[id];
            const uint32_t c = m_ast.b[id];
            m_scopes.emplace_back();
            std::vector<std::string> vals;
            vals.reserve(c);
            bool diverged = false;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fi = listItem(s, i);
                const NodeId valNode = m_ast.a[fi];
                const std::string fv = emitMoveOrExpr(valNode, out, ind);
                const TypeId ft = m_sema.nodeTypes[valNode];
                if (ft == kNeverType || fv.empty()) {
                    diverged = true;
                    break;
                }
                if (m_sema.types.needsDrop(ft)) {
                    const std::string hold = freshTmp();
                    indent(out, ind);
                    out << cType(ft) << " " << hold << " = " << fv << ";\n";
                    m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, ft));
                    vals.push_back(hold);
                } else {
                    vals.push_back(fv);
                }
            }
            m_scopes.pop_back();
            if (diverged || ty == kNeverType) {
                for (const auto& v : vals) {
                    indent(out, ind);
                    out << "(void)(" << v << ");\n";
                }
                return {};
            }
            const bool isTableRow = (m_sema.types.kindOf(ty) == TypeKind::TableRow);
            const bool isPacked = (m_sema.types.kindOf(ty) == TypeKind::Struct
                                   && m_sema.types.structInfo(ty).layoutKind == StructLayoutKind::Packed);
            const std::string prefix = isTableRow ? "c_" : structFieldPrefix(ty);
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = {0};\n";
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fi = listItem(s, i);
                indent(out, ind);
                if (isPacked || isStridedStd140Field(ty, m_ast.names[fi])) {
                    out << cType(ty) << "_set_" << m_strings.view(m_ast.names[fi]) << "(&" << tmp << ", " << vals[i]
                        << ");\n";
                } else {
                    out << tmp << "." << prefix << m_strings.view(m_ast.names[fi]) << " = " << vals[i] << ";\n";
                }
            }
            return tmp;
        }
        case NodeKind::FieldExpr: {
            const TargetKind tk = m_sema.nodeTargetKinds[id];
            if (tk == TargetKind::FnValue) {
                return "((" + cType(ty) + "){ stria_fnwrap_" + std::to_string(m_sema.nodeTargets[id]) + ", NULL })";
            }
            if (tk == TargetKind::Const) {
                return constCName(m_sema.nodeTargets[id]);
            }
            if (tk == TargetKind::OptionNone) {
                const std::string tmp = freshTmp();
                indent(out, ind);
                out << cType(ty) << " " << tmp << " = {0};\n";
                return tmp;
            }
            if (tk == TargetKind::IdNull) {
                return "((" + cType(ty) + "){ 0u, 0u })";
            }
            if (tk == TargetKind::NumericConst) {
                return emitNumericConstExpr(static_cast<TypeId>(m_sema.nodeTargets[id]),
                                            m_strings.view(m_ast.names[id]));
            }
            if (tk == TargetKind::EnumVariant) {
                const uint32_t tag = m_sema.nodeTargets[id];
                if (m_sema.types.kindOf(ty) == TypeKind::Enum && m_sema.types.enumInfo(ty).isOpenExternC) {
                    const int64_t val = m_sema.types.enumInfo(ty).variants[tag].value;
                    return "((" + cType(ty) + ")(" + std::to_string(val) + "LL))";
                }
                const std::string tmp = freshTmp();
                indent(out, ind);
                out << cType(ty) << " " << tmp << " = {0}; " << tmp << ".tag = " << tag << "u;\n";
                return tmp;
            }
            if (tk == TargetKind::TableColField) {
                const NodeId colAccess = m_ast.a[id];
                const NodeId tblNode = m_ast.a[colAccess];
                const TypeId tblTy = m_sema.nodeTypes[tblNode];
                const std::string tbl = emitPlace(tblNode, out, ind, /*isReadOnly=*/true);
                if (tblTy == kNeverType || tbl.empty()) {
                    return {};
                }
                const std::string colName = "c_" + std::string(m_strings.view(m_ast.names[id]));
                const std::string tmp = freshTmp();
                if (isPlaceExpr(tblNode)) {
                    const std::string tPtr = freshTmp();
                    indent(out, ind);
                    out << "const " << cType(tblTy) << "* " << tPtr << " = &(" << tbl << ");\n";
                    indent(out, ind);
                    out << "if (STRIA_UNLIKELY(" << tPtr << "->_alive_count != " << tPtr
                        << "->len)) { stria_trap(\"table column slice requires dense table\"); }\n";
                    indent(out, ind);
                    out << cType(ty) << " " << tmp << " = {" << tPtr << "->" << colName << ", " << tPtr << "->len};\n";
                } else {
                    const std::string tblTmp = freshTmp();
                    indent(out, ind);
                    out << cType(tblTy) << " " << tblTmp << " = " << tbl << ";\n";
                    indent(out, ind);
                    out << "if (STRIA_UNLIKELY(" << tblTmp << "._alive_count != " << tblTmp
                        << ".len)) { stria_trap(\"table column slice requires dense table\"); }\n";
                    indent(out, ind);
                    out << cType(ty) << " " << tmp << " = {" << tblTmp << "." << colName << ", " << tblTmp
                        << ".len};\n";
                }
                return tmp;
            }
            const NodeId base = m_ast.a[id];
            const TypeId bt = m_sema.nodeTypes[base];
            const std::string b = emitExpr(base, out, ind);
            if (bt == kNeverType) {
                return {};
            }
            if (tk == TargetKind::SimdLane) {
                return "(" + b + ".v[" + std::to_string(m_sema.nodeTargets[id]) + "])";
            }
            if (tk == TargetKind::SimdSwizzle) {
                const uint32_t mask = m_sema.nodeTargets[id];
                const uint32_t count = mask >> 16U;
                const std::string vTmp = freshTmp();
                indent(out, ind);
                out << cType(bt) << " " << vTmp << " = " << b << ";\n";
                std::string expr = "((" + cType(ty) + "){{ ";
                for (uint32_t i = 0; i < count; ++i) {
                    if (i > 0U) {
                        expr += ", ";
                    }
                    expr += vTmp + ".v[" + std::to_string((mask >> (i * 2U)) & 3U) + "]";
                }
                expr += " }})";
                return expr;
            }
            if (m_sema.types.kindOf(bt) == TypeKind::Struct
                && (m_sema.types.structInfo(bt).layoutKind == StructLayoutKind::Packed
                    || isStridedStd140Field(bt, m_ast.names[id]))) {
                return cType(bt) + "_get_" + std::string(m_strings.view(m_ast.names[id])) + "(" + b + ")";
            }
            const std::string field = std::string(structFieldPrefix(bt)) + std::string(m_strings.view(m_ast.names[id]));
            if (!isPlaceExpr(base) && m_sema.types.needsDrop(bt)) {
                const std::string cTmp = freshTmp();
                const std::string resTmp = freshTmp();
                indent(out, ind);
                out << cType(bt) << " " << cTmp << " = " << b << ";\n";
                indent(out, ind);
                out << cType(ty) << " " << resTmp << " = " << cTmp << "." << field << ";\n";
                if (m_sema.types.needsDrop(ty)) {
                    indent(out, ind);
                    out << cTmp << "." << field << " = (" << cType(ty) << "){0};\n";
                }
                emitDropCall(out, cTmp, bt, ind);
                return resTmp;
            }
            return "(" + b + "." + field + ")";
        }
        case NodeKind::TupleIndexExpr: {
            const NodeId base = m_ast.a[id];
            const TypeId bt = m_sema.nodeTypes[base];
            const std::string b = emitExpr(base, out, ind);
            if (bt == kNeverType) {
                return {};
            }
            const std::string field = "f" + std::string(m_strings.view(m_ast.names[id]));
            if (!isPlaceExpr(base) && m_sema.types.needsDrop(bt)) {
                const std::string cTmp = freshTmp();
                const std::string resTmp = freshTmp();
                indent(out, ind);
                out << cType(bt) << " " << cTmp << " = " << b << ";\n";
                indent(out, ind);
                out << cType(ty) << " " << resTmp << " = " << cTmp << "." << field << ";\n";
                if (m_sema.types.needsDrop(ty)) {
                    indent(out, ind);
                    out << cTmp << "." << field << " = (" << cType(ty) << "){0};\n";
                }
                emitDropCall(out, cTmp, bt, ind);
                return resTmp;
            }
            return "(" + b + "." + field + ")";
        }
        case NodeKind::IndexExpr: {
            const NodeId base = m_ast.a[id];
            const NodeId idxNode = m_ast.b[id];
            if (m_sema.nodeTargetKinds[base] == TargetKind::TableColField) {
                const NodeId colAccess = m_ast.a[base];
                const NodeId tblNode = m_ast.a[colAccess];
                const TypeId tblTy = m_sema.nodeTypes[tblNode];
                const std::string colName = "c_" + std::string(m_strings.view(m_ast.names[base]));
                if (!isPlaceExpr(tblNode) && m_sema.types.needsDrop(tblTy)) {
                    const std::string tv = emitExpr(tblNode, out, ind);
                    if (tblTy == kNeverType || tv.empty()) {
                        return {};
                    }
                    const std::string cTmp = freshTmp();
                    indent(out, ind);
                    out << cType(tblTy) << " " << cTmp << " = " << tv << ";\n";
                    m_scopes.emplace_back();
                    m_scopes.back().push_back(CleanupItem::makeDropTmp(cTmp, tblTy));
                    const std::string idx = emitExpr(idxNode, out, ind);
                    m_scopes.pop_back();
                    if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                        indent(out, ind);
                        out << "(void)" << cTmp << ";\n";
                        return {};
                    }
                    const std::string iTmp = freshTmp();
                    const std::string resTmp = freshTmp();
                    indent(out, ind);
                    out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << cTmp << ".len);\n";
                    indent(out, ind);
                    out << "if (STRIA_UNLIKELY(!" << cTmp << "._alive[" << iTmp
                        << "])) { stria_trap(\"table slot is not alive\"); }\n";
                    indent(out, ind);
                    out << cType(ty) << " " << resTmp << " = " << cTmp << "." << colName << "[" << iTmp << "];\n";
                    if (m_sema.types.needsDrop(ty)) {
                        indent(out, ind);
                        out << cTmp << "." << colName << "[" << iTmp << "] = (" << cType(ty) << "){0};\n";
                    }
                    emitDropCall(out, cTmp, tblTy, ind);
                    return resTmp;
                }
                const std::string tbl = emitPlace(tblNode, out, ind, /*isReadOnly=*/true);
                if (tblTy == kNeverType || tbl.empty()) {
                    return {};
                }
                const std::string tPtr = freshTmp();
                indent(out, ind);
                out << "const " << cType(tblTy) << "* " << tPtr << " = &(" << tbl << ");\n";
                const std::string idx = emitExpr(idxNode, out, ind);
                if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                    indent(out, ind);
                    out << "(void)" << tPtr << ";\n";
                    return {};
                }
                const std::string iTmp = freshTmp();
                indent(out, ind);
                out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << tPtr << "->len);\n";
                indent(out, ind);
                out << "if (STRIA_UNLIKELY(!" << tPtr << "->_alive[" << iTmp
                    << "])) { stria_trap(\"table slot is not alive\"); }\n";
                return "(" + tPtr + "->" + colName + "[" + iTmp + "])";
            }
            if (base != kInvalidNode && m_ast.kinds[base] == NodeKind::FieldExpr
                && isStridedStd140Field(m_sema.nodeTypes[m_ast.a[base]], m_ast.names[base])) {
                const NodeId structNode = m_ast.a[base];
                const TypeId stTy = m_sema.nodeTypes[structNode];
                const uint64_t len = m_sema.types.arrayInfo(m_sema.nodeTypes[base]).length;
                const std::string fn(m_strings.view(m_ast.names[base]));
                if (isPlaceExpr(structNode)) {
                    const std::string sb = emitPlace(structNode, out, ind, /*isReadOnly=*/true);
                    if (stTy == kNeverType || sb.empty()) {
                        return {};
                    }
                    const std::string sPtr = freshTmp();
                    indent(out, ind);
                    out << "const " << cType(stTy) << "* " << sPtr << " = &(" << sb << ");\n";
                    const std::string idx = emitExpr(idxNode, out, ind);
                    if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                        indent(out, ind);
                        out << "(void)" << sPtr << ";\n";
                        return {};
                    }
                    return "(" + sPtr + "->f_" + fn + "[stria_bounds_check(" + idx + ", " + std::to_string(len)
                        + "u)].v)";
                }
                const std::string sb = emitExpr(structNode, out, ind);
                if (stTy == kNeverType || sb.empty()) {
                    return {};
                }
                const std::string sTmp = freshTmp();
                indent(out, ind);
                out << cType(stTy) << " " << sTmp << " = " << sb << ";\n";
                const std::string idx = emitExpr(idxNode, out, ind);
                if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                    indent(out, ind);
                    out << "(void)" << sTmp << ";\n";
                    return {};
                }
                return "(" + sTmp + ".f_" + fn + "[stria_bounds_check(" + idx + ", " + std::to_string(len) + "u)].v)";
            }
            const TypeId bt = m_sema.nodeTypes[base];
            if (bt == kNeverType) {
                (void)emitExpr(base, out, ind);
                return {};
            }
            if (!m_inKernel) {
                if (const HoistedContainer* hc = findHoistedContainer(base); hc != nullptr) {
                    const std::string idx = emitExpr(idxNode, out, ind);
                    if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                        return {};
                    }
                    if (m_fastProvenIdxNodes.contains(id) || isProvenInBounds(id)) {
                        return "(" + hc->dataVar + "[(size_t)(" + idx + ")])";
                    }
                    return "(" + hc->dataVar + "[stria_bounds_check(" + idx + ", " + hc->lenVar + ")])";
                }
            }
            if (m_sema.types.kindOf(bt) == TypeKind::Vec || m_sema.types.kindOf(bt) == TypeKind::TempVec) {
                if (!isPlaceExpr(base) && m_sema.types.needsDrop(bt)) {
                    const std::string b = emitExpr(base, out, ind);
                    if (b.empty()) {
                        return {};
                    }
                    const std::string cTmp = freshTmp();
                    indent(out, ind);
                    out << cType(bt) << " " << cTmp << " = " << b << ";\n";
                    m_scopes.emplace_back();
                    m_scopes.back().push_back(CleanupItem::makeDropTmp(cTmp, bt));
                    const std::string idx = emitExpr(idxNode, out, ind);
                    m_scopes.pop_back();
                    if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                        indent(out, ind);
                        out << "(void)" << cTmp << ";\n";
                        return {};
                    }
                    const std::string iTmp = freshTmp();
                    const std::string resTmp = freshTmp();
                    indent(out, ind);
                    out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << cTmp << ".len);\n";
                    indent(out, ind);
                    out << cType(ty) << " " << resTmp << " = " << cTmp << ".data[" << iTmp << "];\n";
                    if (m_sema.types.needsDrop(ty)) {
                        indent(out, ind);
                        out << cTmp << ".data[" << iTmp << "] = (" << cType(ty) << "){0};\n";
                    }
                    emitDropCall(out, cTmp, bt, ind);
                    return resTmp;
                }
                if (isPlaceExpr(base)) {
                    const std::string b = emitPlace(base, out, ind, /*isReadOnly=*/true);
                    if (b.empty()) {
                        return {};
                    }
                    const std::string vPtr = freshTmp();
                    indent(out, ind);
                    out << "const " << cType(bt) << "* " << vPtr << " = &(" << b << ");\n";
                    const std::string idx = emitExpr(idxNode, out, ind);
                    if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                        indent(out, ind);
                        out << "(void)" << vPtr << ";\n";
                        return {};
                    }
                    if (isProvenInBounds(id)) {
                        return "(" + vPtr + "->data[(size_t)(" + idx + ")])";
                    }
                    return "(" + vPtr + "->data[stria_bounds_check(" + idx + ", " + vPtr + "->len)])";
                }
                const std::string b = emitExpr(base, out, ind);
                if (b.empty()) {
                    return {};
                }
                const std::string vTmp = freshTmp();
                indent(out, ind);
                out << cType(bt) << " " << vTmp << " = " << b << ";\n";
                const std::string idx = emitExpr(idxNode, out, ind);
                if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                    indent(out, ind);
                    out << "(void)" << vTmp << ";\n";
                    return {};
                }
                return "(" + vTmp + ".data[stria_bounds_check(" + idx + ", " + vTmp + ".len)])";
            }
            if (m_sema.types.kindOf(bt) == TypeKind::SimdVec) {
                const uint32_t lanes = m_sema.types.simdVecInfo(bt).lanes;
                if (isPlaceExpr(base)) {
                    const std::string b = emitPlace(base, out, ind, /*isReadOnly=*/true);
                    if (b.empty()) {
                        return {};
                    }
                    const std::string vPtr = freshTmp();
                    indent(out, ind);
                    out << "const " << cType(bt) << "* " << vPtr << " = &(" << b << ");\n";
                    const std::string idx = emitExpr(idxNode, out, ind);
                    if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                        indent(out, ind);
                        out << "(void)" << vPtr << ";\n";
                        return {};
                    }
                    return "(" + vPtr + "->v[stria_bounds_check(" + idx + ", " + std::to_string(lanes) + "u)])";
                }
                const std::string b = emitExpr(base, out, ind);
                if (b.empty()) {
                    return {};
                }
                const std::string vTmp = freshTmp();
                indent(out, ind);
                out << cType(bt) << " " << vTmp << " = " << b << ";\n";
                const std::string idx = emitExpr(idxNode, out, ind);
                if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                    indent(out, ind);
                    out << "(void)" << vTmp << ";\n";
                    return {};
                }
                return "(" + vTmp + ".v[stria_bounds_check(" + idx + ", " + std::to_string(lanes) + "u)])";
            }
            if (m_sema.types.kindOf(bt) == TypeKind::Array) {
                const uint64_t len = m_sema.types.arrayInfo(bt).length;
                if (!isPlaceExpr(base) && m_sema.types.needsDrop(bt)) {
                    const std::string b = emitExpr(base, out, ind);
                    if (b.empty()) {
                        return {};
                    }
                    const std::string cTmp = freshTmp();
                    indent(out, ind);
                    out << cType(bt) << " " << cTmp << " = " << b << ";\n";
                    m_scopes.emplace_back();
                    m_scopes.back().push_back(CleanupItem::makeDropTmp(cTmp, bt));
                    const std::string idx = emitExpr(idxNode, out, ind);
                    m_scopes.pop_back();
                    if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                        indent(out, ind);
                        out << "(void)" << cTmp << ";\n";
                        return {};
                    }
                    const std::string iTmp = freshTmp();
                    const std::string resTmp = freshTmp();
                    indent(out, ind);
                    out << "size_t " << iTmp << " = stria_bounds_check(" << idx << ", " << len << "u);\n";
                    indent(out, ind);
                    out << cType(ty) << " " << resTmp << " = " << cTmp << ".data[" << iTmp << "];\n";
                    if (m_sema.types.needsDrop(ty)) {
                        indent(out, ind);
                        out << cTmp << ".data[" << iTmp << "] = (" << cType(ty) << "){0};\n";
                    }
                    emitDropCall(out, cTmp, bt, ind);
                    return resTmp;
                }
                if (isPlaceExpr(base, /*allowConst=*/true)) {
                    const std::string b = emitPlace(base, out, ind, /*isReadOnly=*/true);
                    if (b.empty()) {
                        return {};
                    }
                    const std::string aPtr = freshTmp();
                    indent(out, ind);
                    out << "const " << cType(bt) << "* " << aPtr << " = &(" << b << ");\n";
                    const std::string idx = emitExpr(idxNode, out, ind);
                    if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                        indent(out, ind);
                        out << "(void)" << aPtr << ";\n";
                        return {};
                    }
                    if (m_inKernel) {
                        const std::string iTmp = freshTmp();
                        indent(out, ind);
                        out << "size_t " << iTmp << " = (size_t)(" << idx << ");\n";
                        return "((" + iTmp + " < " + std::to_string(len) + "u) ? " + aPtr + "->data[" + iTmp + "] : (("
                            + cType(ty) + "){0}))";
                    }
                    if (isProvenInBounds(id)) {
                        return "(" + aPtr + "->data[(size_t)(" + idx + ")])";
                    }
                    return "(" + aPtr + "->data[stria_bounds_check(" + idx + ", " + std::to_string(len) + "u)])";
                }
                const std::string b = emitExpr(base, out, ind);
                if (b.empty()) {
                    return {};
                }
                const std::string cTmp = freshTmp();
                indent(out, ind);
                out << cType(bt) << " " << cTmp << " = " << b << ";\n";
                const std::string idx = emitExpr(idxNode, out, ind);
                if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                    indent(out, ind);
                    out << "(void)" << cTmp << ";\n";
                    return {};
                }
                if (m_inKernel) {
                    const std::string iTmp = freshTmp();
                    indent(out, ind);
                    out << "size_t " << iTmp << " = (size_t)(" << idx << ");\n";
                    return "((" + iTmp + " < " + std::to_string(len) + "u) ? " + cTmp + ".data[" + iTmp + "] : (("
                        + cType(ty) + "){0}))";
                }
                if (isProvenInBounds(id)) {
                    return "(" + cTmp + ".data[(size_t)(" + idx + ")])";
                }
                return "(" + cTmp + ".data[stria_bounds_check(" + idx + ", " + std::to_string(len) + "u)])";
            }
            const std::string b = emitExpr(base, out, ind);
            if (b.empty()) {
                return {};
            }
            const std::string sTmp = freshTmp();
            indent(out, ind);
            out << cType(bt) << " " << sTmp << " = " << b << ";\n";
            const std::string idx = emitExpr(idxNode, out, ind);
            if (m_sema.nodeTypes[idxNode] == kNeverType || idx.empty()) {
                indent(out, ind);
                out << "(void)" << sTmp << ";\n";
                return {};
            }
            if (bt == kStrType) {
                if (isProvenInBounds(id)) {
                    return "((uint8_t)" + sTmp + ".data[(size_t)(" + idx + ")])";
                }
                return "((uint8_t)" + sTmp + ".data[stria_bounds_check(" + idx + ", " + sTmp + ".len)])";
            }
            if (m_inKernel) {
                const std::string iTmp = freshTmp();
                indent(out, ind);
                out << "size_t " << iTmp << " = (size_t)(" << idx << ");\n";
                return "((" + iTmp + " < " + sTmp + ".len) ? " + sTmp + ".data[" + iTmp + "] : ((" + cType(ty)
                    + "){0}))";
            }
            if (isProvenInBounds(id)) {
                return "(" + sTmp + ".data[(size_t)(" + idx + ")])";
            }
            return "(" + sTmp + ".data[stria_bounds_check(" + idx + ", " + sTmp + ".len)])";
        }
        case NodeKind::CallExpr: {
            const std::string rv = emitCallExpr(id, out, ind);
            RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, id, !m_sema.lambdas.empty());
            return rv;
        }
        case NodeKind::LambdaExpr: {
            const uint32_t lamIdx = m_sema.nodeTargets[id];
            const auto& lam = m_sema.lambdas[lamIdx];
            const bool hasDropMove = lambdaHasDropMove(lam);
            const std::string envVar = freshTmp();
            m_fnEnvDecls << "    stria_env_" << lamIdx << " " << envVar << " = {0};\n";
            if (hasDropMove) {
                m_fnEnvDecls << "    " << envVar << "._consumed = true;\n";
                indent(out, ind);
                out << "stria_env_drop_" << lamIdx << "(&" << envVar << ");\n";
            }
            for (const auto& cap : lam.captures) {
                const TypeId cty = m_sema.locals[cap.localId].type;
                const std::string ref = localRef(cap.localId);
                if (cap.mode == CaptureMode::In || cap.mode == CaptureMode::Inout) {
                    indent(out, ind);
                    out << envVar << ".c_" << cap.localId << " = &(" << ref << ");\n";
                } else {
                    indent(out, ind);
                    out << envVar << ".c_" << cap.localId << " = " << ref << ";\n";
                    if (m_sema.types.needsDrop(cty)) {
                        indent(out, ind);
                        out << "memset(&(" << ref << "), 0, sizeof(" << ref << "));\n";
                    }
                }
            }
            for (CapId cid : lam.capturedCaps) {
                if (capHasHandler(cid)) {
                    indent(out, ind);
                    out << envVar << ".cap_" << cid << " = " << m_capVarNames.at(cid) << ";\n";
                }
            }
            if (hasDropMove) {
                indent(out, ind);
                out << envVar << "._consumed = false;\n";
                const size_t envFloor = std::max(m_cleanupFloor, m_envDropFloor);
                const size_t dropScope = (envFloor < m_scopes.size()) ? envFloor : 0;
                m_scopes[dropScope].push_back(CleanupItem::makeDropEnv(envVar, lamIdx));
            }
            return "((" + cType(ty) + "){ stria_lam_" + std::to_string(lamIdx) + ", &" + envVar + " })";
        }
        case NodeKind::TrustExpr:
            return emitBlock(m_ast.a[id], ty != kUnitType && ty != kNeverType, out, ind);
        case NodeKind::RaceExpr: {
            const uint32_t raceIdx = m_sema.nodeTargets[id];
            const auto& ri = m_sema.raceExprs[raceIdx];
            const bool hasResult =
                (ri.resultType != kUnitType && ri.resultType != kNeverType && ri.resultType != kErrorType);
            std::string resTmp;
            if (hasResult) {
                resTmp = freshTmp();
                indent(out, ind);
                out << cType(ri.resultType) << " " << resTmp << ";\n";
                indent(out, ind);
                out << "memset(&" << resTmp << ", 0, sizeof(" << resTmp << "));\n";
            }
            indent(out, ind);
            out << "{\n";
            const std::string shVar = freshTmp();
            indent(out, ind + 1);
            out << "stria_race_shared_" << raceIdx << " " << shVar << ";\n";
            indent(out, ind + 1);
            out << "memset(&" << shVar << ", 0, sizeof(" << shVar << "));\n";
            indent(out, ind + 1);
            out << "atomic_init(&" << shVar << ".cancel.cancelled, false);\n";
            indent(out, ind + 1);
            out << shVar << ".cancel.parent = stria_tls_cancel;\n";
            indent(out, ind + 1);
            out << "atomic_init(&" << shVar << ".winner_claimed, false);\n";

            std::vector<std::string> ctxVars;
            ctxVars.reserve(ri.branches.size());
            for (size_t bi = 0; bi < ri.branches.size(); ++bi) {
                const auto& br = ri.branches[bi];
                const auto& fti = m_sema.types.fnTypeInfo(br.fnType);
                const auto& lam = m_sema.lambdas[br.directLambdaId];
                const bool hasDropMove = lambdaHasDropMove(lam);
                const std::string cVar = freshTmp();
                ctxVars.push_back(cVar);
                indent(out, ind + 1);
                out << "stria_race_ctx_" << raceIdx << "_" << bi << " " << cVar << ";\n";
                indent(out, ind + 1);
                out << "memset(&" << cVar << ", 0, sizeof(" << cVar << "));\n";
                indent(out, ind + 1);
                out << cVar << ".shared = &" << shVar << ";\n";
                if (hasDropMove) {
                    indent(out, ind + 1);
                    out << cVar << ".env._consumed = true;\n";
                }
                for (const auto& cap : lam.captures) {
                    const TypeId cty = m_sema.locals[cap.localId].type;
                    const std::string ref = localRef(cap.localId);
                    if (cap.mode == CaptureMode::In || cap.mode == CaptureMode::Inout) {
                        indent(out, ind + 1);
                        out << cVar << ".env.c_" << cap.localId << " = &(" << ref << ");\n";
                    } else {
                        indent(out, ind + 1);
                        out << cVar << ".env.c_" << cap.localId << " = " << ref << ";\n";
                        if (m_sema.types.needsDrop(cty)) {
                            indent(out, ind + 1);
                            out << "memset(&(" << ref << "), 0, sizeof(" << ref << "));\n";
                        }
                    }
                }
                for (CapId cid : lam.capturedCaps) {
                    if (capHasHandler(cid)) {
                        indent(out, ind + 1);
                        out << cVar << ".env.cap_" << cid << " = " << m_capVarNames.at(cid) << ";\n";
                    }
                }
                if (hasDropMove) {
                    indent(out, ind + 1);
                    out << cVar << ".env._consumed = false;\n";
                }
                for (CapId cid : fti.needsCaps) {
                    if (capHasHandler(cid)) {
                        indent(out, ind + 1);
                        out << cVar << ".cap_" << cid << " = " << m_capVarNames.at(cid) << ";\n";
                    }
                }
            }

            const std::string thArr = freshTmp();
            const std::string stArr = freshTmp();
            const size_t nBr = ri.branches.size();
            indent(out, ind + 1);
            out << "pthread_t " << thArr << "[" << nBr << "];\n";
            indent(out, ind + 1);
            out << "bool " << stArr << "[" << nBr << "] = { false };\n";
            indent(out, ind + 1);
            out << "bool " << thArr << "_ok = true;\n";
            for (size_t bi = 0; bi < nBr; ++bi) {
                indent(out, ind + 1);
                out << "if (" << thArr << "_ok) {\n";
                indent(out, ind + 2);
                out << "if (pthread_create(&" << thArr << "[" << bi << "], NULL, stria_race_worker_" << raceIdx << "_"
                    << bi << ", &" << ctxVars[bi] << ") == 0) {\n";
                indent(out, ind + 3);
                out << stArr << "[" << bi << "] = true;\n";
                indent(out, ind + 2);
                out << "} else {\n";
                indent(out, ind + 3);
                out << thArr << "_ok = false;\n";
                indent(out, ind + 3);
                out << "stria_scope_cancel(&" << shVar << ".cancel);\n";
                indent(out, ind + 2);
                out << "}\n";
                indent(out, ind + 1);
                out << "}\n";
            }
            indent(out, ind + 1);
            out << "for (size_t _rj = 0; _rj < " << nBr << "u; ++_rj) {\n";
            indent(out, ind + 2);
            out << "if (" << stArr << "[_rj]) { pthread_join(" << thArr << "[_rj], NULL); }\n";
            indent(out, ind + 1);
            out << "}\n";
            for (size_t bi = 0; bi < nBr; ++bi) {
                const auto& lam = m_sema.lambdas[ri.branches[bi].directLambdaId];
                if (lambdaHasDropMove(lam)) {
                    indent(out, ind + 1);
                    out << "stria_race_ctx_drop_" << raceIdx << "_" << bi << "(&" << ctxVars[bi] << ");\n";
                }
            }
            indent(out, ind + 1);
            out << "if (!" << thArr << "_ok) {\n";
            if (hasResult && m_sema.types.needsDrop(ri.resultType)) {
                indent(out, ind + 2);
                out << "if (atomic_load_explicit(&" << shVar << ".winner_claimed, memory_order_acquire)) { "
                    << dropFnName(ri.resultType) << "(&" << shVar << ".result); }\n";
            }
            indent(out, ind + 2);
            out << "stria_trap(\"race thread creation failed\");\n";
            indent(out, ind + 1);
            out << "}\n";
            if (hasResult) {
                indent(out, ind + 1);
                out << resTmp << " = " << shVar << ".result;\n";
            } else if (ri.resultType == kNeverType) {
                indent(out, ind + 1);
                out << "stria_trap(\"race never completed\");\n";
            }
            indent(out, ind);
            out << "}\n";
            if (ri.resultType == kNeverType) {
                return {};
            }
            return hasResult ? resTmp : "((stria_unit){0})";
        }
        case NodeKind::GenericApplyExpr:
            if (m_sema.nodeTargetKinds[id] == TargetKind::FnValue) {
                return "((" + cType(ty) + "){ stria_fnwrap_" + std::to_string(m_sema.nodeTargets[id]) + ", NULL })";
            }
            return "((stria_unit){0})";
        default:
            m_diags.error("E_CODEGEN_UNSUPPORTED", m_ast.spans[id],
                          std::string("expression kind '") + nodeKindName(m_ast.kinds[id])
                              + "' is not supported by the C11 emitter");
            return "((stria_unit){0})";
        }
    }

    std::string emitBinaryExpr(NodeId id, std::ostringstream& out, uint32_t ind)
    {
        const auto op = static_cast<TokenKind>(m_ast.c[id]);
        const NodeId lhs = m_ast.a[id];
        const NodeId rhs = m_ast.b[id];
        const TypeId lt = m_sema.nodeTypes[lhs];
        const TypeId rt = m_sema.nodeTypes[rhs];
        const TypeId ty = m_sema.nodeTypes[id];

        if (op == TokenKind::KwAnd || op == TokenKind::KwOr) {
            const bool hasClosures = !m_sema.lambdas.empty();
            const std::string lv = emitExpr(lhs, out, ind);
            if (lt == kNeverType) {
                return {};
            }
            const std::string res = freshTmp();
            indent(out, ind);
            out << "bool " << res << " = " << lv << ";\n";
            indent(out, ind);
            out << "if (" << (op == TokenKind::KwAnd ? res : "!" + res) << ") {\n";
            RangeState savedRange = m_range.cloneCompact();
            RangeDetail::recordCondFacts(m_range, m_ast, m_sema, m_strings, lhs, op == TokenKind::KwOr);
            RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, lhs, hasClosures);
            const std::string rv = emitExpr(rhs, out, ind + 1);
            m_range = std::move(savedRange);
            RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, rhs, hasClosures);
            if (rt != kNeverType) {
                indent(out, ind + 1);
                out << res << " = " << rv << ";\n";
            }
            indent(out, ind);
            out << "}\n";
            return res;
        }

        const bool noOvf = RangeDetail::isBinopOverflowFree(m_range, m_ast, m_sema, m_strings, lhs, rhs, op, lt);
        const bool divSafe = (op == TokenKind::Slash || op == TokenKind::Percent)
            && RangeDetail::isDivRemSafe(m_range, m_ast, m_sema, m_strings, lhs, rhs, lt);

        std::string lv = emitExpr(lhs, out, ind);
        if (lt == kNeverType) {
            return {};
        }
        std::string lhsDropTmp;
        if (!isPlaceExpr(lhs) && m_sema.types.needsDrop(lt)) {
            lhsDropTmp = freshTmp();
            indent(out, ind);
            out << cType(lt) << " " << lhsDropTmp << " = " << lv << ";\n";
            lv = lhsDropTmp;
            m_scopes.emplace_back();
            m_scopes.back().push_back(CleanupItem::makeDropTmp(lhsDropTmp, lt));
        }
        std::string rv = emitExpr(rhs, out, ind);
        if (!lhsDropTmp.empty()) {
            m_scopes.pop_back();
        }
        if (rt == kNeverType || rv.empty()) {
            indent(out, ind);
            out << "(void)(" << lv << ");\n";
            return {};
        }
        std::string rhsDropTmp;
        if (!isPlaceExpr(rhs) && m_sema.types.needsDrop(rt)) {
            rhsDropTmp = freshTmp();
            indent(out, ind);
            out << cType(rt) << " " << rhsDropTmp << " = " << rv << ";\n";
            rv = rhsDropTmp;
        }

        // SIMD vector-scalar and vector-vector operations.
        if (op == TokenKind::Star && m_sema.types.isSimdVec(lt) && !m_sema.types.isSimdVec(rt)) {
            return cType(lt) + "_scale(" + lv + ", " + rv + ")";
        }
        if (op == TokenKind::Star && !m_sema.types.isSimdVec(lt) && m_sema.types.isSimdVec(rt)) {
            return cType(rt) + "_scale(" + rv + ", " + lv + ")";
        }
        if (m_sema.types.isSimdVec(lt)) {
            const std::string vt = cType(lt);
            switch (op) {
            case TokenKind::EqEq:
                return vt + "_eq(" + lv + ", " + rv + ")";
            case TokenKind::BangEq:
                return "(!" + vt + "_eq(" + lv + ", " + rv + "))";
            case TokenKind::Plus:
                return vt + "_add(" + lv + ", " + rv + ")";
            case TokenKind::Minus:
                return vt + "_sub(" + lv + ", " + rv + ")";
            case TokenKind::Star:
                return vt + "_mul(" + lv + ", " + rv + ")";
            case TokenKind::Slash:
                return vt + "_div(" + lv + ", " + rv + ")";
            case TokenKind::PlusPercent:
                return vt + "_wadd(" + lv + ", " + rv + ")";
            case TokenKind::MinusPercent:
                return vt + "_wsub(" + lv + ", " + rv + ")";
            case TokenKind::StarPercent:
                return vt + "_wmul(" + lv + ", " + rv + ")";
            case TokenKind::PlusPipe:
                return vt + "_sadd(" + lv + ", " + rv + ")";
            case TokenKind::MinusPipe:
                return vt + "_ssub(" + lv + ", " + rv + ")";
            case TokenKind::Amp:
                return vt + "_bitand(" + lv + ", " + rv + ")";
            case TokenKind::Pipe:
                return vt + "_bitor(" + lv + ", " + rv + ")";
            case TokenKind::Caret:
                return vt + "_bitxor(" + lv + ", " + rv + ")";
            default:
                break;
            }
        }

        if (op == TokenKind::EqEq || op == TokenKind::BangEq) {
            std::string cmpL = lv;
            std::string cmpR = rv;
            TypeId cmpTy = lt;
            while (m_sema.types.kindOf(cmpTy) == TypeKind::Distinct) {
                cmpL = "(" + cmpL + ").v";
                cmpR = "(" + cmpR + ").v";
                cmpTy = m_sema.types.distinctInfo(cmpTy).underlying;
            }
            if (cmpTy == kStrType) {
                return (op == TokenKind::EqEq ? "" : "!") + std::string("stria_str_eq(") + cmpL + ", " + cmpR + ")";
            }
            if (cmpTy == kStringType) {
                const std::string eqExpr =
                    (op == TokenKind::EqEq ? "" : "!") + std::string("stria_string_eq(") + cmpL + ", " + cmpR + ")";
                if (!lhsDropTmp.empty() || !rhsDropTmp.empty()) {
                    const std::string bTmp = freshTmp();
                    indent(out, ind);
                    out << "bool " << bTmp << " = " << eqExpr << ";\n";
                    if (!rhsDropTmp.empty()) {
                        emitDropCall(out, rhsDropTmp, rt, ind);
                    }
                    if (!lhsDropTmp.empty()) {
                        emitDropCall(out, lhsDropTmp, lt, ind);
                    }
                    return bTmp;
                }
                return eqExpr;
            }
            if (cmpTy == kTempStrType) {
                return (op == TokenKind::EqEq ? "" : "!") + std::string("stria_temp_str_eq(") + cmpL + ", " + cmpR
                    + ")";
            }
            if (m_sema.types.kindOf(cmpTy) == TypeKind::Id) {
                const std::string lTmp = freshTmp();
                const std::string rTmp = freshTmp();
                indent(out, ind);
                out << cType(cmpTy) << " " << lTmp << " = " << cmpL << ";\n";
                indent(out, ind);
                out << cType(cmpTy) << " " << rTmp << " = " << cmpR << ";\n";
                if (op == TokenKind::EqEq) {
                    return "(" + lTmp + ".slot == " + rTmp + ".slot && " + lTmp + ".gen == " + rTmp + ".gen)";
                }
                return "(" + lTmp + ".slot != " + rTmp + ".slot || " + lTmp + ".gen != " + rTmp + ".gen)";
            }
            if (m_sema.types.kindOf(cmpTy) == TypeKind::SimdVec) {
                return (op == TokenKind::EqEq ? "" : "!") + cType(cmpTy) + "_eq(" + cmpL + ", " + cmpR + ")";
            }
            if (m_sema.types.kindOf(cmpTy) == TypeKind::Struct) {
                return (op == TokenKind::EqEq ? "" : "!") + cType(cmpTy) + "_eq(" + cmpL + ", " + cmpR + ")";
            }
            if (m_sema.types.kindOf(cmpTy) == TypeKind::Enum) {
                if (m_sema.types.enumInfo(cmpTy).isOpenExternC) {
                    return "((int64_t)(" + cmpL + ") " + (op == TokenKind::EqEq ? "==" : "!=") + " (int64_t)(" + cmpR
                        + "))";
                }
                return "(" + cmpL + ".tag " + (op == TokenKind::EqEq ? "==" : "!=") + " " + cmpR + ".tag)";
            }
            if (m_sema.types.kindOf(cmpTy) == TypeKind::CPtr || m_sema.types.kindOf(cmpTy) == TypeKind::CFn) {
                return "((" + cmpL + ") " + (op == TokenKind::EqEq ? "==" : "!=") + " (" + cmpR + "))";
            }
            if (m_sema.types.isEndianInt(cmpTy)) {
                const std::string lTmp = freshTmp();
                const std::string rTmp = freshTmp();
                indent(out, ind);
                out << cType(cmpTy) << " " << lTmp << " = " << cmpL << ";\n";
                indent(out, ind);
                out << cType(cmpTy) << " " << rTmp << " = " << cmpR << ";\n";
                return std::string("(memcmp(&") + lTmp + ", &" + rTmp + ", sizeof(" + lTmp + ")) "
                    + (op == TokenKind::EqEq ? "== 0)" : "!= 0)");
            }
            if (cmpTy != lt) {
                return "(" + cmpL + " " + (op == TokenKind::EqEq ? "==" : "!=") + " " + cmpR + ")";
            }
        }

        if (m_sema.types.kindOf(lt) == TypeKind::Enum && m_sema.types.enumInfo(lt).isBitflags
            && (op == TokenKind::Amp || op == TokenKind::Pipe || op == TokenKind::Caret)) {
            const char* bop = (op == TokenKind::Amp) ? "&" : ((op == TokenKind::Pipe) ? "|" : "^");
            return "((" + cType(lt) + ")(((uint64_t)(" + lv + ")) " + bop + " ((uint64_t)(" + rv + "))))";
        }
        const char* tag = typeShortTag(m_sema.types.kindOf(lt));
        if (m_sema.types.isInt(lt)) {
            switch (op) {
            case TokenKind::Plus:
                if (noOvf) {
                    return "((" + cType(lt) + ")((" + lv + ") + (" + rv + ")))";
                }
                return std::string("stria_add_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::Minus:
                if (noOvf) {
                    return "((" + cType(lt) + ")((" + lv + ") - (" + rv + ")))";
                }
                return std::string("stria_sub_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::Star:
                if (noOvf) {
                    return "((" + cType(lt) + ")((" + lv + ") * (" + rv + ")))";
                }
                return std::string("stria_mul_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::Slash:
                if (divSafe) {
                    return "((" + cType(lt) + ")((" + lv + ") / (" + rv + ")))";
                }
                return std::string("stria_div_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::Percent:
                if (divSafe) {
                    return "((" + cType(lt) + ")((" + lv + ") % (" + rv + ")))";
                }
                return std::string("stria_mod_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::PlusPercent:
                return std::string("stria_wadd_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::MinusPercent:
                return std::string("stria_wsub_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::StarPercent:
                return std::string("stria_wmul_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::PlusPipe:
                return std::string("stria_sadd_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::MinusPipe:
                return std::string("stria_ssub_") + tag + "(" + lv + ", " + rv + ")";
            case TokenKind::Shl:
                return std::string("stria_shl_") + tag + "(" + lv + ", (uint64_t)(" + rv + "))";
            case TokenKind::Shr:
                return std::string("stria_shr_") + tag + "(" + lv + ", (uint64_t)(" + rv + "))";
            default:
                break;
            }
        }

        const char* cop = "+";
        switch (op) {
        case TokenKind::Plus:
            cop = "+";
            break;
        case TokenKind::Minus:
            cop = "-";
            break;
        case TokenKind::Star:
            cop = "*";
            break;
        case TokenKind::Slash:
            cop = "/";
            break;
        case TokenKind::Amp:
            cop = "&";
            break;
        case TokenKind::Pipe:
            cop = "|";
            break;
        case TokenKind::Caret:
            cop = "^";
            break;
        case TokenKind::EqEq:
            cop = "==";
            break;
        case TokenKind::BangEq:
            cop = "!=";
            break;
        case TokenKind::Lt:
            cop = "<";
            break;
        case TokenKind::LtEq:
            cop = "<=";
            break;
        case TokenKind::Gt:
            cop = ">";
            break;
        case TokenKind::GtEq:
            cop = ">=";
            break;
        default:
            break;
        }
        if (m_sema.types.isInt(ty)) {
            return "((" + cType(ty) + ")(" + lv + " " + cop + " " + rv + "))";
        }
        return "(" + lv + " " + cop + " " + rv + ")";
    }

    struct EmittedSliceView
    {
        std::string dataExpr;
        std::string lenExpr;
        std::string holdVar;
        bool ok = false;
    };

    EmittedSliceView emitMutSliceOrArray(NodeId dstExpr, std::ostringstream& out, uint32_t ind)
    {
        const TypeId dt = m_sema.nodeTypes[dstExpr];
        if (dt == kNeverType) {
            (void)emitExpr(dstExpr, out, ind);
            return {};
        }
        if (m_sema.types.kindOf(dt) == TypeKind::Array) {
            const std::string place = emitPlace(dstExpr, out, ind);
            if (place.empty()) {
                return {};
            }
            const std::string dPtr = freshTmp();
            const uint64_t len = m_sema.types.arrayInfo(dt).length;
            indent(out, ind);
            out << cType(dt) << "* " << dPtr << " = &(" << place << ");\n";
            return {dPtr + "->data", "((size_t)" + std::to_string(len) + "ULL)", dPtr, true};
        }
        if (m_sema.nodeTargetKinds[dstExpr] == TargetKind::TableColField) {
            const std::string sv = emitExpr(dstExpr, out, ind);
            if (sv.empty()) {
                return {};
            }
            const std::string sTmp = freshTmp();
            indent(out, ind);
            out << cType(dt) << " " << sTmp << " = " << sv << ";\n";
            return {sTmp + ".data", sTmp + ".len", sTmp, true};
        }
        const std::string place = emitPlace(dstExpr, out, ind);
        if (place.empty()) {
            return {};
        }
        const std::string dPtr = freshTmp();
        indent(out, ind);
        out << cType(dt) << "* " << dPtr << " = &(" << place << ");\n";
        return {dPtr + "->data", dPtr + "->len", dPtr, true};
    }

    EmittedSliceView emitReadableSliceOrArray(NodeId srcExpr, std::ostringstream& out, uint32_t ind)
    {
        const TypeId st = m_sema.nodeTypes[srcExpr];
        if (st == kNeverType) {
            (void)emitExpr(srcExpr, out, ind);
            return {};
        }
        if (st == kStrType) {
            const std::string sv = emitExpr(srcExpr, out, ind);
            if (sv.empty()) {
                return {};
            }
            const std::string sTmp = freshTmp();
            indent(out, ind);
            out << "stria_str " << sTmp << " = " << sv << ";\n";
            return {"((const uint8_t*)" + sTmp + ".data)", sTmp + ".len", sTmp, true};
        }
        if (m_sema.types.kindOf(st) == TypeKind::Array) {
            const uint64_t len = m_sema.types.arrayInfo(st).length;
            if (isPlaceExpr(srcExpr)) {
                const std::string place = emitPlace(srcExpr, out, ind, /*isReadOnly=*/true);
                if (place.empty()) {
                    return {};
                }
                const std::string aPtr = freshTmp();
                const bool useConst = !m_sema.types.isInteriorMut(st);
                indent(out, ind);
                out << (useConst ? "const " : "") << cType(st) << "* " << aPtr << " = &(" << place << ");\n";
                return {aPtr + "->data", "((size_t)" + std::to_string(len) + "ULL)", aPtr, true};
            }
            const std::string av = emitExpr(srcExpr, out, ind);
            if (av.empty()) {
                return {};
            }
            const std::string aTmp = freshTmp();
            indent(out, ind);
            out << cType(st) << " " << aTmp << " = " << av << ";\n";
            return {aTmp + ".data", "((size_t)" + std::to_string(len) + "ULL)", aTmp, true};
        }
        const std::string sv = emitExpr(srcExpr, out, ind);
        if (sv.empty()) {
            return {};
        }
        const std::string sTmp = freshTmp();
        indent(out, ind);
        out << cType(st) << " " << sTmp << " = " << sv << ";\n";
        return {sTmp + ".data", sTmp + ".len", sTmp, true};
    }

    std::string emitCallExpr(NodeId id, std::ostringstream& out, uint32_t ind)
    {
        const TargetKind tk = m_sema.nodeTargetKinds[id];
        const uint32_t target = m_sema.nodeTargets[id];
        const TypeId ty = m_sema.nodeTypes[id];
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];

        if (tk == TargetKind::BuiltinStaticAssert) {
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::BuiltinAssert) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string cond = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType) {
                return {};
            }
            indent(out, ind);
            out << "stria_assert(" << cond << ");\n";
            RangeDetail::recordCondFacts(m_range, m_ast, m_sema, m_strings, argExpr, false);
            RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, argExpr, !m_sema.lambdas.empty());
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::BuiltinPrintln || tk == TargetKind::BuiltinPrint || tk == TargetKind::BuiltinEprintln
            || tk == TargetKind::BuiltinEprint) {
            const bool nl = (tk == TargetKind::BuiltinPrintln || tk == TargetKind::BuiltinEprintln);
            const char* pfx = (tk == TargetKind::BuiltinEprintln || tk == TargetKind::BuiltinEprint) ? "stria_eprint_"
                                                                                                     : "stria_print_";
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const TypeId at = m_sema.nodeTypes[argExpr];
            const std::string av = emitExpr(argExpr, out, ind);
            if (at == kNeverType) {
                return {};
            }
            indent(out, ind);
            if (at == kStrType) {
                out << pfx << "str(" << av << ", " << (nl ? "true" : "false") << ");\n";
            } else if (at == kBoolType) {
                out << pfx << "bool(" << av << ", " << (nl ? "true" : "false") << ");\n";
            } else if (m_sema.types.isSignedInt(at)) {
                out << pfx << "i64((int64_t)(" << av << "), " << (nl ? "true" : "false") << ");\n";
            } else if (m_sema.types.isUnsignedInt(at) || m_sema.types.isBitUInt(at)) {
                out << pfx << "u64((uint64_t)(" << av << "), " << (nl ? "true" : "false") << ");\n";
            } else {
                out << pfx << "f64((double)(" << av << "), " << (nl ? "true" : "false") << ");\n";
            }
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::BuiltinCastFrom || tk == TargetKind::BuiltinCastTrunc) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType) {
                return {};
            }
            if (m_sema.types.isBitUInt(ty)) {
                const uint64_t mask = (1ULL << m_sema.types.bitUIntBits(ty)) - 1ULL;
                return "((" + cType(ty) + ")(((uint64_t)(" + av + ")) & " + std::to_string(mask) + "ULL))";
            }
            return "((" + cType(ty) + ")(" + av + "))";
        }
        if (tk == TargetKind::BuiltinCastSat) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType) {
                return {};
            }
            if (ty == kI32Type) {
                return "stria_f32_to_i32_sat(" + av + ")";
            }
            return "stria_f64_to_i64_sat(" + av + ")";
        }
        if (tk == TargetKind::BuiltinCastTryFrom) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const TypeId srcTy = m_sema.nodeTypes[argExpr];
            const TypeId dstTy = static_cast<TypeId>(target);
            const std::string av = emitExpr(argExpr, out, ind);
            if (srcTy == kNeverType || av.empty()) {
                return {};
            }
            const std::string sTmp = freshTmp();
            const std::string rTmp = freshTmp();
            const bool srcSigned = m_sema.types.isSignedInt(srcTy);
            const bool dstSigned = m_sema.types.isSignedInt(dstTy);
            const bool use128 = (srcTy == kI128Type || srcTy == kU128Type || dstTy == kI128Type || dstTy == kU128Type);
            const char* wideSigned = use128 ? "stria_i128" : "int64_t";
            const char* wideUnsigned = use128 ? "stria_u128" : "uint64_t";
            const std::string dmin = emitNumericConstExpr(dstTy, "MIN");
            const std::string dmax = emitNumericConstExpr(dstTy, "MAX");
            indent(out, ind);
            out << cType(srcTy) << " " << sTmp << " = " << av << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << rTmp << " = {0};\n";
            indent(out, ind);
            if (srcSigned && dstSigned) {
                out << "if ((" << wideSigned << ")" << sTmp << " >= (" << wideSigned << ")" << dmin << " && ("
                    << wideSigned << ")" << sTmp << " <= (" << wideSigned << ")" << dmax << ") { " << rTmp
                    << ".has_value = true; " << rTmp << ".value = (" << cType(dstTy) << ")" << sTmp << "; }\n";
            } else if (srcSigned && !dstSigned) {
                out << "if (" << sTmp << " >= 0 && (" << wideUnsigned << ")" << sTmp << " <= (" << wideUnsigned << ")"
                    << dmax << ") { " << rTmp << ".has_value = true; " << rTmp << ".value = (" << cType(dstTy) << ")"
                    << sTmp << "; }\n";
            } else {
                out << "if ((" << wideUnsigned << ")" << sTmp << " <= (" << wideUnsigned << ")" << dmax << ") { "
                    << rTmp << ".has_value = true; " << rTmp << ".value = (" << cType(dstTy) << ")" << sTmp << "; }\n";
            }
            return rTmp;
        }
        if (tk == TargetKind::IntBitOp) {
            const NodeId callee = m_ast.c[id];
            const std::string_view mname = m_strings.view(m_ast.names[callee]);
            const TypeId primTy = static_cast<TypeId>(target);
            const char* tag = typeShortTag(m_sema.types.kindOf(primTy));
            const NodeId a0 = m_ast.a[listItem(s, 0)];
            const std::string v0 = emitExpr(a0, out, ind);
            if (m_sema.nodeTypes[a0] == kNeverType || v0.empty()) {
                return {};
            }
            if (mname == "rotl" || mname == "rotr") {
                const NodeId a1 = m_ast.a[listItem(s, 1)];
                const std::string v1 = emitExpr(a1, out, ind);
                if (m_sema.nodeTypes[a1] == kNeverType || v1.empty()) {
                    return {};
                }
                return std::string(mname == "rotl" ? "stria_rotl_" : "stria_rotr_") + tag + "(" + v0 + ", " + v1 + ")";
            }
            const char* pfx = (mname == "clz")   ? "stria_clz_"
                : (mname == "ctz")               ? "stria_ctz_"
                : (mname == "popcnt")            ? "stria_popcnt_"
                : (mname == "bswap")             ? "stria_bswap_"
                : (mname == "reverse_bits")      ? "stria_revbits_"
                : (mname == "next_power_of_two") ? "stria_next_pow2_"
                                                 : "stria_ilog2_";
            return std::string(pfx) + tag + "(" + v0 + ")";
        }
        if (tk == TargetKind::IntCheckedOp) {
            const NodeId callee = m_ast.c[id];
            const std::string_view mname = m_strings.view(m_ast.names[callee]);
            const TypeId primTy = static_cast<TypeId>(target);
            const NodeId a0 = m_ast.a[listItem(s, 0)];
            const NodeId a1 = m_ast.a[listItem(s, 1)];
            const std::string v0 = emitExpr(a0, out, ind);
            if (m_sema.nodeTypes[a0] == kNeverType || v0.empty()) {
                return {};
            }
            const std::string v1 = emitExpr(a1, out, ind);
            if (m_sema.nodeTypes[a1] == kNeverType || v1.empty()) {
                return {};
            }
            const std::string la = freshTmp();
            const std::string lb = freshTmp();
            const std::string res = freshTmp();
            const std::string ct = cType(primTy);
            indent(out, ind);
            out << ct << " " << la << " = " << v0 << ";\n";
            indent(out, ind);
            out << ct << " " << lb << " = " << v1 << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << res << " = {0};\n";
            indent(out, ind);
            if (mname == "checked_add") {
                out << "if (!__builtin_add_overflow(" << la << ", " << lb << ", &" << res << ".value)) { " << res
                    << ".has_value = true; }\n";
            } else if (mname == "checked_sub") {
                out << "if (!__builtin_sub_overflow(" << la << ", " << lb << ", &" << res << ".value)) { " << res
                    << ".has_value = true; }\n";
            } else if (mname == "checked_mul") {
                if (primTy == kI128Type || primTy == kU128Type) {
                    const char* fn = (primTy == kI128Type) ? "stria_mul_ovf_i128" : "stria_mul_ovf_u128";
                    out << "if (!" << fn << "(" << la << ", " << lb << ", &" << res << ".value)) { " << res
                        << ".has_value = true; }\n";
                } else {
                    out << "if (!__builtin_mul_overflow(" << la << ", " << lb << ", &" << res << ".value)) { " << res
                        << ".has_value = true; }\n";
                }
            } else {
                const bool isDiv = (mname == "checked_div");
                const bool isSigned = m_sema.types.isSignedInt(primTy);
                out << "if (" << lb << " != 0";
                if (isSigned) {
                    out << " && !(" << la << " == " << emitNumericConstExpr(primTy, "MIN") << " && " << lb << " == -1)";
                }
                out << ") { " << res << ".has_value = true; " << res << ".value = (" << ct << ")(" << la
                    << (isDiv ? " / " : " % ") << lb << "); }\n";
            }
            return res;
        }
        if (tk == TargetKind::IntDivOp) {
            const NodeId callee = m_ast.c[id];
            const std::string_view mname = m_strings.view(m_ast.names[callee]);
            const TypeId primTy = static_cast<TypeId>(target);
            const char* tag = typeShortTag(m_sema.types.kindOf(primTy));
            const NodeId a0 = m_ast.a[listItem(s, 0)];
            const NodeId a1 = m_ast.a[listItem(s, 1)];
            const std::string v0 = emitExpr(a0, out, ind);
            if (m_sema.nodeTypes[a0] == kNeverType || v0.empty()) {
                return {};
            }
            const std::string v1 = emitExpr(a1, out, ind);
            if (m_sema.nodeTypes[a1] == kNeverType || v1.empty()) {
                return {};
            }
            const char* pfx = (mname == "div_ceil") ? "stria_div_ceil_"
                : (mname == "div_euclid")           ? "stria_div_euclid_"
                                                    : "stria_rem_euclid_";
            return std::string(pfx) + tag + "(" + v0 + ", " + v1 + ")";
        }
        if (tk == TargetKind::IntMulWide) {
            const NodeId a0 = m_ast.a[listItem(s, 0)];
            const NodeId a1 = m_ast.a[listItem(s, 1)];
            const std::string v0 = emitExpr(a0, out, ind);
            if (m_sema.nodeTypes[a0] == kNeverType || v0.empty()) {
                return {};
            }
            const std::string v1 = emitExpr(a1, out, ind);
            if (m_sema.nodeTypes[a1] == kNeverType || v1.empty()) {
                return {};
            }
            const std::string wt = cType(ty);
            return "((" + wt + ")((" + wt + ")(" + v0 + ") * (" + wt + ")(" + v1 + ")))";
        }
        if (tk == TargetKind::FloatBitsOp) {
            const NodeId callee = m_ast.c[id];
            const std::string_view mname = m_strings.view(m_ast.names[callee]);
            const NodeId a0 = m_ast.a[listItem(s, 0)];
            const std::string v0 = emitExpr(a0, out, ind);
            if (m_sema.nodeTypes[a0] == kNeverType || v0.empty()) {
                return {};
            }
            const std::string srcTmp = freshTmp();
            const std::string dstTmp = freshTmp();
            indent(out, ind);
            out << cType(m_sema.nodeTypes[a0]) << " " << srcTmp << " = " << v0 << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << dstTmp << " = 0;\n";
            indent(out, ind);
            out << "memcpy(&" << dstTmp << ", &" << srcTmp << ", sizeof(" << dstTmp << "));\n";
            (void)mname;
            return dstTmp;
        }
        if (tk == TargetKind::FloatClassifyOp) {
            const NodeId callee = m_ast.c[id];
            const std::string_view mname = m_strings.view(m_ast.names[callee]);
            const NodeId a0 = m_ast.a[listItem(s, 0)];
            const std::string v0 = emitExpr(a0, out, ind);
            if (m_sema.nodeTypes[a0] == kNeverType || v0.empty()) {
                return {};
            }
            if (mname == "is_nan") {
                return "((bool)(isnan(" + v0 + ") != 0))";
            }
            if (mname == "is_infinite") {
                return "((bool)(isinf(" + v0 + ") != 0))";
            }
            return "((bool)(isfinite(" + v0 + ") != 0))";
        }
        if (tk == TargetKind::FloatRoundOp) {
            const NodeId callee = m_ast.c[id];
            const std::string_view mname = m_strings.view(m_ast.names[callee]);
            const NodeId a0 = m_ast.a[listItem(s, 0)];
            const std::string v0 = emitExpr(a0, out, ind);
            if (m_sema.nodeTypes[a0] == kNeverType || v0.empty()) {
                return {};
            }
            const bool isF32 = (static_cast<TypeId>(target) == kF32Type);
            const char* fn = (mname == "floor") ? (isF32 ? "floorf(" : "floor(")
                : (mname == "ceil")             ? (isF32 ? "ceilf(" : "ceil(")
                : (mname == "round")            ? (isF32 ? "roundf(" : "round(")
                                                : (isF32 ? "truncf(" : "trunc(");
            return std::string(fn) + v0 + ")";
        }
        if (tk == TargetKind::BuiltinSizeOf) {
            return "((size_t)sizeof(" + cType(static_cast<TypeId>(target)) + "))";
        }
        if (tk == TargetKind::BuiltinAlignOf) {
            return "((size_t)_Alignof(" + cType(static_cast<TypeId>(target)) + "))";
        }
        if (tk == TargetKind::BuiltinOffsetOf) {
            return "((size_t)" + std::to_string(m_sema.constBuiltinValues[target]) + "ULL)";
        }
        if (tk == TargetKind::BuiltinAbiHash) {
            return "((uint64_t)" + std::to_string(m_sema.constBuiltinValues[target]) + "ULL)";
        }
        if (tk == TargetKind::SimdNew) {
            std::vector<std::string> vals;
            vals.reserve(c);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId argExpr = m_ast.a[listItem(s, i)];
                const std::string av = emitExpr(argExpr, out, ind);
                if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                    return {};
                }
                vals.push_back(av);
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = {{ ";
            for (size_t i = 0; i < vals.size(); ++i) {
                if (i > 0) {
                    out << ", ";
                }
                out << vals[i];
            }
            out << " }};\n";
            return tmp;
        }
        if (tk == TargetKind::SimdSplat) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return cType(ty) + "_splat(" + av + ")";
        }
        if (tk == TargetKind::SimdLoad) {
            const TypeId vecTy = static_cast<TypeId>(target);
            const auto& sv = m_sema.types.simdVecInfo(vecTy);
            const auto src = emitReadableSliceOrArray(m_ast.a[listItem(s, 0)], out, ind);
            if (!src.ok) {
                return {};
            }
            const NodeId offExpr = m_ast.a[listItem(s, 1)];
            const std::string offVal = emitExpr(offExpr, out, ind);
            if (m_sema.nodeTypes[offExpr] == kNeverType || offVal.empty()) {
                indent(out, ind);
                out << "(void)" << src.holdVar << ";\n";
                return {};
            }
            const std::string sLenTmp = freshTmp();
            const std::string offTmp = freshTmp();
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << "size_t " << sLenTmp << " = " << src.lenExpr << ";\n";
            indent(out, ind);
            out << "size_t " << offTmp << " = " << offVal << ";\n";
            indent(out, ind);
            out << "if (STRIA_UNLIKELY((size_t)" << sv.lanes << "u > " << sLenTmp << " || " << offTmp << " > "
                << sLenTmp << " - (size_t)" << sv.lanes << "u)) { stria_trap(\"vec.load out of bounds\"); }\n";
            indent(out, ind);
            out << cType(vecTy) << " " << resTmp << ";\n";
            indent(out, ind);
            out << "memcpy(&" << resTmp << ".v[0], " << src.dataExpr << " + " << offTmp << ", (size_t)" << sv.lanes
                << "u * sizeof(" << cType(sv.elem) << "));\n";
            return resTmp;
        }
        if (tk == TargetKind::SimdStore) {
            const auto dst = emitMutSliceOrArray(m_ast.a[listItem(s, 0)], out, ind);
            if (!dst.ok) {
                return {};
            }
            const NodeId offExpr = m_ast.a[listItem(s, 1)];
            const std::string offVal = emitExpr(offExpr, out, ind);
            if (m_sema.nodeTypes[offExpr] == kNeverType || offVal.empty()) {
                indent(out, ind);
                out << "(void)" << dst.holdVar << ";\n";
                return {};
            }
            const std::string offTmp = freshTmp();
            indent(out, ind);
            out << "size_t " << offTmp << " = " << offVal << ";\n";
            const NodeId valExpr = m_ast.a[listItem(s, 2)];
            const std::string valStr = emitExpr(valExpr, out, ind);
            if (m_sema.nodeTypes[valExpr] == kNeverType || valStr.empty()) {
                indent(out, ind);
                out << "(void)" << dst.holdVar << "; (void)" << offTmp << ";\n";
                return {};
            }
            const TypeId vecTy = static_cast<TypeId>(target);
            const auto& sv = m_sema.types.simdVecInfo(vecTy);
            const std::string dLenTmp = freshTmp();
            const std::string valTmp = freshTmp();
            indent(out, ind);
            out << "size_t " << dLenTmp << " = " << dst.lenExpr << ";\n";
            indent(out, ind);
            out << cType(vecTy) << " " << valTmp << " = " << valStr << ";\n";
            indent(out, ind);
            out << "if (STRIA_UNLIKELY((size_t)" << sv.lanes << "u > " << dLenTmp << " || " << offTmp << " > "
                << dLenTmp << " - (size_t)" << sv.lanes << "u)) { stria_trap(\"vec.store out of bounds\"); }\n";
            indent(out, ind);
            out << "memcpy(" << dst.dataExpr << " + " << offTmp << ", &" << valTmp << ".v[0], (size_t)" << sv.lanes
                << "u * sizeof(" << cType(sv.elem) << "));\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::BuiltinDivOr || tk == TargetKind::BuiltinRemOr) {
            const NodeId aExpr = m_ast.a[listItem(s, 0)];
            const NodeId bExpr = m_ast.a[listItem(s, 1)];
            const NodeId fExpr = m_ast.a[listItem(s, 2)];
            const std::string av = emitExpr(aExpr, out, ind);
            if (m_sema.nodeTypes[aExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string bv = emitExpr(bExpr, out, ind);
            if (m_sema.nodeTypes[bExpr] == kNeverType || bv.empty()) {
                return {};
            }
            const std::string fv = emitExpr(fExpr, out, ind);
            if (m_sema.nodeTypes[fExpr] == kNeverType || fv.empty()) {
                return {};
            }
            const char* tag = typeShortTag(m_sema.types.kindOf(static_cast<TypeId>(target)));
            const char* pfx = (tk == TargetKind::BuiltinDivOr) ? "stria_div_or_" : "stria_rem_or_";
            return std::string(pfx) + tag + "(" + av + ", " + bv + ", " + fv + ")";
        }
        if (tk == TargetKind::FloatFma) {
            const NodeId aExpr = m_ast.a[listItem(s, 0)];
            const NodeId bExpr = m_ast.a[listItem(s, 1)];
            const NodeId cExpr = m_ast.a[listItem(s, 2)];
            const std::string av = emitExpr(aExpr, out, ind);
            if (m_sema.nodeTypes[aExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string bv = emitExpr(bExpr, out, ind);
            if (m_sema.nodeTypes[bExpr] == kNeverType || bv.empty()) {
                return {};
            }
            const std::string cv = emitExpr(cExpr, out, ind);
            if (m_sema.nodeTypes[cExpr] == kNeverType || cv.empty()) {
                return {};
            }
            const bool isF32 = (static_cast<TypeId>(target) == kF32Type);
            return std::string(isF32 ? "fmaf(" : "fma(") + av + ", " + bv + ", " + cv + ")";
        }
        if (tk == TargetKind::FloatMin || tk == TargetKind::FloatMax) {
            const NodeId aExpr = m_ast.a[listItem(s, 0)];
            const NodeId bExpr = m_ast.a[listItem(s, 1)];
            const std::string av = emitExpr(aExpr, out, ind);
            if (m_sema.nodeTypes[aExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string bv = emitExpr(bExpr, out, ind);
            if (m_sema.nodeTypes[bExpr] == kNeverType || bv.empty()) {
                return {};
            }
            const bool isF32 = (static_cast<TypeId>(target) == kF32Type);
            const char* fn = (tk == TargetKind::FloatMin) ? (isF32 ? "fminf(" : "fmin(") : (isF32 ? "fmaxf(" : "fmax(");
            return std::string(fn) + av + ", " + bv + ")";
        }
        if (tk == TargetKind::FloatSqrt) {
            const NodeId aExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(aExpr, out, ind);
            if (m_sema.nodeTypes[aExpr] == kNeverType || av.empty()) {
                return {};
            }
            const bool isF32 = (static_cast<TypeId>(target) == kF32Type);
            return std::string(isF32 ? "sqrtf(" : "sqrt(") + av + ")";
        }
        if (tk == TargetKind::KernelSpirv) {
            const uint32_t kIdx = target;
            const uint32_t words = (kIdx < m_kernelSpirvWordCounts.size()) ? m_kernelSpirvWordCounts[kIdx] : 0U;
            return "((" + cType(ty) + "){ stria_kernel_spirv_" + std::to_string(kIdx) + ", " + std::to_string(words)
                + "u })";
        }
        if (tk == TargetKind::KernelDispatchCpu) {
            const uint32_t kIdx = target;
            const auto& ki = m_sema.kernels[kIdx];
            const auto& fn = m_sema.fns[ki.fnIdx];
            const NodeId gridExpr = m_ast.a[listItem(s, 1)];
            const std::string gv = emitExpr(gridExpr, out, ind);
            if (m_sema.nodeTypes[gridExpr] == kNeverType || gv.empty()) {
                return {};
            }
            const std::string gTmp = freshTmp();
            indent(out, ind);
            out << cType(m_sema.nodeTypes[gridExpr]) << " " << gTmp << " = " << gv << ";\n";

            // Evaluate dispatch arguments (push constant and storage buffer slices) once.
            std::vector<std::string> paramArgExprs(fn.params.size());
            uint32_t callArgIdx = 2U;
            for (const auto& b : ki.bindings) {
                if (b.kind != KernelParamBinding::Kind::PushConstant && b.kind != KernelParamBinding::Kind::StorageRead
                    && b.kind != KernelParamBinding::Kind::StorageReadWrite) {
                    continue;
                }
                const NodeId argExpr = m_ast.a[listItem(s, callArgIdx++)];
                const TypeId actualTy = m_sema.nodeTypes[argExpr];
                const TypeId paramTy = fn.params[b.paramIdx].type;
                const std::string av = emitExpr(argExpr, out, ind);
                if (actualTy == kNeverType || av.empty()) {
                    return {};
                }
                const std::string aTmp = freshTmp();
                indent(out, ind);
                if (actualTy != paramTy && m_sema.types.kindOf(paramTy) == TypeKind::ViewSlice
                    && m_sema.types.kindOf(actualTy) == TypeKind::ViewSlice) {
                    const std::string sTmp = freshTmp();
                    out << cType(actualTy) << " " << sTmp << " = " << av << ";\n";
                    indent(out, ind);
                    out << cType(paramTy) << " " << aTmp << " = ((" << cType(paramTy) << "){ " << sTmp << ".data, "
                        << sTmp << ".len });\n";
                } else {
                    out << cType(paramTy) << " " << aTmp << " = " << av << ";\n";
                }
                paramArgExprs[b.paramIdx] = passParamByPtr(paramTy, fn.params[b.paramIdx].mode) ? ("&" + aTmp) : aTmp;
            }

            const std::string tx = freshTmp();
            const std::string tyv = freshTmp();
            const std::string tz = freshTmp();
            indent(out, ind);
            out << "uint64_t " << tx << " = (uint64_t)" << gTmp << ".f0 * " << ki.wgX << "ULL;\n";
            indent(out, ind);
            out << "uint64_t " << tyv << " = (uint64_t)" << gTmp << ".f1 * " << ki.wgY << "ULL;\n";
            indent(out, ind);
            out << "uint64_t " << tz << " = (uint64_t)" << gTmp << ".f2 * " << ki.wgZ << "ULL;\n";
            indent(out, ind);
            out << "if (STRIA_UNLIKELY(" << tx << " > UINT32_MAX || " << tyv << " > UINT32_MAX || " << tz
                << " > UINT32_MAX)) { stria_trap(\"kernel dispatch dimensions exceed u32\"); }\n";

            std::string fpSaved;
            if (ki.fpMode == KernelFpMode::Exact) {
                fpSaved = freshTmp();
                indent(out, ind);
                out << "uint64_t " << fpSaved << " = stria_fp_exact_enter();\n";
            }

            const std::string kz = freshTmp();
            const std::string ky = freshTmp();
            const std::string kx = freshTmp();
            indent(out, ind);
            out << "for (uint64_t " << kz << " = 0; " << kz << " < " << tz << "; ++" << kz << ") {\n";
            indent(out, ind + 1);
            out << "for (uint64_t " << ky << " = 0; " << ky << " < " << tyv << "; ++" << ky << ") {\n";
            indent(out, ind + 2);
            out << "for (uint64_t " << kx << " = 0; " << kx << " < " << tx << "; ++" << kx << ") {\n";

            if (ki.hasGlobalId) {
                const TypeId gidTy = fn.params[ki.globalIdParamIdx].type;
                const std::string gidTmp = freshTmp();
                indent(out, ind + 3);
                if (ki.globalIdIsVec3) {
                    out << cType(gidTy) << " " << gidTmp << " = { .v = { (uint32_t)" << kx << ", (uint32_t)" << ky
                        << ", (uint32_t)" << kz << " } };\n";
                } else {
                    out << "uint32_t " << gidTmp << " = (uint32_t)" << kx << ";\n";
                }
                paramArgExprs[ki.globalIdParamIdx] = gidTmp;
            }

            indent(out, ind + 3);
            out << fnCName(ki.fnIdx) << "(";
            for (size_t pi = 0; pi < paramArgExprs.size(); ++pi) {
                if (pi > 0) {
                    out << ", ";
                }
                out << paramArgExprs[pi];
            }
            out << ");\n";

            indent(out, ind + 2);
            out << "}\n";
            indent(out, ind + 1);
            out << "}\n";
            indent(out, ind);
            out << "}\n";

            if (ki.fpMode == KernelFpMode::Exact) {
                indent(out, ind);
                out << "stria_fp_exact_leave(" << fpSaved << ");\n";
            }
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::GpuMath) {
            std::vector<std::string> argTmps;
            std::vector<TypeId> argTys;
            argTmps.reserve(c);
            argTys.reserve(c);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId argExpr = m_ast.a[listItem(s, i)];
                const TypeId at = m_sema.nodeTypes[argExpr];
                const std::string av = emitExpr(argExpr, out, ind);
                if (at == kNeverType || av.empty()) {
                    for (const auto& prev : argTmps) {
                        indent(out, ind);
                        out << "(void)" << prev << ";\n";
                    }
                    return {};
                }
                const std::string t = freshTmp();
                indent(out, ind);
                out << cType(at) << " " << t << " = " << av << ";\n";
                argTmps.push_back(t);
                argTys.push_back(at);
            }
            auto unwrapDistinctTy = [&](TypeId t) {
                while (m_sema.types.kindOf(t) == TypeKind::Distinct) {
                    t = m_sema.types.distinctInfo(t).underlying;
                }
                return t;
            };
            const TypeId resBaseTy = unwrapDistinctTy(ty);
            const bool resIsVec = m_sema.types.isSimdVec(resBaseTy);
            const uint32_t resLanes = resIsVec ? m_sema.types.simdVecInfo(resBaseTy).lanes : 1U;
            const TypeId resElemTy = resIsVec ? unwrapDistinctTy(m_sema.types.simdVecInfo(resBaseTy).elem) : resBaseTy;
            const bool resIsFloat = m_sema.types.isFloat(resElemTy);
            const bool resIsSigned = m_sema.types.isSignedInt(resElemTy);
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << resTmp << ";\n";

            auto laneRef = [&](size_t argIdx, uint32_t lane) -> std::string {
                const TypeId at = unwrapDistinctTy(argTys[argIdx]);
                if (m_sema.types.isSimdVec(at)) {
                    return argTmps[argIdx] + ".v[" + std::to_string(lane) + "]";
                }
                return argTmps[argIdx];
            };
            auto dstRef = [&](uint32_t lane) -> std::string {
                return resIsVec ? (resTmp + ".v[" + std::to_string(lane) + "]") : resTmp;
            };

            const auto mop = static_cast<GpuMathOp>(target);
            if (mop == GpuMathOp::Dot || mop == GpuMathOp::Length || mop == GpuMathOp::Distance) {
                const TypeId a0Ty = unwrapDistinctTy(argTys[0]);
                const uint32_t n0 = m_sema.types.isSimdVec(a0Ty) ? m_sema.types.simdVecInfo(a0Ty).lanes : 1U;
                const std::string acc = freshTmp();
                indent(out, ind);
                out << "float " << acc << " = 0.0f;\n";
                for (uint32_t l = 0; l < n0; ++l) {
                    const std::string x = laneRef(0U, l);
                    if (mop == GpuMathOp::Dot) {
                        indent(out, ind);
                        out << acc << " += (" << x << ") * (" << laneRef(1U, l) << ");\n";
                    } else if (mop == GpuMathOp::Length) {
                        indent(out, ind);
                        out << acc << " += (" << x << ") * (" << x << ");\n";
                    } else {
                        const std::string d = freshTmp();
                        indent(out, ind);
                        out << "float " << d << " = (" << x << ") - (" << laneRef(1U, l) << ");\n";
                        indent(out, ind);
                        out << acc << " += " << d << " * " << d << ";\n";
                    }
                }
                indent(out, ind);
                if (mop == GpuMathOp::Dot) {
                    out << resTmp << " = " << acc << ";\n";
                } else {
                    out << resTmp << " = sqrtf(" << acc << ");\n";
                }
                return resTmp;
            }
            if (mop == GpuMathOp::Normalize) {
                const std::string acc = freshTmp();
                indent(out, ind);
                out << "float " << acc << " = 0.0f;\n";
                for (uint32_t l = 0; l < resLanes; ++l) {
                    const std::string x = laneRef(0U, l);
                    indent(out, ind);
                    out << acc << " += (" << x << ") * (" << x << ");\n";
                }
                const std::string lenTmp = freshTmp();
                indent(out, ind);
                out << "float " << lenTmp << " = sqrtf(" << acc << ");\n";
                for (uint32_t l = 0; l < resLanes; ++l) {
                    indent(out, ind);
                    out << dstRef(l) << " = (" << laneRef(0U, l) << ") / " << lenTmp << ";\n";
                }
                return resTmp;
            }
            if (mop == GpuMathOp::Cross) {
                indent(out, ind);
                out << resTmp << ".v[0] = " << argTmps[0] << ".v[1] * " << argTmps[1] << ".v[2] - " << argTmps[0]
                    << ".v[2] * " << argTmps[1] << ".v[1];\n";
                indent(out, ind);
                out << resTmp << ".v[1] = " << argTmps[0] << ".v[2] * " << argTmps[1] << ".v[0] - " << argTmps[0]
                    << ".v[0] * " << argTmps[1] << ".v[2];\n";
                indent(out, ind);
                out << resTmp << ".v[2] = " << argTmps[0] << ".v[0] * " << argTmps[1] << ".v[1] - " << argTmps[0]
                    << ".v[1] * " << argTmps[1] << ".v[0];\n";
                return resTmp;
            }
            if (mop == GpuMathOp::Reflect) {
                const std::string d = freshTmp();
                indent(out, ind);
                out << "float " << d << " = 0.0f;\n";
                for (uint32_t l = 0; l < resLanes; ++l) {
                    indent(out, ind);
                    out << d << " += (" << laneRef(0U, l) << ") * (" << laneRef(1U, l) << ");\n";
                }
                for (uint32_t l = 0; l < resLanes; ++l) {
                    indent(out, ind);
                    out << dstRef(l) << " = (" << laneRef(0U, l) << ") - 2.0f * " << d << " * (" << laneRef(1U, l)
                        << ");\n";
                }
                return resTmp;
            }
            if (mop == GpuMathOp::Refract) {
                const std::string ndi = freshTmp();
                indent(out, ind);
                out << "float " << ndi << " = 0.0f;\n";
                for (uint32_t l = 0; l < resLanes; ++l) {
                    indent(out, ind);
                    out << ndi << " += (" << laneRef(1U, l) << ") * (" << laneRef(0U, l) << ");\n";
                }
                const std::string kv = freshTmp();
                indent(out, ind);
                out << "float " << kv << " = 1.0f - (" << argTmps[2] << ") * (" << argTmps[2] << ") * (1.0f - " << ndi
                    << " * " << ndi << ");\n";
                indent(out, ind);
                out << "if (" << kv << " < 0.0f) {\n";
                for (uint32_t l = 0; l < resLanes; ++l) {
                    indent(out, ind + 1);
                    out << dstRef(l) << " = 0.0f;\n";
                }
                indent(out, ind);
                out << "} else {\n";
                const std::string sv = freshTmp();
                indent(out, ind + 1);
                out << "float " << sv << " = (" << argTmps[2] << ") * " << ndi << " + sqrtf(" << kv << ");\n";
                for (uint32_t l = 0; l < resLanes; ++l) {
                    indent(out, ind + 1);
                    out << dstRef(l) << " = (" << argTmps[2] << ") * (" << laneRef(0U, l) << ") - " << sv << " * ("
                        << laneRef(1U, l) << ");\n";
                }
                indent(out, ind);
                out << "}\n";
                return resTmp;
            }
            if (mop == GpuMathOp::FaceForward) {
                const std::string d = freshTmp();
                indent(out, ind);
                out << "float " << d << " = 0.0f;\n";
                for (uint32_t l = 0; l < resLanes; ++l) {
                    indent(out, ind);
                    out << d << " += (" << laneRef(2U, l) << ") * (" << laneRef(1U, l) << ");\n";
                }
                for (uint32_t l = 0; l < resLanes; ++l) {
                    indent(out, ind);
                    out << dstRef(l) << " = (" << d << " < 0.0f) ? (" << laneRef(0U, l) << ") : (-(" << laneRef(0U, l)
                        << "));\n";
                }
                return resTmp;
            }
            if (mop == GpuMathOp::Dpdx || mop == GpuMathOp::Dpdy || mop == GpuMathOp::Fwidth) {
                indent(out, ind);
                out << "(void)" << argTmps[0] << ";\n";
                for (uint32_t l = 0; l < resLanes; ++l) {
                    indent(out, ind);
                    out << dstRef(l) << " = 0.0f;\n";
                }
                return resTmp;
            }
            for (uint32_t l = 0; l < resLanes; ++l) {
                const std::string dstL = dstRef(l);
                const std::string x = laneRef(0U, l);
                if (mop == GpuMathOp::SmoothStep) {
                    const std::string y = laneRef(1U, l);
                    const std::string z = laneRef(2U, l);
                    const std::string tv = freshTmp();
                    indent(out, ind);
                    out << "float " << tv << " = fminf(fmaxf(((" << z << ") - (" << x << ")) / ((" << y << ") - (" << x
                        << ")), 0.0f), 1.0f);\n";
                    indent(out, ind);
                    out << dstL << " = " << tv << " * " << tv << " * (3.0f - 2.0f * " << tv << ");\n";
                    continue;
                }
                indent(out, ind);
                out << dstL << " = ";
                switch (mop) {
                case GpuMathOp::Abs:
                    if (resIsFloat) {
                        out << "fabsf(" << x << ")";
                    } else if (resIsSigned) {
                        out << "(((" << x << ") == INT32_MIN) ? INT32_MAX : (((" << x << ") < 0) ? (-(" << x << ")) : ("
                            << x << ")))";
                    } else {
                        out << "(" << x << ")";
                    }
                    break;
                case GpuMathOp::Floor:
                    out << "floorf(" << x << ")";
                    break;
                case GpuMathOp::Ceil:
                    out << "ceilf(" << x << ")";
                    break;
                case GpuMathOp::Fract:
                    out << "((" << x << ") - floorf(" << x << "))";
                    break;
                case GpuMathOp::Sin:
                    out << "sinf(" << x << ")";
                    break;
                case GpuMathOp::Cos:
                    out << "cosf(" << x << ")";
                    break;
                case GpuMathOp::Tan:
                    out << "tanf(" << x << ")";
                    break;
                case GpuMathOp::Asin:
                    out << "asinf(" << x << ")";
                    break;
                case GpuMathOp::Acos:
                    out << "acosf(" << x << ")";
                    break;
                case GpuMathOp::Atan:
                    out << "atanf(" << x << ")";
                    break;
                case GpuMathOp::Exp:
                    out << "expf(" << x << ")";
                    break;
                case GpuMathOp::Exp2:
                    out << "exp2f(" << x << ")";
                    break;
                case GpuMathOp::Log:
                    out << "logf(" << x << ")";
                    break;
                case GpuMathOp::Log2:
                    out << "log2f(" << x << ")";
                    break;
                case GpuMathOp::Sqrt:
                    out << "sqrtf(" << x << ")";
                    break;
                case GpuMathOp::InverseSqrt:
                    out << "(1.0f / sqrtf(" << x << "))";
                    break;
                case GpuMathOp::Round:
                    out << "roundf(" << x << ")";
                    break;
                case GpuMathOp::Trunc:
                    out << "truncf(" << x << ")";
                    break;
                case GpuMathOp::Sign:
                    if (resIsFloat) {
                        out << "(((" << x << ") > 0.0f) ? 1.0f : (((" << x << ") < 0.0f) ? -1.0f : 0.0f))";
                    } else {
                        out << "(int32_t)(((" << x << ") > 0) ? 1 : (((" << x << ") < 0) ? -1 : 0))";
                    }
                    break;
                case GpuMathOp::Radians:
                    out << "((" << x << ") * 0.017453292519943295f)";
                    break;
                case GpuMathOp::Degrees:
                    out << "((" << x << ") * 57.29577951308232f)";
                    break;
                case GpuMathOp::Atan2:
                    out << "atan2f(" << x << ", " << laneRef(1U, l) << ")";
                    break;
                case GpuMathOp::Pow:
                    out << "powf(" << x << ", " << laneRef(1U, l) << ")";
                    break;
                case GpuMathOp::Min: {
                    const std::string y = laneRef(1U, l);
                    if (resIsFloat) {
                        out << "fminf(" << x << ", " << y << ")";
                    } else {
                        out << "(((" << x << ") < (" << y << ")) ? (" << x << ") : (" << y << "))";
                    }
                    break;
                }
                case GpuMathOp::Max: {
                    const std::string y = laneRef(1U, l);
                    if (resIsFloat) {
                        out << "fmaxf(" << x << ", " << y << ")";
                    } else {
                        out << "(((" << x << ") > (" << y << ")) ? (" << x << ") : (" << y << "))";
                    }
                    break;
                }
                case GpuMathOp::Step: {
                    const std::string y = laneRef(1U, l);
                    out << "(((" << y << ") < (" << x << ")) ? 0.0f : 1.0f)";
                    break;
                }
                case GpuMathOp::Clamp: {
                    const std::string y = laneRef(1U, l);
                    const std::string z = laneRef(2U, l);
                    if (resIsFloat) {
                        out << "fminf(fmaxf(" << x << ", " << y << "), " << z << ")";
                    } else {
                        out << "(((" << x << ") < (" << y << ")) ? (" << y << ") : (((" << x << ") > (" << z << ")) ? ("
                            << z << ") : (" << x << ")))";
                    }
                    break;
                }
                case GpuMathOp::Mix: {
                    const std::string y = laneRef(1U, l);
                    const std::string z = laneRef(2U, l);
                    out << "((" << x << ") * (1.0f - (" << z << ")) + (" << y << ") * (" << z << "))";
                    break;
                }
                case GpuMathOp::Fma:
                    out << "fmaf(" << x << ", " << laneRef(1U, l) << ", " << laneRef(2U, l) << ")";
                    break;
                default:
                    out << "0";
                    break;
                }
                out << ";\n";
            }
            return resTmp;
        }
        if (tk == TargetKind::SimdMin || tk == TargetKind::SimdMax || tk == TargetKind::SimdDot) {
            const NodeId aExpr = m_ast.a[listItem(s, 0)];
            const NodeId bExpr = m_ast.a[listItem(s, 1)];
            const std::string av = emitExpr(aExpr, out, ind);
            if (m_sema.nodeTypes[aExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string bv = emitExpr(bExpr, out, ind);
            if (m_sema.nodeTypes[bExpr] == kNeverType || bv.empty()) {
                return {};
            }
            const std::string vt = cType(static_cast<TypeId>(target));
            const char* fn = (tk == TargetKind::SimdMin) ? "_min(" : ((tk == TargetKind::SimdMax) ? "_max(" : "_dot(");
            return vt + fn + av + ", " + bv + ")";
        }
        if (tk == TargetKind::SimdAbs || tk == TargetKind::SimdSum || tk == TargetKind::SimdBitmask
            || tk == TargetKind::SimdReduceMin || tk == TargetKind::SimdReduceMax || tk == TargetKind::SimdAny
            || tk == TargetKind::SimdAll || tk == TargetKind::SimdSqrt || tk == TargetKind::SimdFloor
            || tk == TargetKind::SimdCeil || tk == TargetKind::SimdRound || tk == TargetKind::SimdTrunc) {
            const NodeId aExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(aExpr, out, ind);
            if (m_sema.nodeTypes[aExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string vt = cType(static_cast<TypeId>(target));
            const char* fn = (tk == TargetKind::SimdAbs) ? "_abs("
                : (tk == TargetKind::SimdSum)            ? "_sum("
                : (tk == TargetKind::SimdBitmask)        ? "_bitmask("
                : (tk == TargetKind::SimdReduceMin)      ? "_reduce_min("
                : (tk == TargetKind::SimdReduceMax)      ? "_reduce_max("
                : (tk == TargetKind::SimdAny)            ? "_any("
                : (tk == TargetKind::SimdAll)            ? "_all("
                : (tk == TargetKind::SimdSqrt)           ? "_sqrt("
                : (tk == TargetKind::SimdFloor)          ? "_floor("
                : (tk == TargetKind::SimdCeil)           ? "_ceil("
                : (tk == TargetKind::SimdRound)          ? "_round("
                                                         : "_trunc(";
            return vt + fn + av + ")";
        }
        if (tk == TargetKind::SimdExtract) {
            const NodeId vExpr = m_ast.a[listItem(s, 0)];
            const NodeId lExpr = m_ast.a[listItem(s, 1)];
            const std::string vv = emitExpr(vExpr, out, ind);
            if (m_sema.nodeTypes[vExpr] == kNeverType || vv.empty()) {
                return {};
            }
            const std::string lv = emitExpr(lExpr, out, ind);
            if (m_sema.nodeTypes[lExpr] == kNeverType || lv.empty()) {
                return {};
            }
            return cType(static_cast<TypeId>(target)) + "_extract(" + vv + ", " + lv + ")";
        }
        if (tk == TargetKind::SimdInsert) {
            const NodeId vExpr = m_ast.a[listItem(s, 0)];
            const NodeId lExpr = m_ast.a[listItem(s, 1)];
            const NodeId valExpr = m_ast.a[listItem(s, 2)];
            const std::string vv = emitExpr(vExpr, out, ind);
            if (m_sema.nodeTypes[vExpr] == kNeverType || vv.empty()) {
                return {};
            }
            const std::string lv = emitExpr(lExpr, out, ind);
            if (m_sema.nodeTypes[lExpr] == kNeverType || lv.empty()) {
                return {};
            }
            const std::string valv = emitExpr(valExpr, out, ind);
            if (m_sema.nodeTypes[valExpr] == kNeverType || valv.empty()) {
                return {};
            }
            return cType(static_cast<TypeId>(target)) + "_insert(" + vv + ", " + lv + ", " + valv + ")";
        }
        if (tk == TargetKind::SimdFma) {
            const NodeId aExpr = m_ast.a[listItem(s, 0)];
            const NodeId bExpr = m_ast.a[listItem(s, 1)];
            const NodeId cExpr = m_ast.a[listItem(s, 2)];
            const std::string av = emitExpr(aExpr, out, ind);
            if (m_sema.nodeTypes[aExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string bv = emitExpr(bExpr, out, ind);
            if (m_sema.nodeTypes[bExpr] == kNeverType || bv.empty()) {
                return {};
            }
            const std::string cv = emitExpr(cExpr, out, ind);
            if (m_sema.nodeTypes[cExpr] == kNeverType || cv.empty()) {
                return {};
            }
            return cType(static_cast<TypeId>(target)) + "_fma(" + av + ", " + bv + ", " + cv + ")";
        }
        if (tk == TargetKind::SimdSelect) {
            const NodeId mExpr = m_ast.a[listItem(s, 0)];
            const NodeId aExpr = m_ast.a[listItem(s, 1)];
            const NodeId bExpr = m_ast.a[listItem(s, 2)];
            const TypeId maskTy = m_sema.nodeTypes[mExpr];
            const std::string mv = emitExpr(mExpr, out, ind);
            if (maskTy == kNeverType || mv.empty()) {
                return {};
            }
            const std::string av = emitExpr(aExpr, out, ind);
            if (m_sema.nodeTypes[aExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string bv = emitExpr(bExpr, out, ind);
            if (m_sema.nodeTypes[bExpr] == kNeverType || bv.empty()) {
                return {};
            }
            const uint32_t lanes = m_sema.types.simdVecInfo(ty).lanes;
            const std::string mTmp = freshTmp();
            const std::string aTmp = freshTmp();
            const std::string bTmp = freshTmp();
            const std::string rTmp = freshTmp();
            indent(out, ind);
            out << cType(maskTy) << " " << mTmp << " = " << mv << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << aTmp << " = " << av << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << bTmp << " = " << bv << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << rTmp << ";\n";
            const std::string iTmp = freshTmp();
            indent(out, ind);
            out << "for (size_t " << iTmp << " = 0; " << iTmp << " < " << lanes << "u; ++" << iTmp << ") { " << rTmp
                << ".v[" << iTmp << "] = (" << mTmp << ".v[" << iTmp << "] != 0) ? " << aTmp << ".v[" << iTmp
                << "] : " << bTmp << ".v[" << iTmp << "]; }\n";
            return rTmp;
        }
        if (tk == TargetKind::BuiltinBitcast) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const TypeId srcTy = m_sema.nodeTypes[argExpr];
            const std::string av = emitExpr(argExpr, out, ind);
            if (srcTy == kNeverType || av.empty()) {
                return {};
            }
            const std::string srcTmp = freshTmp();
            const std::string dstTmp = freshTmp();
            indent(out, ind);
            out << cType(srcTy) << " " << srcTmp << " = " << av << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << dstTmp << ";\n";
            indent(out, ind);
            out << "memcpy(&" << dstTmp << ", &" << srcTmp << ", sizeof(" << dstTmp << "));\n";
            return dstTmp;
        }
        if (tk == TargetKind::EndianFrom) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return cType(static_cast<TypeId>(target)) + "_from(" + av + ")";
        }
        if (tk == TargetKind::EndianToNative) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return cType(static_cast<TypeId>(target)) + "_to_native(" + av + ")";
        }
        if (tk == TargetKind::DistinctNew) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitMoveOrExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = { " << av << " };\n";
            return tmp;
        }
        if (tk == TargetKind::DistinctRaw) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const TypeId distTy = static_cast<TypeId>(target);
            const std::string av = emitMoveOrExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string dTmp = freshTmp();
            const std::string rTmp = freshTmp();
            indent(out, ind);
            out << cType(distTy) << " " << dTmp << " = " << av << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << rTmp << " = " << dTmp << ".v;\n";
            return rTmp;
        }
        if (tk == TargetKind::OptionSome) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string val = emitMoveOrExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType) {
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = {0}; " << tmp << ".has_value = true; " << tmp << ".value = " << val
                << ";\n";
            return tmp;
        }
        if (tk == TargetKind::EnumVariant) {
            m_scopes.emplace_back();
            std::vector<std::string> vals;
            vals.reserve(c);
            bool diverged = false;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId argExpr = m_ast.a[listItem(s, i)];
                const std::string pv = emitMoveOrExpr(argExpr, out, ind);
                const TypeId pt = m_sema.nodeTypes[argExpr];
                if (pt == kNeverType || pv.empty()) {
                    diverged = true;
                    break;
                }
                if (m_sema.types.needsDrop(pt)) {
                    const std::string hold = freshTmp();
                    indent(out, ind);
                    out << cType(pt) << " " << hold << " = " << pv << ";\n";
                    m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, pt));
                    vals.push_back(hold);
                } else {
                    vals.push_back(pv);
                }
            }
            m_scopes.pop_back();
            if (diverged || ty == kNeverType) {
                for (const auto& v : vals) {
                    indent(out, ind);
                    out << "(void)(" << v << ");\n";
                }
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = {0}; " << tmp << ".tag = " << target << "u;\n";
            for (uint32_t i = 0; i < c; ++i) {
                indent(out, ind);
                out << tmp << ".u.v" << target << ".p" << i << " = " << vals[i] << ";\n";
            }
            return tmp;
        }
        if (tk == TargetKind::TableNew) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string cap = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || cap.empty()) {
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = " << cType(ty) << "_new(" << cap << ");\n";
            return tmp;
        }
        if (tk == TargetKind::TableLen) {
            const NodeId tblNode = m_ast.a[listItem(s, 0)];
            const TypeId bt = m_sema.nodeTypes[tblNode];
            if (bt == kNeverType) {
                (void)emitExpr(tblNode, out, ind);
                return {};
            }
            if (!isPlaceExpr(tblNode) && m_sema.types.needsDrop(bt)) {
                const std::string tv = emitExpr(tblNode, out, ind);
                if (tv.empty()) {
                    return {};
                }
                const std::string cTmp = freshTmp();
                const std::string resTmp = freshTmp();
                indent(out, ind);
                out << cType(bt) << " " << cTmp << " = " << tv << ";\n";
                indent(out, ind);
                out << "size_t " << resTmp << " = " << cTmp << "._alive_count;\n";
                emitDropCall(out, cTmp, bt, ind);
                return resTmp;
            }
            const std::string tbl = emitPlace(tblNode, out, ind, /*isReadOnly=*/true);
            if (tbl.empty()) {
                return {};
            }
            return "(" + tbl + "._alive_count)";
        }
        if (tk == TargetKind::TableCapacity || tk == TargetKind::TableIsEmpty) {
            const NodeId tblNode = m_ast.a[listItem(s, 0)];
            const TypeId bt = m_sema.nodeTypes[tblNode];
            if (bt == kNeverType) {
                (void)emitExpr(tblNode, out, ind);
                return {};
            }
            const char* suffix = (tk == TargetKind::TableCapacity) ? ".cap" : "._alive_count == 0u";
            if (!isPlaceExpr(tblNode) && m_sema.types.needsDrop(bt)) {
                const std::string tv = emitExpr(tblNode, out, ind);
                if (tv.empty()) {
                    return {};
                }
                const std::string cTmp = freshTmp();
                const std::string resTmp = freshTmp();
                indent(out, ind);
                out << cType(bt) << " " << cTmp << " = " << tv << ";\n";
                indent(out, ind);
                out << cType(ty) << " " << resTmp << " = (" << cTmp << suffix << ");\n";
                emitDropCall(out, cTmp, bt, ind);
                return resTmp;
            }
            const std::string tbl = emitPlace(tblNode, out, ind, /*isReadOnly=*/true);
            if (tbl.empty()) {
                return {};
            }
            return "(" + tbl + suffix + ")";
        }
        if (tk == TargetKind::TableClear) {
            const NodeId tblNode = m_ast.a[listItem(s, 0)];
            const std::string tbl = emitPlace(tblNode, out, ind);
            if (m_sema.nodeTypes[tblNode] == kNeverType || tbl.empty()) {
                return {};
            }
            indent(out, ind);
            out << cType(static_cast<TypeId>(target)) << "_clear(&(" << tbl << "));\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::TableReserve) {
            const NodeId tblNode = m_ast.a[listItem(s, 0)];
            const std::string tbl = emitPlace(tblNode, out, ind);
            if (m_sema.nodeTypes[tblNode] == kNeverType || tbl.empty()) {
                return {};
            }
            const NodeId exNode = m_ast.a[listItem(s, 1)];
            const std::string ev = emitExpr(exNode, out, ind);
            if (m_sema.nodeTypes[exNode] == kNeverType || ev.empty()) {
                indent(out, ind);
                out << "(void)&(" << tbl << ");\n";
                return {};
            }
            indent(out, ind);
            out << cType(static_cast<TypeId>(target)) << "_reserve(&(" << tbl << "), " << ev << ");\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::TablePush || tk == TargetKind::TableInsert) {
            const NodeId tblNode = m_ast.a[listItem(s, 0)];
            const std::string tbl = emitPlace(tblNode, out, ind);
            if (m_sema.nodeTypes[tblNode] == kNeverType || tbl.empty()) {
                return {};
            }
            const NodeId rowNode = m_ast.a[listItem(s, 1)];
            const std::string row = emitMoveOrExpr(rowNode, out, ind);
            if (m_sema.nodeTypes[rowNode] == kNeverType || row.empty()) {
                indent(out, ind);
                out << "(void)&(" << tbl << ");\n";
                return {};
            }
            const TypeId tblTy = static_cast<TypeId>(target);
            const std::string tmp = freshTmp();
            indent(out, ind);
            if (tk == TargetKind::TablePush) {
                out << "size_t " << tmp << " = " << cType(tblTy) << "_push(&(" << tbl << "), " << row << ");\n";
            } else {
                out << cType(ty) << " " << tmp << " = " << cType(tblTy) << "_insert(&(" << tbl << "), " << row
                    << ");\n";
            }
            return tmp;
        }
        if (tk == TargetKind::TableRemove) {
            const NodeId tblNode = m_ast.a[listItem(s, 0)];
            const std::string tbl = emitPlace(tblNode, out, ind);
            if (m_sema.nodeTypes[tblNode] == kNeverType || tbl.empty()) {
                return {};
            }
            const NodeId idNode = m_ast.a[listItem(s, 1)];
            const std::string idv = emitExpr(idNode, out, ind);
            if (m_sema.nodeTypes[idNode] == kNeverType || idv.empty()) {
                indent(out, ind);
                out << "(void)&(" << tbl << ");\n";
                return {};
            }
            const TypeId tblTy = static_cast<TypeId>(target);
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << "bool " << tmp << " = " << cType(tblTy) << "_remove(&(" << tbl << "), " << idv << ");\n";
            return tmp;
        }
        if (tk == TargetKind::TableIsAlive || tk == TargetKind::TableGet) {
            const NodeId tblNode = m_ast.a[listItem(s, 0)];
            const NodeId idNode = m_ast.a[listItem(s, 1)];
            const TypeId tblTy = static_cast<TypeId>(target);
            const bool isGet = (tk == TargetKind::TableGet);
            if (m_sema.nodeTypes[tblNode] == kNeverType) {
                (void)emitExpr(tblNode, out, ind);
                return {};
            }
            if (!isPlaceExpr(tblNode) && m_sema.types.needsDrop(tblTy)) {
                const std::string tv = emitExpr(tblNode, out, ind);
                if (tv.empty()) {
                    return {};
                }
                const std::string cTmp = freshTmp();
                indent(out, ind);
                out << cType(tblTy) << " " << cTmp << " = " << tv << ";\n";
                m_scopes.emplace_back();
                m_scopes.back().push_back(CleanupItem::makeDropTmp(cTmp, tblTy));
                const std::string idv = emitExpr(idNode, out, ind);
                m_scopes.pop_back();
                if (m_sema.nodeTypes[idNode] == kNeverType || idv.empty()) {
                    return {};
                }
                const std::string resTmp = freshTmp();
                indent(out, ind);
                out << cType(ty) << " " << resTmp << " = " << cType(tblTy) << (isGet ? "_get(&" : "_is_alive(&") << cTmp
                    << ", " << idv << ");\n";
                emitDropCall(out, cTmp, tblTy, ind);
                return resTmp;
            }
            const std::string tbl = emitPlace(tblNode, out, ind, /*isReadOnly=*/true);
            if (tbl.empty()) {
                return {};
            }
            const std::string tPtr = freshTmp();
            indent(out, ind);
            out << "const " << cType(tblTy) << "* " << tPtr << " = &(" << tbl << ");\n";
            const std::string idv = emitExpr(idNode, out, ind);
            if (m_sema.nodeTypes[idNode] == kNeverType || idv.empty()) {
                indent(out, ind);
                out << "(void)" << tPtr << ";\n";
                return {};
            }
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << resTmp << " = " << cType(tblTy) << (isGet ? "_get(" : "_is_alive(") << tPtr
                << ", " << idv << ");\n";
            return resTmp;
        }
        if (tk == TargetKind::VecNew) {
            return cType(static_cast<TypeId>(target)) + "_new()";
        }
        if (tk == TargetKind::VecWithCapacity) {
            const NodeId capExpr = m_ast.a[listItem(s, 0)];
            const std::string cap = emitExpr(capExpr, out, ind);
            if (m_sema.nodeTypes[capExpr] == kNeverType || cap.empty()) {
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = " << cType(static_cast<TypeId>(target)) << "_with_capacity(" << cap
                << ");\n";
            return tmp;
        }
        if (tk == TargetKind::VecLen || tk == TargetKind::VecCapacity || tk == TargetKind::VecIsEmpty) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const TypeId vt = m_sema.nodeTypes[vNode];
            if (vt == kNeverType) {
                (void)emitExpr(vNode, out, ind);
                return {};
            }
            const char* fieldExpr = (tk == TargetKind::VecLen) ? ".len"
                : (tk == TargetKind::VecCapacity)              ? ".cap"
                                                               : ".len == 0u";
            if (!isPlaceExpr(vNode) && m_sema.types.needsDrop(vt)) {
                const std::string vv = emitExpr(vNode, out, ind);
                if (vv.empty()) {
                    return {};
                }
                const std::string cTmp = freshTmp();
                const std::string resTmp = freshTmp();
                indent(out, ind);
                out << cType(vt) << " " << cTmp << " = " << vv << ";\n";
                indent(out, ind);
                out << cType(ty) << " " << resTmp << " = (" << cTmp << fieldExpr << ");\n";
                emitDropCall(out, cTmp, vt, ind);
                return resTmp;
            }
            const std::string vp = emitPlace(vNode, out, ind, /*isReadOnly=*/true);
            if (vp.empty()) {
                return {};
            }
            return "(" + vp + fieldExpr + ")";
        }
        if (tk == TargetKind::VecPush || tk == TargetKind::VecReserve) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId aNode = m_ast.a[listItem(s, 1)];
            const std::string av =
                (tk == TargetKind::VecPush) ? emitMoveOrExpr(aNode, out, ind) : emitExpr(aNode, out, ind);
            if (m_sema.nodeTypes[aNode] == kNeverType || av.empty()) {
                indent(out, ind);
                out << "(void)&(" << vp << ");\n";
                return {};
            }
            const TypeId vt = static_cast<TypeId>(target);
            const uint32_t plid = promotedLocalOfNode(vNode);
            indent(out, ind);
            if (plid != 0U) {
                out << cType(vt) << (tk == TargetKind::VecPush ? "_push_stack(&(" : "_reserve_stack(&(") << vp << "), "
                    << av << ", " << localSbufName(plid) << ");\n";
            } else {
                out << cType(vt) << (tk == TargetKind::VecPush ? "_push(&(" : "_reserve(&(") << vp << "), " << av
                    << ");\n";
            }
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::VecPop || tk == TargetKind::VecClear) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const TypeId vt = static_cast<TypeId>(target);
            if (tk == TargetKind::VecClear) {
                indent(out, ind);
                out << cType(vt) << "_clear(&(" << vp << "));\n";
                return "((stria_unit){0})";
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = " << cType(vt) << "_pop(&(" << vp << "));\n";
            return tmp;
        }
        if (tk == TargetKind::VecFirst || tk == TargetKind::VecLast || tk == TargetKind::VecGet) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const TypeId vt = static_cast<TypeId>(target);
            std::string ptrExpr;
            std::string lenExpr;
            std::string dropTmp;
            if (isPlaceExpr(vNode)) {
                const std::string vp = emitPlace(vNode, out, ind, /*isReadOnly=*/true);
                if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                    return {};
                }
                const std::string pTmp = freshTmp();
                indent(out, ind);
                out << "const " << cType(vt) << "* " << pTmp << " = &(" << vp << ");\n";
                ptrExpr = pTmp + "->data";
                lenExpr = pTmp + "->len";
            } else {
                const std::string vv = emitExpr(vNode, out, ind);
                if (m_sema.nodeTypes[vNode] == kNeverType || vv.empty()) {
                    return {};
                }
                dropTmp = freshTmp();
                indent(out, ind);
                out << cType(vt) << " " << dropTmp << " = " << vv << ";\n";
                ptrExpr = dropTmp + ".data";
                lenExpr = dropTmp + ".len";
            }
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << resTmp << " = {0};\n";
            if (tk == TargetKind::VecGet) {
                const NodeId iNode = m_ast.a[listItem(s, 1)];
                const std::string iv = emitExpr(iNode, out, ind);
                if (m_sema.nodeTypes[iNode] == kNeverType || iv.empty()) {
                    if (!dropTmp.empty()) {
                        emitDropCall(out, dropTmp, vt, ind);
                    }
                    return {};
                }
                const std::string idxTmp = freshTmp();
                indent(out, ind);
                out << "size_t " << idxTmp << " = " << iv << ";\n";
                indent(out, ind);
                out << "if (" << idxTmp << " < " << lenExpr << ") { " << resTmp << ".has_value = true; " << resTmp
                    << ".value = " << ptrExpr << "[" << idxTmp << "]; }\n";
            } else if (tk == TargetKind::VecFirst) {
                indent(out, ind);
                out << "if (" << lenExpr << " > 0u) { " << resTmp << ".has_value = true; " << resTmp
                    << ".value = " << ptrExpr << "[0u]; }\n";
            } else {
                indent(out, ind);
                out << "if (" << lenExpr << " > 0u) { " << resTmp << ".has_value = true; " << resTmp
                    << ".value = " << ptrExpr << "[" << lenExpr << " - 1u]; }\n";
            }
            if (!dropTmp.empty()) {
                emitDropCall(out, dropTmp, vt, ind);
            }
            return resTmp;
        }
        if (tk == TargetKind::VecInsert) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId iNode = m_ast.a[listItem(s, 1)];
            const std::string iv = emitExpr(iNode, out, ind);
            if (m_sema.nodeTypes[iNode] == kNeverType || iv.empty()) {
                return {};
            }
            const NodeId valNode = m_ast.a[listItem(s, 2)];
            const std::string valV = emitMoveOrExpr(valNode, out, ind);
            if (m_sema.nodeTypes[valNode] == kNeverType || valV.empty()) {
                return {};
            }
            indent(out, ind);
            out << cType(static_cast<TypeId>(target)) << "_insert(&(" << vp << "), " << iv << ", " << valV << ");\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::VecRemove || tk == TargetKind::VecSwapRemove) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId iNode = m_ast.a[listItem(s, 1)];
            const std::string iv = emitExpr(iNode, out, ind);
            if (m_sema.nodeTypes[iNode] == kNeverType || iv.empty()) {
                return {};
            }
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << resTmp << " = " << cType(static_cast<TypeId>(target))
                << (tk == TargetKind::VecRemove ? "_remove(&(" : "_swap_remove(&(") << vp << "), " << iv << ");\n";
            return resTmp;
        }
        if (tk == TargetKind::VecTruncate) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId nNode = m_ast.a[listItem(s, 1)];
            const std::string nv = emitExpr(nNode, out, ind);
            if (m_sema.nodeTypes[nNode] == kNeverType || nv.empty()) {
                return {};
            }
            indent(out, ind);
            out << cType(static_cast<TypeId>(target)) << "_truncate(&(" << vp << "), " << nv << ");\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::VecRetain) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId pNode = m_ast.a[listItem(s, 1)];
            const TypeId pTy = m_sema.nodeTypes[pNode];
            const std::string pv = emitExpr(pNode, out, ind);
            if (pTy == kNeverType || pv.empty()) {
                return {};
            }
            const TypeId vt = static_cast<TypeId>(target);
            const TypeId elem = m_sema.types.vecInfo(vt).elem;
            const std::string vPtr = freshTmp();
            const std::string fnTmp = freshTmp();
            const std::string rIdx = freshTmp();
            const std::string wIdx = freshTmp();
            const bool byPtr = passParamByPtr(elem, ParamMode::InBorrow);
            indent(out, ind);
            out << cType(vt) << "* " << vPtr << " = &(" << vp << ");\n";
            indent(out, ind);
            out << cType(pTy) << " " << fnTmp << " = " << pv << ";\n";
            indent(out, ind);
            out << "size_t " << wIdx << " = 0u;\n";
            indent(out, ind);
            out << "for (size_t " << rIdx << " = 0u; " << rIdx << " < " << vPtr << "->len; ++" << rIdx << ") {\n";
            indent(out, ind + 1);
            out << "if (" << fnTmp << ".call(" << fnTmp << ".env, " << (byPtr ? "&" : "") << vPtr << "->data[" << rIdx
                << "])) {\n";
            indent(out, ind + 2);
            out << "if (" << wIdx << " != " << rIdx << ") { " << vPtr << "->data[" << wIdx << "] = " << vPtr
                << "->data[" << rIdx << "]; }\n";
            indent(out, ind + 2);
            out << "++" << wIdx << ";\n";
            if (m_sema.types.needsDrop(elem)) {
                indent(out, ind + 1);
                out << "} else {\n";
                indent(out, ind + 2);
                out << dropFnName(elem) << "(&" << vPtr << "->data[" << rIdx << "]);\n";
            }
            indent(out, ind + 1);
            out << "}\n";
            indent(out, ind);
            out << "}\n";
            indent(out, ind);
            out << vPtr << "->len = " << wIdx << ";\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::VecShrinkToFit) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            indent(out, ind);
            out << cType(static_cast<TypeId>(target)) << "_shrink_to_fit(&(" << vp << "));\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::VecTryPush) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId aNode = m_ast.a[listItem(s, 1)];
            const std::string av = emitMoveOrExpr(aNode, out, ind);
            if (m_sema.nodeTypes[aNode] == kNeverType || av.empty()) {
                return {};
            }
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << "bool " << resTmp << " = " << cType(static_cast<TypeId>(target)) << "_try_push(&(" << vp << "), "
                << av << ");\n";
            return resTmp;
        }
        if (tk == TargetKind::VecResize) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId nNode = m_ast.a[listItem(s, 1)];
            const std::string nv = emitExpr(nNode, out, ind);
            if (m_sema.nodeTypes[nNode] == kNeverType || nv.empty()) {
                indent(out, ind);
                out << "(void)&(" << vp << ");\n";
                return {};
            }
            const NodeId fNode = m_ast.a[listItem(s, 2)];
            const std::string fv = emitExpr(fNode, out, ind);
            if (m_sema.nodeTypes[fNode] == kNeverType || fv.empty()) {
                indent(out, ind);
                out << "(void)&(" << vp << ");\n";
                indent(out, ind);
                out << "(void)(" << nv << ");\n";
                return {};
            }
            const TypeId vt = static_cast<TypeId>(target);
            const uint32_t plid = promotedLocalOfNode(vNode);
            indent(out, ind);
            if (plid != 0U) {
                out << cType(vt) << "_resize_stack(&(" << vp << "), " << nv << ", " << fv << ", " << localSbufName(plid)
                    << ");\n";
            } else {
                out << cType(vt) << "_resize(&(" << vp << "), " << nv << ", " << fv << ");\n";
            }
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::VecExtendFromSlice) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId sNode = m_ast.a[listItem(s, 1)];
            const TypeId st = m_sema.nodeTypes[sNode];
            const std::string sv = emitExpr(sNode, out, ind);
            if (st == kNeverType || sv.empty()) {
                indent(out, ind);
                out << "(void)&(" << vp << ");\n";
                return {};
            }
            const std::string sTmp = freshTmp();
            indent(out, ind);
            out << cType(st) << " " << sTmp << " = " << sv << ";\n";
            const TypeId vt = static_cast<TypeId>(target);
            const TypeId elem = m_sema.types.vecInfo(vt).elem;
            const uint32_t plid = promotedLocalOfNode(vNode);
            indent(out, ind);
            if (plid != 0U) {
                out << cType(vt) << "_extend_from_ptr_stack(&(" << vp << "), (const " << cType(elem) << "*)" << sTmp
                    << ".data, " << sTmp << ".len, " << localSbufName(plid) << ");\n";
            } else {
                out << cType(vt) << "_extend_from_ptr(&(" << vp << "), (const " << cType(elem) << "*)" << sTmp
                    << ".data, " << sTmp << ".len);\n";
            }
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::VecAsSlice || tk == TargetKind::VecAsMutSlice || tk == TargetKind::TempVecAsSlice
            || tk == TargetKind::TempVecAsMutSlice) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const bool isMut = (tk == TargetKind::VecAsMutSlice || tk == TargetKind::TempVecAsMutSlice);
            const TypeId vt = static_cast<TypeId>(target);
            if (m_sema.nodeTypes[vNode] == kNeverType) {
                (void)emitExpr(vNode, out, ind);
                return {};
            }
            std::string ptrExpr;
            std::string lenExpr;
            if (isPlaceExpr(vNode)) {
                const std::string vp = emitPlace(vNode, out, ind, /*isReadOnly=*/!isMut);
                if (vp.empty()) {
                    return {};
                }
                const std::string vPtr = freshTmp();
                const bool useConst = !isMut && !m_sema.types.isInteriorMut(vt);
                indent(out, ind);
                out << (useConst ? "const " : "") << cType(vt) << "* " << vPtr << " = &(" << vp << ");\n";
                ptrExpr = vPtr + "->data";
                lenExpr = vPtr + "->len";
            } else {
                const std::string vv = emitExpr(vNode, out, ind);
                if (vv.empty()) {
                    return {};
                }
                const std::string vTmp = freshTmp();
                indent(out, ind);
                out << cType(vt) << " " << vTmp << " = " << vv << ";\n";
                ptrExpr = vTmp + ".data";
                lenExpr = vTmp + ".len";
            }
            if (ty == kStrType) {
                return "(" + ptrExpr + " ? ((stria_str){ (const char*)" + ptrExpr + ", " + lenExpr
                    + " }) : ((stria_str){ \"\", 0u }))";
            }
            return "((" + cType(ty) + "){ " + ptrExpr + ", " + lenExpr + " })";
        }
        if (tk == TargetKind::StringNew) {
            return "stria_string_new()";
        }
        if (tk == TargetKind::StringWithCapacity || tk == TargetKind::StringFromStr) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << "stria_string " << tmp << " = "
                << (tk == TargetKind::StringWithCapacity ? "stria_string_with_capacity(" : "stria_string_from_str(")
                << av << ");\n";
            return tmp;
        }
        if (tk == TargetKind::StringPushStr) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sp = emitPlace(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sp.empty()) {
                return {};
            }
            const NodeId pNode = m_ast.a[listItem(s, 1)];
            const std::string pv = emitExpr(pNode, out, ind);
            if (m_sema.nodeTypes[pNode] == kNeverType || pv.empty()) {
                indent(out, ind);
                out << "(void)&(" << sp << ");\n";
                return {};
            }
            const std::string pTmp = freshTmp();
            indent(out, ind);
            out << "stria_str " << pTmp << " = " << pv << ";\n";
            const uint32_t plid = promotedLocalOfNode(sNode);
            indent(out, ind);
            if (plid != 0U) {
                out << "stria_string_push_bytes_stack(&(" << sp << "), " << pTmp << ".data, " << pTmp << ".len, "
                    << localSbufName(plid) << ");\n";
            } else {
                out << "stria_string_push_bytes(&(" << sp << "), " << pTmp << ".data, " << pTmp << ".len);\n";
            }
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::StringAsStr || tk == TargetKind::StringAsBytes) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sp = emitPlace(sNode, out, ind, /*isReadOnly=*/true);
            if (m_sema.nodeTypes[sNode] == kNeverType || sp.empty()) {
                return {};
            }
            return "stria_string_as_str(" + sp + ")";
        }
        if (tk == TargetKind::StringLen || tk == TargetKind::StringIsEmpty) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            if (m_sema.nodeTypes[sNode] == kNeverType) {
                (void)emitExpr(sNode, out, ind);
                return {};
            }
            const char* exprSuffix = (tk == TargetKind::StringLen) ? ".len" : ".len == 0u";
            if (!isPlaceExpr(sNode)) {
                const std::string sv = emitExpr(sNode, out, ind);
                if (sv.empty()) {
                    return {};
                }
                const std::string cTmp = freshTmp();
                const std::string resTmp = freshTmp();
                indent(out, ind);
                out << "stria_string " << cTmp << " = " << sv << ";\n";
                indent(out, ind);
                out << cType(ty) << " " << resTmp << " = (" << cTmp << exprSuffix << ");\n";
                emitDropCall(out, cTmp, kStringType, ind);
                return resTmp;
            }
            const std::string sp = emitPlace(sNode, out, ind, /*isReadOnly=*/true);
            if (sp.empty()) {
                return {};
            }
            return "(" + sp + exprSuffix + ")";
        }
        if (tk == TargetKind::StringClear) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sp = emitPlace(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sp.empty()) {
                return {};
            }
            indent(out, ind);
            out << "(" << sp << ").len = 0u;\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::StringCapacity) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            if (m_sema.nodeTypes[sNode] == kNeverType) {
                (void)emitExpr(sNode, out, ind);
                return {};
            }
            if (!isPlaceExpr(sNode)) {
                const std::string sv = emitExpr(sNode, out, ind);
                if (sv.empty()) {
                    return {};
                }
                const std::string cTmp = freshTmp();
                const std::string resTmp = freshTmp();
                indent(out, ind);
                out << "stria_string " << cTmp << " = " << sv << ";\n";
                indent(out, ind);
                out << "size_t " << resTmp << " = " << cTmp << ".cap;\n";
                emitDropCall(out, cTmp, kStringType, ind);
                return resTmp;
            }
            const std::string sp = emitPlace(sNode, out, ind, /*isReadOnly=*/true);
            if (sp.empty()) {
                return {};
            }
            return "(" + sp + ".cap)";
        }
        if (tk == TargetKind::StringPushChar) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sp = emitPlace(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sp.empty()) {
                return {};
            }
            const NodeId cNode = m_ast.a[listItem(s, 1)];
            const std::string cv = emitExpr(cNode, out, ind);
            if (m_sema.nodeTypes[cNode] == kNeverType || cv.empty()) {
                return {};
            }
            indent(out, ind);
            out << "stria_string_push_char(&(" << sp << "), " << cv << ");\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::StringFromUtf8) {
            const NodeId bNode = m_ast.a[listItem(s, 0)];
            const TypeId vecU8 = static_cast<TypeId>(target);
            const std::string bv = emitMoveOrExpr(bNode, out, ind);
            if (m_sema.nodeTypes[bNode] == kNeverType || bv.empty()) {
                return {};
            }
            const std::string vTmp = freshTmp();
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << cType(vecU8) << " " << vTmp << " = " << bv << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << resTmp << " = {0};\n";
            indent(out, ind);
            out << "if (stria_utf8_validate(" << vTmp << ".data, " << vTmp << ".len)) {\n";
            indent(out, ind + 1);
            out << resTmp << ".has_value = true;\n";
            indent(out, ind + 1);
            out << resTmp << ".value = (stria_string){ " << vTmp << ".data, " << vTmp << ".len, " << vTmp
                << ".cap };\n";
            indent(out, ind);
            out << "} else {\n";
            indent(out, ind + 1);
            out << "stria_free(" << vTmp << ".data, " << vTmp << ".cap, 1u);\n";
            indent(out, ind);
            out << "}\n";
            return resTmp;
        }
        if (tk == TargetKind::StringIntoBytes) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sv = emitMoveOrExpr(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sv.empty()) {
                return {};
            }
            const std::string sTmp = freshTmp();
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << "stria_string " << sTmp << " = " << sv << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << resTmp << " = { " << sTmp << ".data, " << sTmp << ".len, " << sTmp
                << ".cap };\n";
            return resTmp;
        }
        if (tk == TargetKind::StringReserve || tk == TargetKind::StringTruncate) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sp = emitPlace(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sp.empty()) {
                return {};
            }
            const NodeId nNode = m_ast.a[listItem(s, 1)];
            const std::string nv = emitExpr(nNode, out, ind);
            if (m_sema.nodeTypes[nNode] == kNeverType || nv.empty()) {
                return {};
            }
            indent(out, ind);
            if (tk == TargetKind::StringReserve) {
                out << "stria_string_reserve(&(" << sp << "), " << nv << ");\n";
            } else {
                out << "stria_utf8_truncate_raw((" << sp << ").data, &((" << sp << ").len), " << nv << ");\n";
            }
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::StringShrinkToFit) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sp = emitPlace(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sp.empty()) {
                return {};
            }
            indent(out, ind);
            out << "stria_string_shrink_to_fit(&(" << sp << "));\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::StringPop) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sp = emitPlace(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sp.empty()) {
                return {};
            }
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << resTmp << " = {0};\n";
            indent(out, ind);
            out << resTmp << ".has_value = stria_utf8_pop_raw((" << sp << ").data, &((" << sp << ").len), &" << resTmp
                << ".value);\n";
            return resTmp;
        }
        if (tk == TargetKind::BumpArenaNew) {
            const NodeId capExpr = m_ast.a[listItem(s, 0)];
            const std::string cap = emitExpr(capExpr, out, ind);
            if (m_sema.nodeTypes[capExpr] == kNeverType || cap.empty()) {
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << "stria_bump_arena " << tmp << " = stria_bump_arena_new(" << cap << ");\n";
            return tmp;
        }
        if (tk == TargetKind::BumpArenaReset) {
            const NodeId aNode = m_ast.a[listItem(s, 0)];
            const std::string ap = emitPlace(aNode, out, ind);
            if (m_sema.nodeTypes[aNode] == kNeverType || ap.empty()) {
                return {};
            }
            indent(out, ind);
            out << "(" << ap << ").len = 0u;\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::BumpArenaUsedBytes || tk == TargetKind::BumpArenaCapacity
            || tk == TargetKind::BumpArenaRemaining) {
            const NodeId aNode = m_ast.a[listItem(s, 0)];
            const TypeId at = m_sema.nodeTypes[aNode];
            if (at == kNeverType) {
                (void)emitExpr(aNode, out, ind);
                return {};
            }
            auto fmtExpr = [&](const std::string& p) -> std::string {
                if (tk == TargetKind::BumpArenaUsedBytes) {
                    return "((" + p + ").len)";
                }
                if (tk == TargetKind::BumpArenaCapacity) {
                    return "((" + p + ").cap)";
                }
                return "(((" + p + ").cap >= (" + p + ").len) ? ((" + p + ").cap - (" + p + ").len) : 0u)";
            };
            if (!isPlaceExpr(aNode) && m_sema.types.needsDrop(at)) {
                const std::string av = emitExpr(aNode, out, ind);
                if (av.empty()) {
                    return {};
                }
                const std::string cTmp = freshTmp();
                const std::string resTmp = freshTmp();
                indent(out, ind);
                out << "stria_bump_arena " << cTmp << " = " << av << ";\n";
                indent(out, ind);
                out << "size_t " << resTmp << " = " << fmtExpr(cTmp) << ";\n";
                emitDropCall(out, cTmp, at, ind);
                return resTmp;
            }
            const std::string ap = emitPlace(aNode, out, ind, /*isReadOnly=*/true);
            if (ap.empty()) {
                return {};
            }
            return fmtExpr(ap);
        }
        if (tk == TargetKind::TempVecNew) {
            return cType(static_cast<TypeId>(target)) + "_new()";
        }
        if (tk == TargetKind::TempVecWithCapacity) {
            const NodeId capExpr = m_ast.a[listItem(s, 0)];
            const std::string cap = emitExpr(capExpr, out, ind);
            if (m_sema.nodeTypes[capExpr] == kNeverType || cap.empty()) {
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = " << cType(static_cast<TypeId>(target)) << "_with_capacity("
                << m_capVarNames.at(kCapScratch) << ", " << cap << ");\n";
            return tmp;
        }
        if (tk == TargetKind::TempVecPush) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId aNode = m_ast.a[listItem(s, 1)];
            const std::string av = emitMoveOrExpr(aNode, out, ind);
            if (m_sema.nodeTypes[aNode] == kNeverType || av.empty()) {
                indent(out, ind);
                out << "(void)&(" << vp << ");\n";
                return {};
            }
            indent(out, ind);
            out << cType(static_cast<TypeId>(target)) << "_push(" << m_capVarNames.at(kCapScratch) << ", &(" << vp
                << "), " << av << ");\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::TempVecLen || tk == TargetKind::TempVecCapacity || tk == TargetKind::TempVecIsEmpty) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vv = emitExpr(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vv.empty()) {
                return {};
            }
            const char* suffix = (tk == TargetKind::TempVecLen) ? ".len"
                : (tk == TargetKind::TempVecCapacity)           ? ".cap"
                                                                : ".len == 0u";
            return "(" + vv + suffix + ")";
        }
        if (tk == TargetKind::TempVecPop) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = " << cType(static_cast<TypeId>(target)) << "_pop(&(" << vp << "));\n";
            return tmp;
        }
        if (tk == TargetKind::TempVecClear) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            indent(out, ind);
            out << cType(static_cast<TypeId>(target)) << "_clear(&(" << vp << "));\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::TempVecReserve) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId aNode = m_ast.a[listItem(s, 1)];
            const std::string av = emitExpr(aNode, out, ind);
            if (m_sema.nodeTypes[aNode] == kNeverType || av.empty()) {
                indent(out, ind);
                out << "(void)&(" << vp << ");\n";
                return {};
            }
            indent(out, ind);
            out << cType(static_cast<TypeId>(target)) << "_reserve(" << m_capVarNames.at(kCapScratch) << ", &(" << vp
                << "), " << av << ");\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::TempVecResize) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId nNode = m_ast.a[listItem(s, 1)];
            const std::string nv = emitExpr(nNode, out, ind);
            if (m_sema.nodeTypes[nNode] == kNeverType || nv.empty()) {
                indent(out, ind);
                out << "(void)&(" << vp << ");\n";
                return {};
            }
            const NodeId fNode = m_ast.a[listItem(s, 2)];
            const std::string fv = emitExpr(fNode, out, ind);
            if (m_sema.nodeTypes[fNode] == kNeverType || fv.empty()) {
                indent(out, ind);
                out << "(void)&(" << vp << ");\n";
                return {};
            }
            indent(out, ind);
            out << cType(static_cast<TypeId>(target)) << "_resize(" << m_capVarNames.at(kCapScratch) << ", &(" << vp
                << "), " << nv << ", " << fv << ");\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::TempVecExtendFromSlice) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId sNode = m_ast.a[listItem(s, 1)];
            const std::string sv = emitExpr(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sv.empty()) {
                indent(out, ind);
                out << "(void)&(" << vp << ");\n";
                return {};
            }
            const TypeId tvTy = static_cast<TypeId>(target);
            const TypeId elem = m_sema.types.tempVecInfo(tvTy).elem;
            const std::string sTmp = freshTmp();
            indent(out, ind);
            out << cType(m_sema.nodeTypes[sNode]) << " " << sTmp << " = " << sv << ";\n";
            indent(out, ind);
            out << cType(tvTy) << "_extend_from_ptr(" << m_capVarNames.at(kCapScratch) << ", &(" << vp << "), (const "
                << cType(elem) << "*)" << sTmp << ".data, " << sTmp << ".len);\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::TempVecFirst || tk == TargetKind::TempVecLast || tk == TargetKind::TempVecGet) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vv = emitExpr(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vv.empty()) {
                return {};
            }
            const std::string vTmp = freshTmp();
            indent(out, ind);
            out << cType(static_cast<TypeId>(target)) << " " << vTmp << " = " << vv << ";\n";
            std::string iv;
            if (tk == TargetKind::TempVecGet) {
                const NodeId iNode = m_ast.a[listItem(s, 1)];
                iv = emitExpr(iNode, out, ind);
                if (m_sema.nodeTypes[iNode] == kNeverType || iv.empty()) {
                    indent(out, ind);
                    out << "(void)" << vTmp << ";\n";
                    return {};
                }
            }
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << resTmp << " = {0};\n";
            if (tk == TargetKind::TempVecFirst) {
                indent(out, ind);
                out << "if (" << vTmp << ".len > 0u) { " << resTmp << ".has_value = true; " << resTmp
                    << ".value = " << vTmp << ".data[0]; }\n";
            } else if (tk == TargetKind::TempVecLast) {
                indent(out, ind);
                out << "if (" << vTmp << ".len > 0u) { " << resTmp << ".has_value = true; " << resTmp
                    << ".value = " << vTmp << ".data[" << vTmp << ".len - 1u]; }\n";
            } else {
                const std::string iTmp = freshTmp();
                indent(out, ind);
                out << "size_t " << iTmp << " = " << iv << ";\n";
                indent(out, ind);
                out << "if (" << iTmp << " < " << vTmp << ".len) { " << resTmp << ".has_value = true; " << resTmp
                    << ".value = " << vTmp << ".data[" << iTmp << "]; }\n";
            }
            return resTmp;
        }
        if (tk == TargetKind::TempVecInsert) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId iNode = m_ast.a[listItem(s, 1)];
            const std::string iv = emitExpr(iNode, out, ind);
            if (m_sema.nodeTypes[iNode] == kNeverType || iv.empty()) {
                return {};
            }
            const NodeId valNode = m_ast.a[listItem(s, 2)];
            const std::string valV = emitMoveOrExpr(valNode, out, ind);
            if (m_sema.nodeTypes[valNode] == kNeverType || valV.empty()) {
                return {};
            }
            indent(out, ind);
            out << cType(static_cast<TypeId>(target)) << "_insert(" << m_capVarNames.at(kCapScratch) << ", &(" << vp
                << "), " << iv << ", " << valV << ");\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::TempVecRemove || tk == TargetKind::TempVecSwapRemove) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId iNode = m_ast.a[listItem(s, 1)];
            const std::string iv = emitExpr(iNode, out, ind);
            if (m_sema.nodeTypes[iNode] == kNeverType || iv.empty()) {
                return {};
            }
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << resTmp << " = " << cType(static_cast<TypeId>(target))
                << (tk == TargetKind::TempVecRemove ? "_remove(&(" : "_swap_remove(&(") << vp << "), " << iv << ");\n";
            return resTmp;
        }
        if (tk == TargetKind::TempVecTruncate) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId nNode = m_ast.a[listItem(s, 1)];
            const std::string nv = emitExpr(nNode, out, ind);
            if (m_sema.nodeTypes[nNode] == kNeverType || nv.empty()) {
                return {};
            }
            indent(out, ind);
            out << cType(static_cast<TypeId>(target)) << "_truncate(&(" << vp << "), " << nv << ");\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::TempVecRetain) {
            const NodeId vNode = m_ast.a[listItem(s, 0)];
            const std::string vp = emitPlace(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vp.empty()) {
                return {};
            }
            const NodeId pNode = m_ast.a[listItem(s, 1)];
            const TypeId pTy = m_sema.nodeTypes[pNode];
            const std::string pv = emitExpr(pNode, out, ind);
            if (pTy == kNeverType || pv.empty()) {
                return {};
            }
            const TypeId tv = static_cast<TypeId>(target);
            const TypeId elem = m_sema.types.tempVecInfo(tv).elem;
            const std::string vPtr = freshTmp();
            const std::string fnTmp = freshTmp();
            const std::string rIdx = freshTmp();
            const std::string wIdx = freshTmp();
            const bool byPtr = passParamByPtr(elem, ParamMode::InBorrow);
            indent(out, ind);
            out << cType(tv) << "* " << vPtr << " = &(" << vp << ");\n";
            indent(out, ind);
            out << cType(pTy) << " " << fnTmp << " = " << pv << ";\n";
            indent(out, ind);
            out << "size_t " << wIdx << " = 0u;\n";
            indent(out, ind);
            out << "for (size_t " << rIdx << " = 0u; " << rIdx << " < " << vPtr << "->len; ++" << rIdx << ") {\n";
            indent(out, ind + 1);
            out << "if (" << fnTmp << ".call(" << fnTmp << ".env, " << (byPtr ? "&" : "") << vPtr << "->data[" << rIdx
                << "])) {\n";
            indent(out, ind + 2);
            out << "if (" << wIdx << " != " << rIdx << ") { " << vPtr << "->data[" << wIdx << "] = " << vPtr
                << "->data[" << rIdx << "]; }\n";
            indent(out, ind + 2);
            out << "++" << wIdx << ";\n";
            indent(out, ind + 1);
            out << "}\n";
            indent(out, ind);
            out << "}\n";
            indent(out, ind);
            out << vPtr << "->len = " << wIdx << ";\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::TempStrNew) {
            return "stria_temp_str_new()";
        }
        if (tk == TargetKind::TempStrFromStr) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << "stria_temp_str " << tmp << " = stria_temp_str_from_str(" << m_capVarNames.at(kCapScratch) << ", "
                << av << ");\n";
            return tmp;
        }
        if (tk == TargetKind::TempStrPushStr) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sp = emitPlace(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sp.empty()) {
                return {};
            }
            const NodeId pNode = m_ast.a[listItem(s, 1)];
            const std::string pv = emitExpr(pNode, out, ind);
            if (m_sema.nodeTypes[pNode] == kNeverType || pv.empty()) {
                indent(out, ind);
                out << "(void)&(" << sp << ");\n";
                return {};
            }
            const std::string pTmp = freshTmp();
            indent(out, ind);
            out << "stria_str " << pTmp << " = " << pv << ";\n";
            indent(out, ind);
            out << "stria_temp_str_push_bytes(" << m_capVarNames.at(kCapScratch) << ", &(" << sp << "), " << pTmp
                << ".data, " << pTmp << ".len);\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::TempStrAsStr || tk == TargetKind::TempStrAsBytes) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sv = emitExpr(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sv.empty()) {
                return {};
            }
            return "stria_temp_str_as_str(" + sv + ")";
        }
        if (tk == TargetKind::TempStrLen) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sv = emitExpr(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sv.empty()) {
                return {};
            }
            return "(" + sv + ".len)";
        }
        if (tk == TargetKind::TempStrIsEmpty || tk == TargetKind::TempStrCapacity) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sv = emitExpr(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sv.empty()) {
                return {};
            }
            return (tk == TargetKind::TempStrIsEmpty) ? ("(" + sv + ".len == 0u)") : ("(" + sv + ".cap)");
        }
        if (tk == TargetKind::TempStrClear) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sp = emitPlace(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sp.empty()) {
                return {};
            }
            indent(out, ind);
            out << "(" << sp << ").len = 0u;\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::TempStrPushChar) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sp = emitPlace(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sp.empty()) {
                return {};
            }
            const NodeId cNode = m_ast.a[listItem(s, 1)];
            const std::string cv = emitExpr(cNode, out, ind);
            if (m_sema.nodeTypes[cNode] == kNeverType || cv.empty()) {
                return {};
            }
            indent(out, ind);
            out << "stria_temp_str_push_char(" << m_capVarNames.at(kCapScratch) << ", &(" << sp << "), " << cv
                << ");\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::TempStrTruncate) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sp = emitPlace(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sp.empty()) {
                return {};
            }
            const NodeId nNode = m_ast.a[listItem(s, 1)];
            const std::string nv = emitExpr(nNode, out, ind);
            if (m_sema.nodeTypes[nNode] == kNeverType || nv.empty()) {
                return {};
            }
            indent(out, ind);
            out << "stria_utf8_truncate_raw((" << sp << ").data, &((" << sp << ").len), " << nv << ");\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::TempStrPop) {
            const NodeId sNode = m_ast.a[listItem(s, 0)];
            const std::string sp = emitPlace(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sp.empty()) {
                return {};
            }
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << resTmp << " = {0};\n";
            indent(out, ind);
            out << resTmp << ".has_value = stria_utf8_pop_raw((" << sp << ").data, &((" << sp << ").len), &" << resTmp
                << ".value);\n";
            return resTmp;
        }
        if (tk == TargetKind::FmtString || tk == TargetKind::FmtTempStr || tk == TargetKind::FmtTo) {
            const auto& fi = m_sema.fmtCalls[target];
            const bool isFmtTo = (tk == TargetKind::FmtTo);
            const uint32_t fmtArgStart = isFmtTo ? 2U : 1U;
            std::string dstData;
            std::string dstLen;
            std::string dstHoldVar;
            if (isFmtTo) {
                const NodeId dstNode = m_ast.a[listItem(s, 0)];
                const EmittedSliceView dst = emitMutSliceOrArray(dstNode, out, ind);
                if (!dst.ok) {
                    return {};
                }
                dstData = dst.dataExpr;
                dstLen = dst.lenExpr;
                dstHoldVar = dst.holdVar;
            }

            // Evaluate all format arguments left-to-right, tracking temporary drops for String args.
            std::vector<std::string> argVals;
            std::vector<std::pair<std::string, TypeId>> tempDrops;
            m_scopes.emplace_back();
            bool diverged = false;
            for (uint32_t i = 0; i < fi.argTypes.size(); ++i) {
                const NodeId argExpr = m_ast.a[listItem(s, fmtArgStart + i)];
                const TypeId at = fi.argTypes[i];
                if (at == kStringType && isPlaceExpr(argExpr)) {
                    const std::string ap = emitPlace(argExpr, out, ind, /*isReadOnly=*/true);
                    if (m_sema.nodeTypes[argExpr] == kNeverType || ap.empty()) {
                        diverged = true;
                        break;
                    }
                    const std::string aPtr = freshTmp();
                    indent(out, ind);
                    out << "const stria_string* " << aPtr << " = &(" << ap << ");\n";
                    argVals.push_back("(*" + aPtr + ")");
                } else {
                    const std::string av = emitExpr(argExpr, out, ind);
                    if (at == kNeverType || av.empty()) {
                        diverged = true;
                        break;
                    }
                    const std::string aTmp = freshTmp();
                    indent(out, ind);
                    out << cType(at) << " " << aTmp << " = " << av << ";\n";
                    if (m_sema.types.needsDrop(at)) {
                        m_scopes.back().push_back(CleanupItem::makeDropTmp(aTmp, at));
                        tempDrops.emplace_back(aTmp, at);
                    }
                    argVals.push_back(aTmp);
                }
            }
            m_scopes.pop_back();
            if (diverged) {
                if (!dstHoldVar.empty()) {
                    indent(out, ind);
                    out << "(void)" << dstHoldVar << ";\n";
                }
                for (const auto& av : argVals) {
                    indent(out, ind);
                    out << "(void)(" << av << ");\n";
                }
                return {};
            }

            std::string resVar = freshTmp();
            std::string okVar;
            std::string posVar;
            if (tk == TargetKind::FmtString) {
                indent(out, ind);
                out << "stria_string " << resVar << " = stria_string_new();\n";
            } else if (tk == TargetKind::FmtTempStr) {
                indent(out, ind);
                out << "stria_temp_str " << resVar << " = stria_temp_str_new();\n";
            } else {
                if (!dstHoldVar.empty()) {
                    indent(out, ind);
                    out << "(void)" << dstHoldVar << ";\n";
                }
                okVar = freshTmp();
                posVar = freshTmp();
                indent(out, ind);
                out << "bool " << okVar << " = true;\n";
                indent(out, ind);
                out << "size_t " << posVar << " = 0u;\n";
            }

            auto emitAppendBytes = [&](const std::string& ptrE, const std::string& lenE) {
                if (tk == TargetKind::FmtString) {
                    indent(out, ind);
                    out << "stria_string_push_bytes(&" << resVar << ", " << ptrE << ", " << lenE << ");\n";
                } else if (tk == TargetKind::FmtTempStr) {
                    indent(out, ind);
                    out << "stria_temp_str_push_bytes(" << m_capVarNames.at(kCapScratch) << ", &" << resVar << ", "
                        << ptrE << ", " << lenE << ");\n";
                } else {
                    const std::string nTmp = freshTmp();
                    indent(out, ind);
                    out << "if (" << okVar << ") { size_t " << nTmp << " = " << lenE << "; if (" << nTmp << " > ("
                        << dstLen << " - " << posVar << ")) { " << okVar << " = false; } else if (" << nTmp
                        << " > 0u) { memcpy(" << dstData << " + " << posVar << ", " << ptrE << ", " << nTmp << "); "
                        << posVar << " += " << nTmp << "; } }\n";
                }
            };

            for (const auto& seg : fi.segments) {
                if (!seg.isArg) {
                    emitAppendBytes(cStringLiteral(seg.literal), std::to_string(seg.literal.size()) + "u");
                    continue;
                }
                const TypeId at = fi.argTypes[seg.argIdx];
                const std::string& av = argVals[seg.argIdx];
                if (at == kStrType) {
                    emitAppendBytes(av + ".data", av + ".len");
                } else if (at == kStringType) {
                    emitAppendBytes(av + ".data", av + ".len");
                } else if (at == kTempStrType) {
                    emitAppendBytes(av + ".data", av + ".len");
                } else if (at == kCStrType) {
                    const std::string csTmp = freshTmp();
                    indent(out, ind);
                    out << "const char* " << csTmp << " = " << av << " ? " << av << " : \"\";\n";
                    emitAppendBytes(csTmp, "strlen(" + csTmp + ")");
                } else if (at == kBoolType) {
                    emitAppendBytes("(" + av + " ? \"true\" : \"false\")", "(" + av + " ? 4u : 5u)");
                } else if (m_sema.types.isSignedInt(at)) {
                    const std::string nb = freshTmp();
                    const std::string nl = freshTmp();
                    indent(out, ind);
                    out << "char " << nb << "[64]; size_t " << nl << " = stria_fmt_i64((int64_t)" << av << ", " << nb
                        << ", sizeof(" << nb << "));\n";
                    emitAppendBytes(nb, nl);
                } else if (m_sema.types.isUnsignedInt(at) || m_sema.types.isBitUInt(at)) {
                    const std::string nb = freshTmp();
                    const std::string nl = freshTmp();
                    indent(out, ind);
                    out << "char " << nb << "[64]; size_t " << nl << " = stria_fmt_u64((uint64_t)" << av << ", " << nb
                        << ", sizeof(" << nb << "));\n";
                    emitAppendBytes(nb, nl);
                } else if (m_sema.types.isFloat(at)) {
                    const std::string nb = freshTmp();
                    const std::string nl = freshTmp();
                    indent(out, ind);
                    out << "char " << nb << "[64]; size_t " << nl << " = stria_fmt_f64((double)" << av << ", " << nb
                        << ", sizeof(" << nb << "));\n";
                    emitAppendBytes(nb, nl);
                }
            }

            for (size_t di = tempDrops.size(); di-- > 0;) {
                emitDropCall(out, tempDrops[di].first, tempDrops[di].second, ind);
            }
            if (isFmtTo) {
                indent(out, ind);
                out << cType(ty) << " " << resVar << " = { " << okVar << ", " << okVar << " ? " << posVar
                    << " : 0u };\n";
            }
            return resVar;
        }
        if (tk == TargetKind::AtomicNew) {
            const NodeId valExpr = m_ast.a[listItem(s, 0)];
            const std::string vv = emitExpr(valExpr, out, ind);
            if (m_sema.nodeTypes[valExpr] == kNeverType || vv.empty()) {
                return {};
            }
            return cType(static_cast<TypeId>(target)) + "_new(" + vv + ")";
        }
        if (tk == TargetKind::AtomicFence) {
            const auto& op = m_sema.atomicOps[target];
            indent(out, ind);
            out << "atomic_thread_fence(" << cMemoryOrder(op.order) << ");\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::AtomicCompilerFence) {
            const auto& op = m_sema.atomicOps[target];
            indent(out, ind);
            out << "atomic_signal_fence(" << cMemoryOrder(op.order) << ");\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::AtomicSpinLoopHint) {
            indent(out, ind);
            out << "stria_spin_loop_hint();\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::AtomicLoad || tk == TargetKind::AtomicStore || tk == TargetKind::AtomicSwap
            || tk == TargetKind::AtomicFetchAdd || tk == TargetKind::AtomicFetchSub || tk == TargetKind::AtomicFetchAnd
            || tk == TargetKind::AtomicFetchOr || tk == TargetKind::AtomicFetchXor || tk == TargetKind::AtomicFetchMin
            || tk == TargetKind::AtomicFetchMax || tk == TargetKind::AtomicCompareExchange
            || tk == TargetKind::AtomicCompareExchangeWeak) {
            const auto& op = m_sema.atomicOps[target];
            const TypeId elemTy = m_sema.types.atomicInfo(op.atomicType).elem;
            const NodeId aExpr = m_ast.a[listItem(s, 0)];
            std::string aPtr;
            if (isPlaceExpr(aExpr)) {
                const std::string place = emitPlace(aExpr, out, ind);
                if (m_sema.nodeTypes[aExpr] == kNeverType || place.empty()) {
                    return {};
                }
                aPtr = freshTmp();
                indent(out, ind);
                out << cType(op.atomicType) << "* " << aPtr << " = &(" << place << ");\n";
            } else {
                const std::string av = emitExpr(aExpr, out, ind);
                if (m_sema.nodeTypes[aExpr] == kNeverType || av.empty()) {
                    return {};
                }
                const std::string hold = freshTmp();
                indent(out, ind);
                out << cType(op.atomicType) << " " << hold << " = " << av << ";\n";
                aPtr = freshTmp();
                indent(out, ind);
                out << cType(op.atomicType) << "* " << aPtr << " = &" << hold << ";\n";
            }
            if (tk == TargetKind::AtomicLoad) {
                const std::string res = freshTmp();
                indent(out, ind);
                out << cType(elemTy) << " " << res << " = atomic_load_explicit(&" << aPtr << "->v, "
                    << cMemoryOrder(op.order) << ");\n";
                return res;
            }
            if (tk == TargetKind::AtomicStore) {
                const NodeId valExpr = m_ast.a[listItem(s, 1)];
                const std::string vv = emitExpr(valExpr, out, ind);
                if (m_sema.nodeTypes[valExpr] == kNeverType || vv.empty()) {
                    indent(out, ind);
                    out << "(void)" << aPtr << ";\n";
                    return {};
                }
                indent(out, ind);
                out << "atomic_store_explicit(&" << aPtr << "->v, (" << cType(elemTy) << ")(" << vv << "), "
                    << cMemoryOrder(op.order) << ");\n";
                return "((stria_unit){0})";
            }
            if (tk == TargetKind::AtomicSwap || tk == TargetKind::AtomicFetchAdd || tk == TargetKind::AtomicFetchSub
                || tk == TargetKind::AtomicFetchAnd || tk == TargetKind::AtomicFetchOr
                || tk == TargetKind::AtomicFetchXor) {
                const NodeId valExpr = m_ast.a[listItem(s, 1)];
                const std::string vv = emitExpr(valExpr, out, ind);
                if (m_sema.nodeTypes[valExpr] == kNeverType || vv.empty()) {
                    indent(out, ind);
                    out << "(void)" << aPtr << ";\n";
                    return {};
                }
                const char* fn = "atomic_exchange_explicit";
                if (tk == TargetKind::AtomicFetchAdd) {
                    fn = "atomic_fetch_add_explicit";
                } else if (tk == TargetKind::AtomicFetchSub) {
                    fn = "atomic_fetch_sub_explicit";
                } else if (tk == TargetKind::AtomicFetchAnd) {
                    fn = "atomic_fetch_and_explicit";
                } else if (tk == TargetKind::AtomicFetchOr) {
                    fn = "atomic_fetch_or_explicit";
                } else if (tk == TargetKind::AtomicFetchXor) {
                    fn = "atomic_fetch_xor_explicit";
                }
                const std::string res = freshTmp();
                indent(out, ind);
                out << cType(elemTy) << " " << res << " = " << fn << "(&" << aPtr << "->v, (" << cType(elemTy) << ")("
                    << vv << "), " << cMemoryOrder(op.order) << ");\n";
                return res;
            }
            if (tk == TargetKind::AtomicFetchMin || tk == TargetKind::AtomicFetchMax) {
                const NodeId valExpr = m_ast.a[listItem(s, 1)];
                const std::string vv = emitExpr(valExpr, out, ind);
                if (m_sema.nodeTypes[valExpr] == kNeverType || vv.empty()) {
                    indent(out, ind);
                    out << "(void)" << aPtr << ";\n";
                    return {};
                }
                const std::string ect = cType(elemTy);
                const std::string valTmp = freshTmp();
                const std::string curTmp = freshTmp();
                const std::string nextTmp = freshTmp();
                const char* cmpOp = (tk == TargetKind::AtomicFetchMin) ? "<" : ">";
                indent(out, ind);
                out << ect << " " << valTmp << " = (" << ect << ")(" << vv << ");\n";
                indent(out, ind);
                out << ect << " " << curTmp << " = atomic_load_explicit(&" << aPtr << "->v, memory_order_relaxed);\n";
                indent(out, ind);
                out << "for (;;) {\n";
                indent(out, ind + 1);
                out << ect << " " << nextTmp << " = (" << valTmp << " " << cmpOp << " " << curTmp << ") ? " << valTmp
                    << " : " << curTmp << ";\n";
                indent(out, ind + 1);
                out << "if (atomic_compare_exchange_weak_explicit(&" << aPtr << "->v, &" << curTmp << ", " << nextTmp
                    << ", " << cMemoryOrder(op.order) << ", memory_order_relaxed)) { break; }\n";
                indent(out, ind);
                out << "}\n";
                return curTmp;
            }
            // AtomicCompareExchange / AtomicCompareExchangeWeak
            const NodeId expExpr = m_ast.a[listItem(s, 1)];
            const NodeId desExpr = m_ast.a[listItem(s, 2)];
            const std::string ev = emitExpr(expExpr, out, ind);
            if (m_sema.nodeTypes[expExpr] == kNeverType || ev.empty()) {
                indent(out, ind);
                out << "(void)" << aPtr << ";\n";
                return {};
            }
            const std::string expTmp = freshTmp();
            indent(out, ind);
            out << cType(elemTy) << " " << expTmp << " = (" << cType(elemTy) << ")(" << ev << ");\n";
            const std::string dv = emitExpr(desExpr, out, ind);
            if (m_sema.nodeTypes[desExpr] == kNeverType || dv.empty()) {
                indent(out, ind);
                out << "(void)" << aPtr << "; (void)" << expTmp << ";\n";
                return {};
            }
            const std::string okTmp = freshTmp();
            const char* casFn = (tk == TargetKind::AtomicCompareExchangeWeak)
                ? "atomic_compare_exchange_weak_explicit"
                : "atomic_compare_exchange_strong_explicit";
            indent(out, ind);
            out << "bool " << okTmp << " = " << casFn << "(&" << aPtr << "->v, &" << expTmp << ", (" << cType(elemTy)
                << ")(" << dv << "), " << cMemoryOrder(op.order) << ", " << cMemoryOrder(op.failOrder) << ");\n";
            return okTmp;
        }
        if (tk == TargetKind::WeakLockNew) {
            const NodeId valExpr = m_ast.a[listItem(s, 0)];
            const std::string vv = emitMoveOrExpr(valExpr, out, ind);
            if (m_sema.nodeTypes[valExpr] == kNeverType || vv.empty()) {
                return {};
            }
            return cType(static_cast<TypeId>(target)) + "_new(" + vv + ")";
        }
        if (tk == TargetKind::ScopeSpawn) {
            const auto& sp = m_sema.scopeSpawns[target];
            const auto& fti = m_sema.types.fnTypeInfo(sp.fnType);
            const NodeId scopeExpr = m_ast.a[listItem(s, 0)];
            const std::string scPlace = emitPlace(scopeExpr, out, ind);
            if (m_sema.nodeTypes[scopeExpr] == kNeverType || scPlace.empty()) {
                return {};
            }
            const std::string scPtr = freshTmp();
            indent(out, ind);
            out << "stria_scope* " << scPtr << " = &(" << scPlace << ");\n";

            const std::string ctxVar = freshTmp();
            indent(out, ind);
            out << "stria_spawn_ctx_" << target << "* " << ctxVar << " = (stria_spawn_ctx_" << target
                << "*)calloc(1u, sizeof(stria_spawn_ctx_" << target << "));\n";
            indent(out, ind);
            out << "if (!" << ctxVar << ") { stria_trap(\"out of memory\"); }\n";

            const bool isDirect = (sp.directLambdaId != std::numeric_limits<uint32_t>::max());
            if (isDirect) {
                const auto& lam = m_sema.lambdas[sp.directLambdaId];
                const bool hasDropMove = lambdaHasDropMove(lam);
                if (hasDropMove) {
                    indent(out, ind);
                    out << ctxVar << "->env._consumed = true;\n";
                }
                for (const auto& cap : lam.captures) {
                    const TypeId cty = m_sema.locals[cap.localId].type;
                    const std::string ref = localRef(cap.localId);
                    if (cap.mode == CaptureMode::In || cap.mode == CaptureMode::Inout) {
                        indent(out, ind);
                        out << ctxVar << "->env.c_" << cap.localId << " = &(" << ref << ");\n";
                    } else {
                        indent(out, ind);
                        out << ctxVar << "->env.c_" << cap.localId << " = " << ref << ";\n";
                        if (m_sema.types.needsDrop(cty)) {
                            indent(out, ind);
                            out << "memset(&(" << ref << "), 0, sizeof(" << ref << "));\n";
                        }
                    }
                }
                for (CapId cid : lam.capturedCaps) {
                    if (capHasHandler(cid)) {
                        indent(out, ind);
                        out << ctxVar << "->env.cap_" << cid << " = " << m_capVarNames.at(cid) << ";\n";
                    }
                }
                if (hasDropMove) {
                    indent(out, ind);
                    out << ctxVar << "->env._consumed = false;\n";
                }
            } else {
                const std::string fv = emitMoveOrExpr(sp.fnArgExpr, out, ind);
                if (m_sema.nodeTypes[sp.fnArgExpr] == kNeverType || fv.empty()) {
                    indent(out, ind);
                    out << "free(" << ctxVar << "); (void)" << scPtr << ";\n";
                    return {};
                }
                indent(out, ind);
                out << ctxVar << "->fn = " << fv << ";\n";
            }
            for (CapId cid : fti.needsCaps) {
                if (capHasHandler(cid)) {
                    indent(out, ind);
                    out << ctxVar << "->cap_" << cid << " = " << m_capVarNames.at(cid) << ";\n";
                }
            }

            const std::string nodeVar = freshTmp();
            indent(out, ind);
            out << "stria_task_node_" << sp.taskType << "* " << nodeVar << " = (stria_task_node_" << sp.taskType
                << "*)calloc(1u, sizeof(stria_task_node_" << sp.taskType << "));\n";
            indent(out, ind);
            out << "if (!" << nodeVar << ") { ";
            if (isDirect && lambdaHasDropMove(m_sema.lambdas[sp.directLambdaId])) {
                out << "stria_spawn_ctx_drop_" << target << "(" << ctxVar << "); ";
            }
            out << "free(" << ctxVar << "); stria_trap(\"out of memory\"); }\n";
            indent(out, ind);
            out << nodeVar << "->run = stria_spawn_run_" << target << ";\n";
            indent(out, ind);
            out << nodeVar << "->ctx = " << ctxVar << ";\n";
            indent(out, ind);
            if (isDirect && lambdaHasDropMove(m_sema.lambdas[sp.directLambdaId])) {
                out << nodeVar << "->ctx_drop = stria_spawn_ctx_drop_" << target << ";\n";
            } else {
                out << nodeVar << "->ctx_drop = NULL;\n";
            }
            indent(out, ind);
            out << nodeVar << "->base.run_task = stria_task_trampoline_" << sp.taskType << ";\n";
            indent(out, ind);
            out << nodeVar << "->base.cleanup = stria_task_cleanup_" << sp.taskType << ";\n";
            indent(out, ind);
            out << nodeVar << "->base.parent_cancel = " << scPtr << "->cancel;\n";
            indent(out, ind);
            out << nodeVar << "->base.parent_alloc = stria_tls_alloc_hook;\n";
            indent(out, ind);
            out << "atomic_init(&" << nodeVar << "->base.done, (uint8_t)0u);\n";
            indent(out, ind);
            out << nodeVar << "->base.joined = false;\n";
            indent(out, ind);
            out << nodeVar << "->base.next = " << scPtr << "->head;\n";
            indent(out, ind);
            out << scPtr << "->head = &" << nodeVar << "->base;\n";
            indent(out, ind);
            out << "stria_pool_submit(&" << nodeVar << "->base);\n";
            return "((" + cType(sp.taskType) + "){ " + nodeVar + " })";
        }
        if (tk == TargetKind::ScopeCancel) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string scVal = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || scVal.empty()) {
                return {};
            }
            indent(out, ind);
            out << "stria_scope_cancel((" << scVal << ").cancel);\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::ScopeCancelled) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string scVal = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || scVal.empty()) {
                return {};
            }
            return "stria_scope_is_cancelled((" + scVal + ").cancel)";
        }
        if (tk == TargetKind::TaskJoin) {
            const TypeId taskTy = static_cast<TypeId>(target);
            const auto& ti = m_sema.types.taskInfo(taskTy);
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string tv = emitMoveOrExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || tv.empty()) {
                return {};
            }
            const std::string retCty = cFnReturnType(ti.ret, ti.err);
            const std::string call = "stria_task_join_" + std::to_string(taskTy) + "(" + tv + ")";
            if (retCty == "void") {
                indent(out, ind);
                out << call << ";\n";
                return "((stria_unit){0})";
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << retCty << " " << tmp << " = " << call << ";\n";
            return tmp;
        }
        if (tk == TargetKind::ThreadSpawn) {
            const auto& sp = m_sema.threadSpawns[target];
            const auto& fti = m_sema.types.fnTypeInfo(sp.fnType);
            std::string stackVal = "(size_t)0u";
            if (sp.stackSizeExpr != kInvalidNode) {
                const std::string sv = emitExpr(sp.stackSizeExpr, out, ind);
                if (m_sema.nodeTypes[sp.stackSizeExpr] == kNeverType || sv.empty()) {
                    return {};
                }
                const std::string stackTmp = freshTmp();
                indent(out, ind);
                out << "size_t " << stackTmp << " = (size_t)(" << sv << ");\n";
                stackVal = stackTmp;
            }
            const std::string ctxVar = freshTmp();
            indent(out, ind);
            out << "stria_tspawn_ctx_" << target << "* " << ctxVar << " = (stria_tspawn_ctx_" << target
                << "*)calloc(1u, sizeof(stria_tspawn_ctx_" << target << "));\n";
            indent(out, ind);
            out << "if (!" << ctxVar << ") { stria_trap(\"out of memory\"); }\n";

            const bool isDirect = (sp.directLambdaId != std::numeric_limits<uint32_t>::max());
            if (isDirect) {
                const auto& lam = m_sema.lambdas[sp.directLambdaId];
                const bool hasDropMove = lambdaHasDropMove(lam);
                if (hasDropMove) {
                    indent(out, ind);
                    out << ctxVar << "->env._consumed = true;\n";
                }
                for (const auto& cap : lam.captures) {
                    const TypeId cty = m_sema.locals[cap.localId].type;
                    const std::string ref = localRef(cap.localId);
                    indent(out, ind);
                    out << ctxVar << "->env.c_" << cap.localId << " = " << ref << ";\n";
                    if (m_sema.types.needsDrop(cty)) {
                        indent(out, ind);
                        out << "memset(&(" << ref << "), 0, sizeof(" << ref << "));\n";
                    }
                }
                for (CapId cid : lam.capturedCaps) {
                    if (capHasHandler(cid)) {
                        indent(out, ind);
                        out << ctxVar << "->env.cap_" << cid << " = " << m_capVarNames.at(cid) << ";\n";
                    }
                }
                if (hasDropMove) {
                    indent(out, ind);
                    out << ctxVar << "->env._consumed = false;\n";
                }
            } else {
                const std::string fv = emitMoveOrExpr(sp.fnArgExpr, out, ind);
                if (m_sema.nodeTypes[sp.fnArgExpr] == kNeverType || fv.empty()) {
                    indent(out, ind);
                    out << "free(" << ctxVar << ");\n";
                    return {};
                }
                indent(out, ind);
                out << ctxVar << "->fn = " << fv << ";\n";
            }
            for (CapId cid : fti.needsCaps) {
                if (capHasHandler(cid)) {
                    indent(out, ind);
                    out << ctxVar << "->cap_" << cid << " = " << m_capVarNames.at(cid) << ";\n";
                }
            }

            const std::string nodeVar = freshTmp();
            indent(out, ind);
            out << "stria_thread_node_" << sp.handleType << "* " << nodeVar << " = (stria_thread_node_" << sp.handleType
                << "*)calloc(1u, sizeof(stria_thread_node_" << sp.handleType << "));\n";
            indent(out, ind);
            out << "if (!" << nodeVar << ") { ";
            if (isDirect && lambdaHasDropMove(m_sema.lambdas[sp.directLambdaId])) {
                out << "stria_tspawn_ctx_drop_" << target << "(" << ctxVar << "); ";
            }
            out << "free(" << ctxVar << "); stria_trap(\"out of memory\"); }\n";
            indent(out, ind);
            out << "atomic_init(&" << nodeVar << "->finished, (uint8_t)0u);\n";
            indent(out, ind);
            out << nodeVar << "->run = stria_tspawn_run_" << target << ";\n";
            indent(out, ind);
            out << nodeVar << "->ctx = " << ctxVar << ";\n";
            indent(out, ind);
            if (isDirect && lambdaHasDropMove(m_sema.lambdas[sp.directLambdaId])) {
                out << nodeVar << "->ctx_drop = stria_tspawn_ctx_drop_" << target << ";\n";
            } else {
                out << nodeVar << "->ctx_drop = NULL;\n";
            }
            indent(out, ind);
            out << "if (stria_pthread_create_with_stack(&" << nodeVar << "->thread, stria_thread_trampoline_"
                << sp.handleType << ", " << nodeVar << ", " << stackVal << ") != 0) {\n";
            indent(out, ind + 1);
            out << "if (" << nodeVar << "->ctx_drop) { " << nodeVar << "->ctx_drop(" << nodeVar << "->ctx); } free("
                << nodeVar << "->ctx); free(" << nodeVar << "); stria_trap(\"Thread.spawn thread creation failed\");\n";
            indent(out, ind);
            out << "}\n";
            return "((" + cType(sp.handleType) + "){ " + nodeVar + " })";
        }
        if (tk == TargetKind::JoinHandleJoin) {
            const TypeId handleTy = static_cast<TypeId>(target);
            const auto& jh = m_sema.types.joinHandleInfo(handleTy);
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string hv = emitMoveOrExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || hv.empty()) {
                return {};
            }
            const std::string retCty = cFnReturnType(jh.ret, jh.err);
            const std::string call = "stria_thread_join_" + std::to_string(handleTy) + "(" + hv + ")";
            if (retCty == "void") {
                indent(out, ind);
                out << call << ";\n";
                return "((stria_unit){0})";
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << retCty << " " << tmp << " = " << call << ";\n";
            return tmp;
        }
        if (tk == TargetKind::JoinHandleIsFinished) {
            const TypeId handleTy = static_cast<TypeId>(target);
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            std::string hPtr;
            if (isPlaceExpr(argExpr)) {
                const std::string place = emitPlace(argExpr, out, ind, /*isReadOnly=*/true);
                if (m_sema.nodeTypes[argExpr] == kNeverType || place.empty()) {
                    return {};
                }
                hPtr = "&(" + place + ")";
            } else {
                const std::string hv = emitExpr(argExpr, out, ind);
                if (m_sema.nodeTypes[argExpr] == kNeverType || hv.empty()) {
                    return {};
                }
                const std::string hold = freshTmp();
                indent(out, ind);
                out << cType(handleTy) << " " << hold << " = " << hv << ";\n";
                m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, handleTy));
                hPtr = "&" + hold;
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << "bool " << tmp << " = stria_thread_is_finished_" << handleTy << "(" << hPtr << ");\n";
            return tmp;
        }
        if (tk == TargetKind::ArcBoxNew) {
            const TypeId arcTy = static_cast<TypeId>(target);
            const TypeId inner = m_sema.types.arcBoxInfo(arcTy).inner;
            const NodeId valExpr = m_ast.a[listItem(s, 0)];
            const std::string vv = emitMoveOrExpr(valExpr, out, ind);
            if (m_sema.nodeTypes[valExpr] == kNeverType || vv.empty()) {
                return {};
            }
            const std::string hold = freshTmp();
            indent(out, ind);
            out << cType(inner) << " " << hold << " = " << vv << ";\n";
            return cType(arcTy) + "_new(&" + hold + ")";
        }
        if (tk == TargetKind::WeakBoxNew) {
            const TypeId weakTy = static_cast<TypeId>(target);
            return "((" + cType(weakTy) + "){ NULL })";
        }
        if (tk == TargetKind::ArcBoxClone || tk == TargetKind::ArcBoxDowngrade || tk == TargetKind::ArcBoxStrongCount
            || tk == TargetKind::ArcBoxWeakCount || tk == TargetKind::WeakBoxClone || tk == TargetKind::WeakBoxUpgrade
            || tk == TargetKind::WeakBoxStrongCount || tk == TargetKind::WeakBoxWeakCount) {
            const TypeId boxTy = static_cast<TypeId>(target);
            const NodeId aExpr = m_ast.a[listItem(s, 0)];
            std::string bPtr;
            if (isPlaceExpr(aExpr)) {
                const std::string place = emitPlace(aExpr, out, ind, /*isReadOnly=*/true);
                if (m_sema.nodeTypes[aExpr] == kNeverType || place.empty()) {
                    return {};
                }
                bPtr = "&(" + place + ")";
            } else {
                const std::string bv = emitExpr(aExpr, out, ind);
                if (m_sema.nodeTypes[aExpr] == kNeverType || bv.empty()) {
                    return {};
                }
                const std::string hold = freshTmp();
                indent(out, ind);
                out << cType(boxTy) << " " << hold << " = " << bv << ";\n";
                m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, boxTy));
                bPtr = "&" + hold;
            }
            const char* suffix = "_clone";
            if (tk == TargetKind::ArcBoxDowngrade) {
                suffix = "_downgrade";
            } else if (tk == TargetKind::ArcBoxStrongCount || tk == TargetKind::WeakBoxStrongCount) {
                suffix = "_strong_count";
            } else if (tk == TargetKind::ArcBoxWeakCount || tk == TargetKind::WeakBoxWeakCount) {
                suffix = "_weak_count";
            } else if (tk == TargetKind::WeakBoxUpgrade) {
                suffix = "_upgrade";
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = " << cType(boxTy) << suffix << "(" << bPtr << ");\n";
            return tmp;
        }
        if (tk == TargetKind::ArcBoxTryUnwrap) {
            const TypeId arcTy = static_cast<TypeId>(target);
            const NodeId aExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitMoveOrExpr(aExpr, out, ind);
            if (m_sema.nodeTypes[aExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << tmp << " = " << cType(arcTy) << "_try_unwrap(" << av << ");\n";
            return tmp;
        }
        if (tk == TargetKind::ArcBoxPtrEq || tk == TargetKind::WeakBoxPtrEq) {
            const TypeId boxTy = static_cast<TypeId>(target);
            const NodeId e0 = m_ast.a[listItem(s, 0)];
            const NodeId e1 = m_ast.a[listItem(s, 1)];
            auto emitBoxCbExpr = [&](NodeId e) -> std::string {
                if (isPlaceExpr(e)) {
                    const std::string place = emitPlace(e, out, ind, /*isReadOnly=*/true);
                    if (m_sema.nodeTypes[e] == kNeverType || place.empty()) {
                        return {};
                    }
                    return "(" + place + ").cb";
                }
                const std::string bv = emitExpr(e, out, ind);
                if (m_sema.nodeTypes[e] == kNeverType || bv.empty()) {
                    return {};
                }
                const std::string hold = freshTmp();
                indent(out, ind);
                out << cType(boxTy) << " " << hold << " = " << bv << ";\n";
                m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, boxTy));
                return hold + ".cb";
            };
            const std::string p0 = emitBoxCbExpr(e0);
            if (p0.empty()) {
                return {};
            }
            const std::string p1 = emitBoxCbExpr(e1);
            if (p1.empty()) {
                return {};
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << "bool " << tmp << " = ((" << p0 << ") == (" << p1 << "));\n";
            return tmp;
        }
        if (tk == TargetKind::ArcBoxWithRef || tk == TargetKind::ArcBoxWithMut) {
            const auto& info = m_sema.arcBoxWiths[target];
            const TypeId arcTy = info.arcBoxType;
            const TypeId inner = m_sema.types.arcBoxInfo(arcTy).inner;
            const auto& fti = m_sema.types.fnTypeInfo(info.fnType);
            const NodeId aExpr = m_ast.a[listItem(s, 0)];
            const NodeId fnExpr = m_ast.a[listItem(s, 1)];
            std::string aPtr;
            if (isPlaceExpr(aExpr)) {
                const std::string place = emitPlace(aExpr, out, ind, /*isReadOnly=*/!info.isMut);
                if (m_sema.nodeTypes[aExpr] == kNeverType || place.empty()) {
                    return {};
                }
                aPtr = freshTmp();
                indent(out, ind);
                out << (info.isMut ? "" : "const ") << cType(arcTy) << "* " << aPtr << " = &(" << place << ");\n";
            } else {
                const std::string av = emitExpr(aExpr, out, ind);
                if (m_sema.nodeTypes[aExpr] == kNeverType || av.empty()) {
                    return {};
                }
                const std::string hold = freshTmp();
                indent(out, ind);
                out << cType(arcTy) << " " << hold << " = " << av << ";\n";
                m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, arcTy));
                aPtr = freshTmp();
                indent(out, ind);
                out << (info.isMut ? "" : "const ") << cType(arcTy) << "* " << aPtr << " = &" << hold << ";\n";
            }
            const std::string fv = emitMoveOrExpr(fnExpr, out, ind);
            if (m_sema.nodeTypes[fnExpr] == kNeverType || fv.empty()) {
                indent(out, ind);
                out << "(void)" << aPtr << ";\n";
                return {};
            }
            const std::string fnTmp = freshTmp();
            indent(out, ind);
            out << cType(info.fnType) << " " << fnTmp << " = " << fv << ";\n";
            const ParamMode pm =
                fti.paramModes.empty() ? (info.isMut ? ParamMode::Inout : ParamMode::InBorrow) : fti.paramModes[0];
            const bool byPtr = passParamByPtr(inner, pm);
            std::string callExpr =
                fnTmp + ".call(" + fnTmp + ".env, " + (byPtr ? ("&" + aPtr + "->cb->val") : (aPtr + "->cb->val"));
            for (CapId cid : fti.needsCaps) {
                if (capHasHandler(cid)) {
                    callExpr += ", " + m_capVarNames.at(cid);
                }
            }
            callExpr += ")";
            if (!info.isMut) {
                indent(out, ind);
                out << "if (STRIA_UNLIKELY(!" << aPtr << "->cb)) { stria_trap(\"ArcBox is empty\"); }\n";
                const std::string retCty = cFnReturnType(fti.retType, fti.errorType);
                if (retCty == "void") {
                    indent(out, ind);
                    out << callExpr << ";\n";
                    return "((stria_unit){0})";
                }
                const std::string resTmp = freshTmp();
                indent(out, ind);
                out << retCty << " " << resTmp << " = " << callExpr << ";\n";
                return resTmp;
            }
            // ArcBox.with_mut
            const std::string wkTmp = freshTmp();
            const bool isFallible = (fti.errorType != kErrorType);
            const std::string optCty = cType(info.optionRetType);
            const std::string outCty = isFallible ? resultCType(info.optionRetType, fti.errorType) : optCty;
            const std::string outTmp = freshTmp();
            indent(out, ind);
            out << outCty << " " << outTmp << ";\n";
            indent(out, ind);
            out << "memset(&" << outTmp << ", 0, sizeof(" << outTmp << "));\n";
            indent(out, ind);
            out << "if (" << aPtr << "->cb) {\n";
            indent(out, ind + 1);
            out << "size_t " << wkTmp << " = 1u;\n";
            indent(out, ind + 1);
            out << "if (atomic_compare_exchange_strong_explicit(&" << aPtr << "->cb->weak, &" << wkTmp
                << ", SIZE_MAX, memory_order_acquire, memory_order_relaxed)) {\n";
            indent(out, ind + 2);
            out << "if (atomic_load_explicit(&" << aPtr << "->cb->strong, memory_order_acquire) == 1u) {\n";
            if (isFallible) {
                const std::string cbRes = freshTmp();
                indent(out, ind + 3);
                out << resultCType(fti.retType, fti.errorType) << " " << cbRes << " = " << callExpr << ";\n";
                indent(out, ind + 3);
                out << "atomic_store_explicit(&" << aPtr << "->cb->weak, (size_t)1u, memory_order_release);\n";
                indent(out, ind + 3);
                out << "if (" << cbRes << ".is_err) {\n";
                indent(out, ind + 4);
                out << outTmp << ".is_err = true; " << outTmp << ".u.err = " << cbRes << ".u.err;\n";
                indent(out, ind + 3);
                out << "} else {\n";
                indent(out, ind + 4);
                out << outTmp << ".u.ok.has_value = true; " << outTmp << ".u.ok.value = " << cbRes << ".u.ok;\n";
                indent(out, ind + 3);
                out << "}\n";
            } else {
                const std::string cbRetCty = cFnReturnType(fti.retType, kErrorType);
                if (cbRetCty == "void") {
                    indent(out, ind + 3);
                    out << callExpr << ";\n";
                    indent(out, ind + 3);
                    out << "atomic_store_explicit(&" << aPtr << "->cb->weak, (size_t)1u, memory_order_release);\n";
                    indent(out, ind + 3);
                    out << outTmp << ".has_value = true;\n";
                } else {
                    const std::string cbRes = freshTmp();
                    indent(out, ind + 3);
                    out << cbRetCty << " " << cbRes << " = " << callExpr << ";\n";
                    indent(out, ind + 3);
                    out << "atomic_store_explicit(&" << aPtr << "->cb->weak, (size_t)1u, memory_order_release);\n";
                    indent(out, ind + 3);
                    out << outTmp << ".has_value = true; " << outTmp << ".value = " << cbRes << ";\n";
                }
            }
            indent(out, ind + 2);
            out << "} else {\n";
            indent(out, ind + 3);
            out << "atomic_store_explicit(&" << aPtr << "->cb->weak, (size_t)1u, memory_order_release);\n";
            indent(out, ind + 2);
            out << "}\n";
            indent(out, ind + 1);
            out << "}\n";
            indent(out, ind);
            out << "}\n";
            return outTmp;
        }
        if (tk == TargetKind::TableEach || tk == TargetKind::TableParEach) {
            const auto& te = m_sema.tableEaches[target];
            const auto& ti = m_sema.types.tableInfo(te.tableType);
            const auto& fti = m_sema.types.fnTypeInfo(te.fnType);
            const std::string tblPlace = emitPlace(te.tableExpr, out, ind, /*isReadOnly=*/!te.anyMutCol);
            if (m_sema.nodeTypes[te.tableExpr] == kNeverType || tblPlace.empty()) {
                return {};
            }
            const std::string tblPtr = freshTmp();
            indent(out, ind);
            out << (te.anyMutCol ? "" : "const ") << cType(te.tableType) << "* " << tblPtr << " = &(" << tblPlace
                << ");\n";
            const std::string fv = emitExpr(te.lambdaExpr, out, ind);
            if (m_sema.nodeTypes[te.lambdaExpr] == kNeverType || fv.empty()) {
                indent(out, ind);
                out << "(void)" << tblPtr << ";\n";
                return {};
            }
            const std::string fnTmp = freshTmp();
            indent(out, ind);
            out << cType(te.fnType) << " " << fnTmp << " = " << fv << ";\n";
            if (!te.isPar) {
                const std::string iv = freshTmp();
                indent(out, ind);
                out << "for (size_t " << iv << " = 0; " << iv << " < " << tblPtr << "->len; ++" << iv << ") {\n";
                indent(out, ind + 1);
                out << "if (!" << tblPtr << "->_alive || !" << tblPtr << "->_alive[" << iv << "]) continue;\n";
                indent(out, ind + 1);
                out << fnTmp << ".call(" << fnTmp << ".env, " << iv;
                for (const auto& col : te.cols) {
                    const auto& cinfo = ti.cols[col.colIndex];
                    const std::string cname = "c_" + std::string(m_strings.view(cinfo.name));
                    if (col.isInout || m_sema.types.isInteriorMut(cinfo.type)) {
                        out << ", &" << tblPtr << "->" << cname << "[" << iv << "]";
                    } else {
                        out << ", " << tblPtr << "->" << cname << "[" << iv << "]";
                    }
                }
                for (CapId cid : fti.needsCaps) {
                    if (capHasHandler(cid)) {
                        out << ", " << m_capVarNames.at(cid);
                    }
                }
                out << ");\n";
                indent(out, ind);
                out << "}\n";
            } else {
                const std::string nVar = freshTmp();
                const std::string chVar = freshTmp();
                indent(out, ind);
                out << "{\n";
                indent(out, ind + 1);
                out << "size_t " << nVar << " = " << tblPtr << "->len;\n";
                indent(out, ind + 1);
                out << "if (" << nVar << " > 0u) {\n";
                indent(out, ind + 2);
                out << "stria_pareach_chunk_" << target << " " << chVar << ";\n";
                indent(out, ind + 2);
                out << chVar << ".fn = " << fnTmp << ";\n";
                indent(out, ind + 2);
                out << chVar << ".tbl = " << tblPtr << ";\n";
                for (CapId cid : fti.needsCaps) {
                    if (capHasHandler(cid)) {
                        indent(out, ind + 2);
                        out << chVar << ".cap_" << cid << " = " << m_capVarNames.at(cid) << ";\n";
                    }
                }
                indent(out, ind + 2);
                out << "stria_pool_par_for(stria_pareach_worker_" << target << ", &" << chVar << ", " << nVar
                    << ", 2u);\n";
                indent(out, ind + 1);
                out << "}\n";
                indent(out, ind);
                out << "}\n";
            }
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::SysSyscall) {
            std::vector<std::string> vals;
            vals.reserve(c);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId argExpr = m_ast.a[listItem(s, i)];
                const std::string av = emitExpr(argExpr, out, ind);
                if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                    return {};
                }
                vals.push_back(av);
            }
            std::string call = "stria_sys_syscall" + std::to_string(target) + "(";
            for (size_t i = 0; i < vals.size(); ++i) {
                if (i > 0) {
                    call += ", ";
                }
                call += "(int64_t)(" + vals[i] + ")";
            }
            call += ")";
            return call;
        }
        if (tk == TargetKind::SysSlicePtr || tk == TargetKind::SysMutSlicePtr) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return "((int64_t)(uintptr_t)((" + av + ").data))";
        }
        if (tk == TargetKind::SysCStrPtr) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return "((int64_t)(uintptr_t)(" + av + "))";
        }
        if (tk == TargetKind::SysAtomicLoadU32Acq) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return "stria_sys_atomic_load_u32_acq((uint64_t)(" + av + "))";
        }
        if (tk == TargetKind::SysAtomicStoreU32Rel) {
            const NodeId arg0Expr = m_ast.a[listItem(s, 0)];
            const NodeId arg1Expr = m_ast.a[listItem(s, 1)];
            const std::string av0 = emitExpr(arg0Expr, out, ind);
            if (m_sema.nodeTypes[arg0Expr] == kNeverType || av0.empty()) {
                return {};
            }
            const std::string addrTmp = freshTmp();
            indent(out, ind);
            out << "uint64_t " << addrTmp << " = (uint64_t)(" << av0 << ");\n";
            const std::string av1 = emitExpr(arg1Expr, out, ind);
            if (m_sema.nodeTypes[arg1Expr] == kNeverType || av1.empty()) {
                indent(out, ind);
                out << "(void)" << addrTmp << ";\n";
                return {};
            }
            indent(out, ind);
            out << "stria_sys_atomic_store_u32_rel(" << addrTmp << ", (uint32_t)(" << av1 << "));\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::SysAtomicU32Addr) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string place = emitPlace(argExpr, out, ind, /*isReadOnly=*/false);
            if (m_sema.nodeTypes[argExpr] == kNeverType || place.empty()) {
                return {};
            }
            return "((uint64_t)(uintptr_t)(&(" + place + ").v))";
        }
        if (tk == TargetKind::SysAtomicFetchAddU32SeqCst) {
            const NodeId arg0Expr = m_ast.a[listItem(s, 0)];
            const NodeId arg1Expr = m_ast.a[listItem(s, 1)];
            const std::string av0 = emitExpr(arg0Expr, out, ind);
            if (m_sema.nodeTypes[arg0Expr] == kNeverType || av0.empty()) {
                return {};
            }
            const std::string addrTmp = freshTmp();
            indent(out, ind);
            out << "uint64_t " << addrTmp << " = (uint64_t)(" << av0 << ");\n";
            const std::string av1 = emitExpr(arg1Expr, out, ind);
            if (m_sema.nodeTypes[arg1Expr] == kNeverType || av1.empty()) {
                indent(out, ind);
                out << "(void)" << addrTmp << ";\n";
                return {};
            }
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << "uint32_t " << resTmp << " = stria_sys_atomic_fetch_add_u32_seq_cst(" << addrTmp << ", (uint32_t)("
                << av1 << "));\n";
            return resTmp;
        }
        if (tk == TargetKind::SysRawCopyFrom) {
            const NodeId arg0Expr = m_ast.a[listItem(s, 0)];
            const NodeId arg1Expr = m_ast.a[listItem(s, 1)];
            const NodeId arg2Expr = m_ast.a[listItem(s, 2)];
            const std::string av0 = emitExpr(arg0Expr, out, ind);
            if (m_sema.nodeTypes[arg0Expr] == kNeverType || av0.empty()) {
                return {};
            }
            const std::string dstTmp = freshTmp();
            indent(out, ind);
            out << cType(m_sema.nodeTypes[arg0Expr]) << " " << dstTmp << " = " << av0 << ";\n";
            const std::string av1 = emitExpr(arg1Expr, out, ind);
            if (m_sema.nodeTypes[arg1Expr] == kNeverType || av1.empty()) {
                indent(out, ind);
                out << "(void)" << dstTmp << ";\n";
                return {};
            }
            const std::string srcTmp = freshTmp();
            indent(out, ind);
            out << "uint64_t " << srcTmp << " = (uint64_t)(" << av1 << ");\n";
            const std::string av2 = emitExpr(arg2Expr, out, ind);
            if (m_sema.nodeTypes[arg2Expr] == kNeverType || av2.empty()) {
                indent(out, ind);
                out << "(void)" << dstTmp << "; (void)" << srcTmp << ";\n";
                return {};
            }
            return "stria_sys_raw_copy_from(" + dstTmp + ".data, " + dstTmp + ".len, " + srcTmp + ", (size_t)(" + av2
                + "))";
        }
        if (tk == TargetKind::SysRawCopyTo) {
            const NodeId arg0Expr = m_ast.a[listItem(s, 0)];
            const NodeId arg1Expr = m_ast.a[listItem(s, 1)];
            const NodeId arg2Expr = m_ast.a[listItem(s, 2)];
            const std::string av0 = emitExpr(arg0Expr, out, ind);
            if (m_sema.nodeTypes[arg0Expr] == kNeverType || av0.empty()) {
                return {};
            }
            const std::string dstTmp = freshTmp();
            indent(out, ind);
            out << "uint64_t " << dstTmp << " = (uint64_t)(" << av0 << ");\n";
            const std::string av1 = emitExpr(arg1Expr, out, ind);
            if (m_sema.nodeTypes[arg1Expr] == kNeverType || av1.empty()) {
                indent(out, ind);
                out << "(void)" << dstTmp << ";\n";
                return {};
            }
            const std::string srcTmp = freshTmp();
            indent(out, ind);
            out << cType(m_sema.nodeTypes[arg1Expr]) << " " << srcTmp << " = " << av1 << ";\n";
            const std::string av2 = emitExpr(arg2Expr, out, ind);
            if (m_sema.nodeTypes[arg2Expr] == kNeverType || av2.empty()) {
                indent(out, ind);
                out << "(void)" << dstTmp << "; (void)" << srcTmp << ";\n";
                return {};
            }
            return "stria_sys_raw_copy_to(" + dstTmp + ", " + srcTmp + ".data, " + srcTmp + ".len, (size_t)(" + av2
                + "))";
        }
        if (tk == TargetKind::SysSignalFlagInstall || tk == TargetKind::SysSignalFlagCheck
            || tk == TargetKind::SysSignalFlagTake || tk == TargetKind::SysSignalFlagRestore) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            const char* fn = (tk == TargetKind::SysSignalFlagInstall) ? "stria_sys_signal_flag_install"
                : (tk == TargetKind::SysSignalFlagCheck)              ? "stria_sys_signal_flag_check"
                : (tk == TargetKind::SysSignalFlagTake)               ? "stria_sys_signal_flag_take"
                                                                      : "stria_sys_signal_flag_restore";
            return std::string(fn) + "((int32_t)(" + av + "))";
        }
        if (tk == TargetKind::SysOsEntropy) {
            const NodeId arg0Expr = m_ast.a[listItem(s, 0)];
            const std::string av0 = emitExpr(arg0Expr, out, ind);
            if (m_sema.nodeTypes[arg0Expr] == kNeverType || av0.empty()) {
                return {};
            }
            const std::string dstTmp = freshTmp();
            indent(out, ind);
            out << cType(m_sema.nodeTypes[arg0Expr]) << " " << dstTmp << " = " << av0 << ";\n";
            return "stria_sys_os_entropy((uint8_t*)(" + dstTmp + ".data), " + dstTmp + ".len)";
        }
        if (tk == TargetKind::SysCaptureBacktrace) {
            const NodeId arg0Expr = m_ast.a[listItem(s, 0)];
            const std::string av0 = emitExpr(arg0Expr, out, ind);
            if (m_sema.nodeTypes[arg0Expr] == kNeverType || av0.empty()) {
                return {};
            }
            const std::string dstTmp = freshTmp();
            indent(out, ind);
            out << cType(m_sema.nodeTypes[arg0Expr]) << " " << dstTmp << " = " << av0 << ";\n";
            return "stria_rt_capture_backtrace((uint64_t*)(" + dstTmp + ".data), " + dstTmp + ".len)";
        }
        if (tk == TargetKind::CPtrNull) {
            return "((" + cType(static_cast<TypeId>(target)) + ")NULL)";
        }
        if (tk == TargetKind::CPtrFromAddr) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return "((" + cType(static_cast<TypeId>(target)) + ")(uintptr_t)(" + av + "))";
        }
        if (tk == TargetKind::CPtrIsNull) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return "((" + av + ") == NULL)";
        }
        if (tk == TargetKind::CPtrToAddr) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return "((uint64_t)(uintptr_t)(" + av + "))";
        }
        if (tk == TargetKind::CPtrAsCStr) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return "((stria_cstr)(" + av + "))";
        }
        if (tk == TargetKind::CPtrOffset || tk == TargetKind::CPtrAdd || tk == TargetKind::CPtrSub) {
            const NodeId pExpr = m_ast.a[listItem(s, 0)];
            const NodeId dExpr = m_ast.a[listItem(s, 1)];
            const std::string pv = emitExpr(pExpr, out, ind);
            if (m_sema.nodeTypes[pExpr] == kNeverType || pv.empty()) {
                return {};
            }
            const std::string dv = emitExpr(dExpr, out, ind);
            if (m_sema.nodeTypes[dExpr] == kNeverType || dv.empty()) {
                return {};
            }
            const std::string pTmp = freshTmp();
            const std::string dTmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << pTmp << " = " << pv << ";\n";
            const bool isUnitPointee =
                (m_sema.types.kindOf(ty) == TypeKind::CPtr && m_sema.types.cPtrInfo(ty).pointee == kUnitType);
            if (isUnitPointee) {
                indent(out, ind);
                out << "(void)(" << dv << ");\n";
                return pTmp;
            }
            indent(out, ind);
            if (tk == TargetKind::CPtrOffset) {
                out << "ptrdiff_t " << dTmp << " = (ptrdiff_t)(" << dv << ");\n";
                return "(" + dTmp + " == 0 ? " + pTmp + " : (" + pTmp + " + " + dTmp + "))";
            }
            out << "size_t " << dTmp << " = (size_t)(" << dv << ");\n";
            if (tk == TargetKind::CPtrSub) {
                return "(" + dTmp + " == 0u ? " + pTmp + " : (" + pTmp + " - " + dTmp + "))";
            }
            return "(" + dTmp + " == 0u ? " + pTmp + " : (" + pTmp + " + " + dTmp + "))";
        }
        if (tk == TargetKind::CPtrCast) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return "((" + cType(static_cast<TypeId>(target)) + ")(uintptr_t)(" + av + "))";
        }
        if (tk == TargetKind::CPtrRead) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string pTmp = freshTmp();
            const std::string rTmp = freshTmp();
            indent(out, ind);
            out << "const void* " << pTmp << " = (const void*)(" << av << ");\n";
            indent(out, ind);
            out << "if (STRIA_UNLIKELY(" << pTmp << " == NULL)) { stria_trap(\"CPtr.read: null pointer\"); }\n";
            indent(out, ind);
            out << cType(ty) << " " << rTmp << ";\n";
            indent(out, ind);
            out << "memcpy(&" << rTmp << ", " << pTmp << ", sizeof(" << rTmp << "));\n";
            return rTmp;
        }
        if (tk == TargetKind::CPtrWrite) {
            const NodeId pExpr = m_ast.a[listItem(s, 0)];
            const NodeId vExpr = m_ast.a[listItem(s, 1)];
            const std::string pv = emitExpr(pExpr, out, ind);
            if (m_sema.nodeTypes[pExpr] == kNeverType || pv.empty()) {
                return {};
            }
            const std::string pTmp = freshTmp();
            indent(out, ind);
            out << "void* " << pTmp << " = (void*)(" << pv << ");\n";
            const std::string vv = emitExpr(vExpr, out, ind);
            if (m_sema.nodeTypes[vExpr] == kNeverType || vv.empty()) {
                indent(out, ind);
                out << "(void)" << pTmp << ";\n";
                return {};
            }
            const std::string vTmp = freshTmp();
            indent(out, ind);
            out << cType(static_cast<TypeId>(target)) << " " << vTmp << " = " << vv << ";\n";
            indent(out, ind);
            out << "if (STRIA_UNLIKELY(" << pTmp << " == NULL)) { stria_trap(\"CPtr.write: null pointer\"); }\n";
            indent(out, ind);
            out << "memcpy(" << pTmp << ", &" << vTmp << ", sizeof(" << vTmp << "));\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::CFnNull) {
            return "((" + cType(static_cast<TypeId>(target)) + ")0)";
        }
        if (tk == TargetKind::CFnIsNull) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return "((" + av + ") == NULL)";
        }
        if (tk == TargetKind::CFnAddr) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string fTmp = freshTmp();
            const std::string uTmp = freshTmp();
            indent(out, ind);
            out << cType(m_sema.nodeTypes[argExpr]) << " " << fTmp << " = " << av << ";\n";
            indent(out, ind);
            out << "uintptr_t " << uTmp << " = 0u;\n";
            indent(out, ind);
            out << "memcpy(&" << uTmp << ", &" << fTmp << ", sizeof(" << fTmp << ") < sizeof(" << uTmp << ") ? sizeof("
                << fTmp << ") : sizeof(" << uTmp << "));\n";
            return "((uint64_t)" + uTmp + ")";
        }
        if (tk == TargetKind::CFnToPtr) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string fTmp = freshTmp();
            const std::string uTmp = freshTmp();
            indent(out, ind);
            out << cType(m_sema.nodeTypes[argExpr]) << " " << fTmp << " = " << av << ";\n";
            indent(out, ind);
            out << "uintptr_t " << uTmp << " = 0u;\n";
            indent(out, ind);
            out << "memcpy(&" << uTmp << ", &" << fTmp << ", sizeof(" << fTmp << ") < sizeof(" << uTmp << ") ? sizeof("
                << fTmp << ") : sizeof(" << uTmp << "));\n";
            return "((void*)" + uTmp + ")";
        }
        if (tk == TargetKind::CFnFromPtr || tk == TargetKind::CFnFromAddr) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string uTmp = freshTmp();
            const std::string rTmp = freshTmp();
            const std::string dstCty = cType(static_cast<TypeId>(target));
            indent(out, ind);
            out << "uintptr_t " << uTmp << " = (uintptr_t)(" << av << ");\n";
            indent(out, ind);
            out << dstCty << " " << rTmp << " = (" << dstCty << ")0;\n";
            indent(out, ind);
            out << "memcpy(&" << rTmp << ", &" << uTmp << ", sizeof(" << rTmp << ") < sizeof(" << uTmp << ") ? sizeof("
                << rTmp << ") : sizeof(" << uTmp << "));\n";
            return rTmp;
        }
        if (tk == TargetKind::CFnFromFn) {
            return "(&stria_cfn_cb_" + std::to_string(target) + ")";
        }
        if (tk == TargetKind::CFnCall) {
            const TypeId cfnTy = static_cast<TypeId>(target);
            const auto& fti = m_sema.types.fnTypeInfo(m_sema.types.cFnInfo(cfnTy).fnType);
            const std::string fv = emitExpr(m_ast.c[id], out, ind);
            if (m_sema.nodeTypes[m_ast.c[id]] == kNeverType || fv.empty()) {
                return {};
            }
            const std::string fTmp = freshTmp();
            indent(out, ind);
            out << cType(cfnTy) << " " << fTmp << " = " << fv << ";\n";
            std::vector<std::string> argTmps;
            argTmps.reserve(c);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId ae = m_ast.a[listItem(s, i)];
                const std::string av = emitExpr(ae, out, ind);
                if (m_sema.nodeTypes[ae] == kNeverType || av.empty()) {
                    indent(out, ind);
                    out << "(void)" << fTmp << ";\n";
                    for (const auto& prev : argTmps) {
                        indent(out, ind);
                        out << "(void)" << prev << ";\n";
                    }
                    return {};
                }
                const std::string aTmp = freshTmp();
                const TypeId pty = (i < fti.paramTypes.size()) ? fti.paramTypes[i] : m_sema.nodeTypes[ae];
                indent(out, ind);
                out << cType(pty) << " " << aTmp << " = " << av << ";\n";
                argTmps.push_back(aTmp);
            }
            indent(out, ind);
            out << "if (STRIA_UNLIKELY(" << fTmp << " == NULL)) { stria_trap(\"null CFn call\"); }\n";
            const std::string retCty = cFnReturnType(fti.retType);
            if (retCty == "void") {
                indent(out, ind);
                out << fTmp << "(";
                for (size_t i = 0; i < argTmps.size(); ++i) {
                    if (i > 0) {
                        out << ", ";
                    }
                    out << argTmps[i];
                }
                out << ");\n";
                return "((stria_unit){0})";
            }
            const std::string rTmp = freshTmp();
            indent(out, ind);
            out << retCty << " " << rTmp << " = " << fTmp << "(";
            for (size_t i = 0; i < argTmps.size(); ++i) {
                if (i > 0) {
                    out << ", ";
                }
                out << argTmps[i];
            }
            out << ");\n";
            return rTmp;
        }
        if (tk == TargetKind::CStrLen) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string cTmp = freshTmp();
            indent(out, ind);
            out << "stria_cstr " << cTmp << " = " << av << ";\n";
            return "(" + cTmp + " ? strlen(" + cTmp + ") : 0u)";
        }
        if (tk == TargetKind::CStrAsBytes || tk == TargetKind::CStrAsBytesWithNul) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string cTmp = freshTmp();
            const std::string sTmp = freshTmp();
            indent(out, ind);
            out << "stria_cstr " << cTmp << " = " << av << ";\n";
            indent(out, ind);
            if (tk == TargetKind::CStrAsBytesWithNul) {
                out << "stria_str " << sTmp << " = " << cTmp << " ? ((stria_str){ " << cTmp << ", strlen(" << cTmp
                    << ") + 1u }) : ((stria_str){ NULL, 0u });\n";
            } else {
                out << "stria_str " << sTmp << " = " << cTmp << " ? ((stria_str){ " << cTmp << ", strlen(" << cTmp
                    << ") }) : ((stria_str){ NULL, 0u });\n";
            }
            return sTmp;
        }
        if (tk == TargetKind::CStrToStr) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            const std::string cTmp = freshTmp();
            const std::string lTmp = freshTmp();
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << "stria_cstr " << cTmp << " = " << av << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << resTmp << " = {0};\n";
            indent(out, ind);
            out << "if (" << cTmp << " != NULL) {\n";
            indent(out, ind + 1);
            out << "size_t " << lTmp << " = strlen(" << cTmp << ");\n";
            indent(out, ind + 1);
            out << "if (stria_utf8_validate((const uint8_t*)" << cTmp << ", " << lTmp << ")) {\n";
            indent(out, ind + 2);
            out << resTmp << ".has_value = true;\n";
            indent(out, ind + 2);
            out << resTmp << ".value = (stria_str){ " << cTmp << ", " << lTmp << " };\n";
            indent(out, ind + 1);
            out << "}\n";
            indent(out, ind);
            out << "}\n";
            return resTmp;
        }
        if (tk == TargetKind::RngNextF64) {
            return "stria_rng_next_f64(" + m_capVarNames.at(kCapRng) + ")";
        }
        if (tk == TargetKind::RngNextBool) {
            return "stria_rng_next_bool(" + m_capVarNames.at(kCapRng) + ")";
        }
        if (tk == TargetKind::RngRangeU64) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return "stria_rng_range_u64(" + m_capVarNames.at(kCapRng) + ", " + av + ")";
        }
        if (tk == TargetKind::RngUniformU64 || tk == TargetKind::RngUniformI64) {
            const NodeId a0 = m_ast.a[listItem(s, 0)];
            const NodeId a1 = m_ast.a[listItem(s, 1)];
            const std::string v0 = emitExpr(a0, out, ind);
            if (m_sema.nodeTypes[a0] == kNeverType || v0.empty()) {
                return {};
            }
            const std::string v1 = emitExpr(a1, out, ind);
            if (m_sema.nodeTypes[a1] == kNeverType || v1.empty()) {
                return {};
            }
            const char* fn = (tk == TargetKind::RngUniformI64) ? "stria_rng_uniform_i64(" : "stria_rng_uniform_u64(";
            return std::string(fn) + m_capVarNames.at(kCapRng) + ", " + v0 + ", " + v1 + ")";
        }
        if (tk == TargetKind::RngFillBytes) {
            const NodeId arg0 = m_ast.a[listItem(s, 0)];
            const std::string av0 = emitExpr(arg0, out, ind);
            if (m_sema.nodeTypes[arg0] == kNeverType || av0.empty()) {
                return {};
            }
            const std::string dstTmp = freshTmp();
            indent(out, ind);
            out << cType(m_sema.nodeTypes[arg0]) << " " << dstTmp << " = " << av0 << ";\n";
            indent(out, ind);
            out << "stria_rng_fill_bytes(" << m_capVarNames.at(kCapRng) << ", (uint8_t*)(" << dstTmp << ".data), "
                << dstTmp << ".len);\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::BuiltinErrorTraceLen) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            return "stria_error_trace_len(" + av + ")";
        }
        if (tk == TargetKind::BuiltinErrorTracePrint) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const std::string av = emitExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            indent(out, ind);
            out << "stria_error_trace_print(" << av << ");\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::LinearUnpack) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const TypeId stTy = static_cast<TypeId>(target);
            const std::string av = emitMoveOrExpr(argExpr, out, ind);
            if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                return {};
            }
            const auto& si = m_sema.types.structInfo(stTy);
            const std::string sTmp = freshTmp();
            indent(out, ind);
            out << cType(stTy) << " " << sTmp << " = " << av << ";\n";
            if (si.fields.empty()) {
                indent(out, ind);
                out << "(void)" << sTmp << ";\n";
                return "((stria_unit){0})";
            }
            if (si.fields.size() == 1) {
                const std::string rTmp = freshTmp();
                indent(out, ind);
                out << cType(ty) << " " << rTmp << " = " << sTmp << ".f_" << m_strings.view(si.fields[0].name) << ";\n";
                return rTmp;
            }
            const std::string rTmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << rTmp << " = { ";
            for (size_t i = 0; i < si.fields.size(); ++i) {
                if (i > 0) {
                    out << ", ";
                }
                out << sTmp << ".f_" << m_strings.view(si.fields[i].name);
            }
            out << " };\n";
            return rTmp;
        }
        if (tk == TargetKind::CapCall) {
            const auto& cc = m_sema.capCalls[target];
            const auto& cap = m_sema.caps[cc.capId];
            const auto& method = cap.methods[cc.methodIdx];
            m_scopes.emplace_back();
            std::vector<std::string> args;
            std::vector<std::pair<std::string, TypeId>> postCallDrops;
            args.reserve(c);
            bool diverged = false;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId argNode = listItem(s, i);
                const NodeId argExpr = m_ast.a[argNode];
                if (i < method.params.size() && passParamByPtr(method.params[i].type, method.params[i].mode)) {
                    if (method.params[i].mode == ParamMode::Inout || isPlaceExpr(argExpr)) {
                        const std::string pv =
                            emitPlace(argExpr, out, ind, /*isReadOnly=*/method.params[i].mode != ParamMode::Inout);
                        if (m_sema.nodeTypes[argExpr] == kNeverType || pv.empty()) {
                            diverged = true;
                            break;
                        }
                        args.push_back("&(" + pv + ")");
                    } else {
                        const std::string av = emitMoveOrExpr(argExpr, out, ind);
                        const TypeId at = m_sema.nodeTypes[argExpr];
                        if (at == kNeverType || av.empty()) {
                            diverged = true;
                            break;
                        }
                        const std::string hold = freshTmp();
                        indent(out, ind);
                        out << cType(at) << " " << hold << " = " << av << ";\n";
                        if (m_sema.types.needsDrop(at)) {
                            m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, at));
                            postCallDrops.emplace_back(hold, at);
                        }
                        args.push_back("&" + hold);
                    }
                } else {
                    const bool borrowLinear =
                        (i < method.params.size()
                         && (method.params[i].mode == ParamMode::In || method.params[i].mode == ParamMode::InBorrow)
                         && m_sema.types.isLinear(method.params[i].type));
                    const std::string av =
                        borrowLinear ? emitExpr(argExpr, out, ind) : emitMoveOrExpr(argExpr, out, ind);
                    const TypeId at = m_sema.nodeTypes[argExpr];
                    if (at == kNeverType || av.empty()) {
                        diverged = true;
                        break;
                    }
                    if (!borrowLinear && m_sema.types.needsDrop(at)) {
                        const std::string hold = freshTmp();
                        indent(out, ind);
                        out << cType(at) << " " << hold << " = " << av << ";\n";
                        m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, at));
                        args.push_back(hold);
                    } else {
                        args.push_back(av);
                    }
                }
            }
            m_scopes.pop_back();
            if (diverged) {
                for (const auto& a : args) {
                    indent(out, ind);
                    out << "(void)(" << a << ");\n";
                }
                return {};
            }
            const std::string capPtr = m_capVarNames.at(cc.capId);
            std::string call = capPtr + "->m_" + method.nameStr + "(" + capPtr + "->m_" + method.nameStr + "_env";
            for (size_t i = 0; i < args.size(); ++i) {
                call += ", ";
                call += args[i];
            }
            call += ")";
            if (method.errorType != kErrorType) {
                const std::string tmp = freshTmp();
                indent(out, ind);
                out << resultCType(method.returnType, method.errorType) << " " << tmp << " = " << call << ";\n";
                for (size_t di = postCallDrops.size(); di-- > 0;) {
                    emitDropCall(out, postCallDrops[di].first, postCallDrops[di].second, ind);
                }
                return tmp;
            }
            if (method.returnType == kUnitType || method.returnType == kNeverType) {
                indent(out, ind);
                out << call << ";\n";
                for (size_t di = postCallDrops.size(); di-- > 0;) {
                    emitDropCall(out, postCallDrops[di].first, postCallDrops[di].second, ind);
                }
                return "((stria_unit){0})";
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(method.returnType) << " " << tmp << " = " << call << ";\n";
            for (size_t di = postCallDrops.size(); di-- > 0;) {
                emitDropCall(out, postCallDrops[di].first, postCallDrops[di].second, ind);
            }
            return tmp;
        }
        if (tk == TargetKind::SliceLen) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const TypeId st = m_sema.nodeTypes[argExpr];
            const std::string sv = emitExpr(argExpr, out, ind);
            if (st == kNeverType || sv.empty()) {
                return {};
            }
            if (m_sema.types.kindOf(st) == TypeKind::Array) {
                if (!isPlaceExpr(argExpr) && m_sema.types.needsDrop(st)) {
                    emitDiscardValue(out, sv, st, ind);
                } else {
                    indent(out, ind);
                    out << "(void)(" << sv << ");\n";
                }
                return "((size_t)" + std::to_string(m_sema.types.arrayInfo(st).length) + "ULL)";
            }
            return "(" + sv + ".len)";
        }
        if (tk == TargetKind::SliceAsView) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const TypeId st = m_sema.nodeTypes[argExpr];
            if (st == kNeverType) {
                (void)emitExpr(argExpr, out, ind);
                return {};
            }
            if (st == kStrType) {
                return emitExpr(argExpr, out, ind);
            }
            if (m_sema.types.kindOf(st) == TypeKind::Array) {
                const std::string place = emitPlace(argExpr, out, ind, /*isReadOnly=*/true);
                if (place.empty()) {
                    return {};
                }
                const std::string aPtr = freshTmp();
                const uint64_t len = m_sema.types.arrayInfo(st).length;
                const bool useConst = !m_sema.types.isInteriorMut(st);
                indent(out, ind);
                out << (useConst ? "const " : "") << cType(st) << "* " << aPtr << " = &(" << place << ");\n";
                if (ty == kStrType) {
                    return "((stria_str){ (const char*)" + aPtr + "->data, " + std::to_string(len) + "u })";
                }
                return "((" + cType(ty) + "){ " + aPtr + "->data, " + std::to_string(len) + "u })";
            }
            const std::string sv = emitExpr(argExpr, out, ind);
            if (sv.empty()) {
                return {};
            }
            const std::string sTmp = freshTmp();
            indent(out, ind);
            out << cType(st) << " " << sTmp << " = " << sv << ";\n";
            if (ty == kStrType) {
                return "((stria_str){ (const char*)" + sTmp + ".data, " + sTmp + ".len })";
            }
            return "((" + cType(ty) + "){ " + sTmp + ".data, " + sTmp + ".len })";
        }
        if (tk == TargetKind::SliceAsMut) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const TypeId st = m_sema.nodeTypes[argExpr];
            if (st == kNeverType) {
                (void)emitExpr(argExpr, out, ind);
                return {};
            }
            const std::string place = emitPlace(argExpr, out, ind);
            if (place.empty()) {
                return {};
            }
            if (m_sema.types.kindOf(st) == TypeKind::Array) {
                const std::string aPtr = freshTmp();
                const uint64_t len = m_sema.types.arrayInfo(st).length;
                indent(out, ind);
                out << cType(st) << "* " << aPtr << " = &(" << place << ");\n";
                return "((" + cType(ty) + "){ " + aPtr + "->data, " + std::to_string(len) + "u })";
            }
            return place;
        }
        if (tk == TargetKind::SliceSub) {
            const NodeId sExpr = m_ast.a[listItem(s, 0)];
            const NodeId loExpr = m_ast.a[listItem(s, 1)];
            const NodeId hiExpr = m_ast.a[listItem(s, 2)];
            const std::string sv = emitExpr(sExpr, out, ind);
            if (m_sema.nodeTypes[sExpr] == kNeverType || sv.empty()) {
                return {};
            }
            const std::string sTmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << sTmp << " = " << sv << ";\n";
            const std::string lov = emitExpr(loExpr, out, ind);
            if (m_sema.nodeTypes[loExpr] == kNeverType || lov.empty()) {
                indent(out, ind);
                out << "(void)" << sTmp << ";\n";
                return {};
            }
            const std::string loTmp = freshTmp();
            indent(out, ind);
            out << "size_t " << loTmp << " = " << lov << ";\n";
            const std::string hiv = emitExpr(hiExpr, out, ind);
            if (m_sema.nodeTypes[hiExpr] == kNeverType || hiv.empty()) {
                indent(out, ind);
                out << "(void)" << sTmp << "; (void)" << loTmp << ";\n";
                return {};
            }
            const std::string hiTmp = freshTmp();
            indent(out, ind);
            out << "size_t " << hiTmp << " = " << hiv << ";\n";
            indent(out, ind);
            out << "if (STRIA_UNLIKELY(" << loTmp << " > " << hiTmp << " || " << hiTmp << " > " << sTmp
                << ".len)) { stria_trap(\"slice subrange out of bounds\"); }\n";
            return "((" + cType(ty) + "){ (" + loTmp + " == 0u ? " + sTmp + ".data : " + sTmp + ".data + " + loTmp
                + "), " + hiTmp + " - " + loTmp + " })";
        }
        if (tk == TargetKind::SliceCopy) {
            const TypeId elemTy = static_cast<TypeId>(target);
            const auto dst = emitMutSliceOrArray(m_ast.a[listItem(s, 0)], out, ind);
            if (!dst.ok) {
                return {};
            }
            const auto src = emitReadableSliceOrArray(m_ast.a[listItem(s, 1)], out, ind);
            if (!src.ok) {
                indent(out, ind);
                out << "(void)" << dst.holdVar << ";\n";
                return {};
            }
            const std::string dLenTmp = freshTmp();
            const std::string sLenTmp = freshTmp();
            const std::string nTmp = freshTmp();
            indent(out, ind);
            out << "size_t " << dLenTmp << " = " << dst.lenExpr << ";\n";
            indent(out, ind);
            out << "size_t " << sLenTmp << " = " << src.lenExpr << ";\n";
            indent(out, ind);
            out << "size_t " << nTmp << " = (" << dLenTmp << " < " << sLenTmp << ") ? " << dLenTmp << " : " << sLenTmp
                << ";\n";
            indent(out, ind);
            out << "if (" << nTmp << " > 0u) { memmove(" << dst.dataExpr << ", " << src.dataExpr << ", " << nTmp
                << " * sizeof(" << cType(elemTy) << ")); }\n";
            return nTmp;
        }
        if (tk == TargetKind::SliceCopyAt) {
            const TypeId elemTy = static_cast<TypeId>(target);
            const auto dst = emitMutSliceOrArray(m_ast.a[listItem(s, 0)], out, ind);
            if (!dst.ok) {
                return {};
            }
            const NodeId dstOffExpr = m_ast.a[listItem(s, 1)];
            const std::string dstOffVal = emitExpr(dstOffExpr, out, ind);
            if (m_sema.nodeTypes[dstOffExpr] == kNeverType || dstOffVal.empty()) {
                indent(out, ind);
                out << "(void)" << dst.holdVar << ";\n";
                return {};
            }
            const std::string dstOffTmp = freshTmp();
            indent(out, ind);
            out << "size_t " << dstOffTmp << " = " << dstOffVal << ";\n";

            const auto src = emitReadableSliceOrArray(m_ast.a[listItem(s, 2)], out, ind);
            if (!src.ok) {
                indent(out, ind);
                out << "(void)" << dst.holdVar << "; (void)" << dstOffTmp << ";\n";
                return {};
            }
            const NodeId srcOffExpr = m_ast.a[listItem(s, 3)];
            const std::string srcOffVal = emitExpr(srcOffExpr, out, ind);
            if (m_sema.nodeTypes[srcOffExpr] == kNeverType || srcOffVal.empty()) {
                indent(out, ind);
                out << "(void)" << dst.holdVar << "; (void)" << dstOffTmp << "; (void)" << src.holdVar << ";\n";
                return {};
            }
            const std::string srcOffTmp = freshTmp();
            indent(out, ind);
            out << "size_t " << srcOffTmp << " = " << srcOffVal << ";\n";

            const NodeId cntExpr = m_ast.a[listItem(s, 4)];
            const std::string cntVal = emitExpr(cntExpr, out, ind);
            if (m_sema.nodeTypes[cntExpr] == kNeverType || cntVal.empty()) {
                indent(out, ind);
                out << "(void)" << dst.holdVar << "; (void)" << dstOffTmp << "; (void)" << src.holdVar << "; (void)"
                    << srcOffTmp << ";\n";
                return {};
            }
            const std::string cntTmp = freshTmp();
            const std::string dLenTmp = freshTmp();
            const std::string sLenTmp = freshTmp();
            indent(out, ind);
            out << "size_t " << cntTmp << " = " << cntVal << ";\n";
            indent(out, ind);
            out << "size_t " << dLenTmp << " = " << dst.lenExpr << ";\n";
            indent(out, ind);
            out << "size_t " << sLenTmp << " = " << src.lenExpr << ";\n";
            indent(out, ind);
            out << "if (STRIA_UNLIKELY(" << cntTmp << " > " << dLenTmp << " || " << dstOffTmp << " > " << dLenTmp
                << " - " << cntTmp << " || " << cntTmp << " > " << sLenTmp << " || " << srcOffTmp << " > " << sLenTmp
                << " - " << cntTmp << ")) { stria_trap(\"slice copy_at out of bounds\"); }\n";
            indent(out, ind);
            out << "if (" << cntTmp << " > 0u) { memmove(" << dst.dataExpr << " + " << dstOffTmp << ", " << src.dataExpr
                << " + " << srcOffTmp << ", " << cntTmp << " * sizeof(" << cType(elemTy) << ")); }\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::SliceFill) {
            const TypeId elemTy = static_cast<TypeId>(target);
            const auto dst = emitMutSliceOrArray(m_ast.a[listItem(s, 0)], out, ind);
            if (!dst.ok) {
                return {};
            }
            const NodeId valExpr = m_ast.a[listItem(s, 1)];
            const std::string valStr = emitExpr(valExpr, out, ind);
            if (m_sema.nodeTypes[valExpr] == kNeverType || valStr.empty()) {
                indent(out, ind);
                out << "(void)" << dst.holdVar << ";\n";
                return {};
            }
            const std::string dLenTmp = freshTmp();
            const std::string valTmp = freshTmp();
            indent(out, ind);
            out << "size_t " << dLenTmp << " = " << dst.lenExpr << ";\n";
            indent(out, ind);
            out << cType(elemTy) << " " << valTmp << " = " << valStr << ";\n";
            if (elemTy == kU8Type) {
                indent(out, ind);
                out << "if (" << dLenTmp << " > 0u) { memset(" << dst.dataExpr << ", (int)" << valTmp << ", " << dLenTmp
                    << "); }\n";
            } else {
                const std::string iTmp = freshTmp();
                indent(out, ind);
                out << "for (size_t " << iTmp << " = 0u; " << iTmp << " < " << dLenTmp << "; ++" << iTmp << ") { "
                    << dst.dataExpr << "[" << iTmp << "] = " << valTmp << "; }\n";
            }
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::SliceIsEmpty) {
            const NodeId argExpr = m_ast.a[listItem(s, 0)];
            const TypeId st = m_sema.nodeTypes[argExpr];
            const std::string sv = emitExpr(argExpr, out, ind);
            if (st == kNeverType || sv.empty()) {
                return {};
            }
            if (m_sema.types.kindOf(st) == TypeKind::Array) {
                indent(out, ind);
                out << "(void)(" << sv << ");\n";
                return (m_sema.types.arrayInfo(st).length == 0ULL) ? "true" : "false";
            }
            return "(" + sv + ".len == 0u)";
        }
        if (tk == TargetKind::SliceFirst || tk == TargetKind::SliceLast || tk == TargetKind::SliceGet) {
            const TypeId elemTy = static_cast<TypeId>(target);
            const auto src = emitReadableSliceOrArray(m_ast.a[listItem(s, 0)], out, ind);
            if (!src.ok) {
                return {};
            }
            const std::string sLenTmp = freshTmp();
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << "size_t " << sLenTmp << " = " << src.lenExpr << ";\n";
            indent(out, ind);
            out << cType(ty) << " " << resTmp << " = {0};\n";
            if (tk == TargetKind::SliceGet) {
                const NodeId iExpr = m_ast.a[listItem(s, 1)];
                const std::string iv = emitExpr(iExpr, out, ind);
                if (m_sema.nodeTypes[iExpr] == kNeverType || iv.empty()) {
                    if (!src.holdVar.empty()) {
                        indent(out, ind);
                        out << "(void)" << src.holdVar << ";\n";
                    }
                    return {};
                }
                const std::string idxTmp = freshTmp();
                indent(out, ind);
                out << "size_t " << idxTmp << " = " << iv << ";\n";
                indent(out, ind);
                out << "if (" << idxTmp << " < " << sLenTmp << ") { " << resTmp << ".has_value = true; " << resTmp
                    << ".value = (" << cType(elemTy) << ")" << src.dataExpr << "[" << idxTmp << "]; }\n";
            } else if (tk == TargetKind::SliceFirst) {
                indent(out, ind);
                out << "if (" << sLenTmp << " > 0u) { " << resTmp << ".has_value = true; " << resTmp << ".value = ("
                    << cType(elemTy) << ")" << src.dataExpr << "[0u]; }\n";
            } else {
                indent(out, ind);
                out << "if (" << sLenTmp << " > 0u) { " << resTmp << ".has_value = true; " << resTmp << ".value = ("
                    << cType(elemTy) << ")" << src.dataExpr << "[" << sLenTmp << " - 1u]; }\n";
            }
            return resTmp;
        }
        if (tk == TargetKind::SliceSplitAt || tk == TargetKind::SliceSplitAtMut) {
            const bool isMut = (tk == TargetKind::SliceSplitAtMut);
            const auto src = isMut ? emitMutSliceOrArray(m_ast.a[listItem(s, 0)], out, ind)
                                   : emitReadableSliceOrArray(m_ast.a[listItem(s, 0)], out, ind);
            if (!src.ok) {
                return {};
            }
            const NodeId mExpr = m_ast.a[listItem(s, 1)];
            const std::string mv = emitExpr(mExpr, out, ind);
            if (m_sema.nodeTypes[mExpr] == kNeverType || mv.empty()) {
                if (!src.holdVar.empty()) {
                    indent(out, ind);
                    out << "(void)" << src.holdVar << ";\n";
                }
                return {};
            }
            const TypeId partTy = m_sema.types.tupleInfo(ty).elems[0];
            const std::string sLenTmp = freshTmp();
            const std::string midTmp = freshTmp();
            const std::string ptrTmp = freshTmp();
            const std::string resTmp = freshTmp();
            const std::string sct = cType(partTy);
            indent(out, ind);
            out << "size_t " << sLenTmp << " = " << src.lenExpr << ";\n";
            indent(out, ind);
            out << "size_t " << midTmp << " = " << mv << ";\n";
            indent(out, ind);
            out << "if (STRIA_UNLIKELY(" << midTmp << " > " << sLenTmp
                << ")) { stria_trap(\"Slice.split_at out of bounds\"); }\n";
            indent(out, ind);
            out << cType(ty) << " " << resTmp << ";\n";
            if (partTy == kStrType) {
                indent(out, ind);
                out << "const char* " << ptrTmp << " = (const char*)(" << src.dataExpr << ");\n";
                indent(out, ind);
                out << resTmp << ".f0 = (stria_str){ " << ptrTmp << ", " << midTmp << " };\n";
                indent(out, ind);
                out << resTmp << ".f1 = (stria_str){ (" << ptrTmp << " ? (" << ptrTmp << " + " << midTmp
                    << ") : \"\"), " << sLenTmp << " - " << midTmp << " };\n";
            } else {
                const auto& vsi = m_sema.types.viewSliceInfo(partTy);
                indent(out, ind);
                out << (vsi.isMut ? "" : "const ") << cType(vsi.elem) << "* " << ptrTmp << " = (" << src.dataExpr
                    << ");\n";
                indent(out, ind);
                out << resTmp << ".f0 = (" << sct << "){ " << ptrTmp << ", " << midTmp << " };\n";
                indent(out, ind);
                out << resTmp << ".f1 = (" << sct << "){ (" << ptrTmp << " ? (" << ptrTmp << " + " << midTmp
                    << ") : NULL), " << sLenTmp << " - " << midTmp << " };\n";
            }
            return resTmp;
        }
        if (tk == TargetKind::SliceCopyWithin) {
            const TypeId elemTy = static_cast<TypeId>(target);
            const auto dst = emitMutSliceOrArray(m_ast.a[listItem(s, 0)], out, ind);
            if (!dst.ok) {
                return {};
            }
            const NodeId e1 = m_ast.a[listItem(s, 1)];
            const NodeId e2 = m_ast.a[listItem(s, 2)];
            const NodeId e3 = m_ast.a[listItem(s, 3)];
            const std::string v1 = emitExpr(e1, out, ind);
            if (m_sema.nodeTypes[e1] == kNeverType || v1.empty()) {
                return {};
            }
            const std::string v2 = emitExpr(e2, out, ind);
            if (m_sema.nodeTypes[e2] == kNeverType || v2.empty()) {
                return {};
            }
            const std::string v3 = emitExpr(e3, out, ind);
            if (m_sema.nodeTypes[e3] == kNeverType || v3.empty()) {
                return {};
            }
            const std::string lenTmp = freshTmp();
            const std::string ssTmp = freshTmp();
            const std::string seTmp = freshTmp();
            const std::string dTmp = freshTmp();
            const std::string cntTmp = freshTmp();
            indent(out, ind);
            out << "size_t " << lenTmp << " = " << dst.lenExpr << ";\n";
            indent(out, ind);
            out << "size_t " << ssTmp << " = " << v1 << ";\n";
            indent(out, ind);
            out << "size_t " << seTmp << " = " << v2 << ";\n";
            indent(out, ind);
            out << "size_t " << dTmp << " = " << v3 << ";\n";
            indent(out, ind);
            out << "if (STRIA_UNLIKELY(" << ssTmp << " > " << seTmp << " || " << seTmp << " > " << lenTmp
                << ")) { stria_trap(\"Slice.copy_within out of bounds\"); }\n";
            indent(out, ind);
            out << "size_t " << cntTmp << " = " << seTmp << " - " << ssTmp << ";\n";
            indent(out, ind);
            out << "if (STRIA_UNLIKELY(" << cntTmp << " > " << lenTmp << " || " << dTmp << " > " << lenTmp << " - "
                << cntTmp << ")) { stria_trap(\"Slice.copy_within out of bounds\"); }\n";
            indent(out, ind);
            out << "if (" << cntTmp << " > 0u) { memmove(" << dst.dataExpr << " + " << dTmp << ", " << dst.dataExpr
                << " + " << ssTmp << ", " << cntTmp << " * sizeof(" << cType(elemTy) << ")); }\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::OptionTake) {
            const NodeId oNode = m_ast.a[listItem(s, 0)];
            const std::string op = emitPlace(oNode, out, ind);
            if (m_sema.nodeTypes[oNode] == kNeverType || op.empty()) {
                return {};
            }
            const std::string ptrTmp = freshTmp();
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << "* " << ptrTmp << " = &(" << op << ");\n";
            indent(out, ind);
            out << cType(ty) << " " << resTmp << " = *" << ptrTmp << ";\n";
            indent(out, ind);
            out << "memset(" << ptrTmp << ", 0, sizeof(*" << ptrTmp << "));\n";
            return resTmp;
        }
        if (tk == TargetKind::OptionReplace) {
            const NodeId oNode = m_ast.a[listItem(s, 0)];
            const std::string op = emitPlace(oNode, out, ind);
            if (m_sema.nodeTypes[oNode] == kNeverType || op.empty()) {
                return {};
            }
            const std::string ptrTmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << "* " << ptrTmp << " = &(" << op << ");\n";
            const NodeId vNode = m_ast.a[listItem(s, 1)];
            const std::string vv = emitMoveOrExpr(vNode, out, ind);
            if (m_sema.nodeTypes[vNode] == kNeverType || vv.empty()) {
                return {};
            }
            const std::string resTmp = freshTmp();
            indent(out, ind);
            out << cType(ty) << " " << resTmp << " = *" << ptrTmp << ";\n";
            indent(out, ind);
            out << "memset(" << ptrTmp << ", 0, sizeof(*" << ptrTmp << "));\n";
            indent(out, ind);
            out << ptrTmp << "->has_value = true;\n";
            indent(out, ind);
            out << ptrTmp << "->value = " << vv << ";\n";
            return resTmp;
        }
        if (tk == TargetKind::MemSwap) {
            const NodeId aNode = m_ast.a[listItem(s, 0)];
            const NodeId bNode = m_ast.a[listItem(s, 1)];
            const TypeId elemTy = static_cast<TypeId>(target);
            const std::string ct = cType(elemTy);
            const std::string ap = emitPlace(aNode, out, ind);
            if (m_sema.nodeTypes[aNode] == kNeverType || ap.empty()) {
                return {};
            }
            const std::string pa = freshTmp();
            indent(out, ind);
            out << ct << "* " << pa << " = &(" << ap << ");\n";
            const std::string bp = emitPlace(bNode, out, ind);
            if (m_sema.nodeTypes[bNode] == kNeverType || bp.empty()) {
                return {};
            }
            const std::string pb = freshTmp();
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << ct << "* " << pb << " = &(" << bp << ");\n";
            indent(out, ind);
            out << ct << " " << tmp << " = *" << pa << ";\n";
            indent(out, ind);
            out << "*" << pa << " = *" << pb << ";\n";
            indent(out, ind);
            out << "*" << pb << " = " << tmp << ";\n";
            return "((stria_unit){0})";
        }
        if (tk == TargetKind::MemReplace) {
            const NodeId dNode = m_ast.a[listItem(s, 0)];
            const NodeId sNode = m_ast.a[listItem(s, 1)];
            const std::string ct = cType(ty);
            const std::string dp = emitPlace(dNode, out, ind);
            if (m_sema.nodeTypes[dNode] == kNeverType || dp.empty()) {
                return {};
            }
            const std::string pd = freshTmp();
            indent(out, ind);
            out << ct << "* " << pd << " = &(" << dp << ");\n";
            const std::string sv = emitMoveOrExpr(sNode, out, ind);
            if (m_sema.nodeTypes[sNode] == kNeverType || sv.empty()) {
                return {};
            }
            const std::string srcTmp = freshTmp();
            const std::string prevTmp = freshTmp();
            indent(out, ind);
            out << ct << " " << srcTmp << " = " << sv << ";\n";
            indent(out, ind);
            out << ct << " " << prevTmp << " = *" << pd << ";\n";
            indent(out, ind);
            out << "*" << pd << " = " << srcTmp << ";\n";
            return prevTmp;
        }
        if (tk == TargetKind::ClosureCall) {
            const NodeId callee = m_ast.c[id];
            const TypeId calleeTy = static_cast<TypeId>(target);
            const auto& fti = m_sema.types.fnTypeInfo(calleeTy);
            const std::string fv = emitExpr(callee, out, ind);
            if (m_sema.nodeTypes[callee] == kNeverType || fv.empty()) {
                return {};
            }
            const std::string fnTmp = freshTmp();
            indent(out, ind);
            out << cType(calleeTy) << " " << fnTmp << " = " << fv << ";\n";

            m_scopes.emplace_back();
            std::vector<std::string> args;
            std::vector<std::pair<std::string, TypeId>> postCallDrops;
            args.reserve(1 + c + fti.needsCaps.size());
            args.push_back(fnTmp + ".env");
            bool diverged = false;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId argNode = listItem(s, i);
                const NodeId argExpr = m_ast.a[argNode];
                if (i < fti.paramModes.size() && i < fti.paramTypes.size()
                    && passParamByPtr(fti.paramTypes[i], fti.paramModes[i])) {
                    if (fti.paramModes[i] == ParamMode::Inout || isPlaceExpr(argExpr)) {
                        const std::string pv =
                            emitPlace(argExpr, out, ind, /*isReadOnly=*/fti.paramModes[i] != ParamMode::Inout);
                        if (m_sema.nodeTypes[argExpr] == kNeverType || pv.empty()) {
                            diverged = true;
                            break;
                        }
                        args.push_back("&(" + pv + ")");
                    } else {
                        const std::string av = emitMoveOrExpr(argExpr, out, ind);
                        const TypeId at = m_sema.nodeTypes[argExpr];
                        if (at == kNeverType || av.empty()) {
                            diverged = true;
                            break;
                        }
                        const std::string hold = freshTmp();
                        indent(out, ind);
                        out << cType(at) << " " << hold << " = " << av << ";\n";
                        if (m_sema.types.needsDrop(at)) {
                            m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, at));
                            postCallDrops.emplace_back(hold, at);
                        }
                        args.push_back("&" + hold);
                    }
                } else {
                    const bool borrowLinear =
                        (i < fti.paramModes.size()
                         && (fti.paramModes[i] == ParamMode::In || fti.paramModes[i] == ParamMode::InBorrow)
                         && i < fti.paramTypes.size() && m_sema.types.isLinear(fti.paramTypes[i]));
                    const std::string av =
                        borrowLinear ? emitExpr(argExpr, out, ind) : emitMoveOrExpr(argExpr, out, ind);
                    const TypeId at = m_sema.nodeTypes[argExpr];
                    if (at == kNeverType || av.empty()) {
                        diverged = true;
                        break;
                    }
                    if (!borrowLinear && m_sema.types.needsDrop(at)) {
                        const std::string hold = freshTmp();
                        indent(out, ind);
                        out << cType(at) << " " << hold << " = " << av << ";\n";
                        m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, at));
                        args.push_back(hold);
                    } else {
                        args.push_back(av);
                    }
                }
            }
            m_scopes.pop_back();
            if (diverged) {
                for (const auto& a : args) {
                    indent(out, ind);
                    out << "(void)(" << a << ");\n";
                }
                return {};
            }
            for (CapId cid : fti.needsCaps) {
                if (capHasHandler(cid)) {
                    args.push_back(m_capVarNames.at(cid));
                }
            }
            std::string call = fnTmp + ".call(";
            for (size_t i = 0; i < args.size(); ++i) {
                if (i > 0) {
                    call += ", ";
                }
                call += args[i];
            }
            call += ")";
            if (fti.errorType != kErrorType) {
                const std::string tmp = freshTmp();
                indent(out, ind);
                out << resultCType(fti.retType, fti.errorType) << " " << tmp << " = " << call << ";\n";
                for (size_t di = postCallDrops.size(); di-- > 0;) {
                    emitDropCall(out, postCallDrops[di].first, postCallDrops[di].second, ind);
                }
                return tmp;
            }
            if (fti.retType == kUnitType || fti.retType == kNeverType) {
                indent(out, ind);
                out << call << ";\n";
                for (size_t di = postCallDrops.size(); di-- > 0;) {
                    emitDropCall(out, postCallDrops[di].first, postCallDrops[di].second, ind);
                }
                return "((stria_unit){0})";
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(fti.retType) << " " << tmp << " = " << call << ";\n";
            for (size_t di = postCallDrops.size(); di-- > 0;) {
                emitDropCall(out, postCallDrops[di].first, postCallDrops[di].second, ind);
            }
            return tmp;
        }
        if (tk == TargetKind::Fn) {
            if (target == m_curTailCallFnIdx && m_sema.tailCallNodes.contains(id)) {
                const auto& fn = m_sema.fns[target];
                std::vector<std::string> nextVals(fn.params.size());
                m_scopes.emplace_back();
                bool diverged = false;
                for (uint32_t i = 0; i < c && i < fn.params.size(); ++i) {
                    const NodeId argNode = listItem(s, i);
                    const NodeId argExpr = m_ast.a[argNode];
                    const auto& p = fn.params[i];
                    if (passParamByPtr(p.type, p.mode)) {
                        const std::string pv = emitPlace(argExpr, out, ind, /*isReadOnly=*/p.mode != ParamMode::Inout);
                        if (m_sema.nodeTypes[argExpr] == kNeverType || pv.empty()) {
                            diverged = true;
                            break;
                        }
                        const std::string tmp = freshTmp();
                        indent(out, ind);
                        out << (passParamConstPtr(p.type, p.mode) ? "const " : "") << cType(p.type) << "* " << tmp
                            << " = &(" << pv << ");\n";
                        nextVals[i] = tmp;
                    } else if (p.type == kUnitType || p.type == kNeverType) {
                        const std::string av = emitMoveOrExpr(argExpr, out, ind);
                        if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                            diverged = true;
                            break;
                        }
                        emitDiscardValue(out, av, m_sema.nodeTypes[argExpr], ind);
                    } else {
                        const bool borrowLinear = ((p.mode == ParamMode::In || p.mode == ParamMode::InBorrow)
                                                   && m_sema.types.isLinear(p.type));
                        const std::string av =
                            borrowLinear ? emitExpr(argExpr, out, ind) : emitMoveOrExpr(argExpr, out, ind);
                        if (m_sema.nodeTypes[argExpr] == kNeverType || av.empty()) {
                            diverged = true;
                            break;
                        }
                        const std::string tmp = freshTmp();
                        indent(out, ind);
                        out << cType(p.type) << " " << tmp << " = " << av << ";\n";
                        if (!borrowLinear && m_sema.types.needsDrop(p.type)) {
                            m_scopes.back().push_back(CleanupItem::makeDropTmp(tmp, p.type));
                        }
                        nextVals[i] = tmp;
                    }
                }
                m_scopes.pop_back();
                if (diverged) {
                    return {};
                }
                // Run all active defers and local/param drops before overwriting parameters and looping.
                emitCleanupsRange(out, 0, ind, /*isErrorExit=*/false);
                for (size_t i = 0; i < fn.params.size(); ++i) {
                    if (!nextVals[i].empty()) {
                        indent(out, ind);
                        out << localCName(fn.params[i].localId) << " = " << nextVals[i] << ";\n";
                    }
                }
                indent(out, ind);
                out << "goto stria_tco_entry;\n";
                return {};
            }
            const auto& fn = m_sema.fns[target];
            m_scopes.emplace_back();
            std::vector<std::string> args;
            std::vector<std::pair<std::string, TypeId>> postCallDrops;
            args.reserve(c + fn.needsCaps.size());
            bool diverged = false;
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId argNode = listItem(s, i);
                const NodeId argExpr = m_ast.a[argNode];
                if (i < fn.params.size() && passParamByPtr(fn.params[i].type, fn.params[i].mode)) {
                    if (fn.params[i].mode == ParamMode::Inout || isPlaceExpr(argExpr)) {
                        const std::string pv =
                            emitPlace(argExpr, out, ind, /*isReadOnly=*/fn.params[i].mode != ParamMode::Inout);
                        if (m_sema.nodeTypes[argExpr] == kNeverType || pv.empty()) {
                            diverged = true;
                            break;
                        }
                        args.push_back("&(" + pv + ")");
                    } else {
                        const std::string av = emitMoveOrExpr(argExpr, out, ind);
                        const TypeId at = m_sema.nodeTypes[argExpr];
                        if (at == kNeverType || av.empty()) {
                            diverged = true;
                            break;
                        }
                        const std::string hold = freshTmp();
                        indent(out, ind);
                        out << cType(at) << " " << hold << " = " << av << ";\n";
                        if (m_sema.types.needsDrop(at)) {
                            m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, at));
                            postCallDrops.emplace_back(hold, at);
                        }
                        args.push_back("&" + hold);
                    }
                } else {
                    const bool borrowLinear =
                        (i < fn.params.size()
                         && (fn.params[i].mode == ParamMode::In || fn.params[i].mode == ParamMode::InBorrow)
                         && m_sema.types.isLinear(fn.params[i].type));
                    const std::string av =
                        borrowLinear ? emitExpr(argExpr, out, ind) : emitMoveOrExpr(argExpr, out, ind);
                    const TypeId at = m_sema.nodeTypes[argExpr];
                    if (at == kNeverType || av.empty()) {
                        diverged = true;
                        break;
                    }
                    if (!borrowLinear && m_sema.types.needsDrop(at)) {
                        const std::string hold = freshTmp();
                        indent(out, ind);
                        out << cType(at) << " " << hold << " = " << av << ";\n";
                        m_scopes.back().push_back(CleanupItem::makeDropTmp(hold, at));
                        args.push_back(hold);
                    } else {
                        args.push_back(av);
                    }
                }
            }
            m_scopes.pop_back();
            if (diverged) {
                for (const auto& a : args) {
                    indent(out, ind);
                    out << "(void)(" << a << ");\n";
                }
                return {};
            }
            if (!fn.isExternC) {
                for (CapId cid : fn.needsCaps) {
                    if (capHasHandler(cid)) {
                        args.push_back(m_capVarNames.at(cid));
                    }
                }
            }
            std::string call = fnCName(target) + "(";
            for (size_t i = 0; i < args.size(); ++i) {
                if (i > 0) {
                    call += ", ";
                }
                call += args[i];
            }
            call += ")";
            if (fn.errorType != kErrorType) {
                const std::string tmp = freshTmp();
                indent(out, ind);
                out << resultCType(fn.returnType, fn.errorType) << " " << tmp << " = " << call << ";\n";
                for (size_t di = postCallDrops.size(); di-- > 0;) {
                    emitDropCall(out, postCallDrops[di].first, postCallDrops[di].second, ind);
                }
                return tmp;
            }
            if (fn.returnType == kUnitType || fn.returnType == kNeverType) {
                indent(out, ind);
                out << call << ";\n";
                for (size_t di = postCallDrops.size(); di-- > 0;) {
                    emitDropCall(out, postCallDrops[di].first, postCallDrops[di].second, ind);
                }
                return "((stria_unit){0})";
            }
            const std::string tmp = freshTmp();
            indent(out, ind);
            out << cType(fn.returnType) << " " << tmp << " = " << call << ";\n";
            for (size_t di = postCallDrops.size(); di-- > 0;) {
                emitDropCall(out, postCallDrops[di].first, postCallDrops[di].second, ind);
            }
            return tmp;
        }
        return "((stria_unit){0})";
    }

    void collectPatternLocals(NodeId pat, std::vector<std::pair<uint32_t, TypeId>>& outLocals,
                              std::unordered_set<uint32_t>& seen) const
    {
        if (pat == kInvalidNode) {
            return;
        }
        switch (m_ast.kinds[pat]) {
        case NodeKind::PatternPath:
            if (m_sema.nodeTargetKinds[pat] == TargetKind::Local) {
                const uint32_t lid = m_sema.nodeTargets[pat];
                if (lid != 0 && seen.insert(lid).second) {
                    outLocals.emplace_back(lid, m_sema.locals[lid].type);
                }
            } else {
                for (uint32_t i = 0; i < m_ast.b[pat]; ++i) {
                    collectPatternLocals(listItem(m_ast.a[pat], i), outLocals, seen);
                }
            }
            break;
        case NodeKind::PatternDotVariant:
        case NodeKind::PatternTuple:
        case NodeKind::PatternStruct:
        case NodeKind::PatternOr:
            for (uint32_t i = 0; i < m_ast.b[pat]; ++i) {
                collectPatternLocals(listItem(m_ast.a[pat], i), outLocals, seen);
            }
            break;
        case NodeKind::PatternField:
            collectPatternLocals(m_ast.a[pat], outLocals, seen);
            break;
        default:
            break;
        }
    }

    void emitMatchPatternTest(NodeId pat, const std::string& scrut, TypeId st, const std::string& matchedVar,
                              bool doBind, std::ostringstream& out, uint32_t ind)
    {
        if (pat == kInvalidNode) {
            return;
        }
        auto emitSubSeq = [&](auto& self, const std::vector<std::tuple<NodeId, std::string, TypeId>>& subs, size_t idx,
                              uint32_t curInd) -> void {
            if (idx >= subs.size()) {
                indent(out, curInd);
                out << matchedVar << " = true;\n";
                return;
            }
            const auto& [subPat, subExpr, subTy] = subs[idx];
            const std::string subFlag = freshTmp();
            indent(out, curInd);
            out << "bool " << subFlag << " = false;\n";
            emitMatchPatternTest(subPat, subExpr, subTy, subFlag, doBind, out, curInd);
            indent(out, curInd);
            out << "if (" << subFlag << ") {\n";
            self(self, subs, idx + 1, curInd + 1);
            indent(out, curInd);
            out << "}\n";
        };

        switch (m_ast.kinds[pat]) {
        case NodeKind::PatternWild:
            indent(out, ind);
            out << matchedVar << " = true;\n";
            return;
        case NodeKind::PatternLit: {
            const auto tk = static_cast<TokenKind>(m_ast.c[pat]);
            const TypeId patTy = m_sema.nodeTypes[pat];
            std::string fullLit;
            if ((m_ast.flags[pat] & kFlagNeg) != 0) {
                if (tk == TokenKind::IntLit && m_sema.types.isSignedInt(patTy)) {
                    fullLit = emitSignedNegIntLiteral(m_strings.view(m_ast.names[pat]), patTy);
                } else {
                    fullLit = "(-" + emitLiteral(pat, patTy) + ")";
                }
            } else {
                fullLit = emitLiteral(pat, patTy);
            }
            indent(out, ind);
            if (st == kStrType) {
                out << matchedVar << " = stria_str_eq(" << scrut << ", " << fullLit << ");\n";
            } else {
                out << matchedVar << " = (" << scrut << " == " << fullLit << ");\n";
            }
            return;
        }
        case NodeKind::PatternOr: {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId alt = listItem(s, i);
                if (i == 0) {
                    emitMatchPatternTest(alt, scrut, st, matchedVar, doBind, out, ind);
                } else {
                    indent(out, ind);
                    out << "if (!" << matchedVar << ") {\n";
                    emitMatchPatternTest(alt, scrut, st, matchedVar, doBind, out, ind + 1);
                    indent(out, ind);
                    out << "}\n";
                }
            }
            return;
        }
        case NodeKind::PatternTuple: {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const auto& elems = m_sema.types.tupleInfo(st).elems;
            std::vector<std::tuple<NodeId, std::string, TypeId>> subs;
            subs.reserve(c);
            for (uint32_t i = 0; i < c && i < elems.size(); ++i) {
                subs.emplace_back(listItem(s, i), scrut + ".f" + std::to_string(i), elems[i]);
            }
            emitSubSeq(emitSubSeq, subs, 0, ind);
            return;
        }
        case NodeKind::PatternStruct: {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const auto& fields = m_sema.types.structInfo(st).fields;
            const std::string pfx(structFieldPrefix(st));
            std::vector<std::tuple<NodeId, std::string, TypeId>> subs;
            subs.reserve(c);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fp = listItem(s, i);
                const uint32_t fidx = m_sema.nodeTargets[fp];
                if (fidx < fields.size()) {
                    subs.emplace_back(m_ast.a[fp], scrut + "." + pfx + std::string(m_strings.view(fields[fidx].name)),
                                      fields[fidx].type);
                }
            }
            emitSubSeq(emitSubSeq, subs, 0, ind);
            return;
        }
        case NodeKind::PatternDotVariant:
        case NodeKind::PatternPath: {
            const TargetKind tk = m_sema.nodeTargetKinds[pat];
            if (tk == TargetKind::Local) {
                if (doBind) {
                    const uint32_t lid = m_sema.nodeTargets[pat];
                    indent(out, ind);
                    out << localCName(lid) << " = " << scrut << ";\n";
                }
                indent(out, ind);
                out << matchedVar << " = true;\n";
                return;
            }
            if (tk == TargetKind::OptionNone) {
                indent(out, ind);
                out << matchedVar << " = (!" << scrut << ".has_value);\n";
                return;
            }
            if (tk == TargetKind::OptionSome) {
                indent(out, ind);
                out << "if (" << scrut << ".has_value) {\n";
                if (m_ast.b[pat] == 1) {
                    const TypeId inner = m_sema.types.optionInfo(st).inner;
                    emitMatchPatternTest(listItem(m_ast.a[pat], 0), scrut + ".value", inner, matchedVar, doBind, out,
                                         ind + 1);
                } else {
                    indent(out, ind + 1);
                    out << matchedVar << " = true;\n";
                }
                indent(out, ind);
                out << "}\n";
                return;
            }
            if (tk == TargetKind::EnumVariant) {
                const uint32_t vIdx = m_sema.nodeTargets[pat];
                if (m_sema.types.kindOf(st) == TypeKind::Enum && m_sema.types.enumInfo(st).isOpenExternC) {
                    const int64_t val = m_sema.types.enumInfo(st).variants[vIdx].value;
                    indent(out, ind);
                    out << matchedVar << " = ((int64_t)(" << scrut << ") == " << val << "LL);\n";
                    return;
                }
                indent(out, ind);
                out << "if (" << scrut << ".tag == " << vIdx << "u) {\n";
                const auto& payloads = m_sema.types.enumInfo(st).variants[vIdx].payloads;
                const uint32_t n = std::min(m_ast.b[pat], static_cast<uint32_t>(payloads.size()));
                std::vector<std::tuple<NodeId, std::string, TypeId>> subs;
                subs.reserve(n);
                for (uint32_t j = 0; j < n; ++j) {
                    subs.emplace_back(listItem(m_ast.a[pat], j),
                                      scrut + ".u.v" + std::to_string(vIdx) + ".p" + std::to_string(j), payloads[j]);
                }
                emitSubSeq(emitSubSeq, subs, 0, ind + 1);
                indent(out, ind);
                out << "}\n";
                return;
            }
            if (tk == TargetKind::ErrorUnionVariant) {
                const uint32_t vIdx = m_sema.nodeTargets[pat];
                const TypeId varTy = m_sema.types.errorUnionInfo(st).variants[vIdx];
                indent(out, ind);
                out << "if (" << scrut << ".tag == " << vIdx << "u) {\n";
                if (m_ast.b[pat] == 1) {
                    emitMatchPatternTest(listItem(m_ast.a[pat], 0), scrut + ".u.v" + std::to_string(vIdx), varTy,
                                         matchedVar, doBind, out, ind + 1);
                } else {
                    indent(out, ind + 1);
                    out << matchedVar << " = true;\n";
                }
                indent(out, ind);
                out << "}\n";
                return;
            }
            return;
        }
        default:
            return;
        }
    }

    void emitDropDiscardedInMatchedPattern(NodeId pat, const std::string& scrut, TypeId st, std::ostringstream& out,
                                           uint32_t ind)
    {
        if (pat == kInvalidNode || !m_sema.types.needsDrop(st)) {
            return;
        }
        switch (m_ast.kinds[pat]) {
        case NodeKind::PatternWild:
            emitDropCall(out, scrut, st, ind);
            return;
        case NodeKind::PatternOr: {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const std::string doneFlag = freshTmp();
            indent(out, ind);
            out << "bool " << doneFlag << " = false;\n";
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId alt = listItem(s, i);
                indent(out, ind);
                out << "if (!" << doneFlag << ") {\n";
                const std::string altFlag = freshTmp();
                indent(out, ind + 1);
                out << "bool " << altFlag << " = false;\n";
                emitMatchPatternTest(alt, scrut, st, altFlag, /*doBind=*/false, out, ind + 1);
                indent(out, ind + 1);
                out << "if (" << altFlag << ") {\n";
                emitDropDiscardedInMatchedPattern(alt, scrut, st, out, ind + 2);
                indent(out, ind + 2);
                out << doneFlag << " = true;\n";
                indent(out, ind + 1);
                out << "}\n";
                indent(out, ind);
                out << "}\n";
            }
            return;
        }
        case NodeKind::PatternTuple: {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const auto& elems = m_sema.types.tupleInfo(st).elems;
            for (uint32_t i = 0; i < c && i < elems.size(); ++i) {
                emitDropDiscardedInMatchedPattern(listItem(s, i), scrut + ".f" + std::to_string(i), elems[i], out, ind);
            }
            return;
        }
        case NodeKind::PatternStruct: {
            const uint32_t s = m_ast.a[pat];
            const uint32_t c = m_ast.b[pat];
            const auto& fields = m_sema.types.structInfo(st).fields;
            const std::string pfx(structFieldPrefix(st));
            std::vector<bool> listed(fields.size(), false);
            for (uint32_t i = 0; i < c; ++i) {
                const NodeId fp = listItem(s, i);
                const uint32_t fidx = m_sema.nodeTargets[fp];
                if (fidx < fields.size()) {
                    listed[fidx] = true;
                    emitDropDiscardedInMatchedPattern(
                        m_ast.a[fp], scrut + "." + pfx + std::string(m_strings.view(fields[fidx].name)),
                        fields[fidx].type, out, ind);
                }
            }
            for (uint32_t j = 0; j < fields.size(); ++j) {
                if (!listed[j] && m_sema.types.needsDrop(fields[j].type)) {
                    emitDropCall(out, scrut + "." + pfx + std::string(m_strings.view(fields[j].name)), fields[j].type,
                                 ind);
                }
            }
            return;
        }
        case NodeKind::PatternDotVariant:
        case NodeKind::PatternPath: {
            const TargetKind tk = m_sema.nodeTargetKinds[pat];
            if (tk == TargetKind::Local || tk == TargetKind::OptionNone) {
                return;
            }
            if (tk == TargetKind::OptionSome && m_ast.b[pat] == 1) {
                const TypeId inner = m_sema.types.optionInfo(st).inner;
                emitDropDiscardedInMatchedPattern(listItem(m_ast.a[pat], 0), scrut + ".value", inner, out, ind);
                return;
            }
            if (tk == TargetKind::EnumVariant) {
                const uint32_t vIdx = m_sema.nodeTargets[pat];
                const auto& payloads = m_sema.types.enumInfo(st).variants[vIdx].payloads;
                const uint32_t n = std::min(m_ast.b[pat], static_cast<uint32_t>(payloads.size()));
                for (uint32_t j = 0; j < n; ++j) {
                    emitDropDiscardedInMatchedPattern(listItem(m_ast.a[pat], j),
                                                      scrut + ".u.v" + std::to_string(vIdx) + ".p" + std::to_string(j),
                                                      payloads[j], out, ind);
                }
                return;
            }
            if (tk == TargetKind::ErrorUnionVariant) {
                const uint32_t vIdx = m_sema.nodeTargets[pat];
                const TypeId varTy = m_sema.types.errorUnionInfo(st).variants[vIdx];
                const std::string field = scrut + ".u.v" + std::to_string(vIdx);
                if (m_ast.b[pat] == 1) {
                    emitDropDiscardedInMatchedPattern(listItem(m_ast.a[pat], 0), field, varTy, out, ind);
                } else if (m_sema.types.needsDrop(varTy)) {
                    emitDropCall(out, field, varTy, ind);
                }
            }
            return;
        }
        default:
            return;
        }
    }

    std::string emitMatchExpr(NodeId id, std::ostringstream& out, uint32_t ind)
    {
        const NodeId scrut = m_ast.c[id];
        const TypeId st = m_sema.nodeTypes[scrut];
        const TypeId resTy = m_sema.nodeTypes[id];
        const bool hasValue = (resTy != kUnitType && resTy != kNeverType);

        const std::string scrutVal = emitMoveOrExpr(scrut, out, ind);
        if (st == kNeverType || scrutVal.empty()) {
            return {};
        }
        const std::string scrutTmp = freshTmp();
        indent(out, ind);
        out << cType(st) << " " << scrutTmp << " = " << scrutVal << ";\n";
        indent(out, ind);
        out << "(void)" << scrutTmp << ";\n";

        // The match-level scope owns `scrutTmp` during guard evaluation. After an arm commits
        // ownership (or drops it for `_`), zeroing `scrutTmp` makes any later cleanup a no-op.
        const bool scrutNeedsDrop = m_sema.types.needsDrop(st);
        m_scopes.emplace_back();
        if (scrutNeedsDrop) {
            m_scopes.back().push_back(CleanupItem::makeDropTmp(scrutTmp, st));
        }

        std::string resTmp;
        if (hasValue) {
            resTmp = freshTmp();
            indent(out, ind);
            out << "STRIA_MAYBE_UNUSED " << cType(resTy) << " " << resTmp << " = {0};\n";
        }
        const std::string endLbl = freshLabel("mend");
        bool usedEnd = false;

        const bool hasClosures = !m_sema.lambdas.empty();
        RangeState savedRange = m_range.cloneCompact();
        const uint32_t s = m_ast.a[id];
        const uint32_t c = m_ast.b[id];
        for (uint32_t i = 0; i < c; ++i) {
            m_range = savedRange.cloneCompact();
            const NodeId arm = listItem(s, i);
            const NodeId pat = m_ast.a[arm];
            const NodeId guard = m_ast.b[arm];
            const NodeId body = m_ast.c[arm];

            std::vector<std::pair<uint32_t, TypeId>> armLocals;
            std::unordered_set<uint32_t> seenLocals;
            collectPatternLocals(pat, armLocals, seenLocals);

            indent(out, ind);
            out << "{\n";
            for (const auto& [lid, lty] : armLocals) {
                indent(out, ind + 1);
                out << cType(lty) << " " << localCName(lid) << " = {0};\n";
                indent(out, ind + 1);
                out << "(void)" << localCName(lid) << ";\n";
            }
            const std::string condTmp = freshTmp();
            indent(out, ind + 1);
            out << "bool " << condTmp << " = false;\n";
            emitMatchPatternTest(pat, scrutTmp, st, condTmp, /*doBind=*/true, out, ind + 1);
            indent(out, ind + 1);
            out << "if (" << condTmp << ") {\n";

            auto emitArmCommitAndBody = [&](uint32_t commitInd) {
                m_scopes.emplace_back();
                for (const auto& [lid, lty] : armLocals) {
                    if (m_sema.types.needsDrop(lty)) {
                        m_scopes.back().push_back(CleanupItem::makeDropLocal(lid, lty));
                    }
                }
                if (scrutNeedsDrop) {
                    emitDropDiscardedInMatchedPattern(pat, scrutTmp, st, out, commitInd);
                    indent(out, commitInd);
                    out << scrutTmp << " = (" << cType(st) << "){0};\n";
                }
                const std::string bv = emitMoveOrExpr(body, out, commitInd);
                if (m_sema.nodeTypes[body] != kNeverType && !bv.empty()) {
                    if (hasValue) {
                        indent(out, commitInd);
                        out << resTmp << " = " << bv << ";\n";
                    }
                    emitCleanupsRange(out, m_scopes.size() - 1, commitInd);
                    indent(out, commitInd);
                    out << "goto " << endLbl << ";\n";
                    usedEnd = true;
                }
                m_scopes.pop_back();
            };

            if (guard != kInvalidNode) {
                const std::string gv = emitExpr(guard, out, ind + 2);
                if (m_sema.nodeTypes[guard] != kNeverType && !gv.empty()) {
                    const std::string guardTmp = freshTmp();
                    indent(out, ind + 2);
                    out << "bool " << guardTmp << " = " << gv << ";\n";
                    indent(out, ind + 2);
                    out << "if (" << guardTmp << ") {\n";
                    RangeDetail::recordCondFacts(m_range, m_ast, m_sema, m_strings, guard, false);
                    RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, guard, hasClosures);
                    emitArmCommitAndBody(ind + 3);
                    indent(out, ind + 2);
                    out << "}\n";
                }
                RangeDetail::invalidateMutatedInExpr(savedRange, m_ast, m_sema, guard, hasClosures);
            } else {
                emitArmCommitAndBody(ind + 2);
            }
            indent(out, ind + 1);
            out << "}\n";
            indent(out, ind);
            out << "}\n";
        }
        m_scopes.pop_back();
        m_range = std::move(savedRange);
        RangeDetail::invalidateMutatedInExpr(m_range, m_ast, m_sema, id, hasClosures);
        indent(out, ind);
        out << "stria_trap(\"non-exhaustive match at runtime\");\n";
        if (usedEnd) {
            indent(out, ind);
            out << endLbl << ":;\n";
            return hasValue ? resTmp : "((stria_unit){0})";
        }
        return {};
    }

    void emitTracePush(Span sp, std::ostringstream& out, uint32_t ind)
    {
        std::string fileStr = "<unknown>";
        uint32_t line = 1;
        uint32_t col = 1;
        if (m_sources != nullptr && sp.file != kInvalidFile && sp.file < m_sources->fileCount()) {
            fileStr = m_sources->file(sp.file).path;
            const LineCol lc = m_sources->lineCol(sp);
            line = lc.line;
            col = lc.col;
        }
        const std::string locName = freshTmp();
        indent(out, ind);
        out << "static const stria_loc " << locName << " = {" << cStringLiteral(fileStr) << ", "
            << cStringLiteral(m_curFnName) << ", " << line << "u, " << col << "u};\n";
        indent(out, ind);
        out << "stria_trace_push(&" << locName << ");\n";
    }

    std::string emitWidenError(const std::string& val, TypeId srcTy, TypeId dstTy, std::ostringstream& out,
                               uint32_t ind)
    {
        if (srcTy == dstTy || dstTy == kErrorType) {
            return val;
        }
        if (m_sema.types.kindOf(dstTy) != TypeKind::ErrorUnion) {
            return val;
        }
        const auto& dstVars = m_sema.types.errorUnionInfo(dstTy).variants;
        auto findDstIdx = [&](TypeId t) -> uint32_t {
            for (uint32_t i = 0; i < dstVars.size(); ++i) {
                if (dstVars[i] == t) {
                    return i;
                }
            }
            return 0;
        };
        const std::string dstTmp = freshTmp();
        indent(out, ind);
        out << cType(dstTy) << " " << dstTmp << " = {0};\n";
        if (m_sema.types.kindOf(srcTy) == TypeKind::ErrorUnion) {
            const auto& srcVars = m_sema.types.errorUnionInfo(srcTy).variants;
            const std::string srcTmp = freshTmp();
            indent(out, ind);
            out << cType(srcTy) << " " << srcTmp << " = " << val << ";\n";
            indent(out, ind);
            out << "switch (" << srcTmp << ".tag) {\n";
            for (uint32_t i = 0; i < srcVars.size(); ++i) {
                const uint32_t di = findDstIdx(srcVars[i]);
                indent(out, ind);
                out << "case " << i << "u: " << dstTmp << ".tag = " << di << "u; " << dstTmp << ".u.v" << di << " = "
                    << srcTmp << ".u.v" << i << "; break;\n";
            }
            indent(out, ind);
            out << "default: break;\n";
            indent(out, ind);
            out << "}\n";
            return dstTmp;
        }
        const uint32_t di = findDstIdx(srcTy);
        indent(out, ind);
        out << dstTmp << ".tag = " << di << "u; " << dstTmp << ".u.v" << di << " = " << val << ";\n";
        return dstTmp;
    }
};

} // namespace

std::string emitC11(const AstPool& ast, NodeId fileRoot, const StringPool& strings, const SemaResult& sema,
                    DiagSink& diags, const SourceManager* sources)
{
    CEmitter emitter(ast, strings, sema, diags, sources);
    return emitter.emit(fileRoot);
}

std::string emitProgramC11(const AstPool& ast, const StringPool& strings, const SemaResult& sema, DiagSink& diags,
                           const SourceManager* sources, const EmitOptions& opts)
{
    CEmitter emitter(ast, strings, sema, diags, sources, opts);
    return emitter.emitProgram();
}

SplitCProgram emitProgramC11Split(const AstPool& ast, const StringPool& strings, const SemaResult& sema,
                                  DiagSink& diags, const SourceManager* sources, const EmitOptions& opts)
{
    CEmitter emitter(ast, strings, sema, diags, sources, opts);
    return emitter.emitProgramSplit();
}

std::string emitProgramCHeader(const AstPool& ast, const StringPool& strings, const SemaResult& sema,
                               const std::string& exportPrefix)
{
    DiagSink unusedDiags;
    EmitOptions opts;
    opts.libraryMode = true;
    opts.exportPrefix = exportPrefix;
    CEmitter emitter(ast, strings, sema, unusedDiags, nullptr, opts);
    return emitter.emitCHeader();
}

std::string emitProgramCppHeader(const AstPool& ast, const StringPool& strings, const SemaResult& sema,
                                 const std::string& exportPrefix)
{
    DiagSink unusedDiags;
    EmitOptions opts;
    opts.libraryMode = true;
    opts.exportPrefix = exportPrefix;
    CEmitter emitter(ast, strings, sema, unusedDiags, nullptr, opts);
    return emitter.emitCppHeader();
}

} // namespace Stria
