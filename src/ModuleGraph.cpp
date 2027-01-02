// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#include "ModuleGraph.h"

#include "BuildCache.h"
#include "Lockfile.h"
#include "Parser.h"

#include <algorithm>
#include <cstdlib>
#include <queue>
#include <system_error>
#include <unordered_map>
#include <unordered_set>

namespace Stria {

namespace {

bool isValidModulePath(std::string_view p)
{
    if (p.empty() || p.front() == '/' || p.back() == '/') {
        return false;
    }
    size_t start = 0;
    while (start <= p.size()) {
        const size_t slash = p.find('/', start);
        const std::string_view seg =
            (slash == std::string_view::npos) ? p.substr(start) : p.substr(start, slash - start);
        if (seg.empty() || seg == "." || seg == "..") {
            return false;
        }
        if (slash == std::string_view::npos) {
            break;
        }
        start = slash + 1;
    }
    return true;
}

std::string_view lastSegmentOf(std::string_view p)
{
    const size_t slash = p.rfind('/');
    return (slash == std::string_view::npos) ? p : p.substr(slash + 1);
}

std::filesystem::path canonicalOrSelf(const std::filesystem::path& p)
{
    std::error_code ec;
    const auto c = std::filesystem::weakly_canonical(p, ec);
    return ec ? p : c;
}

bool fileExists(const std::filesystem::path& p)
{
    std::error_code ec;
    return std::filesystem::is_regular_file(p, ec);
}

bool dirExists(const std::filesystem::path& p)
{
    std::error_code ec;
    return std::filesystem::is_directory(p, ec);
}

std::filesystem::path resolveStdDir()
{
    if (const char* envStd = std::getenv("STRIA_STD_DIR"); envStd != nullptr && envStd[0] != '\0') {
        const std::filesystem::path p(envStd);
        if (dirExists(p)) {
            return canonicalOrSelf(p);
        }
    }
    if (const auto rawExe = currentExecutablePath(); rawExe.has_value() && !rawExe->empty()) {
        const auto exePath = canonicalOrSelf(*rawExe);
        const auto exeDir = exePath.parent_path();
        const auto shareStd = exeDir / ".." / "share" / "stria" / "std";
        if (dirExists(shareStd)) {
            return canonicalOrSelf(shareStd);
        }
        const auto siblingStd = exeDir / ".." / "std";
        if (dirExists(siblingStd)) {
            return canonicalOrSelf(siblingStd);
        }
    }
#ifdef STRIA_DEFAULT_STD_DIR
    {
        const std::filesystem::path defStd(STRIA_DEFAULT_STD_DIR);
        if (dirExists(defStd)) {
            return canonicalOrSelf(defStd);
        }
    }
#endif
    return {};
}

bool isPathUnderDir(const std::filesystem::path& filePath, const std::filesystem::path& dir)
{
    if (dir.empty()) {
        return false;
    }
    const std::string fp = filePath.string();
    std::string dp = dir.string();
    if (!dp.empty() && dp.back() != '/') {
        dp.push_back('/');
    }
    return fp.starts_with(dp);
}

class ProgramLoader
{
public:
    ProgramLoader(SourceManager& sources, StringPool& strings, AstPool& ast, DiagSink& diags, Program& out,
                  const LoadOptions& opts)
        : m_sources(sources)
        , m_strings(strings)
        , m_ast(ast)
        , m_diags(diags)
        , m_out(out)
        , m_opts(opts)
    {
        for (const auto& [pathKey, text] : opts.fileOverlays) {
            m_fileOverlays.emplace(canonicalOrSelf(std::filesystem::path(pathKey)).string(), text);
        }
    }

    bool load(const std::filesystem::path& entryInput)
    {
        const size_t errsBefore = m_diags.diagnostics().size();
        m_out.target = m_opts.target;
        m_stdDir = resolveStdDir();
        std::error_code ec;
        std::filesystem::path entryFile = entryInput;
        auto resolveDefaultEntry = [&](const Manifest& m) -> std::filesystem::path {
            if (!m.entry.empty()) {
                return m.rootDir / m.entry;
            }
            const auto mainCand = m.rootDir / m.srcDir / "main.stria";
            if (hasFile(mainCand)) {
                return mainCand;
            }
            const auto libCand = m.rootDir / m.srcDir / "lib.stria";
            if (hasFile(libCand)) {
                return libCand;
            }
            return mainCand;
        };
        if (std::filesystem::is_directory(entryInput, ec)) {
            const auto mf = entryInput / "stria.toml";
            if (!fileExists(mf)) {
                m_diags.error("E_IO_OPEN", Span{},
                              "directory '" + entryInput.string() + "' does not contain stria.toml");
                return false;
            }
            Manifest m;
            if (!loadManifest(mf, m, m_diags)) {
                return false;
            }
            m_out.manifest = m;
            entryFile = resolveDefaultEntry(m);
        } else if (entryInput.filename() == "stria.toml") {
            Manifest m;
            if (!loadManifest(entryInput, m, m_diags)) {
                return false;
            }
            m_out.manifest = m;
            entryFile = resolveDefaultEntry(m);
        } else {
            const auto canonEntry = canonicalOrSelf(entryInput);
            const auto mf = findManifestUpward(canonEntry.parent_path());
            if (mf) {
                Manifest m;
                if (!loadManifest(*mf, m, m_diags)) {
                    return false;
                }
                m_out.manifest = m;
            }
            entryFile = canonEntry;
        }

        if (m_out.manifest) {
            if (auto resolved = resolveManifestDependencies(*m_out.manifest, m_opts.depOverrides, m_opts.offline);
                !resolved) {
                m_diags.error(resolved.error().code, Span{}, resolved.error().message);
                return false;
            }
            applyDepOverrides(*m_out.manifest);
            if (!m_opts.noCodegen && !m_out.manifest->codegen.empty()) {
                if (!runManifestCodegen(*m_out.manifest, m_diags)) {
                    return false;
                }
            }
        }

        entryFile = canonicalOrSelf(entryFile);
        m_entryBaseDir = entryFile.parent_path();

        const Manifest* rootManifest = m_out.manifest ? &(*m_out.manifest) : nullptr;
        m_allowedFfiDepRoots.clear();
        if (rootManifest) {
            for (const auto& dep : rootManifest->pathDeps) {
                if (std::find(rootManifest->allowFfiDeps.begin(), rootManifest->allowFfiDeps.end(), dep.alias)
                    != rootManifest->allowFfiDeps.end()) {
                    m_allowedFfiDepRoots.insert(canonicalOrSelf(dep.path).string());
                }
            }
        }
        const std::filesystem::path rootSrcDir =
            rootManifest ? (rootManifest->rootDir / rootManifest->srcDir) : m_entryBaseDir;
        const bool entryIsStd = isPathUnderDir(entryFile, m_stdDir);
        const auto entryIdx = loadRecursive(entryFile, /*expectedModPath=*/{}, /*fromPathDep=*/false, /*depAlias=*/{},
                                            rootManifest, rootSrcDir, entryIsStd, Span{});
        if (!entryIdx) {
            return false;
        }
        m_out.entryModuleId = *entryIdx;

        // Enforce transitive `[[dep_rules]]` from manifest if present.
        if (m_out.manifest && !m_out.manifest->depRules.empty()) {
            checkDepRules();
        }
        for (size_t d = errsBefore; d < m_diags.diagnostics().size(); ++d) {
            if (m_diags.diagnostics()[d].severity == Severity::Error) {
                return false;
            }
        }
        return true;
    }

private:
    SourceManager& m_sources;
    StringPool& m_strings;
    AstPool& m_ast;
    DiagSink& m_diags;
    Program& m_out;
    const LoadOptions& m_opts;
    std::unordered_map<std::string, std::string> m_fileOverlays;
    std::filesystem::path m_entryBaseDir;
    std::filesystem::path m_stdDir;

    bool hasFile(const std::filesystem::path& p) const
    {
        if (!m_fileOverlays.empty() && m_fileOverlays.contains(canonicalOrSelf(p).string())) {
            return true;
        }
        return fileExists(p);
    }

    void applyDepOverrides(Manifest& m) const
    {
        if (m_opts.depOverrides.empty()) {
            return;
        }
        for (auto& dep : m.pathDeps) {
            if (const auto it = m_opts.depOverrides.find(dep.alias); it != m_opts.depOverrides.end()) {
                dep.path = canonicalOrSelf(it->second);
                dep.fromGitRepo = false;
                dep.gitVendored = false;
                dep.gitRepoRoot.clear();
                dep.gitUrl.clear();
                dep.gitRev.clear();
                dep.gitSubdir.clear();
            }
        }
    }

    enum class DepManifestState : uint8_t {
        Missing,
        Failed,
        Loaded,
    };

    struct CachedDepManifest
    {
        DepManifestState state = DepManifestState::Missing;
        Manifest manifest;
    };

    // Map canonical file path -> loaded module index (once completed).
    std::unordered_map<std::string, uint32_t> m_fileToModId;
    // Map loaded module index -> declared `module ...` path (for cache-hit validation).
    std::vector<std::string> m_modDeclaredPaths;
    // Active DFS stack of canonical file paths and module names for cycle reporting.
    std::vector<std::pair<std::string, std::string>> m_activeStack;
    // Cached path dependency manifests keyed by canonical dep directory path.
    std::unordered_map<std::string, CachedDepManifest> m_depManifests;
    // Canonical root directories of direct path dependencies explicitly authorized by root `allow_ffi_deps`.
    std::unordered_set<std::string> m_allowedFfiDepRoots;

    struct ResolvedImport
    {
        std::filesystem::path path;
        bool fromPathDep = false;
        std::string depAlias;
        const Manifest* targetManifest = nullptr;
        std::filesystem::path targetSrcRoot;
        bool isStd = false;
    };

    const Manifest* loadDepManifestCached(const std::filesystem::path& depDir, const PathDependency* parentDep,
                                          bool& outFailed)
    {
        outFailed = false;
        const std::string key = depDir.string();
        auto it = m_depManifests.find(key);
        if (it != m_depManifests.end()) {
            outFailed = (it->second.state == DepManifestState::Failed);
            return (it->second.state == DepManifestState::Loaded) ? &it->second.manifest : nullptr;
        }
        const auto depMf = depDir / "stria.toml";
        if (!fileExists(depMf)) {
            m_depManifests.emplace(key, CachedDepManifest{DepManifestState::Missing, {}});
            return nullptr;
        }
        Manifest dm;
        if (loadManifest(depMf, dm, m_diags)) {
            if (parentDep != nullptr && parentDep->fromGitRepo) {
                dm.fromGitRepo = true;
                dm.gitVendored = parentDep->gitVendored;
                dm.gitRepoRoot = parentDep->gitRepoRoot;
                dm.gitUrl = parentDep->gitUrl;
                dm.gitRev = parentDep->gitRev;
                dm.gitSubdir = parentDep->gitSubdir;
            }
            const Manifest* rootCtx = m_out.manifest ? &(*m_out.manifest) : nullptr;
            if (auto resolved = resolveManifestDependencies(dm, m_opts.depOverrides, m_opts.offline, rootCtx);
                !resolved) {
                m_diags.error(resolved.error().code, Span{}, resolved.error().message);
                m_depManifests.emplace(key, CachedDepManifest{DepManifestState::Failed, {}});
                outFailed = true;
                return nullptr;
            }
            applyDepOverrides(dm);
            auto inserted =
                m_depManifests.emplace(key, CachedDepManifest{DepManifestState::Loaded, std::move(dm)}).first;
            return &inserted->second.manifest;
        }
        m_depManifests.emplace(key, CachedDepManifest{DepManifestState::Failed, {}});
        outFailed = true;
        return nullptr;
    }

    std::optional<ResolvedImport> resolveImportFile(std::string_view modPath, const std::filesystem::path& importerDir,
                                                    const Manifest* ownerManifest,
                                                    const std::filesystem::path& ownerSrcRoot)
    {
        if (!isValidModulePath(modPath)) {
            return std::nullopt;
        }

        const std::string relStria = std::string(modPath) + ".stria";

        if (ownerManifest) {
            const auto& m = *ownerManifest;
            // 1. Check owning package's `[dependencies]` path aliases (e.g. `import math/ops` -> dep alias `math`).
            const size_t slash = modPath.find('/');
            const std::string_view firstSeg = (slash == std::string_view::npos) ? modPath : modPath.substr(0, slash);
            const std::string_view rest =
                (slash == std::string_view::npos) ? std::string_view{} : modPath.substr(slash + 1);
            for (const auto& dep : m.pathDeps) {
                if (dep.alias != firstSeg) {
                    continue;
                }
                bool depManifestFailed = false;
                const Manifest* depManifest = loadDepManifestCached(dep.path, &dep, depManifestFailed);
                if (depManifestFailed) {
                    return std::nullopt;
                }
                std::filesystem::path depSrcRoot = dep.path;
                if (depManifest) {
                    depSrcRoot = depManifest->rootDir / depManifest->srcDir;
                } else {
                    std::error_code dirEc;
                    if (std::filesystem::is_directory(dep.path / "src", dirEc)) {
                        depSrcRoot = dep.path / "src";
                    }
                }
                if (rest.empty()) {
                    const auto c1 = depSrcRoot / "lib.stria";
                    if (hasFile(c1)) {
                        return ResolvedImport{canonicalOrSelf(c1), true, dep.alias, depManifest, depSrcRoot, false};
                    }
                    const auto c2 = depSrcRoot / (std::string(firstSeg) + ".stria");
                    if (hasFile(c2)) {
                        return ResolvedImport{canonicalOrSelf(c2), true, dep.alias, depManifest, depSrcRoot, false};
                    }
                } else {
                    const auto c1 = depSrcRoot / (std::string(rest) + ".stria");
                    if (hasFile(c1)) {
                        return ResolvedImport{canonicalOrSelf(c1), true, dep.alias, depManifest, depSrcRoot, false};
                    }
                }
            }

            // 1b. Built-in `std/<name>` resolution (unless shadowed by a manifest path dependency named `std`).
            if (modPath.starts_with("std/") && !m_stdDir.empty()) {
                const auto cStd = m_stdDir / (std::string(modPath.substr(4)) + ".stria");
                if (hasFile(cStd)) {
                    return ResolvedImport{canonicalOrSelf(cStd), false, {}, nullptr, m_stdDir, true};
                }
            }

            // 2. Owning package source root (`<root>/<src_dir>/<modPath>.stria`).
            const auto cSrc = ownerSrcRoot / relStria;
            if (hasFile(cSrc)) {
                return ResolvedImport{canonicalOrSelf(cSrc), false, {}, ownerManifest, ownerSrcRoot, false};
            }
            const auto cRoot = m.rootDir / relStria;
            if (hasFile(cRoot)) {
                return ResolvedImport{canonicalOrSelf(cRoot), false, {}, ownerManifest, ownerSrcRoot, false};
            }
            // Under a manifest, do not fall back to importerDir to keep module resolution deterministic.
            return std::nullopt;
        }

        // 2b. Built-in `std/<name>` resolution for standalone files.
        if (modPath.starts_with("std/") && !m_stdDir.empty()) {
            const auto cStd = m_stdDir / (std::string(modPath.substr(4)) + ".stria");
            if (hasFile(cStd)) {
                return ResolvedImport{canonicalOrSelf(cStd), false, {}, nullptr, m_stdDir, true};
            }
        }

        // 3. Relative to the owning/entry base directory (standalone multi-file folders without stria.toml).
        if (!ownerSrcRoot.empty()) {
            const auto cBase = ownerSrcRoot / relStria;
            if (hasFile(cBase)) {
                return ResolvedImport{canonicalOrSelf(cBase), false, {}, nullptr, ownerSrcRoot, false};
            }
        }
        const auto cEntry = m_entryBaseDir / relStria;
        if (hasFile(cEntry)) {
            return ResolvedImport{canonicalOrSelf(cEntry), false, {}, nullptr, m_entryBaseDir, false};
        }

        // 4. Relative to the importing file's directory (only when no manifest is present).
        const auto cLocal = importerDir / relStria;
        if (hasFile(cLocal)) {
            return ResolvedImport{canonicalOrSelf(cLocal), false, {}, nullptr, ownerSrcRoot, false};
        }

        return std::nullopt;
    }

    bool matchesExpectedModPath(std::string_view declaredPath, std::string_view expectedModPath, bool fromPathDep,
                                const std::filesystem::path& filePath, const Manifest* targetManifest) const
    {
        if (expectedModPath.empty() || declaredPath == expectedModPath) {
            return true;
        }
        if (!fromPathDep) {
            return false;
        }
        const size_t slash = expectedModPath.find('/');
        if (slash == std::string_view::npos) {
            if (filePath.filename() == "lib.stria" && declaredPath == "lib") {
                return true;
            }
            if (targetManifest && !targetManifest->packageName.empty() && declaredPath == targetManifest->packageName) {
                return true;
            }
            return false;
        }
        const std::string_view rest = expectedModPath.substr(slash + 1);
        if (declaredPath == rest) {
            return true;
        }
        if (targetManifest && !targetManifest->packageName.empty()) {
            const std::string pkgQualified = targetManifest->packageName + "/" + std::string(rest);
            if (declaredPath == pkgQualified) {
                return true;
            }
        }
        return false;
    }

    std::optional<uint32_t> loadRecursive(const std::filesystem::path& filePath, std::string_view expectedModPath,
                                          bool fromPathDep, const std::string& depAlias, const Manifest* ownerManifest,
                                          const std::filesystem::path& ownerSrcRoot, bool isStd, Span importSpan)
    {
        const std::string key = filePath.string();
        if (const auto it = m_fileToModId.find(key); it != m_fileToModId.end()) {
            const uint32_t cachedId = it->second;
            const std::string& cachedDeclared = m_modDeclaredPaths[cachedId];
            if (!matchesExpectedModPath(cachedDeclared, expectedModPath, fromPathDep, filePath, ownerManifest)) {
                m_diags.error("E_MOD_NAME_MISMATCH", importSpan,
                              "module declares '" + cachedDeclared + "', expected '" + std::string(expectedModPath)
                                  + "'");
            }
            return cachedId;
        }

        for (size_t i = 0; i < m_activeStack.size(); ++i) {
            if (m_activeStack[i].first == key) {
                std::string chain;
                for (size_t j = i; j < m_activeStack.size(); ++j) {
                    chain += m_activeStack[j].second;
                    chain += " -> ";
                }
                chain += m_activeStack[i].second;
                m_diags.error("E_MOD_CYCLE", importSpan, "cyclic module import detected: " + chain,
                              "break the cycle by moving shared types into a lower-layer module");
                return std::nullopt;
            }
        }

        std::optional<FileId> fid;
        if (const auto ovIt = m_fileOverlays.find(key); ovIt != m_fileOverlays.end()) {
            fid = m_sources.addFile(filePath.string(), ovIt->second);
        } else {
            std::string ioErr;
            fid = m_sources.loadFile(filePath, ioErr);
            if (!fid) {
                m_diags.error("E_IO_OPEN", importSpan, ioErr);
                return std::nullopt;
            }
        }

        const size_t diagBefore = m_diags.diagnostics().size();
        const auto tokens = lexFile(*fid, m_sources, m_strings, m_diags);
        const NodeId fileRoot = parseFile(tokens, m_sources, m_strings, m_ast, m_diags);

        bool parseErr = false;
        for (size_t d = diagBefore; d < m_diags.diagnostics().size(); ++d) {
            if (m_diags.diagnostics()[d].severity == Severity::Error) {
                parseErr = true;
                break;
            }
        }
        if (parseErr || fileRoot == kInvalidNode || m_ast.kinds[fileRoot] != NodeKind::File) {
            return std::nullopt;
        }

        const SymId declaredSym = m_ast.names[fileRoot];
        const std::string declaredPath =
            (declaredSym != kInvalidSym) ? std::string(m_strings.view(declaredSym)) : filePath.stem().string();
        if (!matchesExpectedModPath(declaredPath, expectedModPath, fromPathDep, filePath, ownerManifest)) {
            m_diags.error("E_MOD_NAME_MISMATCH", m_ast.spans[fileRoot],
                          "module declares '" + declaredPath + "', expected '" + std::string(expectedModPath) + "'");
        }

        const std::string canonicalModPath = expectedModPath.empty() ? declaredPath : std::string(expectedModPath);
        m_activeStack.emplace_back(key, canonicalModPath);

        std::vector<ModuleImport> resolvedImports;
        std::unordered_set<SymId> seenAliases;
        const uint32_t s = m_ast.a[fileRoot];
        const uint32_t c = m_ast.b[fileRoot];
        for (uint32_t i = 0; i < c; ++i) {
            const uint64_t pos = static_cast<uint64_t>(s) + static_cast<uint64_t>(i);
            if (pos >= m_ast.listPool.size()) {
                break;
            }
            const NodeId decl = m_ast.listPool[static_cast<size_t>(pos)];
            if (m_ast.kinds[decl] != NodeKind::ImportDecl) {
                continue;
            }
            if (!evalDeclTargetAttrs(m_ast, m_strings, decl, m_opts.target, &m_diags)) {
                continue;
            }
            const SymId targetSym = m_ast.names[decl];
            if (targetSym == kInvalidSym) {
                continue;
            }
            const std::string targetStr(m_strings.view(targetSym));
            SymId aliasSym = m_ast.a[decl];
            if (aliasSym == kInvalidSym) {
                aliasSym = m_strings.intern(lastSegmentOf(targetStr));
            }
            if (!seenAliases.insert(aliasSym).second) {
                m_diags.error("E_MOD_DUPLICATE_ALIAS", m_ast.spans[decl],
                              "duplicate import alias '" + std::string(m_strings.view(aliasSym)) + "'");
                continue;
            }

            const auto resolved = resolveImportFile(targetStr, filePath.parent_path(), ownerManifest, ownerSrcRoot);
            if (!resolved) {
                m_diags.error("E_MOD_NOT_FOUND", m_ast.spans[decl], "cannot find module '" + targetStr + "'");
                continue;
            }

            const bool childFromDep = resolved->fromPathDep || fromPathDep;
            const std::string childDepAlias = !resolved->depAlias.empty() ? resolved->depAlias : depAlias;
            const auto targetModId =
                loadRecursive(resolved->path, targetStr, childFromDep, childDepAlias, resolved->targetManifest,
                              resolved->targetSrcRoot, resolved->isStd, m_ast.spans[decl]);
            if (targetModId) {
                resolvedImports.push_back(ModuleImport{aliasSym, *targetModId, m_ast.spans[decl]});
            }
        }

        m_activeStack.pop_back();

        const auto myId = static_cast<uint32_t>(m_out.modules.size());
        LoadedModule mod;
        mod.id = myId;
        mod.pathStr = canonicalModPath;
        mod.packageLocalPath = declaredPath;
        mod.pathSym = m_strings.intern(canonicalModPath);
        mod.filePath = filePath;
        mod.packageRoot = ownerManifest ? ownerManifest->rootDir : filePath.parent_path();
        mod.fileId = *fid;
        mod.fileRoot = fileRoot;
        mod.isStd = isStd;
        mod.fromPathDep = fromPathDep;
        mod.depAlias = depAlias;
        mod.depImportSpan = importSpan;
        if (ownerManifest) {
            mod.cHeaders = ownerManifest->cHeaders;
            mod.cSources = ownerManifest->cSources;
            mod.cppHeaders = ownerManifest->cppHeaders;
            mod.depHasFfiManifest = fromPathDep
                && (!ownerManifest->ffiModules.empty() || !ownerManifest->cHeaders.empty()
                    || !ownerManifest->cSources.empty() || !ownerManifest->cppHeaders.empty());
            bool matchedPkgFfi = false;
            for (const auto& pat : ownerManifest->ffiModules) {
                if (matchModuleGlob(pat, canonicalModPath) || matchModuleGlob(pat, declaredPath)) {
                    matchedPkgFfi = true;
                    break;
                }
            }
            mod.packageFfiAllowed = isStd || matchedPkgFfi;
        } else {
            mod.packageFfiAllowed = !m_out.manifest.has_value() || isStd;
        }
        if (fromPathDep && m_out.manifest) {
            mod.depFfiAllowed = m_allowedFfiDepRoots.contains(canonicalOrSelf(mod.packageRoot).string());
        }
        mod.imports = std::move(resolvedImports);
        m_out.modules.push_back(std::move(mod));
        m_modDeclaredPaths.push_back(declaredPath);
        m_fileToModId[key] = myId;
        return myId;
    }

    void checkDepRules()
    {
        const auto& rules = m_out.manifest->depRules;
        for (const auto& mod : m_out.modules) {
            for (const auto& rule : rules) {
                bool matchesFrom = false;
                for (const auto& pat : rule.from) {
                    if (matchModuleGlob(pat, mod.pathStr)) {
                        matchesFrom = true;
                        break;
                    }
                }
                if (!matchesFrom) {
                    continue;
                }

                // BFS all transitively reachable modules from `mod`, remembering which direct import reached them.
                for (const auto& directImp : mod.imports) {
                    std::queue<uint32_t> q;
                    std::unordered_set<uint32_t> visited;
                    q.push(directImp.targetModuleId);
                    visited.insert(directImp.targetModuleId);

                    bool reported = false;
                    while (!q.empty() && !reported) {
                        const uint32_t curId = q.front();
                        q.pop();
                        const auto& curMod = m_out.modules[curId];
                        for (const auto& forbidPat : rule.forbidTransitive) {
                            if (matchModuleGlob(forbidPat, curMod.pathStr)) {
                                m_diags.error("E_MOD_DEP_RULE", directImp.span,
                                              "module '" + mod.pathStr + "' cannot transitively depend on '"
                                                  + curMod.pathStr + "' (forbidden by [[dep_rules]] pattern '"
                                                  + forbidPat + "')");
                                reported = true;
                                break;
                            }
                        }
                        if (reported) {
                            break;
                        }
                        for (const auto& nextImp : curMod.imports) {
                            if (visited.insert(nextImp.targetModuleId).second) {
                                q.push(nextImp.targetModuleId);
                            }
                        }
                    }
                }
            }
        }
    }
};

} // namespace

bool loadProgram(const std::filesystem::path& entryInput, SourceManager& sources, StringPool& strings, AstPool& ast,
                 DiagSink& diags, Program& out, const LoadOptions& opts)
{
    out = Program{};
    ProgramLoader loader(sources, strings, ast, diags, out, opts);
    return loader.load(entryInput);
}

} // namespace Stria
