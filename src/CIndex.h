// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace Stria {

enum class CIndexLang : uint8_t {
    C = 0,
    Cpp,
};

struct CTypeRef
{
    enum class Kind : uint8_t {
        Void = 0,
        Bool,
        I8,
        I16,
        I32,
        I64,
        ISize,
        U8,
        U16,
        U32,
        U64,
        USize,
        F32,
        F64,
        Named,
    };

    Kind kind = Kind::Void;
    std::string name;
    uint8_t pointerDepth = 0;
    bool isConst = false;
    bool isArray = false;
    uint64_t arrayLen = 0;
    bool isStdStringView = false;
    bool isStdSpan = false;
    bool isSpanConst = false;
    bool isRef = false;
    bool isPlainChar = false;
};

struct CParamDecl
{
    std::string name;
    CTypeRef type;
};

struct CFuncDecl
{
    std::string name;
    std::string cppOwner;
    std::string cppNamespace;
    bool isCppMethod = false;
    bool isCppCtor = false;
    bool isCppDtor = false;
    bool isCppConstMethod = false;
    bool isStaticMethod = false;
    bool isNoexcept = false;
    bool isVariadic = false;
    bool isDeleted = false;
    CTypeRef returnType;
    std::vector<CParamDecl> params;
};

struct CFieldDecl
{
    std::string name;
    CTypeRef type;
    bool isPublic = true;
};

struct CRecordDecl
{
    std::string name;
    std::string cppNamespace;
    bool isUnion = false;
    bool isClass = false;
    bool isTypedef = false;
    bool isOpaque = false;
    bool isTrivialByValue = false;
    bool hasExplicitDtor = false;
    bool hasVirtualOrBase = false;
    bool hasNonPublicFields = false;
    bool hasDeletedDefaultCtor = false;
    bool hasNonPublicCtor = false;
    std::vector<CFieldDecl> fields;
    std::vector<CFuncDecl> methods;
    std::vector<CFuncDecl> ctors;
};

struct CEnumValue
{
    std::string name;
    int64_t value = 0;
};

struct CEnumDecl
{
    std::string name;
    std::string cppNamespace;
    std::string underlyingType;
    bool isTypedef = false;
    bool isScopedCpp = false;
    std::vector<CEnumValue> values;
};

struct CTypedefDecl
{
    std::string name;
    CTypeRef target;
};

struct CMacroConst
{
    enum class Kind : uint8_t {
        Int = 0,
        UInt,
        String,
    };

    std::string name;
    Kind kind = Kind::Int;
    int64_t intVal = 0;
    uint64_t uintVal = 0;
    std::string strVal;
};

struct CIndexDep
{
    std::string path;
    uint64_t hash = 0;
};

struct CIndex
{
    CIndexLang lang = CIndexLang::C;
    std::string headerName;
    std::string resolvedHeaderPath;
    uint64_t contentHash = 0;
    bool loadedFromCache = false;
    std::filesystem::path cacheFilePath;

    std::vector<CIndexDep> deps;
    std::vector<CRecordDecl> records;
    std::vector<CEnumDecl> enums;
    std::vector<CTypedefDecl> typedefs;
    std::vector<CFuncDecl> functions;
    std::vector<CMacroConst> macros;
};

struct CIndexRequest
{
    CIndexLang lang = CIndexLang::C;
    std::string headerName;
    std::string cppStd = "c++23";
    std::vector<std::filesystem::path> includeDirs;
    std::vector<std::string> defines;
    std::vector<std::string> pkgConfig;
    std::filesystem::path cacheDir;
    std::string compiler; // Optional override ("cc" / "c++" default).
};

struct PkgConfigFlags
{
    std::vector<std::string> includeDirs;
    std::vector<std::string> defines;
    std::vector<std::string> linkLibs;
    std::vector<std::string> libDirs;
    std::vector<std::string> extraCflags;
};

bool resolvePkgConfigFlags(const std::vector<std::string>& packages, PkgConfigFlags& out, std::string& errOut);

bool indexHeader(const CIndexRequest& req, CIndex& out, std::string& errOut);

} // namespace Stria
