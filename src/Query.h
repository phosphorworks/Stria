// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "CIndex.h"

#include <string>
#include <string_view>
#include <vector>

namespace Stria {

struct QueryResult
{
    bool ok = false;
    std::string json;
    std::string human;
};

// Append a JSON-escaped quoted string using the same escaping rules as DiagSink::renderJson.
void appendJsonString(std::string& out, std::string_view text);

struct SymbolsQueryOptions
{
    std::string path;
    std::string moduleFilter;
    std::string nameFilter;
    bool filterIsRegex = false;
};

struct TypeQueryOptions
{
    std::string path;
    std::string name;
    std::string moduleFilter;
};

struct LayoutQueryOptions
{
    std::string path;
    std::string typeName;
    std::string moduleFilter;
};

struct CapTraceQueryOptions
{
    std::string path;
    std::string fnName;
    std::string capFilter;
    std::string moduleFilter;
};

struct HeaderQueryOptions
{
    CIndexLang lang = CIndexLang::C;
    std::string path;
    std::string cppStd = "c++23";
    std::string filter;
    bool filterIsRegex = false;
    std::vector<std::string> includeDirs;
    std::vector<std::string> defines;
};

struct IrQueryOptions
{
    std::string path;
    std::string fnName;
    std::string moduleFilter;
};

struct ShaderQueryOptions
{
    std::string path;
    std::string shaderFilter;
    std::string moduleFilter;
};

QueryResult querySymbols(const SymbolsQueryOptions& opts);
QueryResult queryType(const TypeQueryOptions& opts);
QueryResult queryLayout(const LayoutQueryOptions& opts);
QueryResult queryCapTrace(const CapTraceQueryOptions& opts);
QueryResult queryHeader(const HeaderQueryOptions& opts);
QueryResult queryIr(const IrQueryOptions& opts);
QueryResult queryShader(const ShaderQueryOptions& opts);
QueryResult queryCheck(const std::string& path);

} // namespace Stria
