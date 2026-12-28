// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "TargetInfo.h"

#include <cstddef>
#include <expected>
#include <filesystem>
#include <iosfwd>
#include <string>
#include <string_view>

namespace Stria {

inline constexpr size_t kLspMaxMessageBytes = 16U * 1024U * 1024U; // 16 MiB

// Decode a `file://` URI (handling `%XX` escapes and `file://localhost/...`) into a local path.
std::expected<std::filesystem::path, std::string> decodeFileUri(std::string_view uri);

// Encode a local filesystem path as a `file://` URI with RFC 3986 percent-encoding.
std::string encodeFileUri(const std::filesystem::path& path);

// Run the stdio LSP JSON-RPC 2.0 server with Content-Length framing.
// Returns 0 when `exit` follows `shutdown`, or 1 if `exit` arrives before `shutdown`.
int runLspServer(std::istream& in, std::ostream& out, TargetInfo target = hostTargetInfo());

} // namespace Stria
