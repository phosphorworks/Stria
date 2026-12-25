// SPDX-FileCopyrightText: 2026 Phosphor Works Team
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "Lexer.h"
#include "Rvsdg.h"
#include "Sema.h"

#include <cstdint>
#include <string>
#include <vector>

namespace Stria {

struct SpirvEmitResult
{
    bool ok = false;
    std::vector<uint32_t> words;
    std::string error;
};

// Emit a SPIR-V 1.3 binary compute shader for a lowered `@kernel` RVSDG function.
SpirvEmitResult emitKernelSpirv(const RvsdgModule& mod, uint32_t rvsdgFnIdx, const SemaResult& sema,
                                const StringPool& strings);

} // namespace Stria
