// SPDX-License-Identifier: MIT
//
// Internal helpers shared by the report renderers.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "peparser/analysis.hpp"
#include "peparser/pe_types.hpp"

namespace peparser::detail {

inline constexpr const char* kSchemaVersion = "1.0";

/// "12,345"
std::string group_digits(std::uint64_t value);

/// "A | B | C", or "-" when empty.
std::string join_flags(const std::vector<std::string>& flags, const char* separator = " | ");

std::size_t total_imported_functions(const PeFile& pe);

/// Display form of an imported function: its name or "#<ordinal>".
std::string import_label(const ImportedFunction& fn);

/// Timestamp with UTC rendering, e.g. "0x5F5E1000 (2020-09-13 12:26:40 UTC)".
std::string timestamp_label(std::uint32_t value);

}  // namespace peparser::detail
