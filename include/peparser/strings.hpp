// SPDX-License-Identifier: MIT
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "peparser/binary.hpp"

namespace peparser {

enum class StringEncoding { Ascii, Utf16le };

struct ExtractedString {
    std::uint64_t offset = 0;  ///< File offset of the first character.
    StringEncoding encoding = StringEncoding::Ascii;
    std::string text;        ///< Printable ASCII only, so always valid UTF-8.
    bool truncated = false;  ///< True when the run exceeded max_length.
};

struct StringOptions {
    std::size_t min_length = 5;     ///< Minimum characters per string.
    std::size_t max_length = 1024;  ///< Longer runs are truncated in the output.
    std::size_t max_count = 2000;   ///< Stop after this many strings.
};

struct StringScanResult {
    std::vector<ExtractedString> strings;
    bool limit_reached = false;
};

/// Extracts printable ASCII strings and UTF-16LE strings whose characters are
/// printable ASCII, similar to `strings -a` and `strings -el`. Results are
/// sorted by file offset.
[[nodiscard]] StringScanResult extract_strings(Bytes data, const StringOptions& options = {});

[[nodiscard]] const char* to_string(StringEncoding encoding) noexcept;

}  // namespace peparser
