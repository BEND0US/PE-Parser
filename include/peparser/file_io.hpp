// SPDX-License-Identifier: MIT
//
// Read-only file access. The analysed file is opened for reading only and is
// never executed, memory-mapped executable, or modified.
#pragma once

#include <cstdint>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <vector>

namespace peparser {

class FileError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

inline constexpr std::uint64_t kDefaultMaxFileSize = 512ULL * 1024 * 1024;

/// Converts a path to UTF-8 without throwing on non-ASCII names (unlike
/// path::string() on Windows).
[[nodiscard]] std::string path_to_utf8(const std::filesystem::path& path);

/// Reads a regular file completely into memory. Throws FileError when the
/// path is not a regular file, cannot be read, or exceeds `max_size` bytes.
[[nodiscard]] std::vector<std::uint8_t> read_file(const std::filesystem::path& path,
                                                  std::uint64_t max_size = kDefaultMaxFileSize);

/// Writes `content` to `path`, replacing it. Throws FileError on failure.
void write_text_file(const std::filesystem::path& path, const std::string& content);

}  // namespace peparser
